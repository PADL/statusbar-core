// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/replay/replay_recording.hpp"

#include "statusbar/buffer/buffer.hpp"
#include "statusbar/buffer/file_read.hpp"
#include "statusbar/buffer/file_write.hpp"
#include "statusbar/buffer/span_utils.hpp"
#include "statusbar/ieee/ieee.hpp"

#include <algorithm>
#include <string_view>
#include <utility>

namespace statusbar::replay {

/// The start of a file.
struct FileHeader
{
    static constexpr uint32_t MAGIC = 0x5342'5250;  // "SBRP"
    static constexpr uint16_t VERSION = 1;
    static constexpr size_t LENGTH = 6;

    ieee::quadlet_t magic{MAGIC};
    ieee::doublet_t version{VERSION};
};

/// The start of an entry; its octets follow.
struct EntryHeader
{
    static constexpr size_t LENGTH = 13;

    ieee::octet_t kind{};
    ieee::quadlet_t length{};
    ieee::octlet_t time{};
};

}  // namespace statusbar::replay

template <>
struct statusbar::traits::is_serializable_fixed_struct<statusbar::replay::FileHeader> : std::true_type
{};

template <>
struct statusbar::traits::is_serializable_fixed_struct<statusbar::replay::EntryHeader> : std::true_type
{};

namespace statusbar::replay {

namespace {

[[nodiscard]] auto store_unchecked(std::span<uint8_t> const buf, FileHeader const& header) noexcept -> size_t
{
    BufferSerializerBuilderWithBuffer{buf}.append_unchecked(header.magic).append_unchecked(header.version);
    return FileHeader::LENGTH;
}

[[nodiscard]] auto load_unchecked(std::span<uint8_t const> const buf, FileHeader* const header) noexcept -> size_t
{
    BufferDeserializerBuilder{buf}.parse_unchecked(&header->magic).parse_unchecked(&header->version);
    return FileHeader::LENGTH;
}

[[nodiscard]] auto store_unchecked(std::span<uint8_t> const buf, EntryHeader const& header) noexcept -> size_t
{
    BufferSerializerBuilderWithBuffer{buf}
        .append_unchecked(header.kind)
        .append_unchecked(header.length)
        .append_unchecked(header.time);
    return EntryHeader::LENGTH;
}

[[nodiscard]] auto load_unchecked(std::span<uint8_t const> const buf, EntryHeader* const header) noexcept -> size_t
{
    BufferDeserializerBuilder{buf}.parse_unchecked(&header->kind).parse_unchecked(&header->length).parse_unchecked(&header->time);
    return EntryHeader::LENGTH;
}

/// Whether an entry of the kind numbered @p kind may hold @p length octets. False for a number that
/// is no kind.
[[nodiscard]] auto is_laid_out(uint8_t const kind, size_t const length) noexcept -> bool
{
    switch (static_cast<EntryKind>(kind)) {
        case EntryKind::tick:
            return length == 0;
        case EntryKind::result:
            return length == sizeof(uint32_t);
        case EntryKind::changed:
            return length == 3;
        case EntryKind::configuration:
        case EntryKind::arrived:
        case EntryKind::random:
        case EntryKind::sent:
        case EntryKind::concluded:
            return true;
    }
    return false;
}

/// Check the header of an entry that has @p after octets after it.
[[nodiscard]] auto check_entry(EntryHeader const& header, size_t const after, bool const first) noexcept -> Status
{
    size_t const length = header.length;
    if ((length > after) || (length > Recording::MAX_ENTRY_OCTETS)) {
        return failure(ReplayError::entry_too_long);
    }
    if (!is_laid_out(header.kind, length)) {
        return failure(ReplayError::invalid_entry);
    }
    if (!std::in_range<int64_t>(uint64_t{header.time})) {
        return failure(ReplayError::invalid_time);
    }
    bool const configuration = static_cast<EntryKind>(uint8_t{header.kind}) == EntryKind::configuration;
    return configuration == first ? success() : failure(ReplayError::misplaced_configuration);
}

[[nodiscard]] auto check_file_header(std::span<uint8_t const> const octets) noexcept -> Status
{
    if (octets.size() < FileHeader::LENGTH) {
        return failure(ReplayError::not_a_recording);
    }
    FileHeader header{};
    (void)load_unchecked(octets, &header);  // the length just read, which is known
    if (header.magic != FileHeader::MAGIC) {
        return failure(ReplayError::not_a_recording);
    }
    return header.version == FileHeader::VERSION ? success() : failure(ReplayError::unknown_version);
}

/// Check every entry of @p octets, which follow the file header.
[[nodiscard]] auto check_entries(std::span<uint8_t const> octets) noexcept -> Status
{
    for (bool first = true; !octets.empty(); first = false) {
        if (octets.size() < EntryHeader::LENGTH) {
            return failure(ReplayError::entry_too_long);
        }
        EntryHeader header{};
        octets = octets.subspan(load_unchecked(octets, &header));
        if (auto const checked = check_entry(header, octets.size(), first); !checked) {
            return checked;
        }
        octets = octets.subspan(size_t{header.length});
    }
    return success();
}

}  // namespace

Recording::Recording(std::vector<uint8_t> storage, size_t const used, bool const full) noexcept
    : storage_{std::move(storage)}
    , used_{used}
    , full_{full}
{}

auto Recording::create(size_t const capacity) -> StatusValue<Recording>
{
    if ((capacity < FileHeader::LENGTH) || (capacity > MAX_OCTETS)) {
        return failure(ReplayError::invalid_capacity);
    }
    std::vector<uint8_t> storage(capacity);
    size_t const used = store_unchecked(storage, FileHeader{});
    return Recording{std::move(storage), used, false};
}

auto Recording::parse(std::span<uint8_t const> const octets) -> StatusValue<Recording>
{
    if (octets.size() > MAX_OCTETS) {
        return failure(ReplayError::invalid_capacity);
    }
    if (auto const checked = check_file_header(octets); !checked) {
        return failure(checked.error());
    }
    if (auto const checked = check_entries(octets.subspan(FileHeader::LENGTH)); !checked) {
        return failure(checked.error());
    }
    return Recording{std::vector<uint8_t>(octets.begin(), octets.end()), octets.size(), true};
}

auto Recording::load(std::string const& path) -> StatusValue<Recording>
{
    auto const text = read_file_bounded(path, MAX_OCTETS);
    if (!text) {
        return failure(text.error());
    }
    return parse(make_const_span(std::string_view{*text}));
}

auto Recording::can_add(std::chrono::nanoseconds const time, size_t const octets) const noexcept -> bool
{
    size_t const room = storage_.size() - used_;
    bool const fits = (room >= EntryHeader::LENGTH) && (octets <= (room - EntryHeader::LENGTH));
    return (!full_) && fits && (octets <= MAX_ENTRY_OCTETS) && (time.count() >= 0);
}

auto Recording::add(EntryKind const kind, std::chrono::nanoseconds const time, std::span<uint8_t const> const octets) noexcept
    -> bool
{
    if (!can_add(time, octets.size())) {
        full_ = true;
        return false;
    }
    EntryHeader const header{
        .kind = std::to_underlying(kind),
        .length = static_cast<uint32_t>(octets.size()),
        .time = static_cast<uint64_t>(time.count())};
    used_ += store_unchecked(std::span{storage_}.subspan(used_), header);
    std::ranges::copy(octets, std::span{storage_}.subspan(used_).begin());
    used_ += octets.size();
    return true;
}

auto Recording::entry_at(size_t const offset) const noexcept -> std::optional<Entry>
{
    if (offset >= used_) {
        return std::nullopt;
    }
    auto const from = octets().subspan(offset);
    EntryHeader header{};
    size_t const start = load_unchecked(from, &header);
    return Entry{
        .kind = static_cast<EntryKind>(uint8_t{header.kind}),
        .time = std::chrono::nanoseconds{static_cast<int64_t>(uint64_t{header.time})},
        .octets = from.subspan(start, size_t{header.length})};
}

auto Recording::first_offset() noexcept -> size_t
{
    return FileHeader::LENGTH;
}

auto Recording::offset_after(size_t const offset, Entry const& entry) noexcept -> size_t
{
    return offset + EntryHeader::LENGTH + entry.octets.size();
}

auto Recording::save(std::string const& path) const -> Status
{
    return write_file_durably(path, octets(), 0600);
}

}  // namespace statusbar::replay
