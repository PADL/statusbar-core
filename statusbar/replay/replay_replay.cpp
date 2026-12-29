// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/replay/replay_replay.hpp"

#include "statusbar/buffer/buffer.hpp"
#include "statusbar/ieee/ieee.hpp"

#include <algorithm>
#include <cstdint>
#include <format>
#include <string_view>

namespace statusbar::replay {

namespace {

[[nodiscard]] auto name_of(EntryKind const kind) noexcept -> std::string_view
{
    switch (kind) {
        case EntryKind::configuration:
            return "a configuration";
        case EntryKind::tick:
            return "a tick";
        case EntryKind::arrived:
            return "an arrival";
        case EntryKind::random:
            return "random octets";
        case EntryKind::result:
            return "the result of a send";
        case EntryKind::sent:
            return "a packet sent";
        case EntryKind::changed:
            return "a transition";
        case EntryKind::concluded:
            return "a conclusion";
    }
    return "an unknown entry";
}

/// The first octet at which two runs of octets are not the same, a run's end included.
[[nodiscard]] auto first_unlike(std::span<uint8_t const> const a, std::span<uint8_t const> const b) noexcept -> size_t
{
    return static_cast<size_t>(std::ranges::mismatch(a, b).in1 - a.begin());
}

}  // namespace

auto Difference::to_string() const -> std::string
{
    auto const where = std::format("entry {} at {} ns: recorded {}", index, recorded.time.count(), name_of(recorded.kind));
    if (is_prompt(did)) {
        return std::format("{}, and the logic did nothing", where);
    }
    if (did != recorded.kind) {
        return std::format("{}, and the logic came with {}", where, name_of(did));
    }
    return std::format(
        "{} of {} octets, and the logic's has {} and differs at octet {}",
        where,
        recorded.octets.size(),
        octets.size(),
        first_unlike(recorded.octets, octets));
}

Replay::Replay(Recording const& recording) noexcept
    : recording_{recording}
{
    if (auto const first = recording_.entry_at(offset_); first && (first->kind == EntryKind::configuration)) {
        configuration_ = first->octets;
        move_past(*first);
    }
}

auto Replay::is_complete() const noexcept -> bool
{
    return !recording_.entry_at(offset_);  // a difference stays at the entry it is about
}

void Replay::move_past(Entry const& entry) noexcept
{
    offset_ = Recording::offset_after(offset_, entry);
    ++index_;
}

void Replay::differ(Entry const& recorded, EntryKind const did, std::span<uint8_t const> const octets)
{
    difference_ =
        Difference{.index = index_, .recorded = recorded, .did = did, .octets = std::vector<uint8_t>(octets.begin(), octets.end())};
}

auto Replay::prompt() -> std::optional<Entry>
{
    auto const next = difference_ ? std::nullopt : recording_.entry_at(offset_);
    if (!next) {
        return std::nullopt;
    }
    if (!is_prompt(next->kind)) {
        differ(*next, EntryKind::tick, {});
        return std::nullopt;
    }
    move_past(*next);
    return next;
}

auto Replay::take(EntryKind const kind) -> std::optional<Entry>
{
    auto const next = difference_ ? std::nullopt : recording_.entry_at(offset_);
    if (!next) {
        return std::nullopt;
    }
    if (next->kind != kind) {
        differ(*next, kind, {});
        return std::nullopt;
    }
    move_past(*next);
    return next;
}

void Replay::did(EntryKind const kind, std::span<uint8_t const> const octets)
{
    auto const next = difference_ ? std::nullopt : recording_.entry_at(offset_);
    if (!next) {
        return;
    }
    if ((next->kind != kind) || (!std::ranges::equal(next->octets, octets))) {
        differ(*next, kind, octets);
        return;
    }
    move_past(*next);
}

void Replay::random(std::span<uint8_t> const out)
{
    std::ranges::fill(out, uint8_t{0});
    auto const next = difference_ ? std::nullopt : recording_.entry_at(offset_);
    if (!next) {
        return;
    }
    if ((next->kind != EntryKind::random) || (next->octets.size() != out.size())) {
        differ(*next, EntryKind::random, out);
        return;
    }
    std::ranges::copy(next->octets, out.begin());
    move_past(*next);
}

auto Replay::result() -> std::error_code
{
    auto const recorded = take(EntryKind::result);
    if (!recorded) {
        return {};
    }
    ieee::quadlet_t value{};
    BufferDeserializerBuilder{recorded->octets}.parse_unchecked(&value);  // its length was checked with the recording
    return {static_cast<int>(uint32_t{value}), std::generic_category()};
}

}  // namespace statusbar::replay
