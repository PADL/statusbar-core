#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file replay_recording.hpp
/// @brief What a piece of logic was told and what it did, in order.
///
/// Logic that reads no clock, no socket and no random source of its own does the same thing again
/// when it is told the same things again. A Recording holds what it was told, so that a run on a
/// real system can be gone through afterwards, and what it did, so that a replay can be compared.
///
/// A recording holds the traffic of a real system: it is private data, and save() makes a file
/// only its owner can read. Whoever records never adds a key; a replay is given the key again.

#include "statusbar/replay/replay_error.hpp"
#include "statusbar/status/status.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace statusbar::replay {

/// What one entry of a recording is.
enum class EntryKind : uint8_t
{
    // What the logic was told.
    configuration = 1,  ///< how it was set up, as it encodes that itself: the first entry, once
    tick = 2,           ///< the time, and nothing else
    arrived = 3,        ///< a packet, whole
    random = 4,         ///< random octets it asked for
    result = 5,         ///< how the send before it went: an errno value, 0 for a success

    // What it did.
    sent = 128,       ///< a packet, whole
    changed = 129,    ///< a state machine took a transition: the state, the event, the new state
    concluded = 130,  ///< it told the application something, as it encodes that itself
};

/// One entry. `octets` refers to the recording.
struct Entry
{
    EntryKind kind{EntryKind::tick};
    std::chrono::nanoseconds time{0};  ///< the time the logic had last been told, never below zero
    std::span<uint8_t const> octets{};
};

/// Whether an entry begins something the logic is told, rather than answering or following it.
[[nodiscard]] constexpr auto is_prompt(EntryKind const kind) noexcept -> bool
{
    return (kind == EntryKind::tick) || (kind == EntryKind::arrived);
}

/// A recording, in storage it takes once. One thread adds to it.
///
/// It keeps the start of a run, since a replay has to begin where the logic did: when it is full it
/// takes nothing more. A recording cut off anywhere between two entries is still a recording.
class Recording
{
  public:
    static constexpr size_t MAX_OCTETS = size_t{64} * 1024 * 1024;
    static constexpr size_t MAX_ENTRY_OCTETS = 65'535;

    /// An empty recording that takes entries up to @p capacity octets, headers included.
    [[nodiscard]] static auto create(size_t capacity) -> StatusValue<Recording>;

    /// The recording that @p octets are, all of it checked. It is full: a replay reads it.
    [[nodiscard]] static auto parse(std::span<uint8_t const> octets) -> StatusValue<Recording>;

    /// parse() of a file.
    [[nodiscard]] static auto load(std::string const& path) -> StatusValue<Recording>;

    /// Add an entry. Allocates nothing.
    /// @return false when it does not fit or cannot be recorded; the recording is full from then on
    auto add(EntryKind kind, std::chrono::nanoseconds time, std::span<uint8_t const> octets = {}) noexcept -> bool;

    /// Whether an entry was refused, and the recording ends before the run did.
    [[nodiscard]] auto full() const noexcept -> bool { return full_; }

    /// The entry at @p offset, or nothing at the end.
    [[nodiscard]] auto entry_at(size_t offset) const noexcept -> std::optional<Entry>;

    /// Where the first entry is.
    [[nodiscard]] static auto first_offset() noexcept -> size_t;

    /// Where the entry after @p entry is, which is at @p offset.
    [[nodiscard]] static auto offset_after(size_t offset, Entry const& entry) noexcept -> size_t;

    /// The recording as a file holds it.
    [[nodiscard]] auto octets() const noexcept -> std::span<uint8_t const> { return std::span{storage_}.first(used_); }

    /// Write it to a file that only its owner can read. A file already there is replaced.
    [[nodiscard]] auto save(std::string const& path) const -> Status;

  private:
    explicit Recording(std::vector<uint8_t> storage, size_t used, bool full) noexcept;

    [[nodiscard]] auto can_add(std::chrono::nanoseconds time, size_t octets) const noexcept -> bool;

    std::vector<uint8_t> storage_;
    size_t used_;
    bool full_;
};

}  // namespace statusbar::replay
