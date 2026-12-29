#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file replay_replay.hpp
/// @brief Goes through a recording and says where the logic first did something else.

#include "statusbar/replay/replay_recording.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <vector>

namespace statusbar::replay {

/// Where a replay first went another way than the recording.
struct Difference
{
    size_t index{0};                ///< which entry of the recording, counted from 0
    Entry recorded{};               ///< the entry
    EntryKind did{};                ///< what the logic did or asked for there; a prompt where it did nothing
    std::vector<uint8_t> octets{};  ///< with these octets, where it did something

    /// In words, on one line.
    [[nodiscard]] auto to_string() const -> std::string;
};

/// One replay of a recording, which must outlive it.
///
/// The caller hands the logic each prompt() in turn. What the logic then does goes to did(), and
/// what it asks for comes from random() and result(). After the first difference nothing more is
/// compared and there are no more prompts. Whatever comes after the end of the recording is no
/// difference: the run went on, and the recording did not.
class Replay
{
  public:
    explicit Replay(Recording const& recording) noexcept;

    /// How the logic was set up: empty for a recording without any entry.
    [[nodiscard]] auto configuration() const noexcept -> std::span<uint8_t const> { return configuration_; }

    /// The next thing to tell the logic, or nothing at the end or after a difference. The logic has
    /// to have done by now all that it did after the one before.
    [[nodiscard]] auto prompt() -> std::optional<Entry>;

    /// The logic did this.
    void did(EntryKind kind, std::span<uint8_t const> octets);

    /// The random octets the logic had. Zeros where the recording has none for it.
    void random(std::span<uint8_t> out);

    /// How the send went that the logic just did.
    [[nodiscard]] auto result() -> std::error_code;

    [[nodiscard]] auto difference() const noexcept -> std::optional<Difference> const& { return difference_; }

    /// Whether every entry of the recording was gone through without a difference.
    [[nodiscard]] auto is_complete() const noexcept -> bool;

  private:
    /// The next entry where it is of @p kind, and move past it. Any other is a difference.
    [[nodiscard]] auto take(EntryKind kind) -> std::optional<Entry>;
    void differ(Entry const& recorded, EntryKind did, std::span<uint8_t const> octets);
    void move_past(Entry const& entry) noexcept;

    Recording const& recording_;
    size_t offset_{Recording::first_offset()};
    size_t index_{0};
    std::span<uint8_t const> configuration_{};
    std::optional<Difference> difference_{};
};

}  // namespace statusbar::replay
