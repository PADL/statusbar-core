#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file replay_error.hpp
/// @brief Why a recording was refused.

#include <string>
#include <system_error>

namespace statusbar::replay {

enum class ReplayError
{
    /// A recording was asked for that is too small for its header, or larger than MAX_OCTETS.
    invalid_capacity = 1,
    /// The file header is short, or is not a recording's.
    not_a_recording,
    /// A recording of a format this version does not read.
    unknown_version,
    /// An entry goes past the end of the recording, or is longer than an entry may be.
    entry_too_long,
    /// An entry of no known kind, or not laid out as its kind is.
    invalid_entry,
    /// An entry's time is below zero.
    invalid_time,
    /// The first entry is not the configuration, or a later one is.
    misplaced_configuration,
};

class ReplayErrorCategory : public std::error_category
{
  public:
    [[nodiscard]] auto name() const noexcept -> char const* override { return "statusbar.replay"; }
    [[nodiscard]] auto message(int value) const -> std::string override;
};

[[nodiscard]] auto replay_error_category() noexcept -> std::error_category const&;

[[nodiscard]] auto make_error_code(ReplayError error) noexcept -> std::error_code;

}  // namespace statusbar::replay

template <>
struct std::is_error_code_enum<statusbar::replay::ReplayError> : std::true_type
{};
