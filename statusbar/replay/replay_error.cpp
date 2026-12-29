// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/replay/replay_error.hpp"

namespace statusbar::replay {

auto ReplayErrorCategory::message(int const value) const -> std::string
{
    switch (static_cast<ReplayError>(value)) {
        case ReplayError::invalid_capacity:
            return "a recording cannot have this capacity";
        case ReplayError::not_a_recording:
            return "not a recording";
        case ReplayError::unknown_version:
            return "a recording of an unknown version";
        case ReplayError::entry_too_long:
            return "an entry of the recording is too long";
        case ReplayError::invalid_entry:
            return "an entry of the recording is not valid";
        case ReplayError::invalid_time:
            return "an entry of the recording has a time below zero";
        case ReplayError::misplaced_configuration:
            return "the recording does not have one configuration at its start";
    }
    return "unknown replay error";
}

auto replay_error_category() noexcept -> std::error_category const&
{
    static ReplayErrorCategory const CATEGORY;
    return CATEGORY;
}

auto make_error_code(ReplayError const error) noexcept -> std::error_code
{
    return {static_cast<int>(error), replay_error_category()};
}

}  // namespace statusbar::replay
