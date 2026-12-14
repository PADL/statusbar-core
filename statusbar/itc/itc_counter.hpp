#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// itc::Count: the type of an event counter (packets, frames, errors), as
/// wide as the build's STATUSBAR_COUNTER_BITS (cmake/platform_choices.cmake)
/// makes it. 64 bits by default. 32 bits where a 64-bit atomic takes a lock
/// (ARMv7-M): a 32-bit count bumped 8,000 times a second wraps after 6.2
/// days, 48,000 times a second after 24.9 hours.
///
/// A count is read as a difference from an earlier reading: count_since()
/// is right across one wrap, so a reader that looks more often than a wrap
/// sees every event. Not for octet counts, which wrap in minutes at line
/// rate: those stay uint64_t.

#include "statusbar/itc/itc_counter_bits_chosen.hpp"

#include <limits>

namespace statusbar::itc {

/// The width of a Count in bits.
inline constexpr unsigned COUNT_BITS = std::numeric_limits<Count>::digits;

/// The events counted between the readings @p before and @p now, @p now
/// taken after @p before and less than one wrap later.
[[nodiscard]] constexpr auto count_since(Count const now, Count const before) noexcept -> Count
{
    return static_cast<Count>(now - before);
}

}  // namespace statusbar::itc
