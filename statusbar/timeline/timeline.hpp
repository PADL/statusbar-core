// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#pragma once

/// @file timeline.hpp
/// @brief The timeline of a program's own logic: the time it is told.

#include <chrono>
#include <cstdint>
#include <ratio>

namespace statusbar::timeline {

/// The time a program's logic is told. The program chooses the source once, where it makes its timer
/// or its reactor: a monotonic clock, a board's uptime, a capture's stamps or a test's numbers.
///
/// Its time points compare with and subtract from each other and no other clock's. It has no now():
/// logic is told the time, and the program reads the clock it chose.
struct ToldClock
{
    using rep = int64_t;
    using period = std::nano;
    using duration = std::chrono::nanoseconds;
    using time_point = std::chrono::time_point<ToldClock, duration>;
    static constexpr bool is_steady = true;

    /// The time point @p ns nanoseconds after the start of the timeline.
    [[nodiscard]] static constexpr auto from_ns(int64_t const ns) noexcept -> time_point { return time_point{duration{ns}}; }

    /// The nanoseconds from the start of the timeline to @p at.
    [[nodiscard]] static constexpr auto to_ns(time_point const at) noexcept -> int64_t { return at.time_since_epoch().count(); }
};

}  // namespace statusbar::timeline
