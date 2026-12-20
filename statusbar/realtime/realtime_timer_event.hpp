#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/logging/logging.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/sg14/inplace_function.h"
#include "statusbar/stats/stats.hpp"
#include "statusbar/status/statusbar_deprecated.hpp"

#include <cstdint>

namespace statusbar::realtime {

/// Event data passed to timer callback on each wake.
/// Templated on clock type for type-safe time_point values.
///
/// @tparam ClockT The clock the schedule is in (e.g., MonotonicRawClock, GptpClock<0>)
template <ClockType ClockT = MonotonicRawClock>
struct TimerEvent
{
    using clock_type = ClockT;
    using time_point = ClockT::time_point;
    using duration = ClockT::duration;

    /// The scheduled wake (uncompensated) as a time on the schedule's clock:
    ///
    ///   - scheduled.time is the scheduled instant;
    ///   - scheduled.accuracy is how far the schedule's clock, as the
    ///     timer's adapter maps it, may be from true at that instant. It
    ///     grows while the adapter's source coasts without its master, so a
    ///     callback can decide whether the time it is told is still good
    ///     enough (scheduled.within(limit)). UNBOUNDED_ACCURACY when the
    ///     adapter reports no quality;
    ///   - scheduled.epoch is the timeline of the adapter's clock the
    ///     schedule is laid on: its ClockQuality::epoch, 0 for an adapter
    ///     that reports no quality. When it differs from the wake before,
    ///     the clock moved to another timeline (a new grandmaster, a step)
    ///     and the grid was laid again: scheduled.time and wake_count are
    ///     not comparable with the earlier ones.
    ///
    /// An event built by hand without it claims no accuracy.
    BoundedTime<ClockT> scheduled{};

#if STATUSBAR_HAS_DEPRECATED_API()
    /// scheduled.time, from before the three parts of the scheduled wake
    /// were one member. A timer fills it; an event built by hand has only
    /// what its maker set, so the old members and `scheduled` are not read
    /// from each other.
    time_point scheduled_time{};
#endif

    duration error;          ///< Wake error (positive = late, negative = early)
    int64_t wake_count;      ///< The cycle number of this wake: the adapter's time over the period, not a count from 1
    int64_t skipped_counts;  ///< Number of missed wakes (0 = no misses)

    /// The CLOCK_MONOTONIC_RAW instant the timer entered the callback: the
    /// start the callback's own duration is measured from, told rather than
    /// re-read, and in the timing domain whatever clock the schedule is in.
    /// Zero for an event built by hand (tests), which readers treat as
    /// "not told".
    MonotonicRawClock::time_point wake_raw{};

#if STATUSBAR_HAS_DEPRECATED_API()
    /// scheduled.accuracy, as scheduled_time is scheduled.time.
    Nanoseconds accuracy{UNBOUNDED_ACCURACY};

    /// scheduled.epoch, as scheduled_time is scheduled.time.
    uint64_t timeline{0};

    /// scheduled_time in nanoseconds.
    [[nodiscard]] constexpr auto scheduled_time_ns() const noexcept -> int64_t { return scheduled_time.time_since_epoch().count(); }
#endif

    /// Get error as raw nanoseconds (for backward compatibility)
    [[nodiscard]] constexpr auto error_ns() const noexcept -> int64_t { return error.count(); }

    /// The RAW callback-entry instant in nanoseconds, 0 when not told
    [[nodiscard]] constexpr auto wake_raw_ns() const noexcept -> int64_t { return wake_raw.time_since_epoch().count(); }

    /// Log this event, through the console logger
    /// @param stats Snapshot of cumulative statistics
    auto print(this auto const& self, stats::AtomicWakeStats::Snapshot const& stats) -> void
    {
        logging::console().status(
            "Wake: scheduled={} ns  error={} ns  count={}  skipped={} total_skipped={}",
            ClockT::to_ns(self.scheduled.time),
            self.error_ns(),
            self.wake_count,
            self.skipped_counts,
            stats.skipped_counts);
    }
};

/// Callback signature for timer wakes
/// @param event The timer event with timing data for this wake
/// @param stats Snapshot of the statistics up to the wake before this one (this wake is added after the callback)
template <ClockType ClockT = MonotonicRawClock>
using TimerCallback =
    statusbar::sg14::inplace_function<void(TimerEvent<ClockT> const&, stats::AtomicWakeStats::Snapshot const&), 64>;

}  // namespace statusbar::realtime
