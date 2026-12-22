#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The schedule a Timer keeps, apart from the thread that waits on it.
///
/// A TimerSchedule is told everything: the time it starts at, and how each
/// wait ended. It reads no clock and never blocks. The whole of a timer's
/// arithmetic lives here (the grid of period boundaries, each deadline on
/// two clocks, the periodic resync, whether the clock is ready, the
/// accuracy told with each wake, what happens when the clock moves to
/// another timeline), so all of it can be run on made-up time.
/// Timer is this schedule plus a thread that waits for its deadlines.
///
/// The clock a schedule is laid on is a clock adapter (ClockAdapterType),
/// or a clock known by a published line (LineClockType, LineClock).

#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_clock_line.hpp"
#include "statusbar/realtime/realtime_timer_event.hpp"
#include "statusbar/status/statusbar_deprecated.hpp"

#include <chrono>
#include <cstdint>
#include <utility>

namespace statusbar::realtime {

/// Return the cycle number that contains @p time_ns for a timer of period
/// @p period_ns (the quotient, truncated toward zero). A "cycle number" here is the integer index
/// of the period-sized slot the time falls within, counted from the clock's
/// zero epoch.
///
/// Precondition: period_ns > 0.
[[nodiscard]] constexpr auto cycle_number_from_ns(int64_t time_ns, int64_t period_ns) noexcept -> int64_t
{
    return time_ns / period_ns;
}

/// Return the ns time at the start of cycle @p cycle for a timer of period
/// @p period_ns. Inverse of cycle_number_from_ns (exact: round-trip restores
/// the cycle number, not necessarily the original ns value).
///
/// Also usable as "convert N cycles to a ns delta" since the math is symmetric.
[[nodiscard]] constexpr auto cycle_number_to_ns(int64_t cycle, int64_t period_ns) noexcept -> int64_t
{
    return cycle * period_ns;
}

/// The cycle number that contains @p time, on whichever clock @p time is.
///
/// Precondition: period > 0.
template <typename Tag>
[[nodiscard]] constexpr auto cycle_number(std::chrono::time_point<Clock<Tag>, Nanoseconds> time, Nanoseconds period) noexcept
    -> int64_t
{
    return cycle_number_from_ns(Clock<Tag>::to_ns(time), period.count());
}

/// The instant on @p ClockT at which cycle @p cycle starts.
template <ClockType ClockT>
[[nodiscard]] constexpr auto cycle_start(int64_t cycle, Nanoseconds period) noexcept -> ClockT::time_point
{
    return ClockT::from_ns(cycle_number_to_ns(cycle, period.count()));
}

/// How a wait for a deadline ended: the wake error (positive = late) and the
/// number of periods skipped by a late wake (0 while the wake is no more than one period late).
struct WaitResult
{
    Nanoseconds error;
    int64_t skipped_counts;
};

/// The outcome of a wake @p error past its deadline on a grid of @p period.
[[nodiscard]] constexpr auto wait_result(Nanoseconds error, Nanoseconds period) noexcept -> WaitResult
{
    // A period of zero can be asked for on a command line: never divide by it.
    int64_t const skipped_counts = (period > Nanoseconds::zero() && error > period) ? (error / period) : 0;
    return {.error = error, .skipped_counts = skipped_counts};
}

/// What a Timer can be laid on: a clock adapter, or a clock known by a
/// published line. No type is both: an adapter's to_raw() gives a bare
/// instant, a line clock's gives the instant with its bound.
template <typename T>
concept TimerClockType = ClockAdapterType<T> || LineClockType<T>;

namespace detail {

/// A timer clock that reports how well it is known: a line clock always
/// does, an adapter when its source does.
template <typename T>
concept TimerClockWithQuality = QualifiedClockAdapter<T> || LineClockType<T>;

}  // namespace detail

/// A timer's schedule on its adapter's clock, told the time.
/// @tparam ClockAdapterT The clock the schedule is laid on (TimerClockType)
template <TimerClockType ClockAdapterT>
class TimerSchedule
{
  public:
    using adapter_type = ClockAdapterT;
    using clock_type = ClockAdapterT::clock_type;
    using time_point = clock_type::time_point;
    using event_type = TimerEvent<clock_type>;

    struct Config
    {
        Nanoseconds period{};
        /// Cycles ahead of the starting time to schedule the first wake.
        int64_t start_offset_cycles{2};
        /// Wakes between fresh conversions of the deadline (0 = never).
        int64_t resync_interval_cycles{1000};
    };

    /// The two instants that drive each tick, one per clock: @p scheduled
    /// is the canonical target in the adapter's clock domain (used for
    /// event data and stats); @p raw_deadline is the same instant on
    /// CLOCK_MONOTONIC_RAW, the clock the wait is made on.
    struct Deadline
    {
        time_point scheduled{};
        MonotonicRawClock::time_point raw_deadline{};
    };

    TimerSchedule(ClockAdapterT adapter, Config const& config)
        : adapter_{std::move(adapter)}
        , config_{config}
    {}

    [[nodiscard]] auto adapter() const noexcept -> ClockAdapterT const& { return adapter_; }

    /// Whether the adapter's clock has synchronized, so that a schedule can
    /// be laid on it. An adapter that reports quality, and every line clock,
    /// is ready once it claims a bound, and stays ready while it coasts;
    /// any other adapter is ready while it says it is healthy.
    [[nodiscard]] auto is_ready() const -> bool
    {
        if constexpr (detail::TimerClockWithQuality<ClockAdapterT>) {
            return adapter_.quality().is_bounded();
        } else {
            return adapter_.is_healthy();
        }
    }

    /// Lay the grid, told the adapter's time now: the first wake is
    /// start_offset_cycles past the cycle that contains @p now, far enough
    /// ahead that thread setup cannot leave it in the past. The grid
    /// belongs to the timeline the adapter is on as this is called.
    auto begin(time_point now) -> void { lay(adapter_timeline(), now); }

    /// The timeline the grid is laid on: the adapter's ClockQuality::epoch
    /// as begin() found it, 0 for an adapter that reports no quality.
    [[nodiscard]] auto timeline() const noexcept -> uint64_t { return timeline_; }

    /// Whether the adapter's clock has left the timeline the grid is laid
    /// on (a new grandmaster, a step). The grid's instants are then times
    /// of a clock that no longer exists: each wake tells
    /// UNBOUNDED_ACCURACY and nothing is converted until
    /// follow_timeline() has laid the grid again.
    [[nodiscard]] auto timeline_changed() const -> bool { return adapter_timeline() != timeline_; }

    /// Lay the grid again on the timeline the adapter is on now, told the
    /// RAW instant it is. Nothing happens while the grid's timeline is
    /// still the adapter's, or while the new one claims no bound yet: the
    /// schedule coasts on its old grid until there is a clock to lay a new
    /// one on. The cycle numbers of the new grid are the new timeline's,
    /// so wake_count can jump either way.
    /// @param raw_now The CLOCK_MONOTONIC_RAW instant it is now
    /// @return true when the grid was laid again
    auto follow_timeline(MonotonicRawClock::time_point raw_now) -> bool
    {
        if (!timeline_changed() || !is_ready()) {
            return false;
        }
        // The timeline is noted before the instant is converted on it: had
        // it changed again in between, the next look finds that out.
        uint64_t const timeline = adapter_timeline();
        lay(timeline, time_at(raw_now));
        return true;
    }

    /// The deadline to wait for next.
    [[nodiscard]] auto deadline() const noexcept -> Deadline const& { return deadline_; }

    /// The cycle number of that deadline.
    [[nodiscard]] auto wake_count() const noexcept -> int64_t { return wake_count_; }

    /// The worst-case accuracy of the schedule at the deadline. No clock is
    /// read: the deadline is the instant, and the adapter's quality grows
    /// from its last sync to it. A quality of another timeline than the
    /// grid's says nothing about the grid: UNBOUNDED_ACCURACY.
    [[nodiscard]] auto accuracy() const -> Nanoseconds
    {
        if constexpr (detail::TimerClockWithQuality<ClockAdapterT>) {
            ClockQuality const quality = adapter_.quality();
            return quality.epoch == timeline_ ? quality.uncertainty(deadline_.raw_deadline) : UNBOUNDED_ACCURACY;
        } else {
            return UNBOUNDED_ACCURACY;
        }
    }

    /// What the callback is told about the wake for the current deadline,
    /// given how the wait for it ended. The instant the callback is
    /// entered is not the schedule's to know: the thread stamps wake_raw.
    [[nodiscard]] auto event(WaitResult const& wait) const -> event_type
    {
        event_type told{
            .scheduled = {.time = deadline_.scheduled, .accuracy = accuracy(), .epoch = timeline_},
            .error = wait.error,
            .wake_count = wake_count_,
            .skipped_counts = wait.skipped_counts,
        };
#if STATUSBAR_HAS_DEPRECATED_API()
        told.scheduled_time = told.scheduled.time;
        told.accuracy = told.scheduled.accuracy;
        told.timeline = told.scheduled.epoch;
#endif
        return told;
    }

    /// Move on by one period, and by one more for each period the wait
    /// skipped. Both instants move by the same duration although their
    /// clocks tick at slightly different rates: that avoids the adapter's
    /// conversion on every tick, and every resync_interval_cycles wakes a
    /// fresh conversion cancels what has accumulated. At 1000 cycles of a
    /// 125 us period and 11 ppm of skew that caps the error near 1.4 us; it
    /// scales with the period, so a slow timer wants a smaller interval.
    ///
    /// When the adapter's clock has moved to another timeline the grid is
    /// laid again from the instant this wake ended (follow_timeline), and
    /// until that can be done nothing is converted: a grid of the old
    /// timeline put through the new one's mapping could land anywhere.
    auto advance(WaitResult const& wait) -> void
    {
        // wait.error is measured from the uncompensated RAW deadline.
        auto const woke = deadline_.raw_deadline + wait.error;
        step(wait.skipped_counts + 1);
        if (timeline_changed()) {
            (void)follow_timeline(woke);
        } else if (config_.resync_interval_cycles > 0 && (wake_count_ % config_.resync_interval_cycles) == 0) {
            deadline_ = fresh_deadline();
        }
    }

  private:
    /// Lay the grid on @p timeline from @p now, a time of that timeline.
    auto lay(uint64_t timeline, time_point now) -> void
    {
        timeline_ = timeline;
        wake_count_ = cycle_number(now, config_.period) + config_.start_offset_cycles;
        deadline_ = fresh_deadline();
    }

    /// Move both instants on by @p periods.
    auto step(int64_t periods) noexcept -> void
    {
        Nanoseconds const span = config_.period * periods;
        wake_count_ += periods;
        deadline_.scheduled += span;
        deadline_.raw_deadline += span;
    }

    /// The timeline the adapter's clock is on now.
    [[nodiscard]] auto adapter_timeline() const -> uint64_t
    {
        if constexpr (detail::TimerClockWithQuality<ClockAdapterT>) {
            return adapter_.quality().epoch;
        } else {
            return 0;
        }
    }

    /// Both instants of the current cycle, converted afresh.
    [[nodiscard]] auto fresh_deadline() const -> Deadline
    {
        time_point const scheduled = cycle_start<clock_type>(wake_count_, config_.period);
        return {.scheduled = scheduled, .raw_deadline = raw_instant_of(scheduled)};
    }

    /// The CLOCK_MONOTONIC_RAW instant of @p time on the adapter's clock.
    /// A line clock's bound is not kept here: accuracy() works the bound
    /// out at the deadline from the clock's quality, as for an adapter.
    [[nodiscard]] auto raw_instant_of(time_point const time) const -> MonotonicRawClock::time_point
    {
        if constexpr (LineClockType<ClockAdapterT>) {
            return adapter_.to_raw(time).time;
        } else {
            return adapter_.to_raw(time);
        }
    }

    /// The time on the adapter's clock at the CLOCK_MONOTONIC_RAW instant @p raw.
    [[nodiscard]] auto time_at(MonotonicRawClock::time_point const raw) const -> time_point
    {
        if constexpr (LineClockType<ClockAdapterT>) {
            return adapter_.from_raw(raw).time;
        } else {
            return adapter_.from_raw(raw);
        }
    }

    ClockAdapterT adapter_;
    Config config_;
    int64_t wake_count_{0};
    Deadline deadline_{};
    uint64_t timeline_{0};
};

}  // namespace statusbar::realtime
