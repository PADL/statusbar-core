#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The CLOCK_MONOTONIC_RAW -> CLOCK_MONOTONIC line, as a RawClockToClock.
///
/// Deadlines, stamps and measurements live on CLOCK_MONOTONIC_RAW, and the
/// kernel sleeps only on CLOCK_MONOTONIC. A sleep to a RAW deadline goes
/// through this line to a coarse CLOCK_MONOTONIC target, wakes early by
/// sleep_margin(), and spins on RAW the rest of the way. The line only has
/// to be good enough that early is early; the spin does the rest.
///
/// MonotonicLine is a RawClockToClock<MonotonicClock, WideRateOffset>:
/// phc2sys may rail CLOCK_MONOTONIC 10 % away from RAW, further than a
/// RateOffset holds. One writer, a MonotonicLineTracker told paired readings
/// of the two clocks, publishes the line whole with its quality in a
/// PublishedLine; any sleeper loads a copy and converts with it. Nothing
/// here reads a clock.
///
/// It takes the place of MonotonicRawLine, which publishes its rate as
/// parts per billion and its quality apart from the line. Both are fitted
/// by the same code (realtime_monotonic_fit.hpp) from the readings they are
/// told, and agree to within a step of the rate.

#include "statusbar/realtime/realtime_clock_line.hpp"
#include "statusbar/realtime/realtime_timing_sample_window.hpp"
#include "statusbar/status/status.hpp"

#include <cstddef>
#include <cstdint>

namespace statusbar::realtime {

/// From CLOCK_MONOTONIC_RAW to CLOCK_MONOTONIC.
using MonotonicLine = RawClockToClock<MonotonicClock, WideRateOffset>;

/// One paired reading: the same instant on each clock.
struct MonotonicLineSample
{
    MonotonicRawClock::time_point raw{};
    MonotonicClock::time_point mono{};
};

/// The figures a MonotonicLineTracker and a sleeper go by. They describe
/// how the operating system treats CLOCK_MONOTONIC, and their defaults are
/// Linux's; a deployment on another system, or one that knows its own
/// better, gives its own.
struct MonotonicLineConfig
{
    /// How fast CLOCK_MONOTONIC may move against RAW while the line is not
    /// being sampled, in parts per billion: 500 ppm, the range of Linux's
    /// frequency correction of the system clock.
    uint32_t drift_bound_ppb{500'000};

    /// The line's rate error after a 1 ms priming baseline, in parts per
    /// billion: added to its distance from rate one in sleep_margin(), so
    /// that an early wake stays early.
    uint32_t sleep_rate_margin_ppb{100'000};

    /// A fit further than this from rate one, in parts per billion, is
    /// refused and the line before it stands. 11 %: phc2sys may rail
    /// CLOCK_MONOTONIC at 10 %, and a WideRateOffset holds no slower than
    /// 11.1 %. A rate the WideRateOffset cannot hold is refused whatever
    /// the figure.
    uint32_t max_rate_ppb{110'000'000};
};

/// The writer of a MonotonicLine: told paired readings of the two clocks,
/// fits them and publishes the line with how well it is known. Single
/// threaded and allocation free, so a timer thread can own one and feed it
/// between wakes.
class MonotonicLineTracker
{
  public:
    static constexpr size_t DEFAULT_WINDOW = 64;

    /// @param line Where the line is published; it outlives the tracker
    /// @param config The figures the tracker goes by
    /// @param window How many readings the fit spans
    MonotonicLineTracker(PublishedLine<MonotonicLine>& line, MonotonicLineConfig const& config, size_t window) noexcept
        : line_{&line}
        , config_{config}
        , window_{window}
    {}

    /// One paired reading, taken by the caller: refits the window and
    /// publishes the line, anchored at this reading. One reading alone
    /// publishes the line through it at rate one.
    /// @param sample The two readings of one instant
    /// @param bracket How long the paired read took: half of it is how well
    ///        the pairing is known. Zero when the caller cannot say; below
    ///        zero counts as zero.
    /// @return failure(std::errc::result_out_of_range) when the fit is
    ///         further from rate one than config().max_rate_ppb, or its
    ///         anchor does not fit; the line before it stands.
    [[nodiscard]] auto push(MonotonicLineSample sample, Nanoseconds bracket) noexcept -> Status;

    [[nodiscard]] auto config() const noexcept -> MonotonicLineConfig const& { return config_; }
    [[nodiscard]] auto size() const noexcept -> size_t { return window_.size(); }
    void clear() noexcept { window_.clear(); }

  private:
    PublishedLine<MonotonicLine>* line_;
    MonotonicLineConfig config_;
    TimingSampleWindow<MonotonicLineSample> window_;
};

/// How much earlier than @p line's answer for @p target_raw a sleeper has
/// to aim to be sure of waking before it: the line's misfit when it was
/// fitted, plus the slew it could accrue from then to the target at its
/// distance from rate one and @p sleep_rate_margin_ppb. The longer the line
/// goes unsampled, the larger this is and the more of a wait is spun. A
/// line that claims no bound has no fit to count from: the slew is counted
/// from @p raw_now.
/// @param line The line the sleeper converts through
/// @param target_raw The CLOCK_MONOTONIC_RAW instant to be awake before
/// @param raw_now The CLOCK_MONOTONIC_RAW instant it is now
/// @param sleep_rate_margin_ppb MonotonicLineConfig::sleep_rate_margin_ppb
[[nodiscard]] auto sleep_margin(
    MonotonicLine const& line,
    MonotonicRawClock::time_point target_raw,
    MonotonicRawClock::time_point raw_now,
    uint32_t sleep_rate_margin_ppb) noexcept -> Nanoseconds;

}  // namespace statusbar::realtime
