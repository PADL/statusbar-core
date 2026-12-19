#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// How well a clock is known, as a ClockQuality that coasts.
///
/// Whatever keeps a clock on its source (the operating system's time
/// daemon for the system clock, a servo for a hardware clock) knows a
/// worst-case error for it and reports it: a ClockErrorReport. That figure
/// is right whatever the source is, so it is what a user of the clock
/// should judge the time by. How the keeper ages the figure between updates
/// often is not. The operating system assumes the largest frequency error
/// it can be told to correct, 500 ppm, which is far looser than a real
/// oscillator and turns a short loss of the time server into an unusable
/// bound within seconds. Another keeper does not age its figure at all.
///
/// ClockQualityTracker<Clock> takes the keeper's figure at each update as
/// the bound at that instant and grows it itself, at the drift the
/// deployment configures. While the keeper keeps updating, the two agree.
/// When updates stop, the clock coasts on the configured figure.
///
/// ClockReporting<Clock> says how a clock's keeper behaves. The system
/// clock's is the one this library knows, and UtcClockQualityTracker is the
/// tracker for it.

#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_clock_sample.hpp"

#include <chrono>
#include <concepts>
#include <cstdint>
#include <type_traits>

namespace statusbar::realtime {

/// How the keeper of a clock reports on it. This is the answer for a clock
/// nobody described: its keeper does not age its figure, and nothing here
/// can read the clock or the report. Specialize it for a clock whose keeper
/// is known. A specialization with read() and read_report() makes the clock
/// a PlatformReportedClock, and its tracker can then do its own reading.
template <ClockType ClockT>
struct ClockReporting
{
    /// What the keeper adds to its worst-case error at each whole second
    /// of the clock between updates. Zero: it does not age its figure.
    static constexpr Nanoseconds GROWTH_PER_SECOND{0};

    /// What disciplines the clock, when nothing more is known.
    static constexpr TimeSource TIME_SOURCE{TimeSource::internal_oscillator};
};

/// The system clock, kept by the operating system's time daemon. The
/// figures are Linux's.
template <>
struct ClockReporting<UtcClock>
{
    /// What Linux adds to its worst-case error at each whole second of its
    /// clock between updates (its 500 ppm tolerance).
    static constexpr Nanoseconds GROWTH_PER_SECOND{500'000};

    /// The tracker cannot tell a GPS receiver from any other server.
    static constexpr TimeSource TIME_SOURCE{TimeSource::ntp};

    [[nodiscard]] static auto read() noexcept -> UtcClock::time_point { return read_utc(); }
    [[nodiscard]] static auto read_report() noexcept -> ClockErrorReport { return read_system_clock_error(); }
};

/// A clock this platform can read, with a keeper it can ask.
template <typename ClockT>
concept PlatformReportedClock = ClockType<ClockT> && requires {
    { ClockReporting<ClockT>::read() } -> std::same_as<std::chrono::time_point<ClockT, Nanoseconds>>;
    { ClockReporting<ClockT>::read_report() } -> std::same_as<ClockErrorReport>;
};

/// A read function of one clock: called with nothing, it returns that
/// clock's time_point. A read of another clock is not one.
template <typename ReadT, typename ClockT>
concept ReadsClock =
    std::invocable<ReadT&> && std::same_as<std::invoke_result_t<ReadT&>, std::chrono::time_point<ClockT, Nanoseconds>>;

/// A function that asks a clock's keeper for its report.
template <typename ReadT>
concept ReadsClockErrorReport = std::invocable<ReadT&> && std::same_as<std::invoke_result_t<ReadT&>, ClockErrorReport>;

/// Tracks one clock's ClockQuality from what its keeper reports.
/// Single-threaded: one owner observes, and publishes quality() to whoever
/// else needs it. No allocation, integers only.
template <ClockType ClockT>
class ClockQualityTracker
{
  public:
    using clock_type = ClockT;
    using time_point = std::chrono::time_point<ClockT, Nanoseconds>;

    /// A change of the clock against CLOCK_MONOTONIC_RAW faster than this,
    /// in parts per billion, is a step and not a slew: a slewing servo
    /// stays far below a tenth of real time. The default of
    /// Config::step_rate_ppb.
    static constexpr uint32_t STEP_RATE_PPB = 100'000'000;

    /// Allowed on top of the rate before a change counts as a step: the
    /// uncertainty of pairing the two clock reads. The default of
    /// Config::step_margin.
    static constexpr Nanoseconds STEP_MARGIN{1'000'000};

    /// What the tracker is told about the clock and the machine it runs
    /// on. The first three figures belong to the hardware and the
    /// deployment; the last three describe the clock's keeper, and their
    /// defaults are ClockReporting<Clock>'s.
    struct Config
    {
        /// How fast the error may grow while the keeper is not updating:
        /// the deployment's oscillator and temperature figure.
        uint32_t drift_bound_ppb{DEFAULT_HOLDOVER_DRIFT_PPB};

        /// What disciplines the clock, when the deployment knows.
        TimeSource time_source{ClockReporting<ClockT>::TIME_SOURCE};

        /// An error that no report from the keeper shows, added to the
        /// bound at every update: what lies between the time source and
        /// this clock that the keeper does not measure (a receiver's pulse
        /// offset and cable, a path the keeper takes as symmetric). Zero
        /// claims there is none; a negative value is taken as zero.
        Nanoseconds fixed_error{0};

        /// How much the keeper adds to its worst-case error at each whole
        /// second of the clock between updates. The tracker tells the
        /// keeper's own growth from an update by this figure, so it must
        /// be the keeper's. Zero or less: the keeper does not age its
        /// figure, and every report it gives while synchronized is an
        /// update. Such a keeper must report itself unsynchronized when
        /// it loses its source.
        Nanoseconds growth_per_second{ClockReporting<ClockT>::GROWTH_PER_SECOND};

        /// A change of the clock against CLOCK_MONOTONIC_RAW faster than
        /// this, in parts per billion, is a step and not a slew.
        uint32_t step_rate_ppb{STEP_RATE_PPB};

        /// Allowed on top of step_rate_ppb before a change counts as a
        /// step: the uncertainty of pairing the two clock reads.
        Nanoseconds step_margin{STEP_MARGIN};
    };

    ClockQualityTracker() noexcept = default;

    explicit ClockQualityTracker(Config config) noexcept
        : config_{config}
    {}

    /// Told form: one paired reading of the two clocks and the keeper's
    /// report, all taken by the caller at the same instant.
    /// @param raw The CLOCK_MONOTONIC_RAW reading
    /// @param reading The clock's reading of the same instant
    /// @param reported What the clock's keeper said about it then
    auto observe(MonotonicRawClock::time_point const raw, time_point const reading, ClockErrorReport const& reported) noexcept
        -> void
    {
        bool const stepped = observed_ && is_step(raw, reading);
        if (stepped) {
            // A different timeline: what was known about the old one says
            // nothing about this one.
            ++quality_.epoch;
            quality_.bound_at_sync = UNBOUNDED_ACCURACY;
        }
        if (reported.synchronized && (stepped || (!quality_.is_bounded()) || is_update(reading, reported.max_error))) {
            quality_.synced_at = raw;
            quality_.bound_at_sync = detail::add_accuracy(reported.max_error, fixed_error());
        }
        remember(raw, reading, reported.max_error);
    }

    /// Told form: a reading already paired with its RAW instant
    /// (clock_sample_between()), and the keeper's report of then.
    auto observe(ClockSample<ClockT> const& sample, ClockErrorReport const& reported) noexcept -> void
    {
        observe(sample.raw, sample.reading.time, reported);
    }

    /// Asking form, for the owner of a tick: reads the clock between reads
    /// of CLOCK_MONOTONIC_RAW (read_clock_sample()), reads the keeper's
    /// report, and observes them.
    /// @param read Reads the clock
    /// @param read_report Asks the clock's keeper
    /// @param tries How many readings of the clock to choose from
    template <typename Read, typename ReadReport>
        requires ReadsClock<Read, ClockT> && ReadsClockErrorReport<ReadReport>
    auto sample(Read&& read, ReadReport&& read_report, uint32_t const tries = 1) -> void
    {
        ClockSample<ClockT> const taken = read_clock_sample(read, quality_, tries);
        observe(taken, read_report());
    }

    /// Asking form for a clock this platform reads and reports on.
    auto sample(uint32_t const tries = 1) noexcept -> void
        requires PlatformReportedClock<ClockT>
    {
        sample(ClockReporting<ClockT>::read, ClockReporting<ClockT>::read_report, tries);
    }

    /// How well the clock is known. Unbounded until its keeper has once
    /// reported it synchronized; from then on it coasts through any loss
    /// of the keeper's source.
    [[nodiscard]] auto quality() const noexcept -> ClockQuality { return quality_; }

    /// The clock now with its worst-case accuracy: how well the clock is
    /// known, and half the time the read took (read_clock_sample()). It
    /// reads clocks, so it is for a tick owner, not a fast path.
    /// @param read Reads the clock
    /// @param tries How many readings of the clock to choose from
    template <typename Read>
        requires ReadsClock<Read, ClockT>
    [[nodiscard]] auto read_bounded(Read&& read, uint32_t const tries = 1) const -> BoundedTime<ClockT>
    {
        return read_clock_sample(read, quality_, tries).reading;
    }

    /// The same for a clock this platform reads.
    [[nodiscard]] auto read_bounded(uint32_t const tries = 1) const noexcept -> BoundedTime<ClockT>
        requires PlatformReportedClock<ClockT>
    {
        return read_bounded(ClockReporting<ClockT>::read, tries);
    }

  private:
    /// Whether the clock moved against RAW further than a slew could take
    /// it since the last observation.
    [[nodiscard]] auto is_step(MonotonicRawClock::time_point const raw, time_point const reading) const noexcept -> bool
    {
        Nanoseconds const raw_elapsed = raw - last_raw_;
        Nanoseconds const clock_elapsed = reading - last_reading_;
        Nanoseconds const moved = (clock_elapsed > raw_elapsed) ? (clock_elapsed - raw_elapsed) : (raw_elapsed - clock_elapsed);
        return moved > (accumulated_drift(raw_elapsed, config_.step_rate_ppb) + config_.step_margin);
    }

    /// Whether the keeper has set its worst-case error since the last
    /// observation. A keeper that does not age its figure sets it with
    /// every report. One that does, left alone, adds exactly
    /// Config::growth_per_second at each whole second of the clock; any
    /// other value was written at an update. The clock and the report are
    /// two readings, not one instant: when a second boundary falls between
    /// them the count of seconds is one out, either way, and the report
    /// differs from the expected growth by exactly one step. That is still
    /// the keeper's growth. Taking it for an update would anchor the bound
    /// on a figure the keeper has been growing at its own loose rate, tens
    /// of milliseconds out for the system clock, until the next update.
    [[nodiscard]] auto is_update(time_point const reading, Nanoseconds const max_error) const noexcept -> bool
    {
        constexpr int64_t BILLION = 1'000'000'000;
        Nanoseconds const step = config_.growth_per_second;
        if (step <= Nanoseconds::zero()) {
            return true;
        }
        int64_t const seconds_crossed = (ClockT::to_ns(reading) / BILLION) - (ClockT::to_ns(last_reading_) / BILLION);
        Nanoseconds const beyond_growth = max_error - (last_max_error_ + (step * seconds_crossed));
        return (beyond_growth != Nanoseconds::zero()) && (beyond_growth != step) && (beyond_growth != (-step));
    }

    /// The configured fixed error, never negative.
    [[nodiscard]] auto fixed_error() const noexcept -> Nanoseconds
    {
        return (config_.fixed_error > Nanoseconds::zero()) ? config_.fixed_error : Nanoseconds::zero();
    }

    auto remember(MonotonicRawClock::time_point const raw, time_point const reading, Nanoseconds const max_error) noexcept -> void
    {
        last_raw_ = raw;
        last_reading_ = reading;
        last_max_error_ = max_error;
        observed_ = true;
    }

    Config config_{};
    ClockQuality quality_{.drift_bound_ppb = config_.drift_bound_ppb, .time_source = config_.time_source};
    MonotonicRawClock::time_point last_raw_{};
    time_point last_reading_{};
    Nanoseconds last_max_error_{0};
    bool observed_{false};
};

/// The system clock's tracker: how well the system clock knows UTC, from
/// what the operating system reports.
using UtcClockQualityTracker = ClockQualityTracker<UtcClock>;

}  // namespace statusbar::realtime
