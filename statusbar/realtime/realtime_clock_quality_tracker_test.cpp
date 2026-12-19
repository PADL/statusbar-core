// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// ClockQualityTracker: a clock's worst-case accuracy, taken from what its
// keeper reports and coasted on the deployment's own drift figure. Most of
// the tests are of the system clock's tracker, whose keeper is the
// operating system; the last ones are of a clock nobody described. Every
// test is told its readings: the times are made up, so each case is exact
// and none waits.

#include "statusbar/realtime/realtime_clock_quality_tracker.hpp"

#include "statusbar/test/test.hpp"

#include <chrono>
#include <concepts>
#include <cstdint>

using namespace statusbar::realtime;

namespace {

constexpr int64_t BILLION = 1'000'000'000;
/// A system clock far from the RAW counter, as a real one is.
constexpr int64_t UTC_AT_RAW_ZERO_NS = 1'795'000'000 * BILLION;

/// Readings of the two clocks at @p raw_ns of uptime, with the system clock
/// @p utc_shift_ns away from where it started.
struct At
{
    MonotonicRawClock::time_point raw;
    UtcClock::time_point utc;
};

constexpr auto at(int64_t raw_ns, int64_t utc_shift_ns = 0) -> At
{
    return {.raw = MonotonicRawClock::from_ns(raw_ns), .utc = UtcClock::from_ns(UTC_AT_RAW_ZERO_NS + raw_ns + utc_shift_ns)};
}

constexpr auto reported(bool synchronized, int64_t max_error_us) -> ClockErrorReport
{
    return {
        .synchronized = synchronized,
        .max_error = std::chrono::microseconds{max_error_us},
        .estimated_error = std::chrono::microseconds{10}};
}

auto observe(UtcClockQualityTracker& tracker, At const& when, ClockErrorReport const& what) -> void
{
    tracker.observe(when.raw, when.utc, what);
}

constexpr auto raw_ns(int64_t const ns) -> MonotonicRawClock::time_point
{
    return MonotonicRawClock::from_ns(ns);
}

/// A hardware clock on TAI at @p raw_ns of uptime, @p shift_ns away from
/// where it started.
constexpr auto tai_at(int64_t const raw_ns, int64_t const shift_ns = 0) -> TaiClock::time_point
{
    return TaiClock::from_ns(UTC_AT_RAW_ZERO_NS + (37 * BILLION) + raw_ns + shift_ns);
}

/// What a servo that does not age its figure says of the clock it holds.
constexpr auto servo(bool const locked, int64_t const max_error_ns) -> ClockErrorReport
{
    return {.synchronized = locked, .max_error = Nanoseconds{max_error_ns}, .estimated_error = Nanoseconds{max_error_ns / 4}};
}

/// Reads for a clock the platform does not read by itself. Only their
/// types are looked at.
auto tai_read() noexcept -> TaiClock::time_point
{
    return tai_at(0);
}

auto servo_report() noexcept -> ClockErrorReport
{
    return servo(true, 80);
}

template <typename TrackerT>
concept SamplesByItself = requires(TrackerT tracker) { tracker.sample(); };

template <typename TrackerT>
concept ReadsByItself = requires(TrackerT const tracker) { tracker.read_bounded(3); };

template <typename TrackerT, typename ReadT, typename ReportT>
concept SamplesWith = requires(TrackerT tracker, ReadT& read, ReportT& report) { tracker.sample(read, report); };

template <typename TrackerT, typename ReadT>
concept ReadsWith = requires(TrackerT const tracker, ReadT& read) { tracker.read_bounded(read, 3); };

}  // namespace

TEST(utc_clock_quality, a_clock_the_system_never_called_synchronized_bounds_nothing)
{
    UtcClockQualityTracker tracker;
    EXPECT_FALSE(tracker.quality().is_bounded());

    observe(tracker, at(1 * BILLION), reported(false, 16'000'000));
    observe(tracker, at(2 * BILLION), reported(false, 16'000'000));
    EXPECT_FALSE(tracker.quality().is_bounded());
    EXPECT_TRUE(tracker.quality().uncertainty(at(3 * BILLION).raw) == UNBOUNDED_ACCURACY);
}

TEST(utc_clock_quality, the_first_synchronized_report_is_the_bound)
{
    UtcClockQualityTracker tracker;
    observe(tracker, at(10 * BILLION), reported(true, 1'470));  // a local GPS receiver over NTP

    auto const quality = tracker.quality();
    EXPECT_TRUE(quality.is_bounded());
    EXPECT_TRUE(quality.synced_at == at(10 * BILLION).raw);
    EXPECT_EQ(quality.bound_at_sync.count(), int64_t{1'470'000});
    EXPECT_EQ(quality.drift_bound_ppb, DEFAULT_HOLDOVER_DRIFT_PPB);
    EXPECT_TRUE(quality.time_source == TimeSource::ntp);
    EXPECT_EQ(quality.epoch, uint64_t{0});
}

TEST(utc_clock_quality, the_systems_own_growth_is_not_an_update)
{
    UtcClockQualityTracker tracker;
    observe(tracker, at(10 * BILLION), reported(true, 1'470));
    // Sampled four times a second: no whole second of the system clock
    // crossed, the figure stands; one crossed, it grew by exactly 500 us.
    observe(tracker, at((10 * BILLION) + 250'000'000), reported(true, 1'470));
    observe(tracker, at((10 * BILLION) + 500'000'000), reported(true, 1'470));
    observe(tracker, at(11 * BILLION), reported(true, 1'970));
    observe(tracker, at(14 * BILLION), reported(true, 3'470));

    // Still anchored at the daemon's update, growing at the configured
    // 15 ppm and not at the system's 500 ppm: 4 s is 60 us, not 2 ms.
    auto const quality = tracker.quality();
    EXPECT_TRUE(quality.synced_at == at(10 * BILLION).raw);
    EXPECT_EQ(quality.uncertainty(at(14 * BILLION).raw).count(), int64_t{1'470'000 + 60'000});
}

TEST(utc_clock_quality, a_reading_that_straddles_a_second_boundary_is_still_the_systems_growth)
{
    // The clock is read, then the report: two calls. When a second ticks over
    // between them the report holds one more step of growth than the clock
    // reading accounts for, or on the next reading one fewer. Seen on a node:
    // the tracker took that for a daemon update and anchored on a figure the
    // system had been growing for a minute, 22 ms where the daemon said 2.
    UtcClockQualityTracker tracker;
    observe(tracker, at(0), reported(true, 1'500));

    // The clock is read a microsecond before its tenth second and the report
    // just after: nine seconds counted, ten steps of growth reported.
    observe(tracker, at((10 * BILLION) - 1'000), reported(true, 1'500 + (10 * 500)));
    EXPECT_TRUE(tracker.quality().synced_at == MonotonicRawClock::from_ns(0));
    EXPECT_TRUE(tracker.quality().bound_at_sync == std::chrono::microseconds{1'500});

    // The next reading is whole again: twelve seconds counted since the one
    // remembered as the ninth, and only eleven more steps.
    observe(tracker, at((21 * BILLION) + 1'000), reported(true, 1'500 + (21 * 500)));
    EXPECT_TRUE(tracker.quality().synced_at == MonotonicRawClock::from_ns(0));
    EXPECT_TRUE(tracker.quality().bound_at_sync == std::chrono::microseconds{1'500});

    // A write by the daemon is still seen, whatever it is.
    observe(tracker, at(30 * BILLION), reported(true, 1'480));
    EXPECT_TRUE(tracker.quality().synced_at == MonotonicRawClock::from_ns(30 * BILLION));
    EXPECT_TRUE(tracker.quality().bound_at_sync == std::chrono::microseconds{1'480});
}

TEST(utc_clock_quality, a_value_the_daemon_wrote_moves_the_anchor)
{
    UtcClockQualityTracker tracker;
    observe(tracker, at(10 * BILLION), reported(true, 1'470));
    observe(tracker, at(11 * BILLION), reported(true, 1'970));
    // The daemon updated: a lower figure than growth alone would give.
    observe(tracker, at(26 * BILLION), reported(true, 1'465));
    EXPECT_TRUE(tracker.quality().synced_at == at(26 * BILLION).raw);
    EXPECT_EQ(tracker.quality().bound_at_sync.count(), int64_t{1'465'000});

    // And a worse one is believed just the same: the source got worse.
    observe(tracker, at(42 * BILLION), reported(true, 9'560));
    EXPECT_TRUE(tracker.quality().synced_at == at(42 * BILLION).raw);
    EXPECT_EQ(tracker.quality().bound_at_sync.count(), int64_t{9'560'000});
}

TEST(utc_clock_quality, the_clock_coasts_when_the_time_server_is_lost)
{
    UtcClockQualityTracker tracker;
    observe(tracker, at(10 * BILLION), reported(true, 1'470));
    // No more updates. The system grows its figure for 30 s, then gives up.
    for (int64_t s = 11; s <= 40; ++s) {
        observe(tracker, at(s * BILLION), reported(true, 1'470 + ((s - 10) * 500)));
    }
    observe(tracker, at(41 * BILLION), reported(false, 16'000'000));
    observe(tracker, at(70 * BILLION), reported(false, 16'000'000));

    // A minute after the last update the system says 16 s and
    // "unsynchronized". The clock has drifted at most 900 us more.
    auto const quality = tracker.quality();
    EXPECT_TRUE(quality.is_bounded());
    EXPECT_TRUE(quality.synced_at == at(10 * BILLION).raw);
    EXPECT_EQ(quality.uncertainty(at(70 * BILLION).raw).count(), int64_t{1'470'000 + 900'000});
    EXPECT_TRUE(quality.within(std::chrono::milliseconds{3}, at(70 * BILLION).raw));
    EXPECT_EQ(quality.epoch, uint64_t{0});
}

TEST(utc_clock_quality, a_slew_is_the_same_timeline)
{
    UtcClockQualityTracker tracker;
    observe(tracker, at(10 * BILLION), reported(true, 1'470));
    // The daemon slews 263 ms out over four seconds: fast, but a slew.
    observe(tracker, at(11 * BILLION, 66'000'000), reported(true, 1'970));
    observe(tracker, at(14 * BILLION, 263'000'000), reported(true, 3'470));
    EXPECT_EQ(tracker.quality().epoch, uint64_t{0});
    EXPECT_TRUE(tracker.quality().is_bounded());
}

TEST(utc_clock_quality, a_step_is_a_new_timeline)
{
    UtcClockQualityTracker tracker;
    observe(tracker, at(10 * BILLION), reported(true, 1'470));
    // Two seconds of system time appear between readings 250 ms apart.
    observe(tracker, at((10 * BILLION) + 250'000'000, 2 * BILLION), reported(true, 800));

    auto const quality = tracker.quality();
    EXPECT_EQ(quality.epoch, uint64_t{1});
    // Synchronized after the step: bounded again, from the step on.
    EXPECT_TRUE(quality.synced_at == at((10 * BILLION) + 250'000'000).raw);
    EXPECT_EQ(quality.bound_at_sync.count(), int64_t{800'000});
}

TEST(utc_clock_quality, a_step_with_nothing_to_vouch_for_it_bounds_nothing)
{
    UtcClockQualityTracker tracker;
    observe(tracker, at(10 * BILLION), reported(true, 1'470));
    // Somebody set the clock by hand while the daemon had no source.
    observe(tracker, at(11 * BILLION, -3'600 * BILLION), reported(false, 16'000'000));
    EXPECT_EQ(tracker.quality().epoch, uint64_t{1});
    EXPECT_FALSE(tracker.quality().is_bounded());

    // Until the system is synchronized again.
    observe(tracker, at(12 * BILLION, -3'600 * BILLION), reported(true, 2'000));
    EXPECT_TRUE(tracker.quality().is_bounded());
    EXPECT_EQ(tracker.quality().epoch, uint64_t{1});
}

TEST(utc_clock_quality, the_deployment_says_how_it_drifts_and_what_disciplines_it)
{
    UtcClockQualityTracker tracker{{.drift_bound_ppb = 2'000, .time_source = TimeSource::gnss}};
    observe(tracker, at(10 * BILLION), reported(true, 1'470));

    auto const quality = tracker.quality();
    EXPECT_TRUE(quality.time_source == TimeSource::gnss);
    EXPECT_EQ(quality.drift_bound_ppb, uint32_t{2'000});
    // An hour without the receiver: 7.2 ms more at 2 ppm.
    EXPECT_EQ(quality.uncertainty(at(3'610 * BILLION).raw).count(), int64_t{1'470'000 + 7'200'000});
}

TEST(utc_clock_quality, an_error_the_system_cannot_see_is_added_at_every_update)
{
    // A receiver whose pulse is known to no better than a quarter of a millisecond.
    UtcClockQualityTracker tracker{{.fixed_error = std::chrono::microseconds{250}}};
    observe(tracker, at(10 * BILLION), reported(true, 1'470));
    EXPECT_EQ(tracker.quality().bound_at_sync.count(), int64_t{1'470'000 + 250'000});

    // The daemon writes a better figure: the fixed error is on top of that one too.
    observe(tracker, at(11 * BILLION), reported(true, 900));
    EXPECT_EQ(tracker.quality().bound_at_sync.count(), int64_t{900'000 + 250'000});
    EXPECT_EQ(MonotonicRawClock::to_ns(tracker.quality().synced_at), 11 * BILLION);
}

TEST(utc_clock_quality, a_negative_fixed_error_adds_nothing)
{
    UtcClockQualityTracker tracker{{.fixed_error = Nanoseconds{-5}}};
    observe(tracker, at(10 * BILLION), reported(true, 1'470));
    EXPECT_EQ(tracker.quality().bound_at_sync.count(), int64_t{1'470'000});
}

TEST(utc_clock_quality, how_the_system_grows_its_figure_is_the_deployments_to_state)
{
    // A system that adds 100 us at each second, where Linux adds 500.
    UtcClockQualityTracker tracker{{.growth_per_second = std::chrono::microseconds{100}}};
    observe(tracker, at(10 * BILLION), reported(true, 1'000));
    observe(tracker, at(11 * BILLION), reported(true, 1'100));  // its own growth
    EXPECT_EQ(MonotonicRawClock::to_ns(tracker.quality().synced_at), 10 * BILLION);

    // Linux's step, on that system, is a figure the daemon wrote.
    observe(tracker, at(12 * BILLION), reported(true, 1'700));
    EXPECT_EQ(MonotonicRawClock::to_ns(tracker.quality().synced_at), 12 * BILLION);
    EXPECT_EQ(tracker.quality().bound_at_sync.count(), int64_t{1'700'000});
}

TEST(utc_clock_quality, what_counts_as_a_step_is_the_deployments_to_state)
{
    // The clock moves 200 ms against RAW within a second. By the defaults
    // (a tenth of real time, and a millisecond) that is a step.
    UtcClockQualityTracker strict;
    observe(strict, at(10 * BILLION), reported(true, 1'470));
    observe(strict, at(11 * BILLION, 200'000'000), reported(true, 1'470));
    EXPECT_EQ(strict.quality().epoch, uint64_t{1});

    // A deployment whose daemon slews at up to half of real time calls it a slew.
    UtcClockQualityTracker lenient{{.step_rate_ppb = 500'000'000}};
    observe(lenient, at(10 * BILLION), reported(true, 1'470));
    observe(lenient, at(11 * BILLION, 200'000'000), reported(true, 1'470));
    EXPECT_EQ(lenient.quality().epoch, uint64_t{0});

    // And one that allows no margin for the pairing of its reads calls a
    // movement just past the rate a step.
    UtcClockQualityTracker exact{{.step_rate_ppb = 0, .step_margin = Nanoseconds{0}}};
    observe(exact, at(10 * BILLION), reported(true, 1'470));
    observe(exact, at(11 * BILLION, 1), reported(true, 1'470));
    EXPECT_EQ(exact.quality().epoch, uint64_t{1});
}

TEST(utc_clock_quality, a_sample_already_paired_with_raw_is_observed_as_its_three_readings_are)
{
    UtcClockQualityTracker by_sample;
    UtcClockQualityTracker by_readings;
    At const first = at(10 * BILLION);
    At const later = at(11 * BILLION, 200'000'000);  // a step

    by_readings.observe(first.raw, first.utc, reported(true, 1'470));
    by_readings.observe(later.raw, later.utc, reported(true, 900));
    by_sample.observe(clock_sample_between(first.raw, first.utc, first.raw, by_sample.quality()), reported(true, 1'470));
    by_sample.observe(
        clock_sample_between(later.raw - Nanoseconds{400}, later.utc, later.raw + Nanoseconds{400}, by_sample.quality()),
        reported(true, 900));

    EXPECT_TRUE(by_sample.quality() == by_readings.quality());
    EXPECT_EQ(by_sample.quality().epoch, uint64_t{1});
    EXPECT_EQ(MonotonicRawClock::to_ns(by_sample.quality().synced_at), 11 * BILLION);
}

//
// The System Clock's Tracker, And Another Clock's
//

TEST(clock_quality_tracker, the_system_clocks_tracker_is_the_template_for_the_system_clock)
{
    static_assert(std::same_as<UtcClockQualityTracker, ClockQualityTracker<UtcClock>>);
    static_assert(PlatformReportedClock<UtcClock>);
    static_assert(UtcClockQualityTracker::Config{}.growth_per_second == std::chrono::microseconds{500});
    static_assert(UtcClockQualityTracker::Config{}.time_source == TimeSource::ntp);
    // It can do its own reading.
    static_assert(SamplesByItself<UtcClockQualityTracker> && ReadsByItself<UtcClockQualityTracker>);
}

TEST(clock_quality_tracker, a_clock_nobody_described_must_be_given_its_reads)
{
    static_assert(!PlatformReportedClock<TaiClock>);
    using TaiTracker = ClockQualityTracker<TaiClock>;
    static_assert((!SamplesByItself<TaiTracker>) && (!ReadsByItself<TaiTracker>));
    static_assert(SamplesWith<TaiTracker, decltype(tai_read), decltype(servo_report)>);
    static_assert(ReadsWith<TaiTracker, decltype(tai_read)>);
    // A read of another clock is not this clock's, and a report is not a read.
    static_assert(!SamplesWith<TaiTracker, decltype(read_utc), decltype(servo_report)>);
    static_assert(!ReadsWith<TaiTracker, decltype(read_utc)>);
    static_assert(!SamplesWith<TaiTracker, decltype(servo_report), decltype(tai_read)>);
}

TEST(clock_quality_tracker, a_clock_nobody_described_has_a_keeper_that_does_not_age_its_figure)
{
    static_assert(ClockQualityTracker<TaiClock>::Config{}.growth_per_second == Nanoseconds{0});
    static_assert(ClockQualityTracker<TaiClock>::Config{}.time_source == TimeSource::internal_oscillator);
}

//
// A Clock Held By A Servo
//

TEST(servo_clock_quality, every_synchronized_report_of_a_keeper_that_does_not_age_its_figure_is_an_update)
{
    ClockQualityTracker<TaiClock> tracker{{.drift_bound_ppb = 10'000, .time_source = TimeSource::ptp}};
    tracker.observe(raw_ns(10 * BILLION), tai_at(10 * BILLION), servo(true, 80));
    EXPECT_EQ(MonotonicRawClock::to_ns(tracker.quality().synced_at), 10 * BILLION);

    // The same 80 ns a second later: the servo vouches for it again.
    tracker.observe(raw_ns(11 * BILLION), tai_at(11 * BILLION), servo(true, 80));
    EXPECT_EQ(MonotonicRawClock::to_ns(tracker.quality().synced_at), 11 * BILLION);
    EXPECT_EQ(tracker.quality().bound_at_sync, Nanoseconds{80});
    EXPECT_EQ(tracker.quality().time_source, TimeSource::ptp);
    EXPECT_EQ(tracker.quality().uncertainty(raw_ns(11 * BILLION)), Nanoseconds{80});
}

TEST(servo_clock_quality, the_clock_coasts_when_its_servo_loses_its_source)
{
    ClockQualityTracker<TaiClock> tracker{{.drift_bound_ppb = 10'000}};
    tracker.observe(raw_ns(10 * BILLION), tai_at(10 * BILLION), servo(true, 80));
    tracker.observe(raw_ns(11 * BILLION), tai_at(11 * BILLION), servo(false, 80));
    tracker.observe(raw_ns(20 * BILLION), tai_at(20 * BILLION), servo(false, 80));

    // Anchored where the servo last vouched, grown at 10 ppm for 10 s.
    EXPECT_EQ(MonotonicRawClock::to_ns(tracker.quality().synced_at), 10 * BILLION);
    EXPECT_EQ(tracker.quality().uncertainty(raw_ns(20 * BILLION)), Nanoseconds{80 + 100'000});
    EXPECT_EQ(tracker.quality().epoch, uint64_t{0});
}

TEST(servo_clock_quality, a_step_of_any_clock_is_a_new_timeline)
{
    ClockQualityTracker<TaiClock> tracker;
    tracker.observe(raw_ns(10 * BILLION), tai_at(10 * BILLION), servo(true, 80));
    tracker.observe(raw_ns(11 * BILLION), tai_at(11 * BILLION, 37 * BILLION), servo(false, 80));
    EXPECT_EQ(tracker.quality().epoch, uint64_t{1});
    EXPECT_FALSE(tracker.quality().is_bounded());

    tracker.observe(raw_ns(12 * BILLION), tai_at(12 * BILLION, 37 * BILLION), servo(true, 120));
    EXPECT_EQ(tracker.quality().epoch, uint64_t{1});
    EXPECT_EQ(tracker.quality().bound_at_sync, Nanoseconds{120});
}

TEST_MAIN(statusbar_realtime, realtime_clock_quality_tracker_test)
