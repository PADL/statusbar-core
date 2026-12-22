// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Core's retiring time forms, used the way code outside this repository
/// uses them. A form is added here when a newer one is given beside it,
/// and nothing here is changed or taken out until the release that removes
/// the forms themselves. A line here that no longer compiles, or a test
/// here that fails, is a client of the old forms broken.
///
/// The forms: a ClockSource in bare nanoseconds and the ClockAdapter on it,
/// MonotonicRawClockAdapter, a TimerSchedule, a Timer and an AnyTimer on an
/// adapter, MonotonicRawLine and its tracker, and the old members of
/// TimerEvent. Nothing here reads a clock.

#include "statusbar/realtime/realtime.hpp"
#include "statusbar/status/statusbar_deprecated.hpp"
#include "statusbar/test/test.hpp"

#include <cstddef>
#include <cstdint>
#include <type_traits>

using namespace statusbar::realtime;
using namespace statusbar::stats;

namespace {

/// A client's own source: a domain 1000 s ahead of RAW at rate one, which
/// says the time it was last told.
struct ClientSource
{
    static constexpr int64_t AHEAD_NS = 1'000'000'000'000;

    int64_t told_ns{AHEAD_NS};
    bool healthy{true};

    [[nodiscard]] auto now_ns() const noexcept -> int64_t { return told_ns; }
    [[nodiscard]] auto to_raw_ns(int64_t const ns) const noexcept -> int64_t { return ns - AHEAD_NS; }
    [[nodiscard]] auto from_raw_ns(int64_t const raw_ns) const noexcept -> int64_t { return raw_ns + AHEAD_NS; }
    [[nodiscard]] auto is_healthy() const noexcept -> bool { return healthy; }
};

/// The same, reporting how well its domain is known.
struct ClientQualifiedSource : ClientSource
{
    ClockQuality reported{};

    [[nodiscard]] auto quality() const noexcept -> ClockQuality { return reported; }
};

using ClientAdapter = ClockAdapter<GptpClock0, ClientSource>;
using ClientQualifiedAdapter = ClockAdapter<GptpClock0, ClientQualifiedSource>;

/// Synchronized at RAW 1 s to within 500 ns, drifting no faster than 20 ppm.
constexpr ClockQuality SYNCED{
    .synced_at = MonotonicRawClock::time_point{Nanoseconds{1'000'000'000}},
    .bound_at_sync = Nanoseconds{500},
    .epoch = 4,
    .drift_bound_ppb = 20'000,
    .time_source = TimeSource::ptp};

constexpr auto raw_ns(int64_t const ns) -> MonotonicRawClock::time_point
{
    return MonotonicRawClock::from_ns(ns);
}

constexpr auto gptp_ns(int64_t const ns) -> GptpClock0::time_point
{
    return GptpClock0::from_ns(ns);
}

}  // namespace

TEST(retiring_clock_source, a_source_in_bare_nanoseconds_is_bound_to_a_clock_by_an_adapter)
{
    static_assert(ClockSource<ClientSource>);
    static_assert(!QualifiedClockSource<ClientSource>);
    static_assert(ClockAdapterType<ClientAdapter>);
    static_assert(!QualifiedClockAdapter<ClientAdapter>);
    static_assert(std::is_same_v<ClientAdapter::clock_type, GptpClock0>);

    ClientSource source{.told_ns = ClientSource::AHEAD_NS + 7};
    ClientAdapter const adapter{source};
    EXPECT_TRUE(adapter.now() == gptp_ns(ClientSource::AHEAD_NS + 7));
    EXPECT_TRUE(adapter.to_raw(gptp_ns(ClientSource::AHEAD_NS + 5)) == raw_ns(5));
    EXPECT_TRUE(adapter.from_raw(raw_ns(5)) == gptp_ns(ClientSource::AHEAD_NS + 5));
    EXPECT_TRUE(adapter.is_healthy());
    source.healthy = false;
    EXPECT_FALSE(adapter.is_healthy());
}

TEST(retiring_clock_source, an_adapter_on_a_source_without_quality_claims_no_accuracy)
{
    ClientSource const source;
    ClientAdapter const adapter{source};
    EXPECT_TRUE(adapter.accuracy_at(raw_ns(5)) == UNBOUNDED_ACCURACY);
    EXPECT_FALSE(adapter.now_bounded().is_bounded());
    BoundedTime<GptpClock0> const exact{.time = gptp_ns(ClientSource::AHEAD_NS + 5), .accuracy = Nanoseconds{0}};
    EXPECT_FALSE(adapter.to_raw(exact).is_bounded());
    EXPECT_TRUE(adapter.to_raw(exact).time == raw_ns(5));
}

TEST(retiring_clock_source, an_adapter_on_a_qualified_source_tells_its_accuracy_and_timeline)
{
    static_assert(QualifiedClockSource<ClientQualifiedSource>);
    static_assert(QualifiedClockAdapter<ClientQualifiedAdapter>);

    ClientQualifiedSource source;
    source.reported = SYNCED;
    ClientQualifiedAdapter const adapter{source};
    EXPECT_TRUE(adapter.quality() == SYNCED);
    // 1 s after the sync at 20 ppm: 500 + 20'000 ns.
    EXPECT_EQ(adapter.accuracy_at(raw_ns(2'000'000'000)).count(), int64_t{20'500});

    BoundedTime<MonotonicRawClock> const at_2s{.time = raw_ns(2'000'000'000), .accuracy = Nanoseconds{100}};
    BoundedTime<GptpClock0> const there = adapter.from_raw(at_2s);
    EXPECT_TRUE(there.time == gptp_ns(ClientSource::AHEAD_NS + 2'000'000'000));
    EXPECT_EQ(there.accuracy.count(), int64_t{20'600});
    EXPECT_EQ(there.epoch, uint64_t{4});
    EXPECT_EQ(adapter.to_raw(there).accuracy.count(), int64_t{20'600 + 20'500});
}

TEST(retiring_clock_source, the_raw_adapter_is_the_exact_identity)
{
    static_assert(ClockAdapterType<MonotonicRawClockAdapter>);
    static_assert(QualifiedClockAdapter<MonotonicRawClockAdapter>);
    static_assert(std::is_same_v<decltype(MonotonicRawClockAdapter::now()), MonotonicRawClock::time_point>);
    static_assert(std::is_same_v<decltype(MonotonicRawClockAdapter::now_bounded()), BoundedTime<MonotonicRawClock>>);

    MonotonicRawClockAdapter const adapter{};
    EXPECT_TRUE(adapter.to_raw(raw_ns(42)) == raw_ns(42));
    EXPECT_TRUE(adapter.from_raw(raw_ns(42)) == raw_ns(42));
    EXPECT_TRUE(adapter.is_healthy());
    EXPECT_TRUE(adapter.quality() == ClockQuality::exact());
    EXPECT_TRUE(adapter.accuracy_at(raw_ns(42)) == Nanoseconds::zero());
}

TEST(retiring_timer, a_schedule_on_an_adapter_is_laid_and_advanced_as_before)
{
    ClientQualifiedSource source;
    source.reported = SYNCED;
    TimerSchedule<ClientQualifiedAdapter> schedule{ClientQualifiedAdapter{source}, {.period = Nanoseconds{2'000'000}}};
    EXPECT_TRUE(schedule.is_ready());

    schedule.begin(gptp_ns(ClientSource::AHEAD_NS + 1'000'300'000));
    EXPECT_EQ(schedule.wake_count(), int64_t{500'500 + 2});
    EXPECT_TRUE(schedule.deadline().raw_deadline == raw_ns(1'004'000'000));
    EXPECT_EQ(schedule.accuracy().count(), int64_t{500 + 80});
    EXPECT_EQ(schedule.timeline(), uint64_t{4});
    schedule.advance({.error = Nanoseconds{0}, .skipped_counts = 0});
    EXPECT_TRUE(schedule.deadline().raw_deadline == raw_ns(1'006'000'000));
    EXPECT_FALSE(schedule.follow_timeline(raw_ns(1'006'000'000)));
}

TEST(retiring_timer, a_timer_and_an_any_timer_are_built_on_an_adapter)
{
    static_assert(std::is_same_v<Timer<>, Timer<MonotonicRawClockAdapter>>);
    static_assert(std::is_same_v<Timer<ClientAdapter>::event_type, TimerEvent<GptpClock0>>);

    // Built and never started: no thread, no clock.
    ClientQualifiedSource source;
    TimerConfig const config{.period_ns = 2'000'000, .cpu = -1, .stack_prefault_bytes = 0};
    Timer<ClientQualifiedAdapter> const timer(
        config, [](TimerEvent<GptpClock0> const&, AtomicWakeStats::Snapshot const&) {}, ClientQualifiedAdapter{source});
    EXPECT_FALSE(timer.schedule().is_ready());
    source.reported = SYNCED;
    EXPECT_TRUE(timer.schedule().is_ready());

    AnyTimer const on_adapter = AnyTimer::create(
        config, ClientQualifiedAdapter{source}, [](TimerEvent<GptpClock0> const&, AtomicWakeStats::Snapshot const&) {});
    AnyTimer const on_raw = AnyTimer::create(config, [](TimerEvent<MonotonicRawClock> const&, AtomicWakeStats::Snapshot const&) {});
    EXPECT_TRUE(static_cast<bool>(on_adapter) && static_cast<bool>(on_raw));
    EXPECT_FALSE(on_adapter.is_running());
}

#if STATUSBAR_HAS_DEPRECATED_API()

TEST(retiring_timer_event, the_old_members_say_what_scheduled_says)
{
    ClientQualifiedSource source;
    source.reported = SYNCED;
    TimerSchedule<ClientQualifiedAdapter> schedule{ClientQualifiedAdapter{source}, {.period = Nanoseconds{2'000'000}}};
    schedule.begin(gptp_ns(ClientSource::AHEAD_NS + 1'000'300'000));

    TimerEvent<GptpClock0> const event = schedule.event({.error = Nanoseconds{0}, .skipped_counts = 0});
    EXPECT_TRUE(event.scheduled_time == event.scheduled.time);
    EXPECT_TRUE(event.accuracy == event.scheduled.accuracy);
    EXPECT_EQ(event.timeline, uint64_t{4});
    EXPECT_EQ(event.scheduled_time_ns(), ClientSource::AHEAD_NS + 1'004'000'000);
}

#endif

TEST(retiring_monotonic_raw_line, a_published_line_converts_both_ways)
{
    MonotonicRawLine line;
    line.publish({.rate = 1.0, .offset_ns = 1'000});
    EXPECT_EQ(line.to_monotonic_ns(5'000), int64_t{6'000});
    EXPECT_EQ(line.from_monotonic_ns(6'000), int64_t{5'000});
    EXPECT_TRUE(line.to_monotonic(raw_ns(5'000)) == MonotonicClock::from_ns(6'000));
    EXPECT_TRUE(line.from_monotonic(MonotonicClock::from_ns(6'000)) == raw_ns(5'000));
    EXPECT_EQ(line.consume().offset_ns, int64_t{1'000});
    EXPECT_EQ(line.rate_deviation_ppb(), int64_t{0});

    line.publish_fixed({.slope_numerator = MonotonicRawLine::SLOPE_DENOMINATOR + 100, .offset_ns = 0});
    EXPECT_EQ(line.consume_fixed().slope_numerator, MonotonicRawLine::SLOPE_DENOMINATOR + 100);
    EXPECT_EQ(line.rate_deviation_ppb(), int64_t{100});
    EXPECT_EQ(MonotonicRawLine::slope_numerator(1.0), MonotonicRawLine::SLOPE_DENOMINATOR);
}

TEST(retiring_monotonic_raw_line, its_quality_and_its_sleep_margin_are_read_as_before)
{
    MonotonicRawLine line{MonotonicRawLine::Config{.drift_bound_ppb = 1'000}};
    EXPECT_EQ(line.config().drift_bound_ppb, uint32_t{1'000});
    EXPECT_FALSE(line.quality().is_bounded());
    line.publish_quality(SYNCED);
    EXPECT_TRUE(line.quality() == SYNCED);
    // A sleep a second off on a line at rate one still allows for its margin.
    EXPECT_TRUE(line.sleep_margin(raw_ns(2'000'000'000), raw_ns(1'000'000'000)) > Nanoseconds::zero());
}

TEST(retiring_monotonic_raw_line, a_tracker_told_paired_readings_publishes_a_line_through_them)
{
    MonotonicRawLine line;
    MonotonicRawTracker tracker{line};
    EXPECT_TRUE(tracker.push(raw_ns(1'000'000'000), MonotonicClock::from_ns(1'000'002'000)));
    EXPECT_EQ(tracker.size(), size_t{1});
    // One reading: an offset-only line through it.
    EXPECT_EQ(line.to_monotonic_ns(1'000'000'000), int64_t{1'000'002'000});
    static_assert(std::is_same_v<decltype(tracker.sample()), Nanoseconds>);
    tracker.clear();
    EXPECT_EQ(tracker.size(), size_t{0});
}

TEST(retiring_monotonic_raw_line, a_timer_keeps_one_for_its_readers)
{
    // Built and never started: the identity, on the figures the config gave.
    TimerConfig config{.period_ns = 2'000'000, .cpu = -1, .stack_prefault_bytes = 0};
    config.raw_line_drift_bound_ppb = 50'000;
    Timer<> const timer(config, [](TimerEvent<MonotonicRawClock> const&, AtomicWakeStats::Snapshot const&) {});
    MonotonicRawLine const& line = timer.raw_line();
    EXPECT_EQ(line.config().drift_bound_ppb, uint32_t{50'000});
    EXPECT_EQ(line.to_monotonic_ns(5'000), int64_t{5'000});
    EXPECT_FALSE(line.quality().is_bounded());
}

TEST_MAIN(statusbar_realtime, realtime_retiring_forms_test)
