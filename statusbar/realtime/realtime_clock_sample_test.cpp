// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// When something happened, told by two RAW reads around it, and a reading of
// any clock paired with RAW that way. Every test is told its readings: the
// times are made up, so each case is exact and none waits. The reads that
// take_clock_sample() makes are played from a list.

#include "statusbar/realtime/realtime_clock_sample.hpp"

#include "statusbar/test/test.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

using namespace statusbar::realtime;

namespace {

constexpr int64_t BILLION = 1'000'000'000;
/// A system clock far from the RAW counter, as a real one is.
constexpr int64_t UTC_AT_RAW_ZERO_NS = 1'795'000'000 * BILLION;

/// The system clock known to 2 ms at RAW second 100, wandering at most 50 ppm since, on timeline 4.
constexpr ClockQuality NTP{
    .synced_at = MonotonicRawClock::from_ns(100 * BILLION),
    .bound_at_sync = std::chrono::milliseconds{2},
    .epoch = 4,
    .drift_bound_ppb = 50'000,
    .time_source = TimeSource::ntp};

constexpr UtcClock::time_point READING = UtcClock::from_ns(UTC_AT_RAW_ZERO_NS + (100 * BILLION));

constexpr auto raw_at(int64_t const ns_past_100s) -> MonotonicRawClock::time_point
{
    return MonotonicRawClock::from_ns((100 * BILLION) + ns_past_100s);
}

/// What NTP's accuracy is anywhere in the first 20 microseconds after its
/// synchronization: its 2 ms and a rounded-up nanosecond of drift.
constexpr Nanoseconds NTP_ACCURACY{2'000'000 + 1};

/// RAW readings played in order, counted as they are taken.
struct RawReads
{
    std::array<int64_t, 8> ns_past_100s{};
    size_t taken{0};

    auto operator()() noexcept -> MonotonicRawClock::time_point { return raw_at(ns_past_100s.at(taken++)); }
};

/// Two performance counters latched by one read.
struct CounterPair
{
    uint64_t cycles{0};
    uint64_t instructions{0};

    constexpr auto operator==(CounterPair const&) const noexcept -> bool = default;
};

/// A hardware counter's register: the n-th read gives 1000 + n, so a
/// sample says which read it kept.
struct RegisterReads
{
    uint32_t taken{0};

    auto operator()() noexcept -> uint32_t { return 1'000 + (taken++); }
};

/// System clock readings: the n-th is n nanoseconds past READING, so a
/// sample says which reading it kept.
struct UtcReads
{
    int64_t taken{0};

    auto operator()() noexcept -> UtcClock::time_point { return READING + Nanoseconds{taken++}; }
};

}  // namespace

//
// The Bracket Alone
//

TEST(raw_between, what_lay_between_two_raw_reads_happened_at_their_middle)
{
    constexpr BoundedTime<MonotonicRawClock> when = raw_between(raw_at(1'000), raw_at(1'400));
    static_assert(when.time == raw_at(1'200));
    static_assert(when.accuracy == Nanoseconds{200});
    // RAW has one timeline.
    static_assert(when.epoch == 0);
    static_assert(when.within(Nanoseconds{200}) && !when.within(Nanoseconds{199}));
}

TEST(raw_between, half_an_odd_bracket_is_rounded_up)
{
    constexpr BoundedTime<MonotonicRawClock> when = raw_between(raw_at(0), raw_at(5));
    static_assert((when.time == raw_at(3)) && (when.accuracy == Nanoseconds{3}));
    // The true instant is no further from the middle than the accuracy says.
    static_assert(((when.time - when.accuracy) <= raw_at(0)) && ((when.time + when.accuracy) >= raw_at(5)));
}

TEST(raw_between, two_reads_of_the_same_instant_give_it_exactly)
{
    constexpr BoundedTime<MonotonicRawClock> when = raw_between(raw_at(7), raw_at(7));
    static_assert((when.time == raw_at(7)) && (when.accuracy == Nanoseconds{0}) && when.is_bounded());
}

TEST(raw_between, a_thread_put_aside_between_the_reads_shows_as_a_wide_accuracy)
{
    // 3 ms between two reads that normally take a microsecond.
    constexpr BoundedTime<MonotonicRawClock> when = raw_between(raw_at(0), raw_at(3'000'000));
    static_assert(when.accuracy == Nanoseconds{1'500'000});
    static_assert(!when.within(std::chrono::microseconds{10}));
}

TEST(raw_between, a_bracket_that_runs_backwards_or_does_not_fit_claims_nothing)
{
    constexpr BoundedTime<MonotonicRawClock> backwards = raw_between(raw_at(1'400), raw_at(1'000));
    static_assert((backwards.time == raw_at(1'400)) && !backwards.is_bounded());

    static_assert(!raw_between(MonotonicRawClock::time_point::min(), MonotonicRawClock::time_point::max()).is_bounded());
    static_assert(!raw_between(MonotonicRawClock::from_ns(0), MonotonicRawClock::time_point::max()).is_bounded());
}

//
// A Reading Of A Clock Between Two RAW Reads
//

TEST(clock_sample, a_reading_belongs_to_the_middle_of_the_two_raw_reads_around_it)
{
    constexpr ClockSample<UtcClock> sample = clock_sample_between(raw_at(1'000), READING, raw_at(1'400), NTP);
    static_assert(sample.raw == raw_at(1'200));
    static_assert(sample.reading.time == READING);
    static_assert(sample.reading.epoch == 4);
    // The clock's own accuracy and half the bracket.
    static_assert(sample.reading.accuracy == (NTP_ACCURACY + Nanoseconds{200}));
}

TEST(clock_sample, half_an_odd_bracket_is_rounded_up)
{
    constexpr ClockSample<UtcClock> sample = clock_sample_between(raw_at(0), READING, raw_at(5), NTP);
    static_assert(sample.raw == raw_at(3));
    static_assert(sample.reading.accuracy == (NTP_ACCURACY + Nanoseconds{3}));
    // Two reads that fell in the same count of the clock: no bracket, nothing added.
    constexpr ClockSample<UtcClock> at_once = clock_sample_between(raw_at(0), READING, raw_at(0), NTP);
    static_assert((at_once.raw == raw_at(0)) && (at_once.reading.accuracy == Nanoseconds{2'000'000}));
}

TEST(clock_sample, a_clock_nobody_bounded_gives_a_reading_nobody_bounded)
{
    constexpr ClockSample<UtcClock> sample = clock_sample_between(raw_at(1'000), READING, raw_at(1'400), ClockQuality{});
    static_assert((sample.raw == raw_at(1'200)) && (sample.reading.time == READING));
    static_assert(!sample.reading.is_bounded());
}

TEST(clock_sample, a_bracket_that_runs_backwards_or_does_not_fit_pairs_nothing)
{
    constexpr ClockSample<UtcClock> backwards = clock_sample_between(raw_at(1'400), READING, raw_at(1'000), NTP);
    static_assert((backwards.raw == raw_at(1'400)) && !backwards.reading.is_bounded());
    static_assert((backwards.reading.time == READING) && (backwards.reading.epoch == 4));

    constexpr ClockSample<UtcClock> too_wide =
        clock_sample_between(MonotonicRawClock::time_point::min(), READING, MonotonicRawClock::time_point::max(), NTP);
    static_assert(!too_wide.reading.is_bounded());
    static_assert(!clock_sample_between(MonotonicRawClock::from_ns(0), READING, MonotonicRawClock::time_point::max(), NTP)
                       .reading.is_bounded());
}

TEST(clock_sample, the_same_pairing_serves_any_clock)
{
    // A clock that is not the system's: TAI from a network time source, known to 80 ns.
    constexpr ClockQuality GPTP{
        .synced_at = MonotonicRawClock::from_ns(100 * BILLION), .bound_at_sync = Nanoseconds{80}, .epoch = 9, .drift_bound_ppb = 0};
    constexpr TaiClock::time_point TAI_READING = TaiClock::from_ns(UTC_AT_RAW_ZERO_NS + (137 * BILLION));
    constexpr ClockSample<TaiClock> tai = clock_sample_between(raw_at(1'000), TAI_READING, raw_at(1'040), GPTP);
    static_assert((tai.raw == raw_at(1'020)) && (tai.reading.time == TAI_READING));
    static_assert((tai.reading.accuracy == Nanoseconds{80 + 20}) && (tai.reading.epoch == 9));

    // And CLOCK_MONOTONIC, which has no source to be known by: told as exact, it is known to half the bracket.
    constexpr ClockQuality EXACT{.synced_at = MonotonicRawClock::from_ns(0), .bound_at_sync = Nanoseconds{0}, .drift_bound_ppb = 0};
    constexpr ClockSample<MonotonicClock> mono = clock_sample_between(raw_at(0), MonotonicClock::from_ns(55), raw_at(300), EXACT);
    static_assert((mono.raw == raw_at(150)) && (mono.reading.accuracy == Nanoseconds{150}));
}

//
// A Value Of Any Type Between Two RAW Reads
//

TEST(raw_sample, a_register_value_belongs_to_the_middle_of_the_two_raw_reads_around_it)
{
    // A free-running 32-bit hardware timestamp counter.
    constexpr RawSample<uint32_t> sample = raw_sample_between(raw_at(1'000), uint32_t{0xFFFF'FF00}, raw_at(1'400));
    static_assert(sample.value == 0xFFFF'FF00);
    static_assert((sample.when.time == raw_at(1'200)) && (sample.when.accuracy == Nanoseconds{200}));
    static_assert(sample.when.within(Nanoseconds{200}) && !sample.when.within(Nanoseconds{199}));
}

TEST(raw_sample, a_value_can_be_more_than_one_register)
{
    constexpr CounterPair BOTH{.cycles = 123'456'789'012, .instructions = 77};
    constexpr RawSample<CounterPair> sample = raw_sample_between(raw_at(0), BOTH, raw_at(5));
    static_assert((sample.value == BOTH) && (sample.when.time == raw_at(3)) && (sample.when.accuracy == Nanoseconds{3}));
}

TEST(raw_sample, a_bracket_that_runs_backwards_claims_nothing_and_keeps_the_value)
{
    constexpr RawSample<uint32_t> sample = raw_sample_between(raw_at(1'400), uint32_t{42}, raw_at(1'000));
    static_assert((sample.value == 42) && (sample.when.time == raw_at(1'400)) && !sample.when.is_bounded());
}

TEST(raw_sample, a_sampled_time_point_with_the_clocks_quality_is_a_clock_sample)
{
    constexpr RawSample<UtcClock::time_point> sampled = raw_sample_between(raw_at(1'000), READING, raw_at(1'400));
    static_assert(clock_sample_of(sampled, NTP) == clock_sample_between(raw_at(1'000), READING, raw_at(1'400), NTP));
    static_assert(clock_sample_of(sampled, NTP).reading.accuracy == (NTP_ACCURACY + Nanoseconds{200}));
}

//
// The Better Of Two Samples
//

TEST(better_sample, the_sample_with_the_narrower_bracket_is_the_better_one)
{
    constexpr RawSample<uint32_t> narrow = raw_sample_between(raw_at(0), uint32_t{1}, raw_at(100));
    constexpr RawSample<uint32_t> wide = raw_sample_between(raw_at(200), uint32_t{2}, raw_at(9'000));
    static_assert(better_sample(narrow, wide) == narrow);
    static_assert(better_sample(wide, narrow) == narrow);
}

TEST(better_sample, of_two_as_narrow_the_later_one_is_kept)
{
    constexpr RawSample<uint32_t> first = raw_sample_between(raw_at(0), uint32_t{1}, raw_at(100));
    constexpr RawSample<uint32_t> second = raw_sample_between(raw_at(100), uint32_t{2}, raw_at(200));
    static_assert(first.when.accuracy == second.when.accuracy);
    static_assert(better_sample(first, second) == second);
}

TEST(better_sample, a_sample_that_claims_nothing_loses_to_one_that_claims_anything)
{
    constexpr RawSample<uint32_t> known = raw_sample_between(raw_at(0), uint32_t{1}, raw_at(3'000'000));
    constexpr RawSample<uint32_t> backwards = raw_sample_between(raw_at(500), uint32_t{2}, raw_at(400));
    static_assert(better_sample(known, backwards) == known);
    static_assert(better_sample(backwards, known) == known);
}

//
// Making The Reads
//

TEST(take_clock_sample, one_try_is_a_raw_read_the_clock_and_a_raw_read)
{
    RawReads raw{.ns_past_100s = {1'000, 1'400}};
    UtcReads utc{};
    ClockSample<UtcClock> const sample = take_clock_sample(raw, utc, NTP);
    EXPECT_EQ(raw.taken, size_t{2});
    EXPECT_EQ(utc.taken, int64_t{1});
    EXPECT_TRUE(sample == clock_sample_between(raw_at(1'000), READING, raw_at(1'400), NTP));
}

TEST(take_clock_sample, of_several_tries_the_narrowest_bracket_is_kept)
{
    // The brackets are 1000 ns, 3 ms (that reading was interrupted), 100 ns
    // and 400 ns. The third is the narrowest.
    RawReads raw{.ns_past_100s = {0, 1'000, 3'001'000, 3'001'100, 3'001'500}};
    UtcReads utc{};
    ClockSample<UtcClock> const sample = take_clock_sample(raw, utc, NTP, 4);
    EXPECT_TRUE(sample == clock_sample_between(raw_at(3'001'000), READING + Nanoseconds{2}, raw_at(3'001'100), NTP));
}

TEST(take_clock_sample, the_raw_read_that_ends_one_bracket_begins_the_next)
{
    RawReads raw{.ns_past_100s = {0, 1'000, 3'001'000, 3'001'100, 3'001'500}};
    UtcReads utc{};
    (void)take_clock_sample(raw, utc, NTP, 4);  // only the counts of reads are looked at
    EXPECT_EQ(raw.taken, size_t{5});
    EXPECT_EQ(utc.taken, int64_t{4});
}

TEST(take_clock_sample, of_tries_known_equally_well_the_last_is_kept)
{
    RawReads raw{.ns_past_100s = {0, 100, 200, 300}};
    UtcReads utc{};
    ClockSample<UtcClock> const sample = take_clock_sample(raw, utc, NTP, 3);
    EXPECT_TRUE(sample == clock_sample_between(raw_at(200), READING + Nanoseconds{2}, raw_at(300), NTP));
}

TEST(take_clock_sample, asked_for_no_tries_it_still_takes_one)
{
    RawReads raw{.ns_past_100s = {10, 30}};
    UtcReads utc{};
    ClockSample<UtcClock> const sample = take_clock_sample(raw, utc, NTP, 0);
    EXPECT_EQ(raw.taken, size_t{2});
    EXPECT_TRUE(sample == clock_sample_between(raw_at(10), READING, raw_at(30), NTP));
}

TEST(take_clock_sample, a_sample_too_wide_for_the_caller_is_refused_by_its_accuracy)
{
    // Every try was interrupted.
    RawReads raw{.ns_past_100s = {0, 2'000'000, 5'000'000}};
    UtcReads utc{};
    ClockSample<UtcClock> const sample = take_clock_sample(raw, utc, NTP, 2);
    EXPECT_FALSE(sample.reading.within(NTP_ACCURACY + std::chrono::microseconds{10}));
    // The better of the two is the first: 2 ms wide, so known to 1 ms more.
    EXPECT_TRUE(sample == clock_sample_between(raw_at(0), READING, raw_at(2'000'000), NTP));
    EXPECT_TRUE(sample.reading.within(NTP_ACCURACY + std::chrono::milliseconds{1} + std::chrono::microseconds{1}));
}

TEST(take_raw_sample, a_register_is_sampled_as_a_clock_is)
{
    // The brackets are 1000 ns, 3 ms (that read was interrupted), 100 ns
    // and 400 ns. The third is the narrowest.
    RawReads raw{.ns_past_100s = {0, 1'000, 3'001'000, 3'001'100, 3'001'500}};
    RegisterReads counter{};
    RawSample<uint32_t> const sample = take_raw_sample(raw, counter, 4);
    EXPECT_TRUE(sample == raw_sample_between(raw_at(3'001'000), uint32_t{1'002}, raw_at(3'001'100)));
    EXPECT_EQ(raw.taken, size_t{5});
    EXPECT_EQ(counter.taken, uint32_t{4});
}

TEST(take_raw_sample, one_try_is_a_raw_read_the_value_and_a_raw_read)
{
    RawReads raw{.ns_past_100s = {10, 30}};
    RegisterReads counter{};
    RawSample<uint32_t> const sample = take_raw_sample(raw, counter);
    EXPECT_TRUE(sample == raw_sample_between(raw_at(10), uint32_t{1'000}, raw_at(30)));
    EXPECT_EQ(raw.taken, size_t{2});
}

TEST(take_clock_sample, a_clock_nobody_bounded_still_keeps_the_narrowest_bracket)
{
    // Nothing is known of the clock, so no reading is bounded. The pair
    // kept is still the one RAW places best.
    RawReads raw{.ns_past_100s = {0, 100, 3'000'000}};
    UtcReads utc{};
    ClockSample<UtcClock> const sample = take_clock_sample(raw, utc, ClockQuality{}, 2);
    EXPECT_EQ(sample.raw, raw_at(50));
    EXPECT_EQ(sample.reading.time, READING);
    EXPECT_FALSE(sample.reading.is_bounded());
}

TEST_MAIN(statusbar_realtime, realtime_clock_sample_test)
