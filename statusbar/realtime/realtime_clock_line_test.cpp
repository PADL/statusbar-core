// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Tests for the line between CLOCK_MONOTONIC_RAW and another clock
/// A line is a value, so most of what it claims is checked by the
/// compiler. The rest is driven with drawn lines and instants: a time
/// taken there and back lands within the bound the way back states, and
/// the new line agrees with MonotonicRawLine, the one it is to replace,
/// to within the step of its rate.

#include "statusbar/realtime/realtime_clock_line.hpp"

#include "statusbar/realtime/realtime_bounded_delta.hpp"
#include "statusbar/realtime/realtime_monotonic_raw_line.hpp"
#include "statusbar/seeded_random/seeded_random.hpp"
#include "statusbar/test/test.hpp"
#include "statusbar/test/test_seed.hpp"

#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <type_traits>

using namespace statusbar;
using namespace statusbar::realtime;
using namespace std::chrono_literals;

namespace {

using RawTime = MonotonicRawClock::time_point;
using GptpTime = GptpClock0::time_point;

constexpr RateOffset FAST = *rate_ppb(2'000);                  // runs 2 ppm fast
constexpr WideRateOffset RAILED = *rate_ppb<34>(100'000'000);  // a servo holding its clock 10 % fast

/// +-200 ns at the sync at RAW zero, and the error may grow 0.1 ppm after it.
constexpr ClockQuality SYNCED{.synced_at = RawTime{0s}, .bound_at_sync = 200ns, .epoch = 7, .drift_bound_ppb = 100};

/// The gPTP clock read 1000 s at RAW second 5, and runs 2 ppm fast.
constexpr RawClockToClock<GptpClock0> LINE{
    .raw_anchor = RawTime{5s}, .other_anchor = GptpTime{1'000s}, .rate = FAST, .quality = SYNCED};
constexpr ClockToRawClock<GptpClock0> BACK = inverse(LINE);

constexpr int64_t UTC_NS = 1'797'560'000'000'000'000;  // December 2026
constexpr RawClockToClock<UtcClock, WideRateOffset> RAILED_LINE{
    .raw_anchor = RawTime{5s}, .other_anchor = UtcClock::from_ns(UTC_NS), .rate = RAILED, .quality = SYNCED};

/// Nobody measured the ratio: two crystals of +-100 ppm can differ by 200 ppm.
constexpr ClockQuality TWO_CRYSTALS{.synced_at = RawTime{5s}, .bound_at_sync = 200ns, .epoch = 7, .drift_bound_ppb = 200'000};
constexpr RawClockToClock<GptpClock0, UnitRate> SAME_RATE{
    .raw_anchor = RawTime{5s}, .other_anchor = GptpTime{1'000s}, .rate = {}, .quality = TWO_CRYSTALS};

constexpr int DRAWS = 50'000;

[[nodiscard]] constexpr auto magnitude(Nanoseconds const d) noexcept -> Nanoseconds
{
    return d < 0ns ? -d : d;
}

/// A line with a drawn rate, anchored at drawn instants of an uptime of up
/// to 36 years, known to within a drawn bound that grows at a drawn drift.
template <typename RateT>
[[nodiscard]] auto drawn_line(SeededRandom& rng, RateT const rate) noexcept -> RawClockToClock<GptpClock0, RateT>
{
    RawTime const anchor{Nanoseconds{static_cast<int64_t>(rng.next() >> 4U)}};
    ClockQuality const quality{
        .synced_at = anchor,
        .bound_at_sync = Nanoseconds{rng.below(1'000'000)},
        .epoch = 3,
        .drift_bound_ppb = rng.below(1'000'000)};
    return {
        .raw_anchor = anchor,
        .other_anchor = GptpTime{Nanoseconds{static_cast<int64_t>(rng.next() >> 4U)}},
        .rate = rate,
        .quality = quality};
}

/// A delta of up to 1000 s either way.
[[nodiscard]] auto drawn_delta(SeededRandom& rng) noexcept -> Nanoseconds
{
    return Nanoseconds{static_cast<int64_t>(rng.next() % 2'000'000'000'001ULL) - 1'000'000'000'000};
}

/// Any rate a form holds, drawn in parts per billion from one end of its
/// range to the other.
template <int Shift>
[[nodiscard]] auto drawn_rate(SeededRandom& rng) noexcept -> ScaledRate<Shift>
{
    constexpr int64_t MIN = ScaledRate<Shift>::MIN_PPB;
    constexpr auto COUNT = static_cast<uint32_t>(ScaledRate<Shift>::MAX_PPB - MIN + 1);
    return *rate_ppb<Shift>(MIN + rng.below(COUNT));
}

/// A RAW instant taken to the other clock and back: whether it returns
/// within the bound the way back states for it.
template <typename RateT>
[[nodiscard]] auto returns_within_its_bound(SeededRandom& rng, RateT const rate) noexcept -> bool
{
    RawClockToClock<GptpClock0, RateT> const there = drawn_line(rng, rate);
    RawTime const raw = there.raw_anchor + drawn_delta(rng);
    BoundedTime<MonotonicRawClock> const back = inverse(there).to_raw(there.to_other(raw).time);
    return back.is_bounded() && magnitude(back.time - raw) <= back.accuracy;
}

/// One drawn case for the two lines: a rate of up to 10 % either way, an
/// anchor on each clock at an uptime of up to 13 days, and a delta from it
/// of up to 100 s either way.
struct LineCase
{
    int64_t ppb{0};
    int64_t anchor_raw{0};
    int64_t anchor_mono{0};
    Nanoseconds d{};
};

[[nodiscard]] auto drawn_case(SeededRandom& rng) noexcept -> LineCase
{
    return {
        .ppb = int64_t{rng.below(200'000'001)} - 100'000'000,
        .anchor_raw = static_cast<int64_t>(rng.next() >> 14U),
        .anchor_mono = static_cast<int64_t>(rng.next() >> 14U),
        .d = drawn_delta(rng) / 10};
}

/// What MonotonicRawLine answers: its line is `rate * raw + offset`, so the
/// offset is chosen to put the line through the anchor.
[[nodiscard]] auto old_line_answer(LineCase const& c) noexcept -> int64_t
{
    MonotonicRawLine line;
    int64_t const slope = MonotonicRawLine::SLOPE_DENOMINATOR + c.ppb;
    line.publish_fixed({.slope_numerator = slope, .offset_ns = 0});
    line.publish_fixed({.slope_numerator = slope, .offset_ns = c.anchor_mono - line.to_monotonic_ns(c.anchor_raw)});
    return line.to_monotonic_ns(c.anchor_raw + c.d.count());
}

[[nodiscard]] auto new_line_answer(LineCase const& c) noexcept -> int64_t
{
    RawTime const anchor{Nanoseconds{c.anchor_raw}};
    RawClockToClock<MonotonicClock, WideRateOffset> const line{
        .raw_anchor = anchor, .other_anchor = MonotonicClock::from_ns(c.anchor_mono), .rate = *rate_ppb<34>(c.ppb)};
    return line.other_ns(anchor + c.d)->count();
}

/// Whether the two agree to within half a step of 2^-34 over the delta and
/// a nanosecond for each of the three roundings.
[[nodiscard]] auto old_and_new_agree(SeededRandom& rng) noexcept -> bool
{
    LineCase const c = drawn_case(rng);
    Nanoseconds const apart{old_line_answer(c) - new_line_answer(c)};
    return magnitude(apart) <= Nanoseconds{(magnitude(c.d).count() >> 35) + 3};
}

}  // namespace

//
// From RAW to the other clock
//

TEST(raw_clock_to_clock, converts_through_its_anchor_at_its_rate)
{
    constexpr BoundedTime<GptpClock0> at_6s = LINE.to_other(RawTime{6s});
    static_assert(at_6s.time == GptpTime{1'001s + 2us});
    static_assert(LINE.to_other(RawTime{5s}).time == GptpTime{1'000s});          // the anchor itself
    static_assert(LINE.to_other(RawTime{4s}).time == GptpTime{999s - 2'001ns});  // before it, rounded down
    static_assert(LINE.other_ns(RawTime{6s}) == 1'001s + 2us);
}

TEST(raw_clock_to_clock, the_result_carries_the_lines_accuracy_there_and_its_timeline)
{
    constexpr BoundedTime<GptpClock0> at_6s = LINE.to_other(RawTime{6s});
    static_assert(at_6s.accuracy == 800ns);  // 200 ns at the sync, 6 s at 0.1 ppm since
    static_assert(at_6s.epoch == 7);
    static_assert(LINE.to_other(RawTime{0s}).accuracy == 200ns);
    static_assert(at_6s.within(1us) && !at_6s.within(799ns));
}

TEST(raw_clock_to_clock, a_default_line_is_the_identity_and_claims_nothing)
{
    constexpr RawClockToClock<GptpClock0> unknown{};
    static_assert(unknown.to_other(RawTime{6s}).time == GptpTime{6s});
    static_assert(!unknown.to_other(RawTime{6s}).is_bounded());
    static_assert(unknown.to_other(RawTime{6s}).epoch == 0);
}

TEST(raw_clock_to_clock, a_conversion_that_does_not_fit_returns_the_anchor_and_no_bound)
{
    // 292 years on: the delta is past what a rate is scaled over.
    static_assert(!LINE.other_ns(RawTime::max()));
    static_assert(LINE.to_other(RawTime::max()).accuracy == UNBOUNDED_ACCURACY);
    static_assert(LINE.to_other(RawTime::max()).time == LINE.other_anchor);
    // An anchor so late that the answer itself would not fit.
    constexpr RawClockToClock<GptpClock0, UnitRate> late{
        .raw_anchor = RawTime{0s}, .other_anchor = GptpTime::max(), .quality = SYNCED};
    static_assert(!late.other_ns(RawTime{1ns}) && late.other_ns(RawTime{0s}) == Nanoseconds::max());
    static_assert(!late.to_other(RawTime{1ns}).is_bounded());
}

TEST(raw_clock_to_clock, a_wide_rate_follows_a_railed_clock_and_costs_no_more)
{
    static_assert(RAILED_LINE.to_other(RawTime{6s}).time == UtcClock::from_ns(UTC_NS) + 1s + 100ms - 1ns);
    static_assert(sizeof(RAILED_LINE) == sizeof(LINE));
    static_assert(std::is_same_v<decltype(RAILED_LINE.to_other(RawTime{6s})), BoundedTime<UtcClock>>);
    // The clock is part of the line's type: a UTC line is no gPTP line.
    static_assert(!std::is_same_v<RawClockToClock<UtcClock>, RawClockToClock<GptpClock0>>);
}

TEST(raw_clock_to_clock, an_unmeasured_ratio_is_a_unit_rate_paid_for_in_the_bound)
{
    static_assert(SAME_RATE.to_other(RawTime{5s + 1ms}).time == GptpTime{1'000s + 1ms});  // the delta, untouched
    static_assert(SAME_RATE.to_other(RawTime{5s + 1ms}).accuracy == 400ns);               // 200 ppm over 1 ms
    static_assert(SAME_RATE.to_other(RawTime{5s + 4ms}).within(1us));                     // a 1 us user: 4 ms is short
    static_assert(!SAME_RATE.to_other(RawTime{5s + 5ms}).within(1us));                    // 5 ms is not
    static_assert(sizeof(SAME_RATE) < sizeof(LINE));                                      // and the line is smaller
}

TEST(raw_clock_to_clock, is_a_plain_value)
{
    static_assert(std::is_trivially_copyable_v<RawClockToClock<GptpClock0>>);
    static_assert(std::is_trivially_copyable_v<RawClockToClock<UtcClock, WideRateOffset>>);
    static_assert(std::is_trivially_copyable_v<RawClockToClock<GptpClock0, UnitRate>>);
    static_assert(std::is_trivially_copyable_v<ClockToRawClock<GptpClock0>>);
    static_assert(sizeof(LINE) <= 64 && sizeof(BACK) == sizeof(LINE));  // one cache line, quality and all
    static_assert(!(LINE == RawClockToClock<GptpClock0>{}));
}

//
// And back
//

TEST(clock_to_raw_clock, is_made_from_the_way_there_with_the_inverse_rate)
{
    static_assert(BACK.other_anchor == LINE.other_anchor && BACK.raw_anchor == LINE.raw_anchor);
    static_assert(BACK.quality == LINE.quality);
    static_assert(BACK.rate.scaled() == -4'398'038);
    // Every line has a way back, the slowest one a form holds too: it goes back at the fastest rate.
    constexpr RawClockToClock<GptpClock0> slowest{.rate = *RateOffset::from_scaled(RateOffset::MIN_SCALED)};
    static_assert(inverse(slowest).rate.scaled() == RateOffset::MAX_SCALED);
}

TEST(clock_to_raw_clock, there_and_back_is_a_nanosecond_out_inside_a_bound_that_says_so)
{
    constexpr BoundedTime<MonotonicRawClock> raw = BACK.to_raw(LINE.to_other(RawTime{6s}).time);
    static_assert(raw.time == RawTime{6s - 1ns});
    static_assert(raw.accuracy == 802ns);  // the line's 800 ns as RAW nanoseconds, and 3 for the roundings
    static_assert(RawTime{6s} - raw.time <= raw.accuracy);
    static_assert(BACK.to_raw(GptpTime{1'000s}).time == RawTime{5s});  // the anchor itself
}

TEST(clock_to_raw_clock, a_raw_instant_is_on_raws_one_timeline_whatever_the_other_clocks_is)
{
    constexpr BoundedTime<MonotonicRawClock> deadline = BACK.to_raw(GptpTime{1'001s});
    static_assert(LINE.quality.epoch == 7 && deadline.epoch == 0);
    // So it can be compared with an instant read from RAW itself.
    constexpr BoundedTime<MonotonicRawClock> now{.time = RawTime{5s}, .accuracy = 0ns};
    static_assert((deadline - now).is_bounded());
    static_assert(order(now, deadline) == Order::before);
}

TEST(clock_to_raw_clock, a_conversion_that_does_not_fit_returns_the_anchor_and_no_bound)
{
    static_assert(!BACK.to_raw(GptpTime::max()).is_bounded());
    static_assert(BACK.to_raw(GptpTime::max()).time == BACK.raw_anchor);
    static_assert(!BACK.to_raw(GptpTime::min()).is_bounded());
    // A line that claims nothing gives back a time that claims nothing.
    static_assert(!inverse(RawClockToClock<GptpClock0>{}).to_raw(GptpTime{6s}).is_bounded());
    static_assert(inverse(RawClockToClock<GptpClock0>{}).to_raw(GptpTime{6s}).time == RawTime{6s});
}

TEST(clock_to_raw_clock, the_wide_rate_and_the_unit_rate_go_back_too)
{
    constexpr ClockToRawClock<UtcClock, WideRateOffset> railed_back = inverse(RAILED_LINE);
    static_assert(railed_back.to_raw(RAILED_LINE.to_other(RawTime{1'005s}).time).time == RawTime{1'005s + 7ns});
    static_assert(railed_back.to_raw(RAILED_LINE.to_other(RawTime{1'005s}).time).accuracy >= 7ns);

    constexpr ClockToRawClock<GptpClock0, UnitRate> same_back = inverse(SAME_RATE);
    static_assert(same_back.to_raw(GptpTime{1'000s + 1ms}).time == RawTime{5s + 1ms});
    static_assert(same_back.to_raw(GptpTime{1'000s + 1ms}).accuracy == 400ns);
}

TEST(clock_to_raw_clock, any_instant_taken_there_and_back_returns_within_the_stated_bound)
{
    SeededRandom rng{test::seed()};
    int wrong = 0;
    for (int i = 0; i < DRAWS; ++i) {
        wrong += static_cast<int>(!returns_within_its_bound(rng, drawn_rate<41>(rng)));
        wrong += static_cast<int>(!returns_within_its_bound(rng, drawn_rate<34>(rng)));
        wrong += static_cast<int>(!returns_within_its_bound(rng, UnitRate{}));
    }
    EXPECT_EQ(wrong, 0);
}

//
// Beside the line it is to replace
//

TEST(clock_line_beside_monotonic_raw_line, both_give_the_same_instant_to_within_the_new_rates_step)
{
    SeededRandom rng{test::seed()};
    int wrong = 0;
    for (int i = 0; i < DRAWS; ++i) {
        wrong += static_cast<int>(!old_and_new_agree(rng));
    }
    EXPECT_EQ(wrong, 0);
}

//
// Published
//

TEST(published_line, a_reader_loads_the_whole_line_the_writer_stored)
{
    PublishedLine<RawClockToClock<GptpClock0>> published{RawClockToClock<GptpClock0>{}};
    EXPECT_FALSE(published.load().to_other(RawTime{6s}).is_bounded());

    published.store(LINE);
    RawClockToClock<GptpClock0> const copy = published.load();
    EXPECT_TRUE(copy == LINE);
    // The quality came in the same value as the line: one load, one line, its own bound.
    EXPECT_EQ(copy.to_other(RawTime{6s}).accuracy.count(), int64_t{800});
}

//
// Read through a LineClock
//

namespace {

/// Whether a type offers now(): an adapter does, a line clock does not.
template <typename T>
concept AsksTheTime = requires(T const& t) { t.now(); };

}  // namespace

TEST(line_clock, converts_both_ways_as_the_line_it_reads)
{
    PublishedLine<RawClockToClock<GptpClock0>> const published{LINE};
    LineClock<GptpClock0> const clock{published};

    EXPECT_TRUE(clock.line() == LINE);
    EXPECT_TRUE(clock.quality() == SYNCED);
    EXPECT_TRUE(clock.from_raw(RawTime{6s}) == LINE.to_other(RawTime{6s}));
    EXPECT_TRUE(clock.to_raw(GptpTime{1'001s}) == BACK.to_raw(GptpTime{1'001s}));
    // The bound comes with each answer: 800 ns at RAW 6 s, and the way
    // back adds what its rounding may cost.
    EXPECT_EQ(clock.from_raw(RawTime{6s}).accuracy.count(), int64_t{800});
    EXPECT_EQ(clock.to_raw(LINE.to_other(RawTime{6s}).time).accuracy.count(), int64_t{802});
}

TEST(line_clock, follows_each_line_the_writer_publishes)
{
    PublishedLine<RawClockToClock<GptpClock0>> published{RawClockToClock<GptpClock0>{}};
    LineClock<GptpClock0> const clock{published};
    LineClock<GptpClock0> const copy = clock;

    // Nothing published yet: the identity, claiming nothing.
    EXPECT_FALSE(clock.quality().is_bounded());
    EXPECT_TRUE(clock.from_raw(RawTime{6s}).time == GptpTime{6s});
    EXPECT_FALSE(clock.from_raw(RawTime{6s}).is_bounded());
    EXPECT_FALSE(clock.to_raw(GptpTime{6s}).is_bounded());

    published.store(LINE);
    EXPECT_TRUE(clock.from_raw(RawTime{6s}).time == GptpTime{1'001s + 2us});
    EXPECT_EQ(clock.from_raw(RawTime{6s}).epoch, uint64_t{7});
    // A copy points at the same line, so it follows it too.
    EXPECT_TRUE(copy.line() == LINE);
}

TEST(line_clock, the_wide_rate_and_the_unit_rate_are_read_the_same_way)
{
    PublishedLine<RawClockToClock<UtcClock, WideRateOffset>> const railed{RAILED_LINE};
    LineClock<UtcClock, WideRateOffset> const utc{railed};
    EXPECT_TRUE(utc.from_raw(RawTime{6s}) == RAILED_LINE.to_other(RawTime{6s}));
    EXPECT_TRUE(utc.to_raw(UtcClock::from_ns(UTC_NS)) == inverse(RAILED_LINE).to_raw(UtcClock::from_ns(UTC_NS)));

    PublishedLine<RawClockToClock<GptpClock0, UnitRate>> const same{SAME_RATE};
    LineClock<GptpClock0, UnitRate> const gptp{same};
    EXPECT_TRUE(gptp.from_raw(RawTime{5s + 1ms}) == SAME_RATE.to_other(RawTime{5s + 1ms}));
    EXPECT_TRUE(gptp.to_raw(GptpTime{1'000s + 1ms}).time == RawTime{5s + 1ms});
}

TEST(line_clock, holds_no_temporary_line_and_has_no_now)
{
    using GptpLineClock = LineClock<GptpClock0>;
    using Published = PublishedLine<RawClockToClock<GptpClock0>>;
    static_assert(std::is_constructible_v<GptpLineClock, Published const&>);
    static_assert(!std::is_constructible_v<GptpLineClock, Published&&>);
    static_assert(!std::is_convertible_v<Published const&, GptpLineClock>);
    static_assert(std::is_trivially_copyable_v<GptpLineClock>);

    static_assert(LineClockType<GptpLineClock>);
    static_assert(LineClockType<LineClock<MonotonicClock, WideRateOffset>>);
    static_assert(LineClockType<LineClock<GptpClock0, UnitRate>>);
    static_assert(!AsksTheTime<GptpLineClock>);
    // The adapter of the old form is no line clock: its answers carry no bound.
    static_assert(!LineClockType<MonotonicRawClockAdapter>);
    static_assert(AsksTheTime<MonotonicRawClockAdapter>);
}

TEST_MAIN(statusbar_realtime, realtime_clock_line_test)
