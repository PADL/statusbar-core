// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// MonotonicLine and MonotonicLineTracker: the RAW->MONOTONIC line as a
// RawClockToClock, and its writer. The tracker is told its readings, so the
// fit is pinned exactly and no clock is read here. A timer's own line is
// tried on the real clocks in realtime_functional_test.cpp.

#include "statusbar/realtime/realtime_monotonic_line.hpp"

#include "statusbar/realtime/realtime_monotonic_raw_line.hpp"
#include "statusbar/realtime/realtime_timer_config.hpp"
#include "statusbar/seeded_random/seeded_random.hpp"
#include "statusbar/test/test.hpp"
#include "statusbar/test/test_seed.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <system_error>
#include <type_traits>

using namespace statusbar;
using namespace statusbar::realtime;

namespace {

/// Nanoseconds of uptime past where a double stops carrying nanoseconds:
/// the line has to stay exact out here.
constexpr int64_t LONG_UPTIME_NS = 400LL * 24 * 3600 * 1'000'000'000LL;

constexpr int64_t TENTH_S = 100'000'000;

[[nodiscard]] constexpr auto magnitude(int64_t const v) noexcept -> int64_t
{
    return v < 0 ? -v : v;
}

[[nodiscard]] constexpr auto within(int64_t const a, int64_t const b, int64_t const tolerance) noexcept -> bool
{
    return magnitude(a - b) <= tolerance;
}

/// A published line and the tracker that writes it.
struct TrackedLine
{
    explicit TrackedLine(MonotonicLineConfig const& config = {}, size_t window = MonotonicLineTracker::DEFAULT_WINDOW)
        : tracker{published, config, window}
    {}

    PublishedLine<MonotonicLine> published{MonotonicLine{}};
    MonotonicLineTracker tracker;
};

/// A told reading: the same instant as a count on each clock.
[[nodiscard]] auto push(TrackedLine& line, int64_t const raw_ns, int64_t const mono_ns, int64_t const bracket_ns = 0) -> bool
{
    return line.tracker
        .push({.raw = MonotonicRawClock::from_ns(raw_ns), .mono = MonotonicClock::from_ns(mono_ns)}, Nanoseconds{bracket_ns})
        .has_value();
}

/// What the line says CLOCK_MONOTONIC reads at RAW @p raw_ns.
[[nodiscard]] auto mono_at(MonotonicLine const& line, int64_t const raw_ns) -> int64_t
{
    return MonotonicClock::to_ns(line.to_other(MonotonicRawClock::from_ns(raw_ns)).time);
}

/// Sixteen readings 100 ms apart from a long uptime, MONOTONIC running
/// @p ppm parts per million off RAW.
auto railed(TrackedLine& line, int64_t const ppm) -> bool
{
    bool all = true;
    for (int64_t i = 0; i < 16; ++i) {
        all = push(line, LONG_UPTIME_NS + (i * TENTH_S), LONG_UPTIME_NS + (i * (TENTH_S + (ppm * 100)))) && all;
    }
    return all;
}

}  // namespace

//
// The line
//

TEST(monotonic_line, is_a_wide_line_from_raw_to_monotonic)
{
    static_assert(std::is_same_v<MonotonicLine::other_clock_type, MonotonicClock>);
    static_assert(std::is_same_v<MonotonicLine::rate_type, WideRateOffset>);
    // A line nobody fitted is the identity and claims nothing.
    MonotonicLine const fresh{};
    EXPECT_EQ(mono_at(fresh, LONG_UPTIME_NS), LONG_UPTIME_NS);
    EXPECT_FALSE(fresh.quality.is_bounded());
}

TEST(monotonic_line, its_figures_are_the_retiring_lines_and_a_timers)
{
    static_assert(MonotonicLineConfig{}.drift_bound_ppb == MonotonicRawLineConfig{}.drift_bound_ppb);
    static_assert(MonotonicLineConfig{}.sleep_rate_margin_ppb == MonotonicRawLineConfig{}.sleep_rate_margin_ppb);
    static_assert(TimerConfig{}.raw_line_drift_bound_ppb == MonotonicLineConfig{}.drift_bound_ppb);
    static_assert(TimerConfig{}.raw_line_sleep_rate_margin_ppb == MonotonicLineConfig{}.sleep_rate_margin_ppb);
    // The widest rate refused by default is inside what the form holds.
    static_assert(int64_t{MonotonicLineConfig{}.max_rate_ppb} <= -WideRateOffset::MIN_PPB);
}

TEST(monotonic_line, a_sleeper_allows_for_the_misfit_of_the_line_and_the_time_since_its_fit)
{
    auto const now = MonotonicRawClock::from_ns(LONG_UPTIME_NS);
    constexpr Nanoseconds AHEAD{5'000'000};
    constexpr uint32_t MARGIN_PPB = MonotonicLineConfig{}.sleep_rate_margin_ppb;
    MonotonicLine line{};

    // Never fitted: nothing to count from but now. 100 ppm of 5 ms.
    EXPECT_EQ(sleep_margin(line, now + AHEAD, now, MARGIN_PPB).count(), int64_t{500});

    // Fitted 80 ms ago and good to 300 ns then: the margin runs from the fit
    // to the target, 85 ms at 100 ppm, on top of the misfit.
    line.quality = {
        .synced_at = now - Nanoseconds{80'000'000},
        .bound_at_sync = Nanoseconds{300},
        .epoch = 0,
        .drift_bound_ppb = MonotonicLineConfig{}.drift_bound_ppb,
        .time_source = TimeSource::internal_oscillator};
    EXPECT_EQ(sleep_margin(line, now + AHEAD, now, MARGIN_PPB).count(), int64_t{300 + 8'500});

    // A line 50 ppm off rate one could be slewed back by as much: 150 ppm.
    line.rate = *rate_ppb<34>(50'000);
    EXPECT_EQ(sleep_margin(line, now + AHEAD, now, MARGIN_PPB).count(), int64_t{300 + 12'750});

    // Left unfitted for ten seconds the margin has grown past a millisecond:
    // a sleeper then spins rather than trust the line.
    auto const later = now + std::chrono::seconds{10};
    EXPECT_EQ(sleep_margin(line, later + AHEAD, later, MARGIN_PPB).count(), int64_t{300 + 1'512'750});

    // A target the fit is already past still owes the misfit.
    EXPECT_EQ(sleep_margin(line, now - std::chrono::seconds{1}, now, MARGIN_PPB).count(), int64_t{300});

    // A sleeper that allows 20 ppm for the line's own error: 70 ppm of 85 ms.
    EXPECT_EQ(sleep_margin(line, now + AHEAD, now, 20'000).count(), int64_t{300 + 5'950});
}

//
// The tracker, told its readings
//

TEST(monotonic_line_tracker, one_reading_publishes_the_line_through_it_at_rate_one)
{
    TrackedLine line;
    EXPECT_TRUE(push(line, 1'000, 1'000'000, 400));
    MonotonicLine const told = line.published.load();
    EXPECT_TRUE(told.rate == WideRateOffset{});
    EXPECT_TRUE(told.raw_anchor == MonotonicRawClock::from_ns(1'000));
    EXPECT_TRUE(told.other_anchor == MonotonicClock::from_ns(1'000'000));
    EXPECT_EQ(mono_at(told, 5'000), int64_t{1'004'000});
    // Known to half the read bracket, at the reading.
    EXPECT_TRUE(told.quality.synced_at == MonotonicRawClock::from_ns(1'000));
    EXPECT_EQ(told.quality.bound_at_sync.count(), int64_t{200});
    EXPECT_EQ(line.tracker.size(), size_t{1});
}

TEST(monotonic_line_tracker, readings_on_a_line_give_its_rate_and_an_anchor_at_the_newest)
{
    TrackedLine line;
    // mono = 1.0005 * raw + 7 s, every 100 ms from a long uptime.
    auto const on_line = [](int64_t const raw_ns) { return raw_ns + (raw_ns / 2000) + 7'000'000'000LL; };
    for (int64_t i = 0; i < 16; ++i) {
        EXPECT_TRUE(push(line, LONG_UPTIME_NS + (i * TENTH_S), on_line(LONG_UPTIME_NS + (i * TENTH_S))));
    }
    MonotonicLine const told = line.published.load();
    EXPECT_TRUE(within(told.rate.scaled(), rate_ppb<34>(500'000)->scaled(), 1));
    EXPECT_TRUE(told.raw_anchor == MonotonicRawClock::from_ns(LONG_UPTIME_NS + (15 * TENTH_S)));

    // Through the readings it was fitted to, and on a second past the newest.
    EXPECT_TRUE(within(mono_at(told, LONG_UPTIME_NS), on_line(LONG_UPTIME_NS), 2));
    EXPECT_TRUE(within(mono_at(told, LONG_UPTIME_NS + 2'500'000'000LL), on_line(LONG_UPTIME_NS + 2'500'000'000LL), 2));
}

TEST(monotonic_line_tracker, follows_a_clock_railed_ten_percent_either_way)
{
    for (int64_t const ppm : {int64_t{100'000}, int64_t{-100'000}}) {
        TrackedLine line;
        EXPECT_TRUE(railed(line, ppm));
        MonotonicLine const told = line.published.load();
        EXPECT_TRUE(within(told.rate.scaled(), rate_ppb<34>(ppm * 1000)->scaled(), 1));
        // A second past the newest reading, as the clock itself runs.
        int64_t const ahead = LONG_UPTIME_NS + (25 * TENTH_S);
        EXPECT_TRUE(within(mono_at(told, ahead), LONG_UPTIME_NS + (25 * (TENTH_S + (ppm * 100))), 2));
    }
}

TEST(monotonic_line_tracker, a_fit_beyond_its_rate_figure_is_refused_and_the_line_before_it_stands)
{
    TrackedLine line;
    EXPECT_TRUE(push(line, 0, 100));
    EXPECT_TRUE(push(line, 1'000'000, 1'000'100));
    MonotonicLine const before = line.published.load();
    // A pair that says MONOTONIC runs at twice RAW: not a clock, a glitch.
    Status const refused = line.tracker.push(
        {.raw = MonotonicRawClock::from_ns(2'000'000), .mono = MonotonicClock::from_ns(3'000'100)}, Nanoseconds{0});
    EXPECT_FALSE(refused.has_value());
    EXPECT_TRUE(refused.error() == std::make_error_code(std::errc::result_out_of_range));
    EXPECT_TRUE(line.published.load() == before);
}

TEST(monotonic_line_tracker, the_rate_figure_is_the_configs_and_the_wide_form_holds_no_more)
{
    // A config that allows 100 ppm keeps its line when a fit comes out 1000 ppm fast.
    TrackedLine narrow{{.max_rate_ppb = 100'000}};
    EXPECT_TRUE(push(narrow, LONG_UPTIME_NS, LONG_UPTIME_NS));
    EXPECT_FALSE(push(narrow, LONG_UPTIME_NS + 1'000'000'000, LONG_UPTIME_NS + 1'001'000'000));

    // 12 % fast is past the default figure, and inside what the form holds.
    TrackedLine by_default;
    EXPECT_TRUE(push(by_default, LONG_UPTIME_NS, LONG_UPTIME_NS));
    EXPECT_FALSE(push(by_default, LONG_UPTIME_NS + 1'000'000'000, LONG_UPTIME_NS + 1'120'000'000));
    TrackedLine any_rate{{.max_rate_ppb = UINT32_MAX}};
    EXPECT_TRUE(push(any_rate, LONG_UPTIME_NS, LONG_UPTIME_NS));
    EXPECT_TRUE(push(any_rate, LONG_UPTIME_NS + 1'000'000'000, LONG_UPTIME_NS + 1'120'000'000));

    // 15 % slow the form cannot hold, whatever the figure says.
    TrackedLine slow{{.max_rate_ppb = UINT32_MAX}};
    EXPECT_TRUE(push(slow, LONG_UPTIME_NS, LONG_UPTIME_NS));
    EXPECT_FALSE(push(slow, LONG_UPTIME_NS + 1'000'000'000, LONG_UPTIME_NS + 850'000'000));
}

TEST(monotonic_line_tracker, an_exact_fit_is_bounded_by_half_the_read_bracket_and_grows_at_the_drift_bound)
{
    TrackedLine line;
    // mono = raw + 7 s exactly, every 100 ms, each pair read in 400 ns.
    for (int64_t i = 0; i < 8; ++i) {
        EXPECT_TRUE(push(line, LONG_UPTIME_NS + (i * TENTH_S), LONG_UPTIME_NS + (i * TENTH_S) + 7'000'000'000LL, 400));
    }
    auto const newest = MonotonicRawClock::from_ns(LONG_UPTIME_NS + (7 * TENTH_S));
    ClockQuality const quality = line.published.load().quality;
    EXPECT_TRUE(quality.synced_at == newest);
    EXPECT_EQ(quality.bound_at_sync.count(), int64_t{200});
    EXPECT_EQ(quality.epoch, uint64_t{0});
    EXPECT_TRUE(quality.time_source == TimeSource::internal_oscillator);
    EXPECT_EQ(quality.drift_bound_ppb, MonotonicLineConfig{}.drift_bound_ppb);
    // Unsampled for a second, CLOCK_MONOTONIC may have been slewed 500 us away.
    EXPECT_EQ(quality.uncertainty(newest + std::chrono::seconds{1}).count(), int64_t{200 + 500'000});
    // The bound comes with the line: a reader converting through it is told it.
    EXPECT_EQ(line.published.load().to_other(newest + std::chrono::seconds{1}).accuracy.count(), int64_t{200 + 500'000});
}

TEST(monotonic_line_tracker, readings_that_miss_the_line_widen_its_bound)
{
    TrackedLine line;
    // The same line, with every other reading 3 us late.
    for (int64_t i = 0; i < 16; ++i) {
        int64_t const raw = LONG_UPTIME_NS + (i * TENTH_S);
        EXPECT_TRUE(push(line, raw, raw + 7'000'000'000LL + ((i % 2) * 3'000)));
    }
    // The fit runs between the two populations: each is about 1.5 us off it.
    ClockQuality const quality = line.published.load().quality;
    EXPECT_TRUE(quality.bound_at_sync >= Nanoseconds{1'400});
    EXPECT_TRUE(quality.bound_at_sync <= Nanoseconds{3'000});
}

TEST(monotonic_line_tracker, a_rate_that_moved_within_the_window_raises_the_drift_bound)
{
    TrackedLine line{{}, 16};
    // Eight readings at rate one, then eight while the clock is slewed 2000 ppm.
    int64_t mono = LONG_UPTIME_NS;
    for (int64_t i = 0; i < 16; ++i) {
        EXPECT_TRUE(push(line, LONG_UPTIME_NS + (i * TENTH_S), mono));
        mono += TENTH_S + (i >= 7 ? 200'000 : 0);
    }
    // The halves differ by 2000 ppm and the fit sits between them, off rate
    // one: both come on top of the frequency correction's range.
    uint32_t const drift = line.published.load().quality.drift_bound_ppb;
    EXPECT_TRUE(drift >= MonotonicLineConfig{}.drift_bound_ppb + uint32_t{1'900'000});
    EXPECT_TRUE(drift <= MonotonicLineConfig{}.drift_bound_ppb + uint32_t{4'200'000});
}

TEST(monotonic_line_tracker, a_line_far_from_rate_one_may_move_by_as_much_as_it_is_off)
{
    // CLOCK_MONOTONIC railed 5 % fast and steady: beyond any frequency
    // correction, so a tick adjustment that could be taken away again.
    TrackedLine line;
    EXPECT_TRUE(railed(line, 50'000));
    // On top of the 500 ppm the frequency correction could add either way.
    uint32_t const drift = line.published.load().quality.drift_bound_ppb;
    EXPECT_TRUE(drift >= uint32_t{50'400'000});
    EXPECT_TRUE(drift <= uint32_t{50'600'000});
}

TEST(monotonic_line_tracker, a_negative_bracket_takes_nothing_off_the_bound)
{
    // A bracket is how long the pair took to read. One below zero is a
    // caller's mistake; it must not make the line look better known.
    TrackedLine told_wrong;
    TrackedLine told_none;
    for (int64_t i = 0; i < 16; ++i) {
        int64_t const raw = 1'000'000'000LL + (i * TENTH_S);
        int64_t const mono = 5'000'000'000LL + (i * TENTH_S) + ((i % 2) * 40);
        EXPECT_TRUE(push(told_wrong, raw, mono, -1'000));
        EXPECT_TRUE(push(told_none, raw, mono, 0));
    }
    ClockQuality const wrong = told_wrong.published.load().quality;
    EXPECT_TRUE(wrong.is_bounded());
    EXPECT_TRUE(wrong.bound_at_sync == told_none.published.load().quality.bound_at_sync);
}

TEST(monotonic_line_tracker, the_window_forgets_old_readings_and_clear_empties_it)
{
    TrackedLine line{{}, 4};
    for (int64_t i = 0; i < 10; ++i) {
        EXPECT_TRUE(push(line, i * 1'000'000LL, (i * 1'000'000LL) + 50));
    }
    EXPECT_EQ(line.tracker.size(), size_t{4});
    line.tracker.clear();
    EXPECT_EQ(line.tracker.size(), size_t{0});
    // After a clear the next reading starts a line of its own.
    EXPECT_TRUE(push(line, 20'000'000, 20'000'500));
    EXPECT_EQ(mono_at(line.published.load(), 21'000'000), int64_t{21'000'500});
}

//
// Beside the line it is to replace
//

namespace {

constexpr int DRAWS = 2'000;

/// One drawn run: a rate of up to 10 % either way and a start on each clock
/// at an uptime of up to 13 days.
struct DrawnRun
{
    int64_t ppb{0};
    int64_t start_raw{0};
    int64_t start_mono{0};
};

[[nodiscard]] auto drawn_run(SeededRandom& rng) noexcept -> DrawnRun
{
    return {
        .ppb = int64_t{rng.below(200'000'001)} - 100'000'000,
        .start_raw = static_cast<int64_t>(rng.next() >> 14U),
        .start_mono = static_cast<int64_t>(rng.next() >> 14U)};
}

/// Whether the two lines answer @p raw_ns alike: to within the retiring
/// line's step of a part per billion over the span from the window's first
/// reading, a tenth of that over the span from the newest, and a
/// nanosecond for each rounding of either.
[[nodiscard]] auto answer_alike(
    MonotonicRawLine const& old_line, MonotonicLine const& new_line, int64_t const raw_ns, int64_t const first_ns) noexcept -> bool
{
    int64_t const allowed = (magnitude(raw_ns - first_ns) / 1'000'000'000) +
        (magnitude(raw_ns - MonotonicRawClock::to_ns(new_line.raw_anchor)) / 10'000'000'000) + 4;
    return within(old_line.to_monotonic_ns(raw_ns), mono_at(new_line, raw_ns), allowed);
}

/// Whether the two lines know themselves alike: fitted at the same
/// reading, to bounds a few nanoseconds apart (each is measured against its
/// own line), drifting at rates apart by the rounding of each line's rate.
[[nodiscard]] auto qualities_alike(ClockQuality const& old_quality, ClockQuality const& new_quality) noexcept -> bool
{
    return (old_quality.synced_at == new_quality.synced_at) &&
        within(old_quality.bound_at_sync.count(), new_quality.bound_at_sync.count(), 8) &&
        within(int64_t{old_quality.drift_bound_ppb}, int64_t{new_quality.drift_bound_ppb}, 2);
}

/// The retiring tracker and the new one, told the same readings.
struct BothTrackers
{
    explicit BothTrackers(size_t const window)
        : old_tracker{old_line, window}
        , fresh{{}, window}
    {}

    MonotonicRawLine old_line;
    MonotonicRawTracker old_tracker;
    TrackedLine fresh;
};

/// The reading of @p run @p since its start: MONOTONIC on the drawn rate,
/// missed by up to 2 us either way.
[[nodiscard]] auto drawn_reading(SeededRandom& rng, DrawnRun const& run, int64_t const since) noexcept -> MonotonicLineSample
{
    int64_t const on_rate = run.start_mono + since + (((since / 1'000) * run.ppb) / 1'000'000);
    return {
        .raw = MonotonicRawClock::from_ns(run.start_raw + since),
        .mono = MonotonicClock::from_ns(on_rate + (int64_t{rng.below(4'001)} - 2'000))};
}

/// Whether both trackers take @p sample, and the two lines then agree at
/// the window's first reading @p first_ns, at this one, a sample past it,
/// and in their quality.
[[nodiscard]] auto both_take_and_agree(
    BothTrackers& both, MonotonicLineSample const& sample, Nanoseconds const bracket, int64_t const first_ns) noexcept -> bool
{
    bool const old_took = both.old_tracker.push(sample.raw, sample.mono, bracket);
    bool const new_took = both.fresh.tracker.push(sample, bracket).has_value();
    MonotonicLine const told = both.fresh.published.load();
    int64_t const raw_ns = MonotonicRawClock::to_ns(sample.raw);
    bool const lines = answer_alike(both.old_line, told, first_ns, first_ns) &&
        answer_alike(both.old_line, told, raw_ns, first_ns) && answer_alike(both.old_line, told, raw_ns + TENTH_S, first_ns);
    return old_took && new_took && lines && qualities_alike(both.old_line.quality(), told.quality);
}

/// Twenty drawn readings told to both trackers, 50 ms to 150 ms apart and
/// each read in up to 3 us: whether the two agreed after every one.
[[nodiscard]] auto old_and_new_agree(SeededRandom& rng) noexcept -> bool
{
    constexpr size_t WINDOW = 8;
    DrawnRun const run = drawn_run(rng);
    BothTrackers both{WINDOW};
    std::array<int64_t, 20> raws{};
    int64_t since = 0;
    bool agree = true;
    for (size_t i = 0; i < raws.size(); ++i) {
        since += 50'000'000 + int64_t{rng.below(100'000'001)};
        MonotonicLineSample const sample = drawn_reading(rng, run, since);
        raws[i] = MonotonicRawClock::to_ns(sample.raw);
        agree =
            both_take_and_agree(both, sample, Nanoseconds{rng.below(3'001)}, raws[i + 1 > WINDOW ? i + 1 - WINDOW : 0]) && agree;
    }
    return agree;
}

}  // namespace

TEST(monotonic_line_beside_monotonic_raw_line, the_same_readings_give_the_same_line_in_either_form)
{
    SeededRandom rng{test::seed()};
    int wrong = 0;
    for (int i = 0; i < DRAWS; ++i) {
        wrong += static_cast<int>(!old_and_new_agree(rng));
    }
    EXPECT_EQ(wrong, 0);
}

TEST_MAIN(statusbar_realtime, realtime_monotonic_line_test)
