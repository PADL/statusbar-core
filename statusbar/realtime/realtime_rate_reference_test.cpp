// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Tests for RateReference on synthetic captures: a counter of a known rate,
/// sampled at every Nth edge of a 32,768 Hz reference, with wander, a lost
/// capture, a wrapping counter and a glitch. No clock and no hardware.

#include "statusbar/realtime/realtime_rate_reference.hpp"

#include "statusbar/test/test.hpp"

#include <cmath>
#include <cstdint>

using namespace statusbar;
using namespace statusbar::realtime;

namespace {

constexpr uint32_t COUNTER_HZ = 240'000'000;
constexpr uint32_t PER_CAPTURE = 8;

[[nodiscard]] auto config() -> RateReferenceConfig
{
    return RateReferenceConfig{
        .reference_hz = 32'768,
        .counter_hz = COUNTER_HZ,
        .cycles_per_capture = PER_CAPTURE,
        .counter_bits = 16,
        .max_deviation = 0.05};
}

/// A counter running at @p ratio of nominal, captured every PER_CAPTURE
/// reference cycles: its exact position kept, the 16-bit capture told.
struct Counter
{
    double position{12'345.0};

    void advance(RateReference& r, double const ratio)
    {
        position += ratio * COUNTER_HZ * PER_CAPTURE / 32'768.0;
        r.capture(static_cast<uint32_t>(static_cast<uint64_t>(position) & 0xFFFFU));
    }
};

[[nodiscard]] auto ppm(double const ratio) -> double
{
    return (ratio - 1.0) * 1e6;
}

}  // namespace

TEST(rate_reference, a_counter_at_nominal_reads_one)
{
    RateReference r{config()};
    Counter c;
    for (int i = 0; i < 512; ++i) {
        c.advance(r, 1.0);
    }
    auto const w = r.take();
    EXPECT_TRUE(w.has_value());
    EXPECT_TRUE(std::abs(ppm(w->ratio)) < 0.1);
    EXPECT_EQ(w->counts.reference_cycles, uint64_t{511 * PER_CAPTURE});
}

TEST(rate_reference, a_fast_counter_reads_its_offset_through_the_wrap)
{
    RateReference r{config()};
    Counter c;
    for (int i = 0; i < 512; ++i) {
        c.advance(r, 1.0 + 6'500e-6);  // the board's RC clock, 0.65 % fast; each interval near the 16-bit wrap
    }
    auto const w = r.take();
    EXPECT_TRUE(std::abs(ppm(w->ratio) - 6'500.0) < 0.5);
    EXPECT_EQ(r.glitches(), 0u);
}

TEST(rate_reference, each_window_follows_a_wandering_rate)
{
    RateReference r{config()};
    Counter c;
    for (int i = 0; i < 64; ++i) {
        c.advance(r, 1.0 + 100e-6);
    }
    auto const first = r.take();
    for (int i = 0; i < 64; ++i) {
        c.advance(r, 1.0 - 900e-6);
    }
    auto const second = r.take();
    EXPECT_TRUE(std::abs(ppm(first->ratio) - 100.0) < 2.0);
    EXPECT_TRUE(std::abs(ppm(second->ratio) + 900.0) < 2.0);
}

TEST(rate_reference, a_lost_capture_is_not_counted_across)
{
    RateReference r{config()};
    Counter c;
    for (int i = 0; i < 10; ++i) {
        c.advance(r, 1.0);
    }
    r.lost();
    c.position += 2.0 * COUNTER_HZ * PER_CAPTURE / 32'768.0;  // two captures the hardware overwrote
    for (int i = 0; i < 10; ++i) {
        c.advance(r, 1.0);
    }
    auto const w = r.take();
    EXPECT_EQ(w->counts.reference_cycles, uint64_t{18 * PER_CAPTURE});
    EXPECT_TRUE(std::abs(ppm(w->ratio)) < 1.0);
    EXPECT_EQ(r.losses(), 1u);
    EXPECT_EQ(r.glitches(), 0u);
}

TEST(rate_reference, a_glitch_far_from_nominal_is_not_counted)
{
    RateReference r{config()};
    r.capture(0);
    r.capture(100);  // 100 ticks, nowhere near the 58,594 nominal
    EXPECT_FALSE(r.take().has_value());
    EXPECT_EQ(r.glitches(), 1u);
}

TEST(rate_reference, an_empty_window_gives_nothing_and_the_totals_keep_counting)
{
    RateReference r{config()};
    Counter c;
    EXPECT_FALSE(r.take().has_value());
    for (int i = 0; i < 5; ++i) {
        c.advance(r, 1.0);
    }
    (void)r.take();  // the window is tested above
    EXPECT_FALSE(r.take().has_value());
    EXPECT_EQ(r.totals().reference_cycles, uint64_t{4 * PER_CAPTURE});
}

TEST(rate_reference, ratio_of_any_counts_uses_the_nominal_frequencies)
{
    RateReference const r{config()};
    auto const ratio = r.ratio_of(RateCounts{.counter_ticks = 240'000'000, .reference_cycles = 32'768});
    EXPECT_TRUE(ratio.has_value());
    EXPECT_TRUE(std::abs(*ratio - 1.0) < 1e-12);
    EXPECT_FALSE(r.ratio_of(RateCounts{}).has_value());
}

TEST_MAIN(statusbar_realtime, realtime_rate_reference_test)
