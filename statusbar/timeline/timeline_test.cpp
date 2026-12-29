// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/timeline/timeline.hpp"

#include "statusbar/test/test.hpp"

#include <chrono>
#include <cstdint>
#include <limits>
#include <type_traits>

using namespace std::chrono_literals;
using statusbar::timeline::ToldClock;

static_assert(!std::is_convertible_v<int64_t, ToldClock::time_point>);
static_assert(!std::is_constructible_v<ToldClock::time_point, std::chrono::steady_clock::time_point>);
static_assert(!std::is_constructible_v<std::chrono::steady_clock::time_point, ToldClock::time_point>);
static_assert(sizeof(ToldClock::time_point) == sizeof(int64_t));

TEST(timeline_told_clock, a_count_comes_back_as_it_was)
{
    for (int64_t const ns : {std::numeric_limits<int64_t>::min(), int64_t{-1}, int64_t{0}, std::numeric_limits<int64_t>::max()}) {
        EXPECT_EQ(ToldClock::to_ns(ToldClock::from_ns(ns)), ns);
    }
}

TEST(timeline_told_clock, time_points_are_ordered_and_apart)
{
    auto const earlier = ToldClock::from_ns(1'000);
    auto const later = earlier + 2us;
    EXPECT_TRUE(earlier < later);
    EXPECT_TRUE((later - earlier) == 2us);
}

TEST_MAIN(statusbar_timeline, timeline_test)
