// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/itc/itc_counter.hpp"

#include "statusbar/test/test.hpp"

#include <cstdint>
#include <limits>

using namespace statusbar;

TEST(itc_counter, count_bits_is_the_width_of_count)
{
    EXPECT_EQ(itc::COUNT_BITS, unsigned{sizeof(itc::Count) * 8U});
    EXPECT_TRUE(itc::COUNT_BITS == 32U || itc::COUNT_BITS == 64U);
}

TEST(itc_counter, count_since_without_a_wrap)
{
    EXPECT_EQ(itc::count_since(itc::Count{1000}, itc::Count{400}), itc::Count{600});
    EXPECT_EQ(itc::count_since(itc::Count{7}, itc::Count{7}), itc::Count{0});
}

TEST(itc_counter, count_since_across_a_wrap)
{
    constexpr itc::Count top = std::numeric_limits<itc::Count>::max();
    EXPECT_EQ(itc::count_since(itc::Count{4}, top - 5U), itc::Count{10});
    EXPECT_EQ(itc::count_since(itc::Count{0}, top), itc::Count{1});
}

TEST(itc_counter, a_counter_bumped_past_the_top_reads_right_as_a_difference)
{
    constexpr itc::Count top = std::numeric_limits<itc::Count>::max();
    itc::Count counter = top - 2U;
    itc::Count const before = counter;
    for (int i = 0; i < 9; ++i) {
        ++counter;
    }
    EXPECT_EQ(itc::count_since(counter, before), itc::Count{9});
}

TEST_MAIN(statusbar_itc, itc_counter_test)
