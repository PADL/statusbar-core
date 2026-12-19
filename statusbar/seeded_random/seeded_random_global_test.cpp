// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/seeded_random/seeded_random_global.hpp"

#include "statusbar/test/test.hpp"
#include "statusbar/test/test_seed.hpp"

#include <cstdint>

using namespace statusbar;

// The framework gives the global seed a value before every test, so no test
// here reads a random source. initialize_global_seed() does read one, and
// its test is the functional test beside this file.

TEST(seeded_random_global, the_framework_has_set_the_seed_before_the_test)
{
    EXPECT_TRUE(global_seed_is_set());
    EXPECT_EQ(seed_from_global(), mixed_seed({test::seed(), 0}));
}

TEST(seeded_random_global, every_test_starts_again_from_the_first_seed)
{
    // The test above took one seed. This one still gets the first.
    EXPECT_EQ(seed_from_global(), mixed_seed({test::seed(), 0}));
}

TEST(seeded_random_global, a_set_seed_gives_the_same_seeds_in_the_same_order)
{
    set_global_seed(5);
    uint64_t const first = seed_from_global();
    uint64_t const second = seed_from_global();
    EXPECT_EQ(first, mixed_seed({5, 0}));
    EXPECT_EQ(second, mixed_seed({5, 1}));

    set_global_seed(5);
    EXPECT_EQ(seed_from_global(), first);
    EXPECT_EQ(seed_from_global(), second);
}

TEST(seeded_random_global, no_two_users_get_the_same_seed)
{
    set_global_seed(0);
    uint64_t const first = seed_from_global();
    uint64_t const second = seed_from_global();
    uint64_t const third = seed_from_global();
    EXPECT_TRUE(first != second);
    EXPECT_TRUE(second != third);
    EXPECT_TRUE(first != third);
}

TEST(seeded_random_global, another_global_seed_gives_other_seeds)
{
    set_global_seed(5);
    uint64_t const from_five = seed_from_global();
    set_global_seed(6);
    EXPECT_TRUE(seed_from_global() != from_five);
}

TEST(seeded_random_global, a_seed_with_both_halves_in_use_is_kept_whole)
{
    set_global_seed(0xFEDC'BA98'7654'3210ULL);
    EXPECT_EQ(seed_from_global(), mixed_seed({0xFEDC'BA98'7654'3210ULL, 0}));
}

TEST(seeded_random_global, ensuring_leaves_a_seed_that_has_a_value_alone)
{
    set_global_seed(77);
    ensure_global_seed();
    ensure_global_seed();
    EXPECT_EQ(seed_from_global(), mixed_seed({77, 0}));
}

// What initialize_global_seed() computes, without the random source.
static_assert(detail::stirred_seed(1, 2, {3, 4}) == mixed_seed({1, 2, mixed_seed({3, 4})}));
static_assert(detail::stirred_seed(1, 2, {3, 4}) != detail::stirred_seed(9, 2, {3, 4}));
static_assert(detail::stirred_seed(1, 2, {3, 4}) != detail::stirred_seed(1, 9, {3, 4}));
static_assert(detail::stirred_seed(1, 2, {3, 4}) != detail::stirred_seed(1, 2, {3, 9}));
static_assert(detail::stirred_seed(1, 2, {3, 4}) != detail::stirred_seed(1, 2, {4, 3}));
static_assert(detail::stirred_seed(1, 2, {}) != detail::stirred_seed(1, 2, {0}));

TEST_MAIN(statusbar_seeded_random, seeded_random_global_test)
