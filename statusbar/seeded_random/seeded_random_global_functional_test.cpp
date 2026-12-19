// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// initialize_global_seed() reads std::random_device, so its tests are
// functional tests: they cannot say which seed comes out, only what must
// hold for any.

#include "statusbar/seeded_random/seeded_random_global.hpp"
#include "statusbar/test/test.hpp"

#include <cstdint>

using namespace statusbar;

TEST(seeded_random_global_functional, initializing_gives_the_seed_a_value)
{
    initialize_global_seed({0x001C'ABAC'0F00'1009ULL});
    EXPECT_TRUE(global_seed_is_set());
}

TEST(seeded_random_global_functional, initializing_again_does_not_give_out_a_taken_seed_again)
{
    set_global_seed(5);
    uint64_t const first = seed_from_global();
    initialize_global_seed();
    // The count of seeds taken goes on, and the seed itself was mixed again.
    EXPECT_EQ(detail::global_seed.taken.load(), 1U);
    EXPECT_TRUE(seed_from_global() != first);
}

TEST_MAIN(statusbar_seeded_random, seeded_random_global_functional_test)
