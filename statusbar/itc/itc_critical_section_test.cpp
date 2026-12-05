// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/itc/itc_critical_section.hpp"

#include "statusbar/test/test.hpp"

#include <functional>
#include <thread>
#include <vector>

using namespace statusbar;

namespace {

constexpr int THREADS = 4;
constexpr int INCREMENTS = 20'000;

/// INCREMENTS read-modify-writes of @p counter, each inside the section.
void increment_inside(long& counter)
{
    for (int i = 0; i < INCREMENTS; ++i) {
        itc::CriticalSectionGuard const guard;
        long const before = counter;
        counter = before + 1;
    }
}

[[nodiscard]] auto count_from_threads() -> long
{
    long counter = 0;
    std::vector<std::thread> pool;
    for (int t = 0; t < THREADS; ++t) {
        pool.emplace_back(increment_inside, std::ref(counter));
    }
    for (auto& thread : pool) {
        thread.join();
    }
    return counter;
}

}  // namespace

TEST(critical_section, a_guard_leaves_the_section_at_the_end_of_its_scope)
{
    {
        itc::CriticalSectionGuard const first;
    }
    // Entering again would wait forever had the first guard not left.
    itc::CriticalSectionGuard const second;
    EXPECT_TRUE(true);
}

TEST(critical_section, no_two_threads_are_inside_at_once)
{
    // A read-modify-write that another thread could interleave with would lose
    // increments and leave the total short.
    EXPECT_EQ(count_from_threads(), static_cast<long>(THREADS) * INCREMENTS);
}

TEST_MAIN(statusbar_itc, itc_critical_section_test)
