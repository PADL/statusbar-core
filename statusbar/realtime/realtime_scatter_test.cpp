// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/realtime/realtime_scatter.hpp"

#include "statusbar/test/test.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

using namespace statusbar::realtime;

namespace {

constexpr size_t WORDS = Scatter::PLACE_BYTES / sizeof(uint64_t);
constexpr uint64_t SEED = 7;

/// How many places of @p now differ from @p before.
auto changed(std::vector<uint64_t> const& before, std::vector<uint64_t> const& now) -> size_t
{
    size_t count = 0;
    for (size_t i = 0; i < now.size(); i += WORDS) {
        count += (before[i] != now[i]) ? 1U : 0U;
    }
    return count;
}

}  // namespace

TEST(scatter, a_memory_of_no_place_is_refused)
{
    std::vector<uint64_t> memory(WORDS);
    EXPECT_FALSE(Scatter::create({}, SEED).has_value());
    EXPECT_FALSE(Scatter::create(std::span{memory}.first(WORDS - 1), SEED).has_value());
    EXPECT_TRUE(Scatter::create(memory, SEED).has_value());
}

TEST(scatter, writes_go_all_over_the_memory)
{
    std::vector<uint64_t> memory(1000 * WORDS);
    auto scatter = Scatter::create(memory, SEED).value();
    auto const before = memory;
    scatter.write(1000);
    // Drawn at random, 1000 of 1000 places leave about 368 out.
    size_t const count = changed(before, memory);
    EXPECT_TRUE((count > 580) && (count < 690));
    // Every tenth of the memory has its share.
    for (size_t part = 0; part < 10; ++part) {
        size_t const at = part * 100 * WORDS;
        auto const first = static_cast<std::ptrdiff_t>(at);
        auto const last = static_cast<std::ptrdiff_t>(at + (100 * WORDS));
        EXPECT_TRUE(changed({before.begin() + first, before.begin() + last}, {memory.begin() + first, memory.begin() + last}) > 40);
    }
}

TEST(scatter, writes_keep_to_the_first_word_of_a_place)
{
    // The words between, and those after the last whole place, are nobody's.
    std::vector<uint64_t> memory((4 * WORDS) + 3);
    auto scatter = Scatter::create(memory, SEED).value();
    scatter.write(100);
    size_t used = 0;
    for (size_t i = 0; i < memory.size(); ++i) {
        used += (memory[i] != 0) ? 1U : 0U;
        EXPECT_TRUE((memory[i] == 0) || (((i % WORDS) == 0) && (i < (4 * WORDS))));
    }
    EXPECT_EQ(used, 4U);
}

TEST(scatter, every_round_changes_what_it_writes)
{
    std::vector<uint64_t> memory(WORDS);
    auto scatter = Scatter::create(memory, SEED).value();
    for (int round = 0; round < 300; ++round) {
        auto const before = memory[0];
        scatter.write(1);
        EXPECT_NE(memory[0], before);
    }
    scatter.read(10);
    EXPECT_EQ(scatter.wrong(), 0U);
}

TEST(scatter, reads_change_nothing_and_find_what_was_written)
{
    std::vector<uint64_t> memory(100 * WORDS);
    auto scatter = Scatter::create(memory, SEED).value();
    scatter.write(50);
    auto const before = memory;
    scatter.read(1000);
    EXPECT_TRUE(memory == before);
    EXPECT_EQ(scatter.wrong(), 0U);
}

TEST(scatter, reads_find_memory_that_changed)
{
    std::vector<uint64_t> memory(10 * WORDS);
    auto scatter = Scatter::create(memory, SEED).value();
    // Two places have changed places, and each value is a good one elsewhere.
    std::swap(memory[0], memory[WORDS]);
    scatter.read(1000);
    EXPECT_TRUE((scatter.wrong() > 120) && (scatter.wrong() < 280));
}

TEST(scatter, a_seed_gives_the_same_accesses_again)
{
    std::vector<uint64_t> one(100 * WORDS);
    std::vector<uint64_t> two(100 * WORDS);
    std::vector<uint64_t> other(100 * WORDS);
    Scatter::create(one, SEED).value().write(50);
    Scatter::create(two, SEED).value().write(50);
    Scatter::create(other, SEED + 1).value().write(50);
    EXPECT_TRUE(one == two);
    EXPECT_FALSE(one == other);
}

TEST_MAIN(statusbar_realtime, realtime_scatter_test)
