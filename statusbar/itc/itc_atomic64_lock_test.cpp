// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// Built when STATUSBAR_ATOMIC64=lock (cmake/platform_choices.cmake), on any
// platform: the operations are called by their own names, which a compiler
// does not expand in place, so the lock is what runs here.

#include "statusbar/itc/itc_atomic64_lock.hpp"

#include "statusbar/test/test.hpp"

#include <cstdint>
#include <functional>
#include <thread>
#include <vector>

using namespace statusbar;
using itc::atomic64_lock::Operation;

namespace {

constexpr uint64_t HIGH_AND_LOW = 0x8000'0000'0000'0001ULL;
constexpr int THREADS = 4;
constexpr int INCREMENTS = 20'000;

void add_from_thread(uint64_t volatile& word)
{
    for (int i = 0; i < INCREMENTS; ++i) {
        (void)itc::atomic64_lock::fetch_then(word, Operation::add, 1);
    }
}

[[nodiscard]] auto total_from_threads() -> uint64_t
{
    uint64_t volatile word = 0;
    std::vector<std::thread> pool;
    for (int t = 0; t < THREADS; ++t) {
        pool.emplace_back(add_from_thread, std::ref(word));
    }
    for (auto& thread : pool) {
        thread.join();
    }
    return itc::atomic64_lock::load(word);
}

}  // namespace

TEST(atomic64_lock, load_and_store_keep_all_64_bits)
{
    uint64_t volatile word = 0;
    itc::atomic64_lock::store(word, HIGH_AND_LOW);
    EXPECT_EQ(itc::atomic64_lock::load(word), HIGH_AND_LOW);
}

TEST(atomic64_lock, exchange_returns_the_old_value_and_leaves_the_new)
{
    uint64_t volatile word = 7;
    EXPECT_EQ(itc::atomic64_lock::exchange(word, HIGH_AND_LOW), uint64_t{7});
    EXPECT_EQ(itc::atomic64_lock::load(word), HIGH_AND_LOW);
}

TEST(atomic64_lock, compare_exchange_stores_only_on_a_match)
{
    uint64_t volatile word = 5;
    uint64_t expected = 5;
    EXPECT_TRUE(itc::atomic64_lock::compare_exchange(word, expected, 9));
    EXPECT_EQ(itc::atomic64_lock::load(word), uint64_t{9});
}

TEST(atomic64_lock, a_failed_compare_exchange_reports_what_the_word_held)
{
    uint64_t volatile word = 5;
    uint64_t expected = 6;
    EXPECT_FALSE(itc::atomic64_lock::compare_exchange(word, expected, 9));
    EXPECT_EQ(expected, uint64_t{5});
    EXPECT_EQ(itc::atomic64_lock::load(word), uint64_t{5});
}

TEST(atomic64_lock, fetch_then_returns_the_value_before)
{
    uint64_t volatile word = 0xFFFF'FFFFULL;
    EXPECT_EQ(itc::atomic64_lock::fetch_then(word, Operation::add, 1), 0xFFFF'FFFFULL);
    EXPECT_EQ(itc::atomic64_lock::load(word), 0x1'0000'0000ULL);  // the carry crosses into the high half
}

TEST(atomic64_lock, then_fetch_returns_the_value_after)
{
    uint64_t volatile word = 0x1'0000'0000ULL;
    EXPECT_EQ(itc::atomic64_lock::then_fetch(word, Operation::sub, 1), 0xFFFF'FFFFULL);
    EXPECT_EQ(itc::atomic64_lock::load(word), 0xFFFF'FFFFULL);
}

TEST(atomic64_lock, each_operation_combines_as_libatomic_names_it)
{
    uint64_t volatile word = 0b1100;
    EXPECT_EQ(itc::atomic64_lock::then_fetch(word, Operation::bit_and, 0b1010), uint64_t{0b1000});
    EXPECT_EQ(itc::atomic64_lock::then_fetch(word, Operation::bit_or, 0b0011), uint64_t{0b1011});
    EXPECT_EQ(itc::atomic64_lock::then_fetch(word, Operation::bit_xor, 0b1111), uint64_t{0b0100});
    EXPECT_EQ(itc::atomic64_lock::then_fetch(word, Operation::nand, 0b0100), ~uint64_t{0b0100});
}

TEST(atomic64_lock, concurrent_adds_lose_nothing)
{
    EXPECT_EQ(total_from_threads(), static_cast<uint64_t>(THREADS) * INCREMENTS);
}

TEST_MAIN(statusbar_itc, itc_atomic64_lock_test)
