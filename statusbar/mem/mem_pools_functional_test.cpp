// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Pools under threads: blocks taken on one thread and given back on
/// another, and several threads taking and giving back at once, with every
/// block held by one owner at a time.

#include "statusbar/itc/itc_message_pipe.hpp"
#include "statusbar/mem/mem_pools.hpp"
#include "statusbar/test/test.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

namespace {

using statusbar::mem::PoolBlock;
using statusbar::mem::PoolClass;
using statusbar::mem::PoolClassStorage;
using statusbar::mem::Pools;

struct Classes
{
    PoolClassStorage<128, 40> small_storage;
    PoolClassStorage<640, 12> middle_storage;
    PoolClassStorage<1522, 4> large_storage;
    PoolClass small = small_storage.pool_class();
    PoolClass middle = middle_storage.pool_class();
    PoolClass large = large_storage.pool_class();
    std::array<PoolClass*, 3> list{&small, &middle, &large};
    Pools pools{list};

    [[nodiscard]] auto in_use() const -> size_t { return small.in_use() + middle.in_use() + large.in_use(); }
};

/// A block's owner writes its mark through the whole of what it asked for,
/// and checks it is still there before it gives the block back: two owners
/// at once would overwrite each other's marks.
void mark(std::span<uint8_t> const bytes, size_t const length, uint8_t const owner)
{
    std::memset(bytes.data(), owner, length);
}

[[nodiscard]] auto still_marked(std::span<uint8_t const> const bytes, size_t const length, uint8_t const owner) -> bool
{
    return std::ranges::all_of(bytes.first(length), [owner](uint8_t const b) { return b == owner; });
}

struct Handed
{
    uint8_t* bytes{nullptr};
    uint16_t length{0};
    uint8_t owner{0};
};

TEST(mem_pools_functional, blocks_taken_on_one_thread_are_given_back_on_another)
{
    Classes c;
    statusbar::itc::MessagePipe<Handed, 32, statusbar::itc::Policy::Fifo> pipe;
    constexpr size_t FRAMES = 200'000;
    std::atomic<bool> done{false};
    std::atomic<size_t> bad{0};
    std::atomic<size_t> received{0};

    std::thread consumer{[&] {
        while (!done.load(std::memory_order_acquire) || pipe.can_consume()) {
            while (auto const h = pipe.try_consume()) {
                PoolBlock const block = PoolBlock::adopt(c.pools, h->bytes);
                if (!block || !still_marked(block.bytes(), h->length, h->owner)) {
                    bad.fetch_add(1, std::memory_order_relaxed);
                }
                received.fetch_add(1, std::memory_order_relaxed);
            }
            std::this_thread::yield();
        }
    }};

    // Every frame is sent in the end: a full pool or a full pipe only makes
    // the producer try again, so nothing here depends on how fast the
    // consumer is scheduled.
    size_t sent = 0;
    size_t no_block = 0;
    size_t pipe_full = 0;
    for (size_t i = 0; i < FRAMES; ++i) {
        auto const length = static_cast<uint16_t>(42 + ((i * 97) % 1480));  // every class, unevenly
        auto const owner = static_cast<uint8_t>(i);
        for (;;) {
            PoolBlock block = PoolBlock::allocate(c.pools, length);
            if (!block) {
                ++no_block;
                std::this_thread::yield();
                continue;
            }
            mark(block.bytes(), length, owner);
            Handed const h{.bytes = block.bytes().data(), .length = length, .owner = owner};
            if (!pipe.try_publish(h)) {
                ++pipe_full;  // the block goes back here, on this thread
                std::this_thread::yield();
                continue;
            }
            (void)block.let_go();
            ++sent;
            break;
        }
    }
    done.store(true, std::memory_order_release);
    consumer.join();

    EXPECT_EQ(bad.load(), 0U);
    EXPECT_EQ(received.load(), sent);
    EXPECT_EQ(c.in_use(), 0U);
    EXPECT_EQ(sent, FRAMES);
    size_t const frees = c.small.counters().frees.load() + c.middle.counters().frees.load() + c.large.counters().frees.load();
    size_t const allocations =
        c.small.counters().allocations.load() + c.middle.counters().allocations.load() + c.large.counters().allocations.load();
    EXPECT_EQ(frees, allocations);
    EXPECT_EQ(allocations, sent + pipe_full);
    EXPECT_EQ(c.pools.counters().failures.load(), no_block);
}

TEST(mem_pools_functional, threads_taking_and_giving_back_at_once_never_share_a_block)
{
    Classes c;
    constexpr size_t THREADS = 4;
    constexpr size_t ROUNDS = 50'000;
    std::atomic<size_t> bad{0};
    std::atomic<size_t> start{0};
    std::vector<std::thread> threads;
    threads.reserve(THREADS);
    for (size_t t = 0; t < THREADS; ++t) {
        threads.emplace_back([&, t] {
            auto const owner = static_cast<uint8_t>(t + 1);
            start.fetch_add(1);
            while (start.load() < THREADS) {
                std::this_thread::yield();
            }
            std::array<PoolBlock, 6> held{};
            std::array<size_t, 6> lengths{};
            for (size_t i = 0; i < ROUNDS; ++i) {
                size_t const slot = i % held.size();
                if (held[slot] && !still_marked(held[slot].bytes(), lengths[slot], owner)) {
                    bad.fetch_add(1);
                }
                held[slot] = PoolBlock{};
                lengths[slot] = 16 + (((i * 131) + (t * 17)) % 700);
                held[slot] = PoolBlock::allocate(c.pools, lengths[slot]);
                if (held[slot]) {
                    mark(held[slot].bytes(), lengths[slot], owner);
                }
            }
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    EXPECT_EQ(bad.load(), 0U);
    EXPECT_EQ(c.in_use(), 0U);
    EXPECT_EQ(c.small.counters().double_frees.load() + c.middle.counters().double_frees.load(), 0U);
    EXPECT_TRUE(c.small.in_use_peak() <= c.small.capacity());
}

}  // namespace

TEST_MAIN(statusbar_mem, mem_pools_functional_test)
