// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/mem/mem_pools.hpp"

#include "statusbar/test/test.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <set>
#include <vector>

namespace {

using statusbar::mem::pool_make_unique;
using statusbar::mem::PoolBlock;
using statusbar::mem::PoolClass;
using statusbar::mem::PoolClassStorage;
using statusbar::mem::Pools;

[[nodiscard]] auto address_of(void const* const p) -> uintptr_t
{
    return std::bit_cast<uintptr_t>(p);
}

/// Three classes as a board's control frames might use them, small.
struct ThreeClasses
{
    PoolClassStorage<128, 4> small_storage;
    PoolClassStorage<640, 2> middle_storage;
    PoolClassStorage<1522, 1> large_storage;
    PoolClass small = small_storage.pool_class();
    PoolClass middle = middle_storage.pool_class();
    PoolClass large = large_storage.pool_class();
    std::array<PoolClass*, 3> list{&small, &middle, &large};
    Pools pools{list};
};

TEST(mem_pools, a_class_hands_out_each_block_once_then_none)
{
    PoolClassStorage<48, 33, 16> storage;  // 33 blocks: the bitmap's second word has one
    PoolClass c = storage.pool_class();
    EXPECT_TRUE(c.valid());
    EXPECT_EQ(c.capacity(), 33U);
    std::set<uint8_t*> seen;
    for (size_t i = 0; i < 33; ++i) {
        uint8_t* const block = c.try_allocate();
        EXPECT_NE(block, nullptr);
        EXPECT_EQ(address_of(block) % 16, 0U);
        EXPECT_TRUE(seen.insert(block).second);
    }
    EXPECT_EQ(c.try_allocate(), nullptr);  // the bits past the 33rd are never handed out
    EXPECT_EQ(c.in_use(), 33U);
    EXPECT_EQ(c.counters().allocations.load(), 33U);
}

TEST(mem_pools, a_block_given_back_is_handed_out_again)
{
    PoolClassStorage<64, 2> storage;
    PoolClass c = storage.pool_class();
    uint8_t* const first = c.try_allocate();
    uint8_t* const second = c.try_allocate();
    EXPECT_NE(second, nullptr);
    EXPECT_TRUE(c.release(first));
    EXPECT_EQ(c.try_allocate(), first);
    EXPECT_EQ(c.in_use(), 2U);
    EXPECT_EQ(c.in_use_peak(), 2U);
    EXPECT_EQ(c.counters().frees.load(), 1U);
}

TEST(mem_pools, a_double_free_or_a_misplaced_address_is_refused_and_counted)
{
    PoolClassStorage<64, 2> storage;
    PoolClass c = storage.pool_class();
    uint8_t const* const block = c.try_allocate();
    EXPECT_TRUE(c.release(block));
    EXPECT_FALSE(c.release(block));
    EXPECT_EQ(c.counters().double_frees.load(), 1U);
    EXPECT_FALSE(c.release(block + 1));
    EXPECT_EQ(c.counters().misplaced.load(), 1U);
    EXPECT_EQ(c.in_use(), 0U);
}

TEST(mem_pools, a_class_that_cannot_be_made_holds_nothing)
{
    alignas(16) std::array<uint8_t, 64> bytes{};
    std::array<std::atomic<uint32_t>, 1> used{};
    EXPECT_FALSE((PoolClass{bytes, 0, 16, used}.valid()));
    EXPECT_FALSE((PoolClass{bytes, 32, 24, used}.valid()));   // not a power of two
    EXPECT_FALSE((PoolClass{bytes, 128, 16, used}.valid()));  // no block fits
    EXPECT_FALSE((PoolClass{bytes, 32, 16, {}}.valid()));     // no bitmap
    PoolClass const two{bytes, 20, 16, used};                 // 20 rounds up to a 32-byte stride
    EXPECT_EQ(two.capacity(), 2U);
}

TEST(mem_pools, a_class_aligns_storage_that_is_not)
{
    alignas(64) std::array<uint8_t, 200> bytes{};
    std::array<std::atomic<uint32_t>, 1> used{};
    PoolClass c{std::span{bytes}.subspan(8), 64, 64, used};  // starts 8 past an alignment
    EXPECT_TRUE(c.valid());
    EXPECT_EQ(c.capacity(), 2U);  // 192 bytes left, less the 56 skipped
    EXPECT_EQ(address_of(c.try_allocate()) % 64, 0U);
}

TEST(mem_pools, pools_take_the_smallest_class_that_fits)
{
    ThreeClasses t;
    EXPECT_TRUE(t.pools.valid());
    EXPECT_EQ(t.pools.class_of(t.pools.try_allocate(60)), &t.small);
    EXPECT_EQ(t.pools.class_of(t.pools.try_allocate(128)), &t.small);
    EXPECT_EQ(t.pools.class_of(t.pools.try_allocate(129)), &t.middle);
    EXPECT_EQ(t.pools.class_of(t.pools.try_allocate(1500)), &t.large);
    EXPECT_EQ(t.pools.try_allocate(1523), nullptr);
    EXPECT_EQ(t.pools.counters().failures.load(), 1U);
    EXPECT_EQ(t.small.counters().spills.load(), 0U);
}

TEST(mem_pools, a_full_class_spills_up_and_counts_it)
{
    ThreeClasses t;
    for (size_t i = 0; i < 4; ++i) {
        EXPECT_EQ(t.pools.class_of(t.pools.try_allocate(64)), &t.small);
    }
    EXPECT_EQ(t.pools.class_of(t.pools.try_allocate(64)), &t.middle);
    EXPECT_EQ(t.pools.class_of(t.pools.try_allocate(64)), &t.middle);
    EXPECT_EQ(t.pools.class_of(t.pools.try_allocate(64)), &t.large);
    EXPECT_EQ(t.pools.try_allocate(64), nullptr);
    EXPECT_EQ(t.middle.counters().spills.load(), 2U);
    EXPECT_EQ(t.large.counters().spills.load(), 1U);
    EXPECT_EQ(t.pools.counters().failures.load(), 1U);
}

TEST(mem_pools, pools_refuse_an_address_none_of_their_classes_hold)
{
    ThreeClasses t;
    std::array<uint8_t, 8> elsewhere{};
    EXPECT_FALSE(t.pools.release(elsewhere.data()));
    EXPECT_EQ(t.pools.counters().foreign.load(), 1U);
    EXPECT_EQ(t.pools.class_of(elsewhere.data()), nullptr);
}

TEST(mem_pools, pools_out_of_order_are_not_valid)
{
    ThreeClasses t;
    std::array<PoolClass*, 2> backwards{&t.middle, &t.small};
    EXPECT_FALSE(Pools{backwards}.valid());
    EXPECT_FALSE(Pools{std::span<PoolClass* const>{}}.valid());
}

TEST(mem_pools, a_pool_ptr_destroys_its_object_and_gives_the_block_back)
{
    ThreeClasses t;
    int destroyed = 0;
    struct Noted
    {
        int* destroyed;
        std::array<uint8_t, 100> payload{};
        Noted(Noted const&) = delete;
        Noted(Noted&&) = delete;
        auto operator=(Noted const&) -> Noted& = delete;
        auto operator=(Noted&&) -> Noted& = delete;
        explicit Noted(int* d)
            : destroyed{d}
        {}
        ~Noted() { ++*destroyed; }
    };
    {
        auto const p = pool_make_unique<Noted>(t.pools, &destroyed);
        EXPECT_NE(p, nullptr);
        EXPECT_EQ(t.pools.class_of(p.get()), &t.small);
        EXPECT_EQ(t.small.in_use(), 1U);
    }
    EXPECT_EQ(destroyed, 1);
    EXPECT_EQ(t.small.in_use(), 0U);
}

TEST(mem_pools, a_pool_ptr_is_empty_when_no_class_has_room)
{
    ThreeClasses t;
    auto const p = pool_make_unique<std::array<uint8_t, 2000>>(t.pools);
    EXPECT_EQ(p, nullptr);
    EXPECT_EQ(t.pools.counters().failures.load(), 1U);
}

TEST(mem_pools, a_block_let_go_is_adopted_and_still_given_back_once)
{
    ThreeClasses t;
    PoolBlock block = PoolBlock::allocate(t.pools, 200);
    EXPECT_TRUE(block);
    EXPECT_EQ(block.bytes().size(), 640U);
    uint8_t* const sent = block.let_go();
    EXPECT_FALSE(block);
    EXPECT_EQ(t.middle.in_use(), 1U);
    {
        PoolBlock const received = PoolBlock::adopt(t.pools, sent);
        EXPECT_TRUE(received);
        EXPECT_EQ(received.bytes().data(), sent);
        EXPECT_EQ(received.bytes().size(), 640U);
    }
    EXPECT_EQ(t.middle.in_use(), 0U);
    EXPECT_EQ(t.middle.counters().frees.load(), 1U);
}

TEST(mem_pools, adopting_an_address_that_is_not_a_block_gives_an_empty_handle)
{
    ThreeClasses t;
    std::array<uint8_t, 8> elsewhere{};
    EXPECT_FALSE(PoolBlock::adopt(t.pools, elsewhere.data()));
    EXPECT_FALSE(PoolBlock::adopt(t.pools, nullptr));
}

TEST(mem_pools, a_pmr_container_lives_in_the_pools)
{
    ThreeClasses t;
    {
        std::pmr::vector<uint8_t> v{&t.pools};
        v.reserve(500);
        EXPECT_EQ(t.pools.class_of(v.data()), &t.middle);
        v.reserve(1000);
        EXPECT_EQ(t.pools.class_of(v.data()), &t.large);
        EXPECT_EQ(t.middle.in_use(), 0U);
    }
    EXPECT_EQ(t.large.in_use(), 0U);
    EXPECT_TRUE(t.pools.is_equal(t.pools));
    EXPECT_FALSE(t.pools.is_equal(*std::pmr::new_delete_resource()));
}

TEST(mem_pools, a_pmr_allocation_no_class_can_give_goes_upstream)
{
    PoolClassStorage<64, 1> storage;
    PoolClass c = storage.pool_class();
    std::array<PoolClass*, 1> list{&c};
    std::array<uint8_t, 4096> upstream_bytes{};
    std::pmr::monotonic_buffer_resource upstream{upstream_bytes.data(), upstream_bytes.size(), std::pmr::null_memory_resource()};
    Pools pools{list, &upstream};
    void* const big = pools.allocate(1000, 8);
    EXPECT_EQ(pools.class_of(big), nullptr);
    EXPECT_TRUE(address_of(big) >= address_of(upstream_bytes.data()));
    EXPECT_TRUE(address_of(big) < address_of(upstream_bytes.data() + upstream_bytes.size()));
    pools.deallocate(big, 1000, 8);  // back upstream, not counted as foreign
    EXPECT_EQ(pools.counters().foreign.load(), 0U);
    EXPECT_EQ(pools.counters().failures.load(), 1U);
}

TEST(mem_pools, an_alignment_no_class_has_fails)
{
    PoolClassStorage<256, 2, 16> storage;
    PoolClass c = storage.pool_class();
    std::array<PoolClass*, 1> list{&c};
    Pools pools{list};
    EXPECT_EQ(pools.try_allocate(64, 64), nullptr);
    EXPECT_NE(pools.try_allocate(64, 16), nullptr);
}

}  // namespace

TEST_MAIN(statusbar_mem, mem_pools_test)
