// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/mem/mem_pools.hpp"

#include "statusbar/itc/itc_message_pipe.hpp"
#include "statusbar/test/test.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory_resource>
#include <new>
#include <set>
#include <span>
#include <type_traits>
#include <utility>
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

TEST(mem_pools, a_stride_is_the_size_rounded_up_or_none)
{
    constexpr size_t MOST = std::numeric_limits<size_t>::max();
    constexpr size_t TOP_BIT = MOST - (MOST >> 1U);
    static_assert(PoolClass::stride_for(20, 16) == 32);
    static_assert(PoolClass::stride_for(MOST - 14, 16) == 0);
    EXPECT_EQ(PoolClass::stride_for(1, 1), 1U);
    EXPECT_EQ(PoolClass::stride_for(20, 16), 32U);
    EXPECT_EQ(PoolClass::stride_for(32, 16), 32U);
    EXPECT_EQ(PoolClass::stride_for(33, 16), 48U);
    EXPECT_EQ(PoolClass::stride_for(0, 16), 0U);   // no size
    EXPECT_EQ(PoolClass::stride_for(32, 0), 0U);   // no alignment
    EXPECT_EQ(PoolClass::stride_for(32, 24), 0U);  // not a power of two
    // the last size that rounds inside size_t, and the first that does not
    EXPECT_EQ(PoolClass::stride_for(MOST - 15, 16), MOST - 15);
    EXPECT_EQ(PoolClass::stride_for(MOST - 14, 16), 0U);
    EXPECT_EQ(PoolClass::stride_for(MOST, 16), 0U);
    EXPECT_EQ(PoolClass::stride_for(MOST, 1), MOST);
    EXPECT_EQ(PoolClass::stride_for(1, TOP_BIT), TOP_BIT);
    EXPECT_EQ(PoolClass::stride_for(TOP_BIT, TOP_BIT), TOP_BIT);
    EXPECT_EQ(PoolClass::stride_for(TOP_BIT + 1, TOP_BIT), 0U);
}

TEST(mem_pools, a_block_size_that_rounds_past_size_t_makes_no_class)
{
    constexpr size_t MOST = std::numeric_limits<size_t>::max();
    alignas(16) std::array<uint8_t, 64> bytes{};
    std::array<std::atomic<uint32_t>, 1> used{};
    EXPECT_FALSE((PoolClass{bytes, MOST, 16, used}.valid()));
    EXPECT_FALSE((PoolClass{bytes, MOST - 14, 16, used}.valid()));  // the sum wraps to 0
    EXPECT_FALSE((PoolClass{bytes, MOST - 15, 16, used}.valid()));  // rounds to itself: no block fits
    EXPECT_FALSE((PoolClass{bytes, MOST, 1, used}.valid()));
    PoolClass none{bytes, MOST - 14, 16, used};
    EXPECT_EQ(none.capacity(), 0U);
    EXPECT_EQ(none.try_allocate(), nullptr);
    EXPECT_FALSE(none.owns(bytes.data()));
}

TEST(mem_pools, a_bitmap_has_a_word_for_every_32_blocks_started)
{
    constexpr size_t MOST = std::numeric_limits<size_t>::max();
    static_assert(PoolClass::words_for(33) == 2);
    EXPECT_EQ(PoolClass::words_for(0), 0U);
    EXPECT_EQ(PoolClass::words_for(1), 1U);
    EXPECT_EQ(PoolClass::words_for(32), 1U);
    EXPECT_EQ(PoolClass::words_for(33), 2U);
    EXPECT_EQ(PoolClass::words_for(64), 2U);
    EXPECT_EQ(PoolClass::words_for(MOST), (MOST / 32) + 1);  // no wrap to 0

    static_assert(PoolClass::blocks_for(2) == 64);
    EXPECT_EQ(PoolClass::blocks_for(0), 0U);
    EXPECT_EQ(PoolClass::blocks_for(1), 32U);
    EXPECT_EQ(PoolClass::blocks_for(MOST / 32), (MOST / 32) * 32);  // the last product inside size_t
    EXPECT_EQ(PoolClass::blocks_for((MOST / 32) + 1), MOST);        // past it: every block size_t can count
    EXPECT_EQ(PoolClass::blocks_for(MOST), MOST);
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

// What a block's handle must not allow, checked when compiled: a second
// owner, and the bytes of a handle that is about to go.
static_assert((!std::is_copy_constructible_v<PoolBlock>) && (!std::is_copy_assignable_v<PoolBlock>));
static_assert(std::is_nothrow_move_constructible_v<PoolBlock> && std::is_nothrow_move_assignable_v<PoolBlock>);
template <typename Handle>
concept GivesBytes = requires(Handle&& handle) { std::forward<Handle>(handle).bytes(); };
static_assert(GivesBytes<PoolBlock&> && GivesBytes<PoolBlock const&>);
static_assert((!GivesBytes<PoolBlock>) && (!GivesBytes<PoolBlock const>));
static_assert(std::is_same_v<decltype(std::declval<PoolBlock const&>().bytes()), std::span<uint8_t const>>);

TEST(mem_pools, a_blocks_bytes_are_the_size_asked_for)
{
    ThreeClasses t;
    PoolBlock const block = PoolBlock::allocate(t.pools, 200);
    EXPECT_TRUE(block);
    EXPECT_EQ(block.size(), 200U);
    EXPECT_EQ(block.bytes().size(), 200U);
    EXPECT_EQ(t.middle.in_use(), 1U);
    EXPECT_TRUE(block.is_from(t.pools));
    ThreeClasses const other;
    EXPECT_FALSE(block.is_from(other.pools));
}

TEST(mem_pools, a_block_moved_has_one_owner_and_is_given_back_once)
{
    ThreeClasses t;
    PoolBlock first = PoolBlock::allocate(t.pools, 200);
    uint8_t const* const where = first.bytes().data();
    {
        PoolBlock const second = std::move(first);
        EXPECT_EQ(second.bytes().data(), where);
        EXPECT_EQ(second.size(), 200U);
        // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): what a moved handle says is the test
        EXPECT_FALSE(first);
        EXPECT_EQ(first.size(), 0U);
        EXPECT_TRUE(first.bytes().empty());
        EXPECT_FALSE(first.is_from(t.pools));
        // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
        EXPECT_EQ(t.middle.in_use(), 1U);
    }
    EXPECT_EQ(t.middle.in_use(), 0U);
    EXPECT_EQ(t.middle.counters().frees.load(), 1U);
    EXPECT_EQ(t.middle.counters().double_frees.load(), 0U);
}

TEST(mem_pools, a_block_assigned_over_is_given_back)
{
    ThreeClasses t;
    PoolBlock block = PoolBlock::allocate(t.pools, 100);
    block = PoolBlock::allocate(t.pools, 600);
    EXPECT_EQ(t.small.in_use(), 0U);
    EXPECT_EQ(t.middle.in_use(), 1U);
    block = PoolBlock{};
    EXPECT_EQ(t.middle.in_use(), 0U);
}

/// A message as a queue between threads carries one: a frame and a note.
struct Message
{
    PoolBlock frame;
    uint32_t note{0};
};
using Pipe = statusbar::itc::QueuedPipe<Message, 2>;

TEST(mem_pools, a_pipe_owns_the_blocks_it_holds_and_its_reader_the_one_it_takes)
{
    ThreeClasses t;
    Pipe pipe;
    EXPECT_TRUE(pipe.try_publish(Message{.frame = PoolBlock::allocate(t.pools, 100), .note = 1}));
    EXPECT_EQ(t.small.in_use(), 1U);
    {
        auto const taken = pipe.try_consume();
        EXPECT_TRUE(taken.has_value());
        EXPECT_EQ(taken ? taken->note : 0U, 1U);
        EXPECT_EQ(t.small.in_use(), 1U);
    }
    EXPECT_EQ(t.small.in_use(), 0U);  // the slot it came from holds nothing
    EXPECT_FALSE(pipe.try_consume().has_value());
}

TEST(mem_pools, a_full_pipe_gives_a_refused_block_back)
{
    ThreeClasses t;
    Pipe pipe;
    EXPECT_TRUE(pipe.try_publish(Message{.frame = PoolBlock::allocate(t.pools, 100), .note = 1}));
    EXPECT_TRUE(pipe.try_publish(Message{.frame = PoolBlock::allocate(t.pools, 100), .note = 2}));
    EXPECT_FALSE(pipe.try_publish(Message{.frame = PoolBlock::allocate(t.pools, 100), .note = 3}));
    EXPECT_EQ(t.small.in_use(), 2U);
}

TEST(mem_pools, a_pipe_destroyed_gives_back_what_it_holds)
{
    ThreeClasses t;
    {
        Pipe pipe;
        EXPECT_TRUE(pipe.try_publish(Message{.frame = PoolBlock::allocate(t.pools, 100), .note = 1}));
        EXPECT_TRUE(pipe.try_publish(Message{.frame = PoolBlock::allocate(t.pools, 600), .note = 2}));
    }
    EXPECT_EQ(t.small.in_use(), 0U);
    EXPECT_EQ(t.middle.in_use(), 0U);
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

TEST(mem_pools, an_alignment_that_is_not_a_power_of_two_fails)
{
    PoolClassStorage<256, 2, 64> storage;
    PoolClass c = storage.pool_class();
    std::array<PoolClass*, 1> list{&c};
    Pools pools{list};
    EXPECT_EQ(pools.try_allocate(64, 24), nullptr);  // a 64-aligned block is not on a multiple of 24
    EXPECT_EQ(pools.try_allocate(64, 0), nullptr);
    EXPECT_EQ(pools.counters().failures.load(), 2U);
    EXPECT_EQ(c.in_use(), 0U);
    EXPECT_NE(pools.try_allocate(64, 1), nullptr);
}

/// A small class at the default alignment and a larger one on cache lines.
struct TwoAlignments
{
    PoolClassStorage<64, 4, 16> small_storage;
    PoolClassStorage<256, 2, 64> wide_storage;
    PoolClass small = small_storage.pool_class();
    PoolClass wide = wide_storage.pool_class();
    std::array<PoolClass*, 2> list{&small, &wide};
    Pools pools{list};
};

TEST(mem_pools, a_block_asked_for_at_an_alignment_starts_on_it)
{
    TwoAlignments t;
    PoolBlock const plain = PoolBlock::allocate(t.pools, 60);
    EXPECT_TRUE(plain);
    EXPECT_EQ(t.small.in_use(), 1U);  // the smallest class that fits: no alignment asked for

    PoolBlock const lined = PoolBlock::allocate(t.pools, 60, std::align_val_t{64});
    EXPECT_TRUE(lined);
    EXPECT_EQ(lined.size(), 60U);
    EXPECT_EQ(address_of(lined.bytes().data()) % 64, 0U);
    EXPECT_EQ(t.wide.in_use(), 1U);  // the small class fits 60 bytes but is only 16-aligned
    EXPECT_EQ(t.wide.counters().spills.load(), 0U);

    PoolBlock const vector = PoolBlock::allocate(t.pools, 60, std::align_val_t{16});
    EXPECT_TRUE(vector);
    EXPECT_EQ(address_of(vector.bytes().data()) % 16, 0U);
    EXPECT_EQ(t.small.in_use(), 2U);
}

TEST(mem_pools, a_block_at_an_alignment_no_class_has_is_empty)
{
    TwoAlignments t;
    PoolBlock const page = PoolBlock::allocate(t.pools, 60, std::align_val_t{4096});
    EXPECT_FALSE(page);
    EXPECT_EQ(page.size(), 0U);
    PoolBlock const odd = PoolBlock::allocate(t.pools, 60, std::align_val_t{24});
    EXPECT_FALSE(odd);
    EXPECT_EQ(t.pools.counters().failures.load(), 2U);
    EXPECT_EQ(t.small.in_use() + t.wide.in_use(), 0U);
}

TEST(mem_pools, aligned_blocks_run_out_when_their_classes_do)
{
    TwoAlignments t;
    PoolBlock const first = PoolBlock::allocate(t.pools, 60, std::align_val_t{64});
    PoolBlock const second = PoolBlock::allocate(t.pools, 60, std::align_val_t{64});
    PoolBlock const third = PoolBlock::allocate(t.pools, 60, std::align_val_t{64});
    EXPECT_TRUE(first);
    EXPECT_TRUE(second);
    EXPECT_FALSE(third);              // the wide class has two blocks
    EXPECT_EQ(t.small.in_use(), 0U);  // and the small class is never used for them
}

}  // namespace

TEST_MAIN(statusbar_mem, mem_pools_test)
