#pragma once
// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file mem_pools.hpp
/// @brief Fixed pools of fixed-size blocks, in size classes, taken and given
/// back from any thread without a lock.
///
/// A PoolClass is one size class: a slab of equal blocks over storage the
/// caller hands in, and a bitmap with one bit per block. Pools is a set of
/// classes, smallest first: an allocation takes the smallest class whose
/// blocks fit and whose class is not full, so a burst of small blocks spills
/// into the next class up instead of failing. When every class that fits is
/// full the allocation fails and is counted; nothing ever falls back to the
/// heap. A block goes back to the class whose storage holds its address, so
/// blocks carry no header.
///
/// Any thread may allocate and any thread may give a block back, at the same
/// time: taking a block is a compare-and-swap that sets its bit in a 32-bit
/// word, giving it back is an atomic AND that clears it. A bitmap has no ABA
/// problem, and finding a free block is a count of trailing zeros. Nothing
/// here waits, allocates or reads a clock.
///
/// Pools is a std::pmr::memory_resource too, so pmr containers can live in
/// it; and PoolPtr / PoolBlock own a block and give it back when they go,
/// for handing objects and frames from one thread to another.
///
/// Re-implemented, in this library's style, from Jeff Koftinoff's 2014
/// "pools" C library (size classes, spill-up, ownership by address range).

#include "statusbar/itc/itc_telemetry_counter.hpp"
#include "statusbar/safe_arith/safe_arith.hpp"
#include "statusbar/status/status.hpp"

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <memory_resource>
#include <new>
#include <optional>
#include <span>
#include <utility>

namespace statusbar::mem {

/// What one size class counts. Readable from any thread at any time.
struct PoolClassCounters
{
    itc::TelemetryCounter<> allocations;   ///< blocks taken
    itc::TelemetryCounter<> spills;        ///< of those, taken here because a smaller class was full
    itc::TelemetryCounter<> frees;         ///< blocks given back
    itc::TelemetryCounter<> double_frees;  ///< blocks given back that were not taken
    itc::TelemetryCounter<> misplaced;     ///< addresses inside the class that are not a block's start
};

/// One size class: @p count blocks of block_size() bytes each, in storage the
/// caller owns, with one bit per block in @p used.
class PoolClass
{
  public:
    static constexpr size_t WORD_BITS = 32;

    /// The words a bitmap of @p count blocks needs.
    [[nodiscard]] static constexpr auto words_for(size_t const count) noexcept -> size_t
    {
        return (count / WORD_BITS) + ((count % WORD_BITS) != 0 ? 1U : 0U);
    }

    /// The blocks a bitmap of @p words words can mark: the most a size_t
    /// holds when the product is past it.
    [[nodiscard]] static constexpr auto blocks_for(size_t const words) noexcept -> size_t
    {
        return can_multiply(words, WORD_BITS) ? words * WORD_BITS : std::numeric_limits<size_t>::max();
    }

    /// The distance from one block to the next: @p block_size rounded up to
    /// @p alignment. 0 when there is none: a size of 0, an alignment that is
    /// not a power of two, or a rounded size past size_t.
    [[nodiscard]] static constexpr auto stride_for(size_t const block_size, size_t const alignment) noexcept -> size_t
    {
        if ((block_size == 0) || (!std::has_single_bit(alignment))) {
            return 0;
        }
        size_t const mask = alignment - 1;
        return can_add(block_size, mask) ? (block_size + mask) & (~mask) : 0;
    }

    /// A class over @p storage, cut into blocks of @p block_size bytes at
    /// @p alignment, as many as fit, and @p used, at least words_for() of
    /// that count words long. A class that cannot be made is empty: it holds
    /// no block, and valid() says so.
    PoolClass(std::span<uint8_t> storage, size_t block_size, size_t alignment, std::span<std::atomic<uint32_t>> used) noexcept;

    PoolClass(PoolClass const&) = delete;
    PoolClass(PoolClass&&) = delete;
    auto operator=(PoolClass const&) -> PoolClass& = delete;
    auto operator=(PoolClass&&) -> PoolClass& = delete;
    ~PoolClass() = default;

    [[nodiscard]] auto valid() const noexcept -> bool { return count_ > 0; }
    /// The usable bytes of each block.
    [[nodiscard]] auto block_size() const noexcept -> size_t { return block_size_; }
    [[nodiscard]] auto alignment() const noexcept -> size_t { return alignment_; }
    /// The blocks this class has.
    [[nodiscard]] auto capacity() const noexcept -> size_t { return count_; }
    /// The blocks taken now, and the most taken at once.
    [[nodiscard]] auto in_use() const noexcept -> size_t { return in_use_.load(std::memory_order_relaxed); }
    [[nodiscard]] auto in_use_peak() const noexcept -> size_t { return in_use_peak_.load(std::memory_order_relaxed); }
    [[nodiscard]] auto counters() const noexcept -> PoolClassCounters const& { return counters_; }

    /// Whether @p p is inside this class's blocks.
    [[nodiscard]] auto owns(void const* p) const noexcept -> bool;
    /// A free block, now taken; null when every block is taken. A @p spill
    /// is counted as one a smaller class could not give.
    [[nodiscard]] auto try_allocate(bool spill = false) noexcept -> uint8_t*;
    /// @p p, a block's start, given back. An address that is not a block's
    /// start, or a block that is not taken, is refused and counted.
    [[nodiscard]] auto release(void const* p) noexcept -> Status;

  private:
    /// Where the blocks sit in the storage, worked out before any member is
    /// set. A count of 0 makes an empty class.
    struct Layout
    {
        uint8_t* base{nullptr};
        size_t block_size{0};
        size_t alignment{1};
        size_t stride{0};
        size_t count{0};
    };

    [[nodiscard]] static auto layout_of(
        std::span<uint8_t> storage, size_t block_size, size_t alignment, size_t most_blocks) noexcept -> Layout;
    PoolClass(Layout layout, std::span<std::atomic<uint32_t>> used) noexcept;

    /// Clears block @p index's bit; true when the block was taken.
    [[nodiscard]] auto clear_taken(size_t index) noexcept -> bool;
    [[nodiscard]] auto take_in_word(size_t word) noexcept -> uint8_t*;
    [[nodiscard]] auto block_index(void const* p) const noexcept -> std::optional<size_t>;
    void note_taken() noexcept;

    uint8_t* base_{nullptr};
    size_t block_size_{0};
    size_t alignment_{1};
    size_t stride_{0};
    size_t count_{0};
    std::span<std::atomic<uint32_t>> used_{};
    std::atomic<size_t> in_use_{0};
    std::atomic<size_t> in_use_peak_{0};
    PoolClassCounters counters_{};
};

/// Storage for one PoolClass of @p Count blocks of @p BlockSize bytes at
/// @p Alignment, to place statically or in a structure: blocks and bitmap.
template <size_t BlockSize, size_t Count, size_t Alignment = alignof(std::max_align_t)>
struct PoolClassStorage
{
    static constexpr size_t STRIDE = PoolClass::stride_for(BlockSize, Alignment);
    static_assert(STRIDE > 0, "a block has a size, an alignment is a power of two, and the rounded size fits size_t");
    static_assert((Count > 0) && can_multiply(STRIDE, Count), "a class has blocks, and their bytes fit size_t");

    alignas(Alignment) std::array<uint8_t, STRIDE * Count> blocks{};
    std::array<std::atomic<uint32_t>, PoolClass::words_for(Count)> used{};

    /// The class over this storage.
    [[nodiscard]] auto pool_class() noexcept -> PoolClass { return PoolClass{blocks, BlockSize, Alignment, used}; }
};

/// What a Pools counts beyond its classes.
struct PoolsCounters
{
    itc::TelemetryCounter<> failures;  ///< allocations no class could give
    itc::TelemetryCounter<> foreign;   ///< addresses given back that no class holds
};

/// A set of size classes, smallest first, as one allocator; also a
/// std::pmr::memory_resource. A pmr allocation that no class can give goes
/// to @p upstream (by default std::pmr::null_memory_resource(), which
/// throws, or ends the program where there are no exceptions): use
/// try_allocate(), PoolPtr or PoolBlock where running out is expected.
class Pools final : public std::pmr::memory_resource
{
  public:
    /// @p classes ascending by block size, each with its storage made.
    explicit Pools(
        std::span<PoolClass* const> classes, std::pmr::memory_resource* upstream = std::pmr::null_memory_resource()) noexcept;

    Pools(Pools const&) = delete;
    Pools(Pools&&) = delete;
    auto operator=(Pools const&) -> Pools& = delete;
    auto operator=(Pools&&) -> Pools& = delete;
    ~Pools() override = default;

    /// Whether every class is valid and they are in ascending order of size.
    [[nodiscard]] auto valid() const noexcept -> bool;
    /// A block of at least @p size bytes at @p alignment from the smallest
    /// class that has one free; null, counted, when none has, or when
    /// @p alignment is not a power of two.
    [[nodiscard]] auto try_allocate(size_t size, size_t alignment = alignof(std::max_align_t)) noexcept -> uint8_t*;
    /// @p p given back to its class.
    [[nodiscard]] auto release(void const* p) noexcept -> Status;
    /// The class holding @p p; null when none does.
    [[nodiscard]] auto class_of(void const* p) const noexcept -> PoolClass const*;

    [[nodiscard]] auto classes() const noexcept -> std::span<PoolClass* const> { return classes_; }
    [[nodiscard]] auto counters() const noexcept -> PoolsCounters const& { return counters_; }

  private:
    [[nodiscard]] auto do_allocate(size_t bytes, size_t alignment) -> void* override;
    void do_deallocate(void* p, size_t bytes, size_t alignment) override;
    [[nodiscard]] auto do_is_equal(std::pmr::memory_resource const& other) const noexcept -> bool override;

    std::span<PoolClass* const> classes_;
    std::pmr::memory_resource* upstream_;
    PoolsCounters counters_{};
};

/// Destroys a T made in a Pools and gives its block back.
template <typename T>
class PoolDeleter
{
  public:
    PoolDeleter() noexcept = default;
    explicit PoolDeleter(Pools* const pools) noexcept
        : pools_{pools}
    {}

    void operator()(T* const p) const noexcept
    {
        if (p == nullptr) {
            return;
        }
        std::destroy_at(p);
        // A block a Pools gave cannot be refused; a refusal is counted there.
        (void)pools_->release(p);
    }

    [[nodiscard]] auto pools() const noexcept -> Pools* { return pools_; }

  private:
    Pools* pools_{nullptr};
};

/// A T in a block of a Pools, given back when the pointer goes.
template <typename T>
using PoolPtr = std::unique_ptr<T, PoolDeleter<T>>;

/// A T made in place in a block of @p pools; empty when no class had one.
template <typename T, typename... Args>
[[nodiscard]] auto pool_make_unique(Pools& pools, Args&&... args) noexcept -> PoolPtr<T>
{
    uint8_t* const block = pools.try_allocate(sizeof(T), alignof(T));
    if (block == nullptr) {
        return PoolPtr<T>{nullptr, PoolDeleter<T>{&pools}};
    }
    return PoolPtr<T>{::new (block) T(std::forward<Args>(args)...), PoolDeleter<T>{&pools}};
}

/// A frame's bytes in a block of a Pools, given back when the handle goes:
/// what a frame travels in from one function or thread to another.
///
/// A block has one owner from allocate() to the end, and nothing here can
/// change that: the handle moves and cannot be copied, allocate() is the
/// only way to a handle that owns something, and no call gives the block up
/// without giving it back. So a function that takes a frame takes a
/// PoolBlock by value, and a queue between threads holds PoolBlocks
/// (itc::MessagePipe, Policy::Fifo).
///
/// bytes() is the size asked for, not the block's own, so a frame's length
/// goes with it. A handle moved from is empty and has no bytes. bytes() of
/// a handle about to go is refused when compiled: nothing would own them.
class [[nodiscard]] PoolBlock
{
  public:
    PoolBlock() noexcept = default;

    /// @p size bytes in a block of @p pools that starts on an @p alignment
    /// boundary: 16 for NEON or SSE, 32 for AVX, 64 for AVX-512 or a cache
    /// line. Only a class made with at least that alignment can give one,
    /// so the block may come from a larger class than @p size needs. Empty
    /// when no such class has a block free, or when @p alignment is not a
    /// power of two.
    [[nodiscard]] static auto allocate(Pools& pools, size_t size, std::align_val_t alignment = std::align_val_t{1}) noexcept
        -> PoolBlock;

    [[nodiscard]] explicit operator bool() const noexcept { return bytes_ != nullptr; }

    [[nodiscard]] auto bytes() & noexcept -> std::span<uint8_t> { return {bytes_.get(), size()}; }
    [[nodiscard]] auto bytes() const& noexcept -> std::span<uint8_t const> { return {bytes_.get(), size()}; }
    auto bytes() && -> std::span<uint8_t> = delete;
    auto bytes() const&& -> std::span<uint8_t const> = delete;

    /// The size asked for; 0 when empty.
    [[nodiscard]] auto size() const noexcept -> size_t { return bytes_ != nullptr ? size_ : 0; }
    /// Whether this is a block of @p pools.
    [[nodiscard]] auto is_from(Pools const& pools) const noexcept -> bool
    {
        return (bytes_ != nullptr) && (bytes_.get_deleter().pools() == &pools);
    }

  private:
    PoolBlock(Pools& pools, uint8_t* bytes, size_t size) noexcept;

    PoolPtr<uint8_t> bytes_{nullptr, PoolDeleter<uint8_t>{}};
    size_t size_{0};
};

}  // namespace statusbar::mem
