// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Fixed pools of fixed-size blocks in size classes: see mem_pools.hpp.

#include "statusbar/mem/mem_pools.hpp"

#include <algorithm>
#include <bit>
#include <functional>
#include <memory>
#include <system_error>

namespace statusbar::mem {

namespace {

constexpr uint32_t ALL_BITS = ~uint32_t{0};

[[nodiscard]] constexpr auto power_of_two(size_t const value) noexcept -> bool
{
    return value != 0 && (value & (value - 1)) == 0;
}

[[nodiscard]] constexpr auto round_up(size_t const value, size_t const step) noexcept -> size_t
{
    return (value + step - 1) / step * step;
}

/// The bits of the last bitmap word that are past the last block.
[[nodiscard]] constexpr auto past_the_end_bits(size_t const count) noexcept -> uint32_t
{
    size_t const used_bits = count % PoolClass::WORD_BITS;
    return used_bits == 0 ? 0U : ALL_BITS << used_bits;
}

/// The part of @p storage from its first @p alignment boundary on, if a block
/// of @p stride bytes fits there; empty otherwise.
[[nodiscard]] auto aligned_part(std::span<uint8_t> const storage, size_t const alignment, size_t const stride) noexcept
    -> std::span<uint8_t>
{
    void* first = storage.data();
    size_t space = storage.size();
    if (std::align(alignment, stride, first, space) == nullptr) {
        return {};
    }
    return {static_cast<uint8_t*>(first), space};
}

/// Every block of @p count free; the bits past the last block look taken, so
/// no search ever finds them.
void clear_bitmap(std::span<std::atomic<uint32_t>> const words, size_t const count) noexcept
{
    for (auto& word : words) {
        word.store(0, std::memory_order_relaxed);
    }
    words.back().store(past_the_end_bits(count), std::memory_order_release);
}

}  // namespace

// ------------------------------------------------------------ PoolClass

PoolClass::PoolClass(
    std::span<uint8_t> const storage,
    size_t const block_size,
    size_t const alignment,
    std::span<std::atomic<uint32_t>> const used) noexcept
    : PoolClass(layout_of(storage, block_size, alignment, used.size() * WORD_BITS), used)
{}

auto PoolClass::layout_of(
    std::span<uint8_t> const storage, size_t const block_size, size_t const alignment, size_t const most_blocks) noexcept -> Layout
{
    if (block_size == 0 || !power_of_two(alignment)) {
        return {};
    }
    size_t const stride = round_up(block_size, alignment);
    std::span<uint8_t> const usable = aligned_part(storage, alignment, stride);
    size_t const count = std::min(usable.size() / stride, most_blocks);
    return count == 0
        ? Layout{}
        : Layout{.base = usable.data(), .block_size = block_size, .alignment = alignment, .stride = stride, .count = count};
}

PoolClass::PoolClass(Layout const layout, std::span<std::atomic<uint32_t>> const used) noexcept
    : base_{layout.base}
    , block_size_{layout.block_size}
    , alignment_{layout.alignment}
    , stride_{layout.stride}
    , count_{layout.count}
{
    if (count_ == 0) {
        return;  // an empty class
    }
    used_ = used.first(words_for(count_));
    clear_bitmap(used_, count_);
}

auto PoolClass::owns(void const* const p) const noexcept -> bool
{
    auto const* const at = static_cast<uint8_t const*>(p);
    uint8_t const* const first = base_;
    uint8_t const* const end = base_ + (count_ * stride_);
    return valid() && !std::less<>{}(at, first) && std::less<>{}(at, end);
}

auto PoolClass::take_in_word(size_t const word) noexcept -> uint8_t*
{
    auto& bits = used_[word];
    uint32_t seen = bits.load(std::memory_order_relaxed);
    while (seen != ALL_BITS) {
        auto const bit = static_cast<unsigned>(std::countr_zero(~seen));
        if (bits.compare_exchange_weak(seen, seen | (1U << bit), std::memory_order_acquire, std::memory_order_relaxed)) {
            return base_ + (((word * WORD_BITS) + bit) * stride_);
        }
    }
    return nullptr;
}

void PoolClass::note_taken() noexcept
{
    size_t const now = in_use_.fetch_add(1, std::memory_order_relaxed) + 1;
    size_t peak = in_use_peak_.load(std::memory_order_relaxed);
    while (now > peak) {
        if (in_use_peak_.compare_exchange_weak(peak, now, std::memory_order_relaxed)) {
            return;
        }
        // peak is now the newer value another thread wrote: compare again
    }
}

auto PoolClass::try_allocate(bool const spill) noexcept -> uint8_t*
{
    for (size_t word = 0; word < used_.size(); ++word) {
        uint8_t* const block = take_in_word(word);
        if (block != nullptr) {
            note_taken();
            counters_.allocations.add();
            if (spill) {
                counters_.spills.add();
            }
            return block;
        }
    }
    return nullptr;
}

auto PoolClass::block_index(void const* const p) const noexcept -> std::optional<size_t>
{
    if (!owns(p)) {
        return std::nullopt;
    }
    auto const offset = static_cast<size_t>(static_cast<uint8_t const*>(p) - base_);  // owns() put p inside
    if (offset % stride_ != 0) {
        return std::nullopt;
    }
    return offset / stride_;
}

auto PoolClass::clear_taken(size_t const index) noexcept -> bool
{
    uint32_t const bit = 1U << (index % WORD_BITS);
    uint32_t const before = used_[index / WORD_BITS].fetch_and(~bit, std::memory_order_release);
    return (before & bit) != 0;
}

auto PoolClass::release(void const* const p) noexcept -> Status
{
    auto const index = block_index(p);
    if (!index) {
        counters_.misplaced.add();
        return failure(std::errc::invalid_argument);
    }
    if (!clear_taken(*index)) {
        counters_.double_frees.add();
        return failure(std::errc::invalid_argument);
    }
    in_use_.fetch_sub(1, std::memory_order_relaxed);
    counters_.frees.add();
    return success();
}

// ------------------------------------------------------------ Pools

Pools::Pools(std::span<PoolClass* const> const classes, std::pmr::memory_resource* const upstream) noexcept
    : classes_{classes}
    , upstream_{upstream}
{}

auto Pools::valid() const noexcept -> bool
{
    bool const all_valid = std::ranges::all_of(classes_, [](PoolClass const* c) { return c != nullptr && c->valid(); });
    return all_valid && !classes_.empty() &&
        std::ranges::is_sorted(classes_, {}, [](PoolClass const* c) { return c->block_size(); });
}

auto Pools::try_allocate(size_t const size, size_t const alignment) noexcept -> uint8_t*
{
    bool spill = false;
    for (PoolClass* const c : classes_) {
        if (c->block_size() < size || c->alignment() < alignment) {
            continue;
        }
        uint8_t* const block = c->try_allocate(spill);
        if (block != nullptr) {
            return block;
        }
        spill = true;
    }
    counters_.failures.add();
    return nullptr;
}

auto Pools::class_of(void const* const p) const noexcept -> PoolClass const*
{
    auto const found = std::ranges::find_if(classes_, [p](PoolClass const* c) { return c->owns(p); });
    return found != classes_.end() ? *found : nullptr;
}

auto Pools::release(void const* const p) noexcept -> Status
{
    auto const found = std::ranges::find_if(classes_, [p](PoolClass const* c) { return c->owns(p); });
    if (found == classes_.end()) {
        counters_.foreign.add();
        return failure(std::errc::invalid_argument);
    }
    return (*found)->release(p);
}

auto Pools::do_allocate(size_t const bytes, size_t const alignment) -> void*
{
    uint8_t* const block = try_allocate(bytes, alignment);
    return block != nullptr ? block : upstream_->allocate(bytes, alignment);
}

void Pools::do_deallocate(void* const p, size_t const bytes, size_t const alignment)
{
    if (class_of(p) == nullptr) {
        upstream_->deallocate(p, bytes, alignment);
        return;
    }
    (void)release(p);  // a refusal is counted by the class
}

auto Pools::do_is_equal(std::pmr::memory_resource const& other) const noexcept -> bool
{
    return this == &other;
}

// ------------------------------------------------------------ PoolBlock

PoolBlock::PoolBlock(Pools& pools, uint8_t* const bytes, size_t const size) noexcept
    : bytes_{bytes, PoolDeleter<uint8_t>{&pools}}
    , size_{size}
{}

auto PoolBlock::allocate(Pools& pools, size_t const size) noexcept -> PoolBlock
{
    uint8_t* const bytes = pools.try_allocate(size, 1);
    if (bytes == nullptr) {
        return {};
    }
    return PoolBlock{pools, bytes, pools.class_of(bytes)->block_size()};
}

auto PoolBlock::adopt(Pools& pools, uint8_t* const bytes) noexcept -> PoolBlock
{
    PoolClass const* const c = pools.class_of(bytes);
    if (bytes == nullptr || c == nullptr) {
        return {};
    }
    return PoolBlock{pools, bytes, c->block_size()};
}

auto PoolBlock::let_go() noexcept -> uint8_t*
{
    size_ = 0;
    return bytes_.release();
}

}  // namespace statusbar::mem
