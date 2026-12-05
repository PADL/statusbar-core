// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// 64-bit atomics under itc's critical section (STATUSBAR_ATOMIC64=lock),
/// and GCC's libatomic entry points for 8-byte operands on top of them. See
/// itc_atomic64_lock.hpp.

#include "statusbar/itc/itc_atomic64_lock.hpp"

#include "statusbar/itc/itc_critical_section.hpp"

#include <cstdint>

namespace statusbar::itc::atomic64_lock {

namespace {

[[nodiscard]] constexpr auto combine(Operation const operation, uint64_t const value, uint64_t const operand) noexcept -> uint64_t
{
    switch (operation) {
        case Operation::add:
            return value + operand;
        case Operation::sub:
            return value - operand;
        case Operation::bit_and:
            return value & operand;
        case Operation::bit_or:
            return value | operand;
        case Operation::bit_xor:
            return value ^ operand;
        case Operation::nand:
            return ~(value & operand);
    }
    return value;
}

}  // namespace

auto load(uint64_t const volatile& word) noexcept -> uint64_t
{
    CriticalSectionGuard const guard;
    return word;
}

void store(uint64_t volatile& word, uint64_t const value) noexcept
{
    CriticalSectionGuard const guard;
    word = value;
}

auto exchange(uint64_t volatile& word, uint64_t const value) noexcept -> uint64_t
{
    CriticalSectionGuard const guard;
    uint64_t const before = word;
    word = value;
    return before;
}

auto compare_exchange(uint64_t volatile& word, uint64_t& expected, uint64_t const desired) noexcept -> bool
{
    CriticalSectionGuard const guard;
    uint64_t const current = word;
    if (current != expected) {
        expected = current;
        return false;
    }
    word = desired;
    return true;
}

auto fetch_then(uint64_t volatile& word, Operation const operation, uint64_t const operand) noexcept -> uint64_t
{
    CriticalSectionGuard const guard;
    uint64_t const before = word;
    word = combine(operation, before, operand);
    return before;
}

auto then_fetch(uint64_t volatile& word, Operation const operation, uint64_t const operand) noexcept -> uint64_t
{
    CriticalSectionGuard const guard;
    uint64_t const after = combine(operation, word, operand);
    word = after;
    return after;
}

}  // namespace statusbar::itc::atomic64_lock

namespace {

using statusbar::itc::atomic64_lock::Operation;

[[nodiscard]] auto word_at(void volatile* const mem) noexcept -> uint64_t volatile&
{
    return *static_cast<uint64_t volatile*>(mem);
}

[[nodiscard]] auto word_at(void const volatile* const mem) noexcept -> uint64_t const volatile&
{
    return *static_cast<uint64_t const volatile*>(mem);
}

[[nodiscard]] auto fetch_then_at(void volatile* const mem, Operation const operation, uint64_t const operand) noexcept -> uint64_t
{
    return statusbar::itc::atomic64_lock::fetch_then(word_at(mem), operation, operand);
}

[[nodiscard]] auto then_fetch_at(void volatile* const mem, Operation const operation, uint64_t const operand) noexcept -> uint64_t
{
    return statusbar::itc::atomic64_lock::then_fetch(word_at(mem), operation, operand);
}

}  // namespace

// GCC's libatomic interface for 8-byte operands: these names and signatures
// are what GCC calls, which is why they are reserved identifiers. The memory
// order arguments are not read: the critical section is the strongest order.
extern "C" {

uint64_t __atomic_load_8(void const volatile* const mem, int /*order*/)
{
    return statusbar::itc::atomic64_lock::load(word_at(mem));
}

void __atomic_store_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    statusbar::itc::atomic64_lock::store(word_at(mem), value);
}

uint64_t __atomic_exchange_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return statusbar::itc::atomic64_lock::exchange(word_at(mem), value);
}

bool __atomic_compare_exchange_8(
    void volatile* const mem, void* const expected, uint64_t const desired, bool /*weak*/, int /*success*/, int /*failure*/)
{
    return statusbar::itc::atomic64_lock::compare_exchange(word_at(mem), *static_cast<uint64_t*>(expected), desired);
}

uint64_t __atomic_fetch_add_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return fetch_then_at(mem, Operation::add, value);
}

uint64_t __atomic_fetch_sub_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return fetch_then_at(mem, Operation::sub, value);
}

uint64_t __atomic_fetch_and_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return fetch_then_at(mem, Operation::bit_and, value);
}

uint64_t __atomic_fetch_or_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return fetch_then_at(mem, Operation::bit_or, value);
}

uint64_t __atomic_fetch_xor_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return fetch_then_at(mem, Operation::bit_xor, value);
}

uint64_t __atomic_fetch_nand_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return fetch_then_at(mem, Operation::nand, value);
}

uint64_t __atomic_add_fetch_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return then_fetch_at(mem, Operation::add, value);
}

uint64_t __atomic_sub_fetch_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return then_fetch_at(mem, Operation::sub, value);
}

uint64_t __atomic_and_fetch_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return then_fetch_at(mem, Operation::bit_and, value);
}

uint64_t __atomic_or_fetch_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return then_fetch_at(mem, Operation::bit_or, value);
}

uint64_t __atomic_xor_fetch_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return then_fetch_at(mem, Operation::bit_xor, value);
}

uint64_t __atomic_nand_fetch_8(void volatile* const mem, uint64_t const value, int /*order*/)
{
    return then_fetch_at(mem, Operation::nand, value);
}

}  // extern "C"
