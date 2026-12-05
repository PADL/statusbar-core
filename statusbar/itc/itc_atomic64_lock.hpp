#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The lock form of 64-bit atomics (STATUSBAR_ATOMIC64=lock in
/// cmake/platform_choices.cmake): each operation on a 64-bit word inside itc's
/// critical section, which gives every operation the strongest ordering.
///
/// itc_atomic64_lock.cpp also defines GCC's libatomic entry points for 8-byte
/// operands (__atomic_load_8 and the rest). GCC calls those for a
/// std::atomic<uint64_t> or <int64_t> on a processor without 64-bit atomics,
/// such as ARMv7-M (Cortex-M3, M4, M7), whose Zephyr SDK ships no libatomic;
/// they call the functions here. These keep names of their own because a
/// compiler expands a call to __atomic_load_8 in place on a processor that
/// has the instruction: on Linux, a test reaches the lock through these.

#include <cstdint>

namespace statusbar::itc::atomic64_lock {

/// A read-modify-write's operation, as libatomic's entry points name them.
enum class Operation : uint8_t
{
    add,
    sub,
    bit_and,
    bit_or,
    bit_xor,
    nand,
};

[[nodiscard]] auto load(uint64_t const volatile& word) noexcept -> uint64_t;
void store(uint64_t volatile& word, uint64_t value) noexcept;

/// The value @p word held, which is now @p value.
[[nodiscard]] auto exchange(uint64_t volatile& word, uint64_t value) noexcept -> uint64_t;

/// True and @p word = @p desired if @p word held @p expected; otherwise false
/// and @p expected = what @p word held.
[[nodiscard]] auto compare_exchange(uint64_t volatile& word, uint64_t& expected, uint64_t desired) noexcept -> bool;

/// The value @p word held before `word = word <operation> operand`.
[[nodiscard]] auto fetch_then(uint64_t volatile& word, Operation operation, uint64_t operand) noexcept -> uint64_t;

/// The value @p word holds after `word = word <operation> operand`.
[[nodiscard]] auto then_fetch(uint64_t volatile& word, Operation operation, uint64_t operand) noexcept -> uint64_t;

}  // namespace statusbar::itc::atomic64_lock
