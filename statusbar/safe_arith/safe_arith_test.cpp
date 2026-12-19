// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/safe_arith/safe_arith.hpp"

#include "statusbar/test/test.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>

using namespace statusbar;

TEST(statusbar_safe_arith, can_multiply_small_values_succeeds)
{
    EXPECT_TRUE(can_multiply<size_t>(0, 0));
    EXPECT_TRUE(can_multiply<size_t>(1, 0));
    EXPECT_TRUE(can_multiply<size_t>(0, 1));
    EXPECT_TRUE(can_multiply<size_t>(123, 456));
}

TEST(statusbar_safe_arith, can_multiply_at_max_succeeds)
{
    EXPECT_TRUE(can_multiply<size_t>(std::numeric_limits<size_t>::max(), 0));
    EXPECT_TRUE(can_multiply<size_t>(std::numeric_limits<size_t>::max(), 1));
    EXPECT_TRUE(can_multiply<size_t>(0, std::numeric_limits<size_t>::max()));
    EXPECT_TRUE(can_multiply<size_t>(1, std::numeric_limits<size_t>::max()));
}

TEST(statusbar_safe_arith, can_multiply_overflow_detected)
{
    EXPECT_FALSE(can_multiply<size_t>(std::numeric_limits<size_t>::max(), 2));
    EXPECT_FALSE(can_multiply<size_t>(2, std::numeric_limits<size_t>::max()));
    EXPECT_FALSE(can_multiply<uint32_t>(0x10000U, 0x10000U));  // 2^16 * 2^16 = 2^32
    EXPECT_FALSE(can_multiply<uint16_t>(0x100U, 0x100U));      // 2^8 * 2^8 = 2^16
}

TEST(statusbar_safe_arith, can_multiply_boundary)
{
    constexpr auto max32 = std::numeric_limits<uint32_t>::max();
    EXPECT_TRUE(can_multiply<uint32_t>(max32 / 7, 7));
    EXPECT_FALSE(can_multiply<uint32_t>(max32 / 7 + 1, 7));
}

TEST(statusbar_safe_arith, can_add_small_values_succeeds)
{
    EXPECT_TRUE(can_add<size_t>(0, 0));
    EXPECT_TRUE(can_add<size_t>(1, 2));
    EXPECT_TRUE(can_add<size_t>(123, 456));
}

TEST(statusbar_safe_arith, can_add_at_max_succeeds)
{
    constexpr auto max = std::numeric_limits<size_t>::max();
    EXPECT_TRUE(can_add<size_t>(max, 0));
    EXPECT_TRUE(can_add<size_t>(0, max));
    EXPECT_TRUE(can_add<size_t>(max - 1, 1));
    EXPECT_TRUE(can_add<size_t>(1, max - 1));
}

TEST(statusbar_safe_arith, can_add_overflow_detected)
{
    constexpr auto max = std::numeric_limits<size_t>::max();
    EXPECT_FALSE(can_add<size_t>(max, 1));
    EXPECT_FALSE(can_add<size_t>(1, max));
    EXPECT_FALSE(can_add<size_t>(max, max));
    EXPECT_FALSE(can_add<uint32_t>(std::numeric_limits<uint32_t>::max(), 1));
    EXPECT_FALSE(can_add<uint16_t>(std::numeric_limits<uint16_t>::max(), 1));
}

TEST(statusbar_safe_arith, constexpr_evaluable)
{
    static_assert(can_multiply<size_t>(7, 8));
    static_assert(!can_multiply<uint16_t>(0x100U, 0x100U));
    static_assert(can_add<size_t>(10, 20));
    static_assert(!can_add<uint16_t>(std::numeric_limits<uint16_t>::max(), 1));
}

TEST(statusbar_safe_arith, can_subtract_unsigned_stops_at_zero)
{
    static_assert(can_subtract<uint32_t>(5, 5));
    static_assert(can_subtract<uint32_t>(5, 4));
    static_assert(!can_subtract<uint32_t>(4, 5));
    static_assert(!can_subtract<size_t>(0, 1));
}

//
// Signed integers
//

namespace {

constexpr int64_t I64_MAX = std::numeric_limits<int64_t>::max();
constexpr int64_t I64_MIN = std::numeric_limits<int64_t>::min();

[[nodiscard]] constexpr auto fits_int8(int const value) noexcept -> bool
{
    return value >= std::numeric_limits<int8_t>::min() && value <= std::numeric_limits<int8_t>::max();
}

/// How many of the three checks disagree with exact arithmetic for one pair
/// of 8-bit values, counting the builtin forms and the portable ones.
[[nodiscard]] constexpr auto disagreements(int8_t const a, int8_t const b) noexcept -> int
{
    int const wide_a = a;
    int const wide_b = b;
    return static_cast<int>(can_add(a, b) != fits_int8(wide_a + wide_b)) +
        static_cast<int>(can_subtract(a, b) != fits_int8(wide_a - wide_b)) +
        static_cast<int>(can_multiply(a, b) != fits_int8(wide_a * wide_b)) +
        static_cast<int>(safe_arith_detail::signed_can_add(a, b) != fits_int8(wide_a + wide_b)) +
        static_cast<int>(safe_arith_detail::signed_can_subtract(a, b) != fits_int8(wide_a - wide_b)) +
        static_cast<int>(safe_arith_detail::signed_can_multiply(a, b) != fits_int8(wide_a * wide_b));
}

}  // namespace

TEST(statusbar_safe_arith, signed_add_at_both_ends)
{
    static_assert(can_add(I64_MAX - 1, int64_t{1}));
    static_assert(!can_add(I64_MAX, int64_t{1}));
    static_assert(can_add(I64_MIN + 1, int64_t{-1}));
    static_assert(!can_add(I64_MIN, int64_t{-1}));
    static_assert(can_add(I64_MAX, I64_MIN));  // opposite signs always fit
    static_assert(!can_add<int16_t>(32'767, 1));
}

TEST(statusbar_safe_arith, signed_subtract_at_both_ends)
{
    static_assert(can_subtract(I64_MIN + 1, int64_t{1}));
    static_assert(!can_subtract(I64_MIN, int64_t{1}));
    static_assert(can_subtract(I64_MAX - 1, int64_t{-1}));
    static_assert(!can_subtract(I64_MAX, int64_t{-1}));
    static_assert(!can_subtract(int64_t{0}, I64_MIN));  // the most negative value has no negation
    static_assert(can_subtract(int64_t{-1}, I64_MIN));
}

TEST(statusbar_safe_arith, signed_multiply_at_both_ends)
{
    static_assert(can_multiply(int64_t{1} << 31, int64_t{1} << 31));     // 2^62 fits
    static_assert(!can_multiply(int64_t{1} << 32, int64_t{1} << 31));    // 2^63 does not
    static_assert(can_multiply(-(int64_t{1} << 32), int64_t{1} << 31));  // -2^63 does
    static_assert(!can_multiply(I64_MIN, int64_t{-1}));
    static_assert(!can_multiply(int64_t{-1}, I64_MIN));
    static_assert(can_multiply(I64_MAX, int64_t{-1}));
    static_assert(can_multiply(I64_MIN, int64_t{0}));
}

TEST(statusbar_safe_arith, the_portable_signed_forms_agree_at_64_bits)
{
    using namespace safe_arith_detail;
    static_assert(signed_can_add(I64_MAX - 1, int64_t{1}) && !signed_can_add(I64_MAX, int64_t{1}));
    static_assert(signed_can_add(I64_MIN + 1, int64_t{-1}) && !signed_can_add(I64_MIN, int64_t{-1}));
    static_assert(signed_can_subtract(I64_MIN + 1, int64_t{1}) && !signed_can_subtract(I64_MIN, int64_t{1}));
    static_assert(signed_can_subtract(int64_t{-1}, I64_MIN) && !signed_can_subtract(int64_t{0}, I64_MIN));
    static_assert(
        signed_can_multiply(int64_t{1} << 31, int64_t{1} << 31) && !signed_can_multiply(int64_t{1} << 32, int64_t{1} << 31));
    static_assert(signed_can_multiply(-(int64_t{1} << 32), int64_t{1} << 31) && !signed_can_multiply(I64_MIN, int64_t{-1}));
    static_assert(signed_can_multiply(I64_MAX, int64_t{-1}) && !signed_can_multiply(int64_t{-1}, I64_MIN));
}

TEST(statusbar_safe_arith, every_pair_of_8_bit_values_is_answered_as_exact_arithmetic_answers)
{
    // All 65 536 pairs, three operations, the builtin form and the portable one.
    int wrong = 0;
    for (int a = -128; a <= 127; ++a) {
        for (int b = -128; b <= 127; ++b) {
            wrong += disagreements(static_cast<int8_t>(a), static_cast<int8_t>(b));
        }
    }
    EXPECT_EQ(wrong, 0);
}

TEST_MAIN(statusbar_safe_arith, safe_arith_test)
