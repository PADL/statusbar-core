#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include <concepts>
#include <limits>

namespace statusbar {

#if defined(__has_builtin)
#    if __has_builtin(__builtin_mul_overflow) && __has_builtin(__builtin_add_overflow) && __has_builtin(__builtin_sub_overflow)
#        define STATUSBAR_SAFE_ARITH_HAS_BUILTINS 1
#    endif
#endif
#ifndef STATUSBAR_SAFE_ARITH_HAS_BUILTINS
#    define STATUSBAR_SAFE_ARITH_HAS_BUILTINS 0
#endif

/// True iff `a * b` is representable in `T` without overflow. `T` must be
/// an unsigned integer type. Use to guard subsequent `a * b` arithmetic
/// when `a` and `b` come from untrusted input (wire-format size/count
/// fields, file headers, etc.).
template <std::unsigned_integral T>
[[nodiscard]] constexpr auto can_multiply(T a, T b) noexcept -> bool
{
#if STATUSBAR_SAFE_ARITH_HAS_BUILTINS
    T out{};
    return !__builtin_mul_overflow(a, b, &out);
#else
    return b == T{0} || a <= std::numeric_limits<T>::max() / b;
#endif
}

/// True iff `a + b` is representable in `T` without overflow. `T` must be
/// an unsigned integer type.
template <std::unsigned_integral T>
[[nodiscard]] constexpr auto can_add(T a, T b) noexcept -> bool
{
#if STATUSBAR_SAFE_ARITH_HAS_BUILTINS
    T out{};
    return !__builtin_add_overflow(a, b, &out);
#else
    return a <= std::numeric_limits<T>::max() - b;
#endif
}

/// True iff `a - b` is representable in `T` without wrapping below zero.
/// `T` must be an unsigned integer type.
template <std::unsigned_integral T>
[[nodiscard]] constexpr auto can_subtract(T a, T b) noexcept -> bool
{
    return a >= b;
}

//
// Signed integers
//
// A time, a delta and a rate offset are signed, so that math on them has the
// sign it would have on paper. Signed overflow is undefined behaviour: these
// say beforehand whether the result fits, and the caller then does the
// arithmetic knowing it does.
//

namespace safe_arith_detail {

/// The portable forms of the signed checks: comparisons against the type's
/// limits and no builtin. They are compiled on every compiler, so the tests
/// drive them where the builtins are used too.
template <std::signed_integral T>
[[nodiscard]] constexpr auto signed_can_add(T a, T b) noexcept -> bool
{
    constexpr T MAX = std::numeric_limits<T>::max();
    constexpr T MIN = std::numeric_limits<T>::min();
    return b >= T{0} ? a <= MAX - b : a >= MIN - b;
}

template <std::signed_integral T>
[[nodiscard]] constexpr auto signed_can_subtract(T a, T b) noexcept -> bool
{
    constexpr T MAX = std::numeric_limits<T>::max();
    constexpr T MIN = std::numeric_limits<T>::min();
    return b >= T{0} ? a >= MIN + b : a <= MAX + b;
}

/// Whether `a * b` fits, for factors that are neither 0 nor -1: every
/// division here is then defined.
template <std::signed_integral T>
[[nodiscard]] constexpr auto signed_product_fits(T a, T b) noexcept -> bool
{
    constexpr T MAX = std::numeric_limits<T>::max();
    constexpr T MIN = std::numeric_limits<T>::min();
    if ((a > T{0}) == (b > T{0})) {
        return a > T{0} ? a <= MAX / b : a >= MAX / b;
    }
    return a > T{0} ? b >= MIN / a : a >= MIN / b;
}

template <std::signed_integral T>
[[nodiscard]] constexpr auto signed_can_multiply(T a, T b) noexcept -> bool
{
    if (a == T{0} || b == T{0}) {
        return true;
    }
    if (a == T{-1} || b == T{-1}) {
        // Only the most negative value has no negation.
        return (a == T{-1} ? b : a) != std::numeric_limits<T>::min();
    }
    return signed_product_fits(a, b);
}

}  // namespace safe_arith_detail

/// True iff `a + b` is representable in the signed type `T`.
template <std::signed_integral T>
[[nodiscard]] constexpr auto can_add(T a, T b) noexcept -> bool
{
#if STATUSBAR_SAFE_ARITH_HAS_BUILTINS
    T out{};
    return !__builtin_add_overflow(a, b, &out);
#else
    return safe_arith_detail::signed_can_add(a, b);
#endif
}

/// True iff `a - b` is representable in the signed type `T`.
template <std::signed_integral T>
[[nodiscard]] constexpr auto can_subtract(T a, T b) noexcept -> bool
{
#if STATUSBAR_SAFE_ARITH_HAS_BUILTINS
    T out{};
    return !__builtin_sub_overflow(a, b, &out);
#else
    return safe_arith_detail::signed_can_subtract(a, b);
#endif
}

/// True iff `a * b` is representable in the signed type `T`.
template <std::signed_integral T>
[[nodiscard]] constexpr auto can_multiply(T a, T b) noexcept -> bool
{
#if STATUSBAR_SAFE_ARITH_HAS_BUILTINS
    T out{};
    return !__builtin_mul_overflow(a, b, &out);
#else
    return safe_arith_detail::signed_can_multiply(a, b);
#endif
}

}  // namespace statusbar
