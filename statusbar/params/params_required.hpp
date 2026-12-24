#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file params_required.hpp
/// @brief A member of a parameter struct that has to be given.
///
/// A struct of named parameters is made with designated initializers, and a member left out of
/// those takes its default without a word. Required<T> has no default: a struct made without one
/// of these members does not compile.

#include <concepts>
#include <type_traits>
#include <utility>

namespace statusbar::params {

/// One parameter of type T that has to be given where its struct is made, and read as `.value`.
/// It is given as the bare value, as a function parameter of type T is: `.rate = 48'000`,
/// `.sink = nullptr`, `.period = std::chrono::microseconds{125}` for a T of nanoseconds,
/// `.index = 3` or `.index = std::nullopt` for a T of an optional.
template <typename T>
struct Required
{
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions) given as the bare value
    constexpr Required(T given) noexcept(std::is_nothrow_move_constructible_v<T>)
        : value{std::move(given)}
    {}

    /// Given as a value of another type that T is made from without a cast, where T or that type
    /// is a class. The language takes one conversion of a class at a time, and to a Required is
    /// one already, so this constructor makes the T itself.
    template <typename U>
        requires(
            (std::is_class_v<std::remove_cvref_t<U>> || std::is_class_v<T>) && (!std::same_as<std::remove_cvref_t<U>, T>) &&
            (!std::same_as<std::remove_cvref_t<U>, Required>) && (std::convertible_to<U, T>))
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,bugprone-forwarding-reference-overload)
    constexpr Required(U&& given) noexcept(std::is_nothrow_constructible_v<T, U>)
        : value(std::forward<U>(given))
    {}

    T value;
};

}  // namespace statusbar::params
