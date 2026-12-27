#pragma once
// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The number a text holds, for text that comes from outside the program: a
/// command line, a file, a request.
///
/// Each function takes the whole text or none of it. An empty text, a space,
/// a leading '+', text after the number and a number outside the type asked
/// for all give nothing, so a caller cannot go on with a part of what was
/// written, and no function here throws for what the text holds.

#include <charconv>
#include <cmath>
#include <concepts>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

namespace statusbar::text {

/// How the digits of a whole number are written.
enum class Digits : uint8_t
{
    decimal,    ///< Decimal digits, after a '-' for a number below zero.
    hex,        ///< Hex digits, with or without "0x" before them.
    by_prefix,  ///< Hex digits after "0x", decimal digits otherwise. A leading zero is not octal.
};

/// The whole number types from_chars() reads.
template <typename T>
concept WholeNumber = std::integral<T> && requires(char const* text, T& value) { std::from_chars(text, text, value, 10); };

namespace detail {

/// True when the text starts with "0x" or "0X".
[[nodiscard]] constexpr auto has_hex_prefix(std::string_view const text) noexcept -> bool
{
    return text.starts_with("0x") || text.starts_with("0X");
}

/// True when the digits of a text are to be read as hex.
[[nodiscard]] constexpr auto reads_hex(Digits const digits, bool const prefixed) noexcept -> bool
{
    return (digits == Digits::hex) || ((digits == Digits::by_prefix) && prefixed);
}

/// The number all of `body` holds in `base`, with nothing before or after it.
template <WholeNumber T>
[[nodiscard]] constexpr auto digits_of(std::string_view const body, int const base) noexcept -> std::optional<T>
{
    T value{};
    char const* const first = std::to_address(body.begin());
    char const* const last = std::to_address(body.end());
    auto const read = std::from_chars(first, last, value, base);
    return ((read.ec == std::errc{}) && (read.ptr == last)) ? std::optional<T>{value} : std::nullopt;
}

}  // namespace detail

/// The whole number a text holds.
///
/// Nothing for an empty text, for anything before or after the digits, and
/// for a number T does not hold: "-5" is nothing for an unsigned T, and so is
/// "256" for a uint8_t. Hex digits take no sign.
///
/// @tparam T The type of the number.
/// @param text All of the text that was given.
/// @param digits How the digits are written.
template <WholeNumber T>
[[nodiscard]] constexpr auto whole_number(std::string_view const text, Digits const digits = Digits::decimal) noexcept
    -> std::optional<T>
{
    bool const prefixed = detail::has_hex_prefix(text);
    if (!detail::reads_hex(digits, prefixed)) {
        return detail::digits_of<T>(text, 10);
    }
    std::string_view const body = prefixed ? text.substr(2) : text;
    return body.starts_with('-') ? std::nullopt : detail::digits_of<T>(body, 16);
}

/// The real number a text holds.
///
/// Nothing for an empty text, for anything before or after the number, and
/// for a number a double does not hold as a finite value: "1e999", "inf" and
/// "nan" are nothing.
///
/// @param text All of the text that was given.
[[nodiscard]] inline auto real_number(std::string_view const text) -> std::optional<double>
{
    // strtod() passes over spaces and a '+' before a number; neither is part of one here.
    if (text.empty() || (text.find_first_of(" \t\n\v\f\r+") == 0)) {
        return std::nullopt;
    }
    std::string const terminated{text};
    char* stop = nullptr;  // NOLINT(misc-const-correctness) - modified by strtod
    double const value = std::strtod(terminated.c_str(), &stop);
    bool const whole = (stop == (terminated.c_str() + terminated.size()));
    return (whole && std::isfinite(value)) ? std::optional<double>{value} : std::nullopt;
}

}  // namespace statusbar::text
