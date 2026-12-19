// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#pragma once

/// The seed a unit test gives to code that draws random values.
///
/// Such code is told its seed (see SeededRandom): it reads no random source.
/// A test that does not care which values are drawn, only that the code is
/// right for any of them, passes test::seed(). The run is then the same every
/// time, and the whole test suite can be run again under another seed by
/// setting STATUSBAR_TEST_SEED:
///
///     STATUSBAR_TEST_SEED=7 ctest
///
/// A test that expects one particular drawn value names its own seed as a
/// literal instead, because another seed would rightly give another value.

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <string_view>

namespace statusbar::test {

/// The seed used when the environment names none.
inline constexpr uint64_t DEFAULT_SEED = 0x5EED'5EED'5EED'5EEDULL;

/// @p text as a decimal number that fits 64 bits, when it is one and nothing else.
[[nodiscard]] inline auto seed_from_text(std::string_view const text) -> std::optional<uint64_t>
{
    uint64_t value = 0;
    auto const [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    bool const all_of_it = error == std::errc{} && end == text.data() + text.size();
    return all_of_it ? std::optional{value} : std::nullopt;
}

/// STATUSBAR_TEST_SEED as a decimal number, else DEFAULT_SEED. A value that is
/// not a decimal number that fits ends the test run with a message: a run
/// under a seed nobody asked for would look like a pass.
[[nodiscard]] inline auto seed() -> uint64_t
{
    char const* const told = std::getenv("STATUSBAR_TEST_SEED");
    if (told == nullptr || *told == '\0') {
        return DEFAULT_SEED;
    }
    auto const value = seed_from_text(told);
    if (!value.has_value()) {
        std::fprintf(stderr, "STATUSBAR_TEST_SEED=\"%s\" is not a decimal number that fits 64 bits\n", told);
        std::abort();
    }
    return *value;
}

}  // namespace statusbar::test
