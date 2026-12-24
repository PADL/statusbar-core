// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file params_required_test.cpp
/// @brief A Required member has to be given, and holds what it was given.

#include "statusbar/params/params_required.hpp"

#include "statusbar/test/test.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <type_traits>

using statusbar::params::Required;

namespace {

struct Two
{
    Required<uint32_t> rate;
    Required<int*> sink;
};

template <typename T>
concept MadeFromBoth = requires(int* sink) { T{.rate = 48'000, .sink = sink}; };
template <typename T>
concept MadeWithoutTheSink = requires { T{.rate = 48'000}; };
template <typename T>
concept MadeWithoutTheRate = requires(int* sink) { T{.sink = sink}; };
template <typename T>
concept MadeFromNothing = requires { T{}; };

// A struct of Required members is made only with every one of them given.
static_assert(MadeFromBoth<Two>);
static_assert(!MadeWithoutTheSink<Two>);
static_assert(!MadeWithoutTheRate<Two>);
static_assert(!MadeFromNothing<Two>);
static_assert(!std::is_default_constructible_v<Required<uint32_t>>);
static_assert(!std::is_default_constructible_v<Required<std::optional<uint16_t>>>);

}  // namespace

TEST(statusbar_params, a_member_holds_what_it_was_given)
{
    int level = 7;
    Two const two{.rate = 48'000, .sink = &level};
    EXPECT_EQ(two.rate.value, uint32_t{48'000});
    EXPECT_TRUE(two.sink.value == &level);
}

TEST(statusbar_params, a_pointer_member_is_given_no_object_by_name)
{
    Two const two{.rate = 96'000, .sink = nullptr};
    EXPECT_EQ(two.rate.value, uint32_t{96'000});
    EXPECT_TRUE(two.sink.value == nullptr);
}

TEST(statusbar_params, an_optional_member_is_given_its_empty_value_by_name)
{
    struct One
    {
        Required<std::optional<uint16_t>> index;
    };
    One const none{.index = std::optional<uint16_t>{}};
    One const some{.index = std::optional<uint16_t>{3}};
    EXPECT_FALSE(none.index.value.has_value());
    EXPECT_TRUE(some.index.value == uint16_t{3});
}

// A member is given as an object of another class its type is made from without a cast, and not
// as one that takes a cast.
static_assert(std::is_convertible_v<std::chrono::microseconds, Required<std::chrono::nanoseconds>>);
static_assert(std::is_convertible_v<std::nullopt_t, Required<std::optional<uint16_t>>>);
static_assert(std::is_convertible_v<uint16_t, Required<std::optional<uint16_t>>>);
static_assert(!std::is_convertible_v<std::chrono::nanoseconds, Required<std::chrono::microseconds>>);
static_assert(!std::is_convertible_v<int64_t, Required<std::chrono::nanoseconds>>);
static_assert(!std::is_constructible_v<Required<std::chrono::nanoseconds>, int64_t>);

TEST(statusbar_params, a_member_is_given_as_another_class_its_type_is_made_from)
{
    struct Timing
    {
        Required<std::chrono::nanoseconds> period;
        Required<std::optional<uint16_t>> core;
        std::chrono::nanoseconds compensation{0};
    };
    Timing const timing{.period = std::chrono::microseconds{125}, .core = std::nullopt};
    EXPECT_EQ(timing.period.value.count(), int64_t{125'000});
    EXPECT_FALSE(timing.core.value.has_value());
    EXPECT_EQ(timing.compensation.count(), int64_t{0});
    Timing const same{.period = std::chrono::nanoseconds{7}, .core = uint16_t{2}};
    EXPECT_EQ(same.period.value.count(), int64_t{7});
    EXPECT_TRUE(same.core.value == uint16_t{2});
}

TEST_MAIN(statusbar_params, params_required_test)
