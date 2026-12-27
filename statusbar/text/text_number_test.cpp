// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/text/text_number.hpp"

#include "statusbar/test/test.hpp"

#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

using namespace statusbar;
using text::Digits;
using text::real_number;
using text::whole_number;

TEST(text_number, a_decimal_text_gives_its_number)
{
    EXPECT_EQ(whole_number<int>("0"), std::optional<int>{0});
    EXPECT_EQ(whole_number<int>("42"), std::optional<int>{42});
    EXPECT_EQ(whole_number<int>("-5"), std::optional<int>{-5});
    EXPECT_EQ(whole_number<uint64_t>("18446744073709551615"), std::optional<uint64_t>{std::numeric_limits<uint64_t>::max()});
    EXPECT_EQ(whole_number<int64_t>("-9223372036854775808"), std::optional<int64_t>{std::numeric_limits<int64_t>::min()});
}

TEST(text_number, a_text_that_is_not_wholly_a_number_gives_nothing)
{
    EXPECT_FALSE(whole_number<int>("").has_value());
    EXPECT_FALSE(whole_number<int>("abc").has_value());
    EXPECT_FALSE(whole_number<int>("5x").has_value());
    EXPECT_FALSE(whole_number<int>("1.5").has_value());
    EXPECT_FALSE(whole_number<int>(" 5").has_value());
    EXPECT_FALSE(whole_number<int>("5 ").has_value());
    EXPECT_FALSE(whole_number<int>("+5").has_value());
    EXPECT_FALSE(whole_number<int>("-").has_value());
    EXPECT_FALSE(whole_number<int>(std::string_view{"5\0", 2}).has_value());
}

TEST(text_number, a_number_outside_the_type_gives_nothing)
{
    EXPECT_EQ(whole_number<uint8_t>("255"), std::optional<uint8_t>{uint8_t{255}});
    EXPECT_FALSE(whole_number<uint8_t>("256").has_value());
    EXPECT_FALSE(whole_number<uint32_t>("-5").has_value());
    EXPECT_FALSE(whole_number<uint16_t>("70000").has_value());
    EXPECT_EQ(whole_number<int8_t>("-128"), std::optional<int8_t>{int8_t{-128}});
    EXPECT_FALSE(whole_number<int8_t>("-129").has_value());
    EXPECT_FALSE(whole_number<uint64_t>("18446744073709551616").has_value());
}

TEST(text_number, hex_digits_are_read_with_or_without_their_prefix)
{
    EXPECT_EQ(whole_number<uint32_t>("ff", Digits::hex), std::optional<uint32_t>{255U});
    EXPECT_EQ(whole_number<uint32_t>("0xff", Digits::hex), std::optional<uint32_t>{255U});
    EXPECT_EQ(whole_number<uint32_t>("0XFF", Digits::hex), std::optional<uint32_t>{255U});
    EXPECT_EQ(whole_number<uint64_t>("001CABAC0F001009", Digits::hex), std::optional<uint64_t>{0x001CABAC0F001009ULL});
    EXPECT_FALSE(whole_number<uint32_t>("0x", Digits::hex).has_value());
    EXPECT_FALSE(whole_number<uint32_t>("0xg", Digits::hex).has_value());
    EXPECT_FALSE(whole_number<uint32_t>("0x0x1", Digits::hex).has_value());
    EXPECT_FALSE(whole_number<int32_t>("-ff", Digits::hex).has_value());
    EXPECT_FALSE(whole_number<int32_t>("0x-ff", Digits::hex).has_value());
    EXPECT_FALSE(whole_number<uint8_t>("100", Digits::hex).has_value());
}

TEST(text_number, a_prefix_chooses_hex_and_a_leading_zero_does_not_choose_octal)
{
    EXPECT_EQ(whole_number<uint32_t>("10", Digits::by_prefix), std::optional<uint32_t>{10U});
    EXPECT_EQ(whole_number<uint32_t>("0x10", Digits::by_prefix), std::optional<uint32_t>{16U});
    EXPECT_EQ(whole_number<uint32_t>("010", Digits::by_prefix), std::optional<uint32_t>{10U});
    EXPECT_EQ(whole_number<int32_t>("-10", Digits::by_prefix), std::optional<int32_t>{-10});
    EXPECT_FALSE(whole_number<uint32_t>("0x", Digits::by_prefix).has_value());
    EXPECT_FALSE(whole_number<uint32_t>("ff", Digits::by_prefix).has_value());
}

TEST(text_number, decimal_digits_take_no_hex_prefix)
{
    EXPECT_FALSE(whole_number<uint32_t>("0x10").has_value());
    EXPECT_FALSE(whole_number<uint32_t>("ff").has_value());
}

TEST(text_number, the_choice_of_hex_follows_the_digits_asked_for_and_the_prefix)
{
    EXPECT_TRUE(text::detail::has_hex_prefix("0x"));
    EXPECT_TRUE(text::detail::has_hex_prefix("0X1"));
    EXPECT_FALSE(text::detail::has_hex_prefix("0"));
    EXPECT_FALSE(text::detail::has_hex_prefix("x0"));
    EXPECT_FALSE(text::detail::reads_hex(Digits::decimal, false));
    EXPECT_FALSE(text::detail::reads_hex(Digits::decimal, true));
    EXPECT_TRUE(text::detail::reads_hex(Digits::hex, false));
    EXPECT_TRUE(text::detail::reads_hex(Digits::hex, true));
    EXPECT_FALSE(text::detail::reads_hex(Digits::by_prefix, false));
    EXPECT_TRUE(text::detail::reads_hex(Digits::by_prefix, true));
}

TEST(text_number, a_whole_number_is_read_at_compile_time)
{
    static_assert(whole_number<uint16_t>("48000") == std::optional<uint16_t>{uint16_t{48000}});
    static_assert(!whole_number<uint16_t>("96000").has_value());
    EXPECT_TRUE(true);
}

TEST(text_number, a_real_text_gives_its_number)
{
    EXPECT_EQ(real_number("0"), std::optional<double>{0.0});
    EXPECT_EQ(real_number("1.5"), std::optional<double>{1.5});
    EXPECT_EQ(real_number("-2"), std::optional<double>{-2.0});
    EXPECT_EQ(real_number("1e3"), std::optional<double>{1000.0});
    EXPECT_EQ(real_number("23.976"), std::optional<double>{23.976});
}

TEST(text_number, a_text_that_is_not_wholly_a_real_number_gives_nothing)
{
    EXPECT_FALSE(real_number("").has_value());
    EXPECT_FALSE(real_number("abc").has_value());
    EXPECT_FALSE(real_number("1.5xyz").has_value());
    EXPECT_FALSE(real_number(" 1").has_value());
    EXPECT_FALSE(real_number("1 ").has_value());
    EXPECT_FALSE(real_number("+1").has_value());
    EXPECT_FALSE(real_number("\t1").has_value());
    EXPECT_FALSE(real_number(std::string_view{
                                 "1\0"
                                 "5",
                                 3})
                     .has_value());
}

TEST(text_number, a_real_number_that_is_not_finite_gives_nothing)
{
    EXPECT_FALSE(real_number("1e999").has_value());
    EXPECT_FALSE(real_number("-1e999").has_value());
    EXPECT_FALSE(real_number("inf").has_value());
    EXPECT_FALSE(real_number("-infinity").has_value());
    EXPECT_FALSE(real_number("nan").has_value());
}

TEST_MAIN(statusbar_text, text_number_test)
