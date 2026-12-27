// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/buffer/buffer_proven_span.hpp"

#include "statusbar/buffer/buffer_protocol.hpp"
#include "statusbar/test/test.hpp"

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <type_traits>
#include <vector>

using namespace statusbar;

namespace {

// A header as it lies on a wire: eight octets, packed by its own layout.
struct ProbeHeader
{
    static constexpr size_t LENGTH = 8;
    uint8_t kind{0};
    uint8_t code{0};
    std::array<uint8_t, 2> check{};
    std::array<uint8_t, 4> body{};
};
static_assert(sizeof(ProbeHeader) == ProbeHeader::LENGTH);

// What can be asked of a proven span, each as a question the compiler answers.
template <typename Span, size_t Offset, size_t Count>
concept HasPart = requires(Span span) { span.template part<Offset, Count>(); };
template <typename Span, size_t Count>
concept HasFirst = requires(Span span) { span.template first<Count>(); };
template <typename Span, size_t Count>
concept HasLast = requires(Span span) { span.template last<Count>(); };
template <typename Span, size_t Offset>
concept HasFrom = requires(Span span) { span.template from<Offset>(); };
template <typename T, typename Span>
concept LoadsFrom = requires(Span span) { protocol::load<T>(span); };
template <typename T, typename Span>
concept StoresTo = requires(Span span, T const& value) { protocol::store(span, value); };

constexpr std::array<uint8_t, 8> COUNTED{0, 1, 2, 3, 4, 5, 6, 7};

}  // namespace

template <>
struct statusbar::traits::is_serializable_wire_fixed_struct<ProbeHeader> : std::true_type
{};

TEST(buffer_proven_span, a_buffer_too_short_gives_nothing)
{
    std::vector<uint8_t> const octets(7, uint8_t{0xAA});
    EXPECT_FALSE(ProvenSpan<8>::of(octets).has_value());
    EXPECT_FALSE(ProvenSpan<1>::of(std::span<uint8_t const>{}).has_value());
    EXPECT_FALSE(ProvenSpan<8>::of(std::span<uint8_t const>{octets}.first(0)).has_value());
}

TEST(buffer_proven_span, a_buffer_long_enough_gives_its_first_octets)
{
    std::vector<uint8_t> const octets{0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    auto const exact = ProvenSpan<10>::of(octets);
    auto const shorter = ProvenSpan<4>::of(octets);
    EXPECT_TRUE(exact.has_value());
    EXPECT_TRUE(shorter.has_value());
    EXPECT_TRUE(exact->data() == octets.data());
    EXPECT_TRUE(shorter->data() == octets.data());
    EXPECT_EQ(shorter->size(), size_t{4});
    EXPECT_EQ(shorter->span().size(), size_t{4});
    EXPECT_TRUE(ProvenSpan<0>::of(std::span<uint8_t const>{}).has_value());
}

TEST(buffer_proven_span, the_test_of_a_length_is_made_at_compile_time_for_a_constant)
{
    static_assert(ProvenSpan<8>::of(COUNTED).has_value());
    static_assert(!ProvenSpan<9>::of(COUNTED).has_value());
    static_assert(ProvenSpan<8>{COUNTED}.part<2, 4>().span()[0] == uint8_t{2});
    EXPECT_TRUE(true);
}

TEST(buffer_proven_span, only_the_test_or_storage_of_a_stated_length_makes_one)
{
    static_assert(!std::default_initializable<ProvenSpan<8>>);
    static_assert(!std::constructible_from<ProvenSpan<8>, std::span<uint8_t const>>);
    static_assert(!std::constructible_from<ProvenSpan<8>, std::span<uint8_t const, 8>>);
    static_assert(!std::constructible_from<ProvenSpan<8>, uint8_t const*>);
    static_assert(!std::constructible_from<ProvenSpan<8>, std::vector<uint8_t> const&>);
    static_assert(!std::constructible_from<ProvenSpan<8>, ProvenSpan<16>>);
    static_assert(!std::constructible_from<ProvenSpan<8>, ProvenSpan<4>>);
    static_assert(std::constructible_from<ProvenSpan<8>, std::array<uint8_t, 8> const&>);
    static_assert(std::constructible_from<ProvenSpan<8>, std::array<uint8_t, 16>&>);
    static_assert(!std::constructible_from<ProvenSpan<8>, std::array<uint8_t, 7> const&>);
    static_assert(!std::constructible_from<ProvenSpan<8>, std::array<uint8_t, 8>&&>);
    static_assert(!std::convertible_to<std::array<uint8_t, 8> const&, ProvenSpan<8>>);
    EXPECT_TRUE(true);
}

TEST(buffer_proven_span, octets_that_are_only_read_give_no_view_that_writes)
{
    static_assert(std::constructible_from<ProvenMutableSpan<8>, std::array<uint8_t, 8>&>);
    static_assert(!std::constructible_from<ProvenMutableSpan<8>, std::array<uint8_t, 8> const&>);
    static_assert(std::convertible_to<ProvenMutableSpan<8>, ProvenSpan<8>>);
    static_assert(!std::constructible_from<ProvenMutableSpan<8>, ProvenSpan<8>>);
    static_assert(std::same_as<decltype(ProvenMutableSpan<8>::of(std::span<uint8_t>{})), std::optional<ProvenMutableSpan<8>>>);

    std::array<uint8_t, 8> storage{};
    ProvenMutableSpan<8> const writable{storage};
    ProvenSpan<8> const readable = writable;
    writable.span()[3] = uint8_t{0x5A};
    EXPECT_EQ(readable.span()[3], uint8_t{0x5A});
}

TEST(buffer_proven_span, an_array_gives_a_view_of_all_of_it)
{
    std::array<uint8_t, 6> storage{1, 2, 3, 4, 5, 6};
    std::array<uint8_t, 6> const fixed{1, 2, 3, 4, 5, 6};
    static_assert(std::same_as<decltype(BasicProvenSpan{storage}), ProvenMutableSpan<6>>);
    static_assert(std::same_as<decltype(BasicProvenSpan{fixed}), ProvenSpan<6>>);
    EXPECT_TRUE(BasicProvenSpan{storage}.data() == storage.data());
    EXPECT_TRUE(BasicProvenSpan{fixed}.data() == fixed.data());
}

TEST(buffer_proven_span, a_part_that_fits_is_given_and_one_that_does_not_fit_does_not_compile)
{
    static_assert(HasPart<ProvenSpan<8>, 0, 8>);
    static_assert(HasPart<ProvenSpan<8>, 6, 2>);
    static_assert(HasPart<ProvenSpan<8>, 8, 0>);
    static_assert(!HasPart<ProvenSpan<8>, 6, 4>);
    static_assert(!HasPart<ProvenSpan<8>, 0, 9>);
    static_assert(!HasPart<ProvenSpan<8>, 9, 0>);
    static_assert(!HasPart<ProvenSpan<8>, std::numeric_limits<size_t>::max(), 2>);
    static_assert(!HasPart<ProvenSpan<8>, 2, std::numeric_limits<size_t>::max()>);
    static_assert(HasFirst<ProvenSpan<8>, 8> && (!HasFirst<ProvenSpan<8>, 9>));
    static_assert(HasLast<ProvenSpan<8>, 8> && (!HasLast<ProvenSpan<8>, 9>));
    static_assert(HasFrom<ProvenSpan<8>, 8> && (!HasFrom<ProvenSpan<8>, 9>));

    ProvenSpan<8> const all{COUNTED};
    EXPECT_TRUE((all.part<6, 2>().data() == (COUNTED.data() + 6)));
    EXPECT_EQ((all.part<2, 4>().span()[3]), uint8_t{5});
    EXPECT_EQ((all.first<3>().span()[2]), uint8_t{2});
    EXPECT_EQ((all.last<3>().span()[0]), uint8_t{5});
    EXPECT_EQ((all.from<5>().span()[0]), uint8_t{5});
    EXPECT_EQ((all.from<5>().size()), size_t{3});
}

TEST(buffer_proven_span, the_fit_of_a_part_holds_at_each_end)
{
    static_assert(traits::part_fits_v<0, 0, 0>);
    static_assert(traits::part_fits_v<0, 4, 4>);
    static_assert(traits::part_fits_v<4, 0, 4>);
    static_assert(traits::part_fits_v<1, 3, 4>);
    static_assert(!traits::part_fits_v<1, 4, 4>);
    static_assert(!traits::part_fits_v<5, 0, 4>);
    static_assert(!traits::part_fits_v<0, 5, 4>);
    EXPECT_TRUE(true);
}

TEST(buffer_proven_span, a_load_takes_a_span_of_exactly_the_size_of_its_type)
{
    static_assert(LoadsFrom<uint32_t, ProvenSpan<4>>);
    static_assert(!LoadsFrom<uint32_t, ProvenSpan<8>>);
    static_assert(!LoadsFrom<uint32_t, ProvenSpan<3>>);
    static_assert(!LoadsFrom<uint32_t, std::span<uint8_t const>>);
    static_assert(!LoadsFrom<uint32_t, std::span<uint8_t const, 4>>);
    static_assert(!LoadsFrom<uint32_t, std::array<uint8_t, 4> const&>);
    static_assert(LoadsFrom<uint32_t, ProvenMutableSpan<4>>);
    static_assert(LoadsFrom<ProbeHeader, ProvenSpan<ProbeHeader::LENGTH>>);
    static_assert(!LoadsFrom<ProbeHeader, ProvenSpan<7>>);
    static_assert(!LoadsFrom<std::span<uint8_t const>, ProvenSpan<sizeof(std::span<uint8_t const>)>>);
    static_assert(!LoadsFrom<uint8_t const*, ProvenSpan<sizeof(uint8_t const*)>>);
    EXPECT_TRUE(true);
}

TEST(buffer_proven_span, a_store_takes_room_of_exactly_the_size_of_its_type_that_may_be_written)
{
    static_assert(StoresTo<uint32_t, ProvenMutableSpan<4>>);
    static_assert(!StoresTo<uint32_t, ProvenMutableSpan<8>>);
    static_assert(!StoresTo<uint32_t, ProvenSpan<4>>);
    static_assert(StoresTo<ProbeHeader, ProvenMutableSpan<ProbeHeader::LENGTH>>);
    static_assert(!StoresTo<ProbeHeader, ProvenMutableSpan<7>>);
    EXPECT_TRUE(true);
}

TEST(buffer_proven_span, what_is_stored_is_loaded_back)
{
    std::array<uint8_t, 16> storage{};
    ProvenMutableSpan<16> const room{storage};

    protocol::store(room.part<0, 4>(), uint32_t{0x11223344U});
    protocol::store(room.part<4, 2>(), uint16_t{0xBEEFU});
    protocol::store(room.part<6, 6>(), std::array<uint8_t, 6>{1, 2, 3, 4, 5, 6});
    EXPECT_EQ(protocol::load<uint32_t>(room.part<0, 4>()), 0x11223344U);
    EXPECT_EQ(protocol::load<uint16_t>(room.part<4, 2>()), uint16_t{0xBEEFU});
    EXPECT_TRUE((protocol::load<std::array<uint8_t, 6>>(room.part<6, 6>()) == std::array<uint8_t, 6>{1, 2, 3, 4, 5, 6}));
    EXPECT_EQ(storage[12], uint8_t{0});
}

TEST(buffer_proven_span, a_wire_struct_is_loaded_from_a_frame_after_one_test_of_its_length)
{
    std::vector<uint8_t> const frame{0x08, 0x00, 0xAB, 0xCD, 1, 2, 3, 4, 0xEE, 0xEE};
    auto const head = ProvenSpan<ProbeHeader::LENGTH>::of(frame);
    EXPECT_TRUE(head.has_value());
    auto const header = protocol::load<ProbeHeader>(*head);
    EXPECT_EQ(header.kind, uint8_t{0x08});
    EXPECT_EQ(header.code, uint8_t{0x00});
    EXPECT_TRUE((header.check == std::array<uint8_t, 2>{0xAB, 0xCD}));
    EXPECT_TRUE((header.body == std::array<uint8_t, 4>{1, 2, 3, 4}));
    EXPECT_TRUE((protocol::load<std::array<uint8_t, 4>>(head->part<4, 4>()) == header.body));

    std::array<uint8_t, ProbeHeader::LENGTH> out{};
    protocol::store(ProvenMutableSpan<ProbeHeader::LENGTH>{out}, header);
    EXPECT_TRUE(std::equal(out.begin(), out.end(), frame.begin()));
    EXPECT_FALSE(ProvenSpan<ProbeHeader::LENGTH>::of(std::span<uint8_t const>{frame}.first(7)).has_value());
}

TEST(buffer_proven_span, the_checked_store_of_a_buffer_is_still_the_one_an_array_or_a_span_chooses)
{
    std::array<uint8_t, 8> storage{};
    auto const stored = protocol::store(std::span<uint8_t>{storage}, uint32_t{7});
    EXPECT_TRUE(stored.has_value());
    EXPECT_EQ(*stored, size_t{4});
    auto const direct = protocol::store(storage, uint32_t{9});
    EXPECT_TRUE(direct.has_value());
    EXPECT_EQ(protocol::load<uint32_t>(ProvenSpan<8>{storage}.first<4>()), 9U);
}

TEST_MAIN(statusbar_buffer, buffer_proven_span_test)
