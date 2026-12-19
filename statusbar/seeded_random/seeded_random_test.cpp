// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/seeded_random/seeded_random.hpp"

#include "statusbar/test/test.hpp"
#include "statusbar/test/test_seed.hpp"

#include <array>
#include <cstdint>
#include <optional>

using namespace statusbar;

namespace {

// The first values of SplitMix64 from the seeds its reference code is
// usually checked with. A compiler or a library that gave anything else
// would break every test that names a seed.
constexpr std::array<uint64_t, 5> FROM_SEED_0{
    16294208416658607535ULL, 7960286522194355700ULL, 487617019471545679ULL, 17909611376780542444ULL, 1961750202426094747ULL};
constexpr std::array<uint64_t, 5> FROM_SEED_1234567{
    6457827717110365317ULL, 3203168211198807973ULL, 9817491932198370423ULL, 4593380528125082431ULL, 16408922859458223821ULL};

constexpr auto first_five(uint64_t const seed) -> std::array<uint64_t, 5>
{
    SeededRandom random{seed};
    std::array<uint64_t, 5> drawn{};
    for (auto& value : drawn) {
        value = random.next();
    }
    return drawn;
}

// The sequence is fixed at compile time too.
static_assert(first_five(0) == FROM_SEED_0);
static_assert(first_five(1234567) == FROM_SEED_1234567);

}  // namespace

TEST(statusbar_seeded_random, sequence_is_the_reference_sequence)
{
    EXPECT_TRUE(first_five(0) == FROM_SEED_0);
    EXPECT_TRUE(first_five(1234567) == FROM_SEED_1234567);
}

TEST(statusbar_seeded_random, same_seed_same_sequence)
{
    SeededRandom a{test::seed()};
    SeededRandom b{test::seed()};
    for (int i = 0; i < 1000; ++i) {
        EXPECT_EQ(a.next(), b.next());
    }
}

TEST(statusbar_seeded_random, neighbouring_seeds_differ_from_the_first_draw)
{
    uint64_t const seed = test::seed();
    EXPECT_NE(SeededRandom{seed}.next(), SeededRandom{seed + 1}.next());
}

TEST(statusbar_seeded_random, below_stays_below)
{
    SeededRandom random{test::seed()};
    for (uint32_t const count : {1U, 2U, 3U, 7U, 5000U, 0x8000'0000U, 0xFFFF'FFFFU}) {
        for (int i = 0; i < 2000; ++i) {
            EXPECT_TRUE(random.below(count) < count);
        }
    }
}

TEST(statusbar_seeded_random, below_zero_and_below_one_answer_zero)
{
    SeededRandom random{test::seed()};
    for (int i = 0; i < 100; ++i) {
        EXPECT_EQ(random.below(0), 0U);
        EXPECT_EQ(random.below(1), 0U);
    }
}

TEST(statusbar_seeded_random, below_is_a_fixed_sequence)
{
    // Pinned so that a change to the range draw shows here first: tests that
    // name a seed and expect a timer value depend on it.
    SeededRandom random{0};
    std::array<uint32_t, 5> drawn{};
    for (auto& value : drawn) {
        value = random.below(5000);
    }
    EXPECT_TRUE((drawn == std::array<uint32_t, 5>{4416U, 2157U, 132U, 4854U, 531U}));
}

TEST(statusbar_seeded_random, below_reaches_both_ends_and_spreads)
{
    // Ten buckets, 100 000 draws: 10 000 expected in each. The bounds are
    // wide (40 standard deviations) so that no seed can fail this by chance.
    SeededRandom random{test::seed()};
    std::array<int, 10> seen{};
    for (int i = 0; i < 100'000; ++i) {
        ++seen.at(random.below(10));
    }
    for (int const count : seen) {
        EXPECT_TRUE(count > 6'000);
        EXPECT_TRUE(count < 14'000);
    }
}

TEST(statusbar_seeded_random, mixed_seed_depends_on_each_part_and_its_place)
{
    EXPECT_EQ(mixed_seed({1, 2, 3}), mixed_seed({1, 2, 3}));
    EXPECT_NE(mixed_seed({1, 2, 3}), mixed_seed({1, 2, 4}));
    EXPECT_NE(mixed_seed({1, 2}), mixed_seed({2, 1}));
    EXPECT_NE(mixed_seed({0}), mixed_seed({0, 0}));
    EXPECT_NE(mixed_seed({7}), 7U);
}

TEST(statusbar_seeded_random, the_test_seed_is_read_as_a_whole_decimal_number)
{
    EXPECT_TRUE(test::seed_from_text("0") == std::optional<uint64_t>{0});
    EXPECT_TRUE(test::seed_from_text("7") == std::optional<uint64_t>{7});
    EXPECT_TRUE(test::seed_from_text("18446744073709551615") == std::optional<uint64_t>{0xFFFF'FFFF'FFFF'FFFFULL});
    EXPECT_FALSE(test::seed_from_text("18446744073709551616").has_value());  // one more than fits
    EXPECT_FALSE(test::seed_from_text("").has_value());
    EXPECT_FALSE(test::seed_from_text("7x").has_value());
    EXPECT_FALSE(test::seed_from_text("x7").has_value());
    EXPECT_FALSE(test::seed_from_text("-1").has_value());
    EXPECT_FALSE(test::seed_from_text(" 7").has_value());
}

TEST_MAIN(statusbar_seeded_random, seeded_random_test)
