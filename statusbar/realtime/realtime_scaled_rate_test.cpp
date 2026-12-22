// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Tests for the integer rate
/// The figures are checked by the compiler, and the arithmetic is then
/// driven with drawn deltas and rates against the same product in 128
/// bits: scale() has to be that product rounded down, for every delta it
/// answers and every rate a form can hold. A form holds exactly the rates
/// that have an inverse in it, which is checked for every shift.

#include "statusbar/realtime/realtime_scaled_rate.hpp"

#include "statusbar/seeded_random/seeded_random.hpp"
#include "statusbar/test/test.hpp"
#include "statusbar/test/test_seed.hpp"

#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <type_traits>
#include <utility>

using namespace statusbar;
using namespace statusbar::realtime;
using namespace std::chrono_literals;

namespace {

constexpr RateOffset FAST = *rate_ppb(2'000);                  // runs 2 ppm fast
constexpr WideRateOffset RAILED = *rate_ppb<34>(100'000'000);  // a servo holding its clock 10 % fast

constexpr int DRAWS = 50'000;

/// `d x ratio` rounded down, in 128 bits: what scale() has to equal.
template <int Shift>
[[nodiscard]] constexpr auto exact_scale(Nanoseconds const d, ScaledRate<Shift> const r) noexcept -> Nanoseconds
{
    __int128 const ratio = (static_cast<__int128>(1) << Shift) + r.scaled();
    return Nanoseconds{static_cast<int64_t>((static_cast<__int128>(d.count()) * ratio) >> Shift)};
}

/// `1 / (1 + r) - 1` scaled and rounded toward zero, in 128 bits, for any
/// scaled value above -2^Shift, in the form's range or not: what inverse()
/// has to equal, and what says where the range has to end.
template <int Shift>
[[nodiscard]] constexpr auto exact_inverse(int64_t const scaled) noexcept -> __int128
{
    __int128 const one = static_cast<__int128>(1) << Shift;
    return (-static_cast<__int128>(scaled) * one) / (one + scaled);
}

/// Whether the form's range is the rates with an inverse in it: the
/// slowest has one, the next slower value would not, and the inverse of
/// the fastest is in the range too.
template <int Shift>
[[nodiscard]] constexpr auto holds_exactly_the_rates_with_an_inverse() noexcept -> bool
{
    constexpr int64_t MIN = ScaledRate<Shift>::MIN_SCALED;
    constexpr int64_t MAX = ScaledRate<Shift>::MAX_SCALED;
    return exact_inverse<Shift>(MIN) <= MAX && exact_inverse<Shift>(MIN - 1) > MAX && exact_inverse<Shift>(MAX) >= MIN;
}

/// The same for every shift from 31 on.
template <int... I>
[[nodiscard]] constexpr auto every_form_does(std::integer_sequence<int, I...>) noexcept -> bool
{
    return (holds_exactly_the_rates_with_an_inverse<31 + I>() && ...);
}

/// A delta of a drawn size, from a few nanoseconds to @p bits bits, either sign.
[[nodiscard]] auto drawn_delta(SeededRandom& rng, uint32_t const bits) noexcept -> Nanoseconds
{
    uint32_t const width = 2 + rng.below(bits - 1);  // 2 .. bits
    auto const magnitude = static_cast<int64_t>(rng.next() >> (64U - width));
    return Nanoseconds{magnitude - (int64_t{1} << (width - 1))};
}

/// Any rate a form can hold, each as likely as another.
template <int Shift>
[[nodiscard]] auto drawn_rate(SeededRandom& rng) noexcept -> ScaledRate<Shift>
{
    constexpr int64_t MIN = ScaledRate<Shift>::MIN_SCALED;
    constexpr auto COUNT = static_cast<uint32_t>(ScaledRate<Shift>::MAX_SCALED - MIN + 1);
    return *ScaledRate<Shift>::from_scaled(static_cast<int32_t>(MIN + rng.below(COUNT)));
}

template <int Shift>
[[nodiscard]] auto scales_exactly(SeededRandom& rng) noexcept -> bool
{
    Nanoseconds const d = drawn_delta(rng, 62);  // within MAX_SCALED_DELTA either way
    ScaledRate<Shift> const r = drawn_rate<Shift>(rng);
    return scale(d, r) == exact_scale(d, r);
}

template <int Shift>
[[nodiscard]] auto inverts_exactly(SeededRandom& rng) noexcept -> bool
{
    ScaledRate<Shift> const r = drawn_rate<Shift>(rng);
    return inverse(r).scaled() == exact_inverse<Shift>(r.scaled());
}

/// There with a drawn rate and back with its inverse: whether the result
/// is within inverse_error() of where it started.
template <int Shift>
[[nodiscard]] auto returns_within_its_bound(SeededRandom& rng) noexcept -> bool
{
    Nanoseconds const d = drawn_delta(rng, 60);
    ScaledRate<Shift> const r = drawn_rate<Shift>(rng);
    ScaledRate<Shift> const back_rate = inverse(r);
    Nanoseconds const there = *scale(d, r);
    Nanoseconds const miss = *scale(there, back_rate) - d;
    return (miss < 0ns ? -miss : miss) <= inverse_error(there, back_rate);
}

/// `1 + steps x 2^-Shift`: exact in a double for a scaled value of up to
/// 2^31 with a fraction of 2^-11 or coarser, at a shift of 41 or less.
template <int Shift>
[[nodiscard]] constexpr auto ratio_of(double const steps) noexcept -> double
{
    return 1.0 + (steps / static_cast<double>(int64_t{1} << Shift));
}

/// A drawn rate and a drawn fraction of a step short of half, either way:
/// whether rate_from_ratio() gives back the rate.
template <int Shift>
[[nodiscard]] auto rounds_to_its_step(SeededRandom& rng) noexcept -> bool
{
    ScaledRate<Shift> const r = drawn_rate<Shift>(rng);
    double const fraction = (static_cast<double>(rng.below(1'023)) - 511.0) / 1'024.0;  // -511/1024 .. 511/1024
    return rate_from_ratio<Shift>(ratio_of<Shift>(r.scaled() + fraction)) == r;
}

}  // namespace

TEST(scaled_rate, a_form_is_one_int32_whatever_its_range)
{
    static_assert(sizeof(RateOffset) == sizeof(int32_t) && sizeof(WideRateOffset) == sizeof(int32_t));
    static_assert(std::is_trivially_copyable_v<RateOffset> && std::is_empty_v<UnitRate>);
    static_assert(RateOffset{}.scaled() == 0 && scale(1s, RateOffset{}) == 1s);  // a default rate is one
}

TEST(scaled_rate, the_range_ends_sooner_on_the_slow_side)
{
    static_assert(RateOffset::MAX_PPB == 976'562 && RateOffset::MIN_PPB == -975'609);                  // 2^-10, and less
    static_assert(WideRateOffset::MAX_PPB == 124'999'999 && WideRateOffset::MIN_PPB == -111'111'111);  // 1/8 and -1/9
    static_assert(RateOffset::MAX_SCALED == std::numeric_limits<int32_t>::max());
    static_assert(RateOffset::MIN_SCALED == -2'145'388'542 && WideRateOffset::MIN_SCALED == -1'908'874'353);
    // At a shift of 31 the slow end is just short of half speed, whose way back would be a rate of two.
    static_assert(ScaledRate<31>::MIN_SCALED == -1'073'741'823);
}

TEST(scaled_rate, a_form_holds_exactly_the_rates_that_have_an_inverse_in_it)
{
    static_assert(holds_exactly_the_rates_with_an_inverse<41>() && holds_exactly_the_rates_with_an_inverse<34>());
    static_assert(every_form_does(std::make_integer_sequence<int, 31>{}));  // shifts 31 to 61
    // The slowest rate goes back as the fastest or near it, and the fastest as the slowest or near it.
    static_assert(inverse(*RateOffset::from_scaled(RateOffset::MIN_SCALED)).scaled() == RateOffset::MAX_SCALED);
    static_assert(inverse(*RateOffset::from_scaled(RateOffset::MAX_SCALED)).scaled() == RateOffset::MIN_SCALED + 1);
    static_assert(inverse(*ScaledRate<31>::from_scaled(ScaledRate<31>::MIN_SCALED)).scaled() == 2'147'483'644);
}

TEST(scaled_rate, a_rate_in_ppb_is_rounded_to_the_nearest_step)
{
    static_assert(FAST.scaled() == 4'398'047);  // 2000e-9 x 2^41 = 4398046.51
    static_assert(rate_ppb(-2'000)->scaled() == -4'398'047);
    static_assert(rate_ppb(0)->scaled() == 0);
    static_assert(RAILED.scaled() == 1'717'986'918);  // 0.1 x 2^34 = 1717986918.4
    static_assert(rate_ppb(RateOffset::MAX_PPB)->scaled() == 2'147'482'548);
    static_assert(rate_ppb(RateOffset::MIN_PPB)->scaled() == -2'145'386'879);
}

TEST(scaled_rate, a_rate_outside_the_range_has_no_value)
{
    // Never a truncated one: 10 % is no 802.1AS rate, and it says so.
    static_assert(!rate_ppb(100'000'000));
    static_assert(!rate_ppb(RateOffset::MAX_PPB + 1) && !rate_ppb(RateOffset::MIN_PPB - 1));
    static_assert(!rate_ppb<34>(WideRateOffset::MAX_PPB + 1) && !rate_ppb<34>(WideRateOffset::MIN_PPB - 1));
    static_assert(!rate_ppb(std::numeric_limits<int64_t>::max()) && !rate_ppb(std::numeric_limits<int64_t>::min()));
    // A rate that would have no inverse cannot be made at all: 976 ppm slow is one.
    static_assert(rate_ppb(976'000).has_value() && !rate_ppb(-976'000));
}

TEST(scaled_rate, a_ratio_is_rounded_to_the_nearest_step)
{
    static_assert(rate_from_ratio(1.0)->scaled() == 0);
    static_assert(rate_from_ratio(1.000'002) == FAST);  // as rate_ppb() makes 2 ppm
    static_assert(rate_from_ratio(ratio_of<41>(1'000.25))->scaled() == 1'000);
    static_assert(rate_from_ratio(ratio_of<41>(1'000.75))->scaled() == 1'001);
    static_assert(rate_from_ratio(ratio_of<41>(-1'000.25))->scaled() == -1'000);
    static_assert(rate_from_ratio(ratio_of<41>(-1'000.75))->scaled() == -1'001);
    // A tie goes away from one, either way.
    static_assert(rate_from_ratio(ratio_of<41>(1'000.5))->scaled() == 1'001);
    static_assert(rate_from_ratio(ratio_of<41>(-1'000.5))->scaled() == -1'001);
    static_assert(rate_from_ratio<34>(1.001)->scaled() == 17'179'869);  // 0.001 x 2^34 = 17179869.18
}

TEST(scaled_rate, a_ratio_rounded_to_a_step_outside_the_range_has_no_value)
{
    // 1000 ppm is no 802.1AS rate, and says so; the wide form holds it.
    static_assert(!rate_from_ratio(1.001) && rate_from_ratio<34>(1.001).has_value());
    constexpr double MAX41 = RateOffset::MAX_SCALED;
    constexpr double MIN41 = RateOffset::MIN_SCALED;
    static_assert(rate_from_ratio(ratio_of<41>(MAX41 + 0.25))->scaled() == RateOffset::MAX_SCALED);
    static_assert(!rate_from_ratio(ratio_of<41>(MAX41 + 0.5)));
    static_assert(rate_from_ratio(ratio_of<41>(MIN41 - 0.25))->scaled() == RateOffset::MIN_SCALED);
    static_assert(!rate_from_ratio(ratio_of<41>(MIN41 - 0.5)));
    constexpr double MAX34 = WideRateOffset::MAX_SCALED;
    constexpr double MIN34 = WideRateOffset::MIN_SCALED;
    static_assert(rate_from_ratio<34>(ratio_of<34>(MAX34 + 0.25))->scaled() == WideRateOffset::MAX_SCALED);
    static_assert(!rate_from_ratio<34>(ratio_of<34>(MAX34 + 0.5)));
    static_assert(rate_from_ratio<34>(ratio_of<34>(MIN34 - 0.25))->scaled() == WideRateOffset::MIN_SCALED);
    static_assert(!rate_from_ratio<34>(ratio_of<34>(MIN34 - 0.5)));
    static_assert(!rate_from_ratio(0.0) && !rate_from_ratio(-1.0) && !rate_from_ratio(3.0));
}

TEST(scaled_rate, a_ratio_that_is_not_a_finite_number_has_no_value)
{
    EXPECT_FALSE(rate_from_ratio(std::numeric_limits<double>::quiet_NaN()).has_value());
    EXPECT_FALSE(rate_from_ratio(std::numeric_limits<double>::infinity()).has_value());
    EXPECT_FALSE(rate_from_ratio(-std::numeric_limits<double>::infinity()).has_value());
    EXPECT_FALSE(rate_from_ratio<34>(std::numeric_limits<double>::quiet_NaN()).has_value());
}

TEST(scaled_rate, any_rate_a_form_holds_comes_back_from_its_ratio_less_than_half_a_step_off)
{
    SeededRandom rng{test::seed()};
    int wrong = 0;
    for (int i = 0; i < DRAWS; ++i) {
        wrong += static_cast<int>(!rounds_to_its_step<41>(rng)) + static_cast<int>(!rounds_to_its_step<34>(rng));
        wrong += static_cast<int>(!rounds_to_its_step<31>(rng));
    }
    EXPECT_EQ(wrong, 0);
}

TEST(scaled_rate, a_scaled_value_from_a_wire_format_is_refused_below_the_range)
{
    static_assert(RateOffset::from_scaled(4'398'047) == FAST);
    static_assert(RateOffset::from_scaled(RateOffset::MAX_SCALED).has_value());
    static_assert(RateOffset::from_scaled(RateOffset::MIN_SCALED).has_value());
    static_assert(!RateOffset::from_scaled(RateOffset::MIN_SCALED - 1));
    static_assert(!RateOffset::from_scaled(std::numeric_limits<int32_t>::min()));
    // A clock that stands still, or runs at half speed, is no rate of any form.
    static_assert(!ScaledRate<31>::from_scaled(std::numeric_limits<int32_t>::min()));
    static_assert(!ScaledRate<32>::from_scaled(std::numeric_limits<int32_t>::min()));
}

TEST(scaled_rate, a_delta_is_scaled_to_the_nanosecond_and_rounded_down)
{
    static_assert(scale(1s, FAST) == 1s + 2us);
    static_assert(scale(1'000s, FAST) == 1'000s + 2ms);  // 1000 s of holdover: still to the nanosecond
    static_assert(scale(-1s, FAST) == -1s - 2'001ns);    // rounded down, never toward zero
    static_assert(scale(0ns, FAST) == 0ns);
    static_assert(scale(1s, RAILED) == 1s + 100ms - 1ns);
    static_assert(scale(1'000s, RAILED) == 1'000s + 100s - 24ns);  // the step of 2^-34, over 1000 s
}

TEST(scaled_rate, the_short_path_and_the_long_path_meet_without_a_step)
{
    constexpr Nanoseconds edge{ShortDelta::max()};
    static_assert(detail::offset_short(ShortDelta::max(), FAST) == detail::offset_long(edge, FAST));
    static_assert(detail::offset_short(ShortDelta::min(), FAST) == detail::offset_long(Nanoseconds{ShortDelta::min()}, FAST));
    static_assert(scale(edge, FAST) < scale(edge + 1ns, FAST));
    static_assert(scale(Nanoseconds{ShortDelta::min()} - 1ns, FAST) < scale(Nanoseconds{ShortDelta::min()}, FAST));
    static_assert(scale(edge + 1ns, RAILED) == exact_scale(edge + 1ns, RAILED));
}

TEST(scaled_rate, a_delta_past_the_limit_has_no_value)
{
    static_assert(scale(MAX_SCALED_DELTA, FAST) == exact_scale(MAX_SCALED_DELTA, FAST));
    static_assert(scale(-MAX_SCALED_DELTA, FAST) == exact_scale(-MAX_SCALED_DELTA, FAST));
    static_assert(!scale(MAX_SCALED_DELTA + 1ns, FAST) && !scale(-MAX_SCALED_DELTA - 1ns, FAST));
    static_assert(!scale(Nanoseconds::max(), FAST) && !scale(Nanoseconds::min(), FAST));
    // The steepest rate a form holds, over the longest delta, still fits.
    static_assert(scale(MAX_SCALED_DELTA, *ScaledRate<31>::from_scaled(ScaledRate<31>::MAX_SCALED)).has_value());
    static_assert(scale(-MAX_SCALED_DELTA, *ScaledRate<31>::from_scaled(ScaledRate<31>::MIN_SCALED)).has_value());
}

TEST(scaled_rate, a_unit_rate_leaves_any_delta_untouched)
{
    static_assert(scale(1s, UnitRate{}) == 1s);
    static_assert(scale(Nanoseconds::max(), UnitRate{}) == Nanoseconds::max());
    static_assert(scale(Nanoseconds::min(), UnitRate{}) == Nanoseconds::min());
    static_assert(inverse(UnitRate{}) == UnitRate{});
    static_assert(inverse_error(1'000s, UnitRate{}) == 0ns);
}

TEST(scaled_rate, the_inverse_rate_is_more_than_a_change_of_sign)
{
    static_assert(inverse(FAST).scaled() == -4'398'038);  // not -4'398'047
    static_assert(inverse(RateOffset{}) == RateOffset{});
    static_assert(inverse(RAILED).scaled() == exact_inverse<34>(RAILED.scaled()));
    // Going back from a slow clock takes a rate further from one than the clock's own.
    static_assert(inverse(*rate_ppb(-2'000)).scaled() == 4'398'055);
    static_assert(inverse(*rate_ppb<34>(-100'000'000)).scaled() == 1'908'874'353);  // 10 % slow goes back 11.1 % fast
}

TEST(scaled_rate, the_way_back_is_out_by_one_rate_step_over_the_delta_and_three_roundings)
{
    static_assert(inverse_error(1s, FAST) == 3ns);
    static_assert(inverse_error(1'100s, RAILED) == 67ns);  // 1.1e12 / 2^34 = 64
    static_assert(inverse_error(-1'100s, RAILED) == 67ns);
    static_assert(inverse_error(Nanoseconds::min(), FAST) == Nanoseconds{(int64_t{1} << 22) + 3});
}

TEST(scaled_rate, scale_is_the_exact_product_rounded_down_for_any_delta_and_rate)
{
    SeededRandom rng{test::seed()};
    int wrong = 0;
    for (int i = 0; i < DRAWS; ++i) {
        wrong += static_cast<int>(!scales_exactly<41>(rng)) + static_cast<int>(!scales_exactly<34>(rng));
        wrong += static_cast<int>(!scales_exactly<31>(rng)) + static_cast<int>(!scales_exactly<61>(rng));
    }
    EXPECT_EQ(wrong, 0);
}

TEST(scaled_rate, the_inverse_is_the_exact_quotient_for_any_rate)
{
    SeededRandom rng{test::seed()};
    int wrong = 0;
    for (int i = 0; i < DRAWS; ++i) {
        wrong += static_cast<int>(!inverts_exactly<41>(rng)) + static_cast<int>(!inverts_exactly<34>(rng));
        wrong += static_cast<int>(!inverts_exactly<31>(rng)) + static_cast<int>(!inverts_exactly<46>(rng));
    }
    EXPECT_EQ(wrong, 0);
}

TEST(scaled_rate, there_and_back_lands_within_the_error_the_way_back_claims)
{
    SeededRandom rng{test::seed()};
    int wrong = 0;
    for (int i = 0; i < DRAWS; ++i) {
        wrong += static_cast<int>(!returns_within_its_bound<41>(rng)) + static_cast<int>(!returns_within_its_bound<34>(rng));
    }
    EXPECT_EQ(wrong, 0);
}

TEST_MAIN(statusbar_realtime, realtime_scaled_rate_test)
