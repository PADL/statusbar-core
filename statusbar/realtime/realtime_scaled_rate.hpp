#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// A rate ratio as an integer.
///
/// Two clocks a few parts per million apart have a ratio like 1.000002. A
/// double holds that, and then every conversion is floating point. Here the
/// ratio less one is kept, times a power of two, in 32 bits: the form IEEE
/// 802.1AS carries on the wire (cumulativeScaledRateOffset). Scaling a delta
/// by it is one multiply and one shift for a delta of up to two seconds, and
/// two multiplies for a longer one, in integers only and with the result
/// rounded down either way.
///
/// The power of two is a template argument, so a line between two clocks
/// pays for the range it needs and no more: RateOffset for clocks within
/// 975 ppm of each other, WideRateOffset for a clock a servo may hold 11 %
/// away. UnitRate is a rate of exactly one as a type, for a ratio nobody
/// measured: it has no field and costs no multiply.
///
/// A form holds only rates that have an inverse in it. Going back from a
/// slow clock takes a rate further from one than the clock's own, so the
/// range ends a little sooner on the slow side than on the fast one, and a
/// value outside it cannot be made. inverse() therefore always answers.
///
/// Everything here is constexpr, told its inputs and reads no clock.

#include "statusbar/realtime/realtime_clock.hpp"

#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <ratio>

namespace statusbar::realtime {

namespace detail {

/// `top x low / divisor`, in two steps so that neither overflows: for
/// |top| <= 2^62 and a positive divisor with `divisor x low` at most 2^62.
[[nodiscard]] constexpr auto quotient_in_two_steps(int64_t const top, int64_t const divisor, int64_t const low) noexcept -> int64_t
{
    return ((top / divisor) * low) + (((top % divisor) * low) / divisor);
}

}  // namespace detail

/// A rate ratio less one, times 2^Shift, in 32 bits. The shift trades range
/// for step: a larger one has a finer step and a narrower range.
///
/// A value of this type is always from MIN_SCALED to MAX_SCALED, and every
/// such rate has an inverse in the same range. It is made by rate_ppb(),
/// rate_from_ratio() or from_scaled(), which return nothing for a rate
/// outside it, or by default, as a ratio of exactly one.
///
/// @tparam Shift The power of two the offset is scaled by, from 31 to 61
template <int Shift>
    requires(Shift >= 31 && Shift < 62)
class ScaledRate
{
  public:
    /// The fastest rate the form holds: all of 32 bits.
    static constexpr int32_t MAX_SCALED = std::numeric_limits<int32_t>::max();

    /// The slowest: the last one whose inverse is no faster than MAX_SCALED.
    /// The largest n with `n x 2^Shift / (2^Shift - n)` below 2^31.
    static constexpr int32_t MIN_SCALED = -static_cast<int32_t>(((int64_t{1} << Shift) - 1) / ((int64_t{1} << (Shift - 31)) + 1));

    /// The fastest rate offset in parts per billion, rounded toward zero.
    static constexpr int64_t MAX_PPB = (MAX_SCALED * int64_t{1'000'000'000}) >> Shift;

    /// The slowest rate offset in parts per billion, rounded toward zero.
    static constexpr int64_t MIN_PPB = -((-int64_t{MIN_SCALED} * int64_t{1'000'000'000}) >> Shift);

    /// A ratio of exactly one.
    constexpr ScaledRate() noexcept = default;

    /// The rate whose scaled value is @p scaled, as a wire format carries
    /// it, or nothing when it is slower than the form holds.
    /// @param scaled (ratio - 1) x 2^Shift
    [[nodiscard]] static constexpr auto from_scaled(int32_t const scaled) noexcept -> std::optional<ScaledRate>
    {
        return scaled >= MIN_SCALED ? std::optional{ScaledRate{scaled}} : std::nullopt;
    }

    /// (ratio - 1) x 2^Shift. Zero is a ratio of exactly one.
    [[nodiscard]] constexpr auto scaled() const noexcept -> int32_t { return scaled_; }

    /// The rate of the way back, `1 / (1 + r) - 1`, rounded toward zero: one
    /// division, for whoever makes a line to do once. It is in the range
    /// for every rate in the range, which is what sets MIN_SCALED.
    [[nodiscard]] constexpr auto inverse() const noexcept -> ScaledRate
        requires(Shift <= 46)
    {
        int64_t const divisor = (int64_t{1} << Shift) + scaled_;     // (1 + r) x 2^Shift, above 2^(Shift - 1)
        int64_t const top = -int64_t{scaled_} * (int64_t{1} << 31);  // |top| <= 2^62
        return ScaledRate{static_cast<int32_t>(detail::quotient_in_two_steps(top, divisor, int64_t{1} << (Shift - 31)))};
    }

    auto operator==(ScaledRate const&) const noexcept -> bool = default;

  private:
    constexpr explicit ScaledRate(int32_t const scaled) noexcept
        : scaled_{scaled}
    {}

    int32_t scaled_{0};
};

/// As IEEE 802.1AS carries it: steps of 2^-41 (0.45 parts per trillion),
/// from -975.6 ppm to +976.6 ppm.
using RateOffset = ScaledRate<41>;

/// For a clock a servo may hold far from nominal, such as CLOCK_MONOTONIC
/// under phc2sys: steps of 2^-34 (0.058 ppb), from -11.1 % to +12.5 %.
using WideRateOffset = ScaledRate<34>;

/// A rate of exactly one, as a type. A line built on it stores no rate and
/// multiplies nothing; what the unmeasured ratio costs is paid in the
/// line's ClockQuality, as drift.
struct UnitRate
{
    auto operator==(UnitRate const&) const noexcept -> bool = default;
};

/// @p ppb as a ScaledRate, rounded to the nearest step, or nothing when it
/// is outside the form's range. Never a truncated value.
/// @tparam Shift The form wanted: 41 unless said
/// @param ppb The rate offset in parts per billion; positive runs fast
template <int Shift = 41>
[[nodiscard]] constexpr auto rate_ppb(int64_t const ppb) noexcept -> std::optional<ScaledRate<Shift>>
{
    constexpr int64_t BILLION = 1'000'000'000;
    if (ppb < ScaledRate<Shift>::MIN_PPB || ppb > ScaledRate<Shift>::MAX_PPB) {
        return std::nullopt;
    }
    // Within the range the product is below 2^31 x 1e9, which fits, and
    // the nearest step to a rate in the range is in the range.
    int64_t const half = ppb < 0 ? -BILLION / 2 : BILLION / 2;
    return ScaledRate<Shift>::from_scaled(static_cast<int32_t>(((ppb * (int64_t{1} << Shift)) + half) / BILLION));
}

namespace detail {

/// @p x rounded to the nearest whole number, a tie away from zero, for
/// |x| below 2^62: std::llround, usable in a constant expression.
[[nodiscard]] constexpr auto round_half_away(double const x) noexcept -> int64_t
{
    auto const whole = static_cast<int64_t>(x);  // toward zero
    double const rest = x - static_cast<double>(whole);
    return whole + static_cast<int64_t>(rest >= 0.5) - static_cast<int64_t>(rest <= -0.5);
}

}  // namespace detail

/// @p ratio as a ScaledRate, rounded to the nearest step (a tie away from
/// one), or nothing when that step is outside the form's range or @p ratio
/// is not a finite number. For a fit or a filter that keeps its rate in
/// floating point and publishes it as a ScaledRate.
/// @tparam Shift The form wanted: 41 unless said
/// @param ratio The rate as a ratio; above one runs fast
template <int Shift = 41>
[[nodiscard]] constexpr auto rate_from_ratio(double const ratio) noexcept -> std::optional<ScaledRate<Shift>>
{
    // For every ratio a form holds (0.5 to 2) the difference from one is
    // exact, and so is scaling it by a power of two: only the rounding
    // rounds. A NaN fails both comparisons.
    double const steps = (ratio - 1.0) * static_cast<double>(int64_t{1} << Shift);
    if (!((steps > (ScaledRate<Shift>::MIN_SCALED - 0.5)) && (steps < (ScaledRate<Shift>::MAX_SCALED + 0.5)))) {
        return std::nullopt;
    }
    return ScaledRate<Shift>::from_scaled(static_cast<int32_t>(detail::round_half_away(steps)));
}

/// A delta that fits 32 bits (+-2.1 s): the usual case, since a line's
/// anchor moves at every synchronization.
using ShortDelta = std::chrono::duration<int32_t, std::nano>;

/// The longest delta scale() answers for: 2^61 ns, 73 years.
inline constexpr Nanoseconds MAX_SCALED_DELTA{int64_t{1} << 61};

namespace detail {

/// `d x (ratio - 1)`, rounded down: one 32 x 32 -> 64 multiply and a shift.
template <int Shift>
[[nodiscard]] constexpr auto offset_short(ShortDelta const d, ScaledRate<Shift> const r) noexcept -> Nanoseconds
{
    return Nanoseconds{(int64_t{d.count()} * r.scaled()) >> Shift};
}

/// The same for a delta of up to MAX_SCALED_DELTA either way, split at bit
/// 31: two such multiplies and the same floor exactly, so there is no step
/// where one path meets the other.
template <int Shift>
[[nodiscard]] constexpr auto offset_long(Nanoseconds const d, ScaledRate<Shift> const r) noexcept -> Nanoseconds
{
    constexpr int HIGH = Shift - 31;
    int64_t const hi = (d.count() >> 31) * r.scaled();          // |hi| <= 2^61
    int64_t const lo = (d.count() & 0x7fff'ffff) * r.scaled();  // |lo| <= 2^62
    return Nanoseconds{(hi >> HIGH) + ((((hi & ((int64_t{1} << HIGH) - 1)) << 31) + lo) >> Shift)};
}

[[nodiscard]] constexpr auto fits_short(Nanoseconds const d) noexcept -> bool
{
    return d >= ShortDelta::min() && d <= ShortDelta::max();
}

}  // namespace detail

/// `d x ratio`, rounded down, or nothing for a delta longer than
/// MAX_SCALED_DELTA either way.
/// @param d The delta on the clock the rate is measured against
/// @param r The rate
template <int Shift>
[[nodiscard]] constexpr auto scale(Nanoseconds const d, ScaledRate<Shift> const r) noexcept -> std::optional<Nanoseconds>
{
    if (d < -MAX_SCALED_DELTA || d > MAX_SCALED_DELTA) {
        return std::nullopt;
    }
    return d +
        (detail::fits_short(d) ? detail::offset_short(ShortDelta{static_cast<int32_t>(d.count())}, r) : detail::offset_long(d, r));
}

/// A unit rate leaves the delta untouched, whatever its length.
[[nodiscard]] constexpr auto scale(Nanoseconds const d, UnitRate) noexcept -> std::optional<Nanoseconds>
{
    return d;
}

/// The rate of the way back, `1 / (1 + r) - 1`: every rate a form holds
/// has one in the same form.
template <int Shift>
    requires(Shift <= 46)
[[nodiscard]] constexpr auto inverse(ScaledRate<Shift> const r) noexcept -> ScaledRate<Shift>
{
    return r.inverse();
}

/// The inverse of one is one.
[[nodiscard]] constexpr auto inverse(UnitRate) noexcept -> UnitRate
{
    return UnitRate{};
}

/// What a conversion there and back may be out by, over a delta @p d: one
/// step of the rate over the delta, and a nanosecond for each of the three
/// results rounded down. What a way back adds to its bound.
template <int Shift>
[[nodiscard]] constexpr auto inverse_error(Nanoseconds const d, ScaledRate<Shift>) noexcept -> Nanoseconds
{
    // Halved before the sign is dropped, so that the most negative delta has an answer too.
    int64_t const half = d.count() / 2;
    return Nanoseconds{((half < 0 ? -half : half) >> (Shift - 1)) + 3};
}

/// A unit rate goes there and back exactly.
[[nodiscard]] constexpr auto inverse_error(Nanoseconds, UnitRate) noexcept -> Nanoseconds
{
    return Nanoseconds::zero();
}

}  // namespace statusbar::realtime
