#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The line between CLOCK_MONOTONIC_RAW and another clock, as a value.
///
/// Every clock that is not CLOCK_MONOTONIC_RAW is known as a line against
/// it: at this RAW instant the other clock read that, and it runs at this
/// rate against RAW.
///
///     other = other_anchor + (raw - raw_anchor) x ratio
///
/// RawClockToClock is that line, with how well it is known. It is a plain
/// value: trivially copyable, usable in a constant expression, holding no
/// pointer and no atomic and reading no clock. Whoever follows the other
/// clock makes a new one at each synchronization and publishes it whole
/// (PublishedLine); whoever converts takes a copy and is told the RAW
/// instant. The line carries its ClockQuality in the same value, so a
/// reader never pairs one line with another's quality.
///
/// The way back is a second line, ClockToRawClock, made from the first by
/// inverse(): the same anchors, the inverse rate, the same quality.
///
/// A conversion returns a BoundedTime: the time, the worst case it may be
/// out by at that instant, and the timeline it is on. A conversion whose
/// arithmetic would not fit claims no accuracy; it never returns a wrapped
/// time that looks like an answer.
///
/// The rate is a type argument (realtime_scaled_rate.hpp), so a line pays
/// for the range it needs: RateOffset for a network clock, WideRateOffset
/// for a clock a servo may hold far from nominal, UnitRate when nobody
/// measured the ratio.

#include "statusbar/itc/itc_seqlock_value.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_scaled_rate.hpp"

#include <optional>

namespace statusbar::realtime {

/// From CLOCK_MONOTONIC_RAW to another clock.
///
/// @tparam OtherClockT The clock the line leads to
/// @tparam RateT The form its rate is held in: a ScaledRate, or UnitRate
template <ClockType OtherClockT, typename RateT = RateOffset>
struct RawClockToClock
{
    using other_clock_type = OtherClockT;
    using rate_type = RateT;
    using OtherTime = typename OtherClockT::time_point;
    using RawTime = MonotonicRawClock::time_point;

    /// The RAW instant the line is anchored at: the latest synchronization.
    RawTime raw_anchor{};

    /// What the other clock read at that instant.
    OtherTime other_anchor{};

    /// The other clock's rate against RAW.
    [[no_unique_address]] RateT rate{};

    /// How well the other clock is known through this line, and the
    /// timeline it is on. A default one claims nothing.
    ClockQuality quality{};

    /// The other clock's count at @p raw, or nothing when a step of the
    /// arithmetic does not fit. Every step is asked about before it is made.
    /// @param raw The CLOCK_MONOTONIC_RAW instant to convert
    [[nodiscard]] constexpr auto other_ns(RawTime const raw) const noexcept -> std::optional<Nanoseconds>
    {
        std::optional<Nanoseconds> const d = checked_subtract(raw.time_since_epoch(), raw_anchor.time_since_epoch());
        std::optional<Nanoseconds> const moved = d ? scale(*d, rate) : std::nullopt;
        return moved ? checked_add(other_anchor.time_since_epoch(), *moved) : std::nullopt;
    }

    /// The other clock's time at @p raw, with its worst-case error there and
    /// its timeline. A line that cannot answer returns its anchor and
    /// claims no accuracy.
    /// @param raw The CLOCK_MONOTONIC_RAW instant to convert
    [[nodiscard]] constexpr auto to_other(RawTime const raw) const noexcept -> BoundedTime<OtherClockT>
    {
        std::optional<Nanoseconds> const ns = other_ns(raw);
        return {
            .time = ns ? OtherTime{*ns} : other_anchor,
            .accuracy = ns ? quality.uncertainty(raw) : UNBOUNDED_ACCURACY,
            .epoch = quality.epoch};
    }

    auto operator==(RawClockToClock const&) const noexcept -> bool = default;
};

/// From another clock back to CLOCK_MONOTONIC_RAW.
///
///     raw = raw_anchor + (other - other_anchor) x (RAW's rate against other)
///
/// Made from a RawClockToClock by inverse(). Its bound is the forward
/// line's at the instant reached, carried through the rate and widened by
/// what the way back adds (inverse_error()).
///
/// @tparam OtherClockT The clock the line leads from
/// @tparam RateT The form its rate is held in: a ScaledRate, or UnitRate
template <ClockType OtherClockT, typename RateT = RateOffset>
struct ClockToRawClock
{
    using other_clock_type = OtherClockT;
    using rate_type = RateT;
    using OtherTime = typename OtherClockT::time_point;
    using RawTime = MonotonicRawClock::time_point;

    /// What the other clock read at the anchor.
    OtherTime other_anchor{};

    /// The RAW instant of the anchor.
    RawTime raw_anchor{};

    /// RAW's rate against the other clock: the inverse of the forward line's.
    [[no_unique_address]] RateT rate{};

    /// The forward line's own quality.
    ClockQuality quality{};

    /// The worst-case error of a RAW instant @p raw that was reached over
    /// the delta @p d from the anchor.
    /// @param raw The CLOCK_MONOTONIC_RAW instant reached
    /// @param d The delta on the other clock that led there
    [[nodiscard]] constexpr auto bound_at(RawTime const raw, Nanoseconds const d) const noexcept -> Nanoseconds
    {
        // The forward line's bound is in the other clock's nanoseconds:
        // scaled, it is in RAW's. An unbounded one is too long to scale,
        // and so stays unbounded.
        std::optional<Nanoseconds> const bound = scale(quality.uncertainty(raw), rate);
        return bound ? detail::add_accuracy(*bound, inverse_error(d, rate)) : UNBOUNDED_ACCURACY;
    }

    /// The CLOCK_MONOTONIC_RAW instant of @p other, with its worst-case
    /// error. CLOCK_MONOTONIC_RAW has one timeline, so the result is on
    /// timeline 0 whatever the other clock's is: it can be compared with
    /// any other RAW instant. A line that cannot answer returns its anchor
    /// and claims no accuracy.
    /// @param other The time on the other clock to convert
    [[nodiscard]] constexpr auto to_raw(OtherTime const other) const noexcept -> BoundedTime<MonotonicRawClock>
    {
        std::optional<Nanoseconds> const d = checked_subtract(other.time_since_epoch(), other_anchor.time_since_epoch());
        std::optional<Nanoseconds> const moved = d ? scale(*d, rate) : std::nullopt;
        std::optional<Nanoseconds> const ns = moved ? checked_add(raw_anchor.time_since_epoch(), *moved) : std::nullopt;
        return {.time = ns ? RawTime{*ns} : raw_anchor, .accuracy = ns ? bound_at(RawTime{*ns}, *d) : UNBOUNDED_ACCURACY};
    }

    auto operator==(ClockToRawClock const&) const noexcept -> bool = default;
};

/// The way back, made from the way there: the same anchors and quality,
/// the inverse rate. Every line has one, since every rate has an inverse.
/// One division, for whoever makes the line to do once.
template <ClockType OtherClockT, typename RateT>
[[nodiscard]] constexpr auto inverse(RawClockToClock<OtherClockT, RateT> const& there) noexcept
    -> ClockToRawClock<OtherClockT, RateT>
{
    return {
        .other_anchor = there.other_anchor, .raw_anchor = there.raw_anchor, .rate = inverse(there.rate), .quality = there.quality};
}

/// Where a line is published: one writer stores a whole line, any thread
/// loads a whole line, and neither blocks (a seqlock: a reader retries
/// while the writer is mid-update). A reader loads once per cycle and
/// converts with its copy.
///
/// @tparam LineT A RawClockToClock or a ClockToRawClock
template <typename LineT>
using PublishedLine = itc::SeqlockValue<LineT>;

}  // namespace statusbar::realtime
