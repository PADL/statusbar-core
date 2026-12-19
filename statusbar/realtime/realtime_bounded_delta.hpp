#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The difference of two times, with its accuracy.
///
/// Two readings each known to within a bound differ by a span known to
/// within the sum of the two bounds. Subtracting the times alone drops
/// that, and then a transit time, a phase error or "which came first" is
/// reported to a precision nobody measured.
///
/// Subtracting two BoundedTimes here gives a BoundedDeltaTime that keeps
/// it. The bound is refused in three cases: either time claims no
/// accuracy, the two are on different timelines of their clock, or the
/// difference does not fit. order() then answers "which came first" with
/// the third answer the error bars make necessary.
///
/// Everything here is constexpr, told its inputs and reads no clock.

#include "statusbar/realtime/realtime_clock.hpp"

#include <cstdint>
#include <optional>

namespace statusbar::realtime {

/// The difference of two bounded times, or a span to add to one: the true
/// value is within `value` plus or minus `accuracy`.
struct BoundedDeltaTime
{
    Nanoseconds value{};
    Nanoseconds accuracy{UNBOUNDED_ACCURACY};

    /// Whether any accuracy is claimed at all
    [[nodiscard]] constexpr auto is_bounded() const noexcept -> bool
    {
        return accuracy >= Nanoseconds::zero() && accuracy != UNBOUNDED_ACCURACY;
    }

    /// Whether the worst-case error is within @p limit.
    /// @param limit The largest error the caller can tolerate
    [[nodiscard]] constexpr auto within(Nanoseconds const limit) const noexcept -> bool
    {
        return is_bounded() && accuracy <= limit;
    }

    auto operator==(BoundedDeltaTime const&) const noexcept -> bool = default;
};

/// `b - a`. The errors of both ends add. Across a change of timeline there
/// is no bound, and none for a difference that does not fit (its value is
/// then zero).
template <ClockType ClockT>
[[nodiscard]] constexpr auto operator-(BoundedTime<ClockT> const b, BoundedTime<ClockT> const a) noexcept -> BoundedDeltaTime
{
    std::optional<Nanoseconds> const d = checked_subtract(b.time.time_since_epoch(), a.time.time_since_epoch());
    bool const same_timeline = d.has_value() && b.epoch == a.epoch;
    return {
        .value = d.value_or(Nanoseconds::zero()),
        .accuracy = same_timeline ? detail::add_accuracy(a.accuracy, b.accuracy) : UNBOUNDED_ACCURACY};
}

/// `t + d`, on t's timeline. The errors add. A sum that does not fit
/// leaves the time where it was and claims no accuracy.
template <ClockType ClockT>
[[nodiscard]] constexpr auto operator+(BoundedTime<ClockT> const t, BoundedDeltaTime const d) noexcept -> BoundedTime<ClockT>
{
    std::optional<Nanoseconds> const sum = checked_add(t.time.time_since_epoch(), d.value);
    return {
        .time = sum ? typename ClockT::time_point{*sum} : t.time,
        .accuracy = sum ? detail::add_accuracy(t.accuracy, d.accuracy) : UNBOUNDED_ACCURACY,
        .epoch = t.epoch};
}

/// With error bars, "which came first" has three answers.
enum class Order : uint8_t
{
    before,      ///< earlier, whatever the errors are
    after,       ///< later, whatever the errors are
    cannot_say,  ///< closer than the errors, unbounded, or on two timelines
};

/// Whether @p a is before @p b whatever their errors are, after it
/// whatever they are, or neither can be said.
template <ClockType ClockT>
[[nodiscard]] constexpr auto order(BoundedTime<ClockT> const a, BoundedTime<ClockT> const b) noexcept -> Order
{
    BoundedDeltaTime const d = b - a;
    if (!d.is_bounded()) {
        return Order::cannot_say;
    }
    if (d.value > d.accuracy) {
        return Order::before;
    }
    return d.value < -d.accuracy ? Order::after : Order::cannot_say;
}

}  // namespace statusbar::realtime
