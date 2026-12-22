// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/realtime/realtime_monotonic_line.hpp"

#include "statusbar/realtime/realtime_monotonic_fit.hpp"

#include <cmath>
#include <cstdint>
#include <optional>
#include <system_error>
#include <type_traits>

namespace statusbar::realtime {

namespace {

using Window = TimingSampleWindow<MonotonicLineSample>;
using Fit = detail::CentredMonotonicFit<MonotonicLineSample>;

/// The power of two a WideRateOffset is scaled by.
constexpr int WIDE_SHIFT = 34;
static_assert(std::is_same_v<WideRateOffset, ScaledRate<WIDE_SHIFT>>);

/// A sum of rates in parts per billion, as a drift bound: never below zero,
/// and saturated.
[[nodiscard]] auto saturated_ppb(int64_t const sum) noexcept -> uint32_t
{
    if (sum <= 0) {
        return 0;
    }
    return sum >= int64_t{UINT32_MAX} ? UINT32_MAX : static_cast<uint32_t>(sum);
}

/// How far @p rate is from one, in parts per billion, rounded up.
[[nodiscard]] auto deviation_ppb(WideRateOffset const rate) noexcept -> int64_t
{
    // |scaled| is below 2^31, so the product is below 2^61 and fits.
    int64_t const scaled = rate.scaled() < 0 ? -int64_t{rate.scaled()} : int64_t{rate.scaled()};
    return ((scaled * 1'000'000'000) + ((int64_t{1} << WIDE_SHIFT) - 1)) >> WIDE_SHIFT;
}

/// The fitted rate as a WideRateOffset, or nothing when it is further from
/// one than @p max_rate_ppb or than the form holds.
[[nodiscard]] auto wide_rate(double const rate, uint32_t const max_rate_ppb) noexcept -> std::optional<WideRateOffset>
{
    double const offset = rate - 1.0;
    bool const allowed = std::isfinite(offset) && ((std::fabs(offset) * 1e9) <= static_cast<double>(max_rate_ppb));
    double const scaled = allowed ? std::round(std::ldexp(offset, WIDE_SHIFT)) : 0.0;
    bool const held = allowed && (scaled >= static_cast<double>(INT32_MIN)) && (scaled <= static_cast<double>(INT32_MAX));
    return held ? WideRateOffset::from_scaled(static_cast<int32_t>(scaled)) : std::nullopt;
}

/// The fitted line anchored at @p raw: there CLOCK_MONOTONIC read what the
/// fit says, and it runs at @p rate. Nothing when that does not fit.
[[nodiscard]] auto anchored_line(Fit const& fit, WideRateOffset const rate, MonotonicRawClock::time_point const raw) noexcept
    -> std::optional<MonotonicLine>
{
    // CLOCK_MONOTONIC past the first reading, by the fit: a delta of the
    // window's span, so the floating point stays on seconds.
    double const fitted = fit.intercept + (fit.rate * static_cast<double>((raw - fit.first.raw).count()));
    std::optional<Nanoseconds> const mono = (std::fabs(fitted) < 9.0e18)
        ? checked_add(fit.first.mono.time_since_epoch(), Nanoseconds{std::llround(fitted)})
        : std::nullopt;
    if (!mono) {
        return std::nullopt;
    }
    return MonotonicLine{.raw_anchor = raw, .other_anchor = MonotonicClock::time_point{*mono}, .rate = rate, .quality = {}};
}

/// The line through the window, anchored at @p raw, or nothing when the
/// fit's rate is refused or its anchor does not fit.
[[nodiscard]] auto fitted_line(Window const& window, MonotonicRawClock::time_point const raw, uint32_t const max_rate_ppb) noexcept
    -> std::optional<MonotonicLine>
{
    std::optional<Fit> const fit = detail::fit_monotonic_line(window);
    std::optional<WideRateOffset> const rate = fit ? wide_rate(fit->rate, max_rate_ppb) : std::nullopt;
    return rate ? anchored_line(*fit, *rate, raw) : std::nullopt;
}

/// How far the line lies from @p sample, as a reader converts, or nothing
/// when the conversion does not fit.
[[nodiscard]] auto miss(MonotonicLine const& line, MonotonicLineSample const& sample) noexcept -> std::optional<Nanoseconds>
{
    std::optional<Nanoseconds> const fitted = line.other_ns(sample.raw);
    std::optional<Nanoseconds> const off = fitted ? checked_subtract(*fitted, sample.mono.time_since_epoch()) : std::nullopt;
    if (!off || (*off == Nanoseconds::min())) {
        return std::nullopt;
    }
    return *off < Nanoseconds::zero() ? -*off : *off;
}

/// The furthest any reading of the window lies from the line: the line's
/// worst case over what it was fitted to. Nothing when a conversion does
/// not fit.
[[nodiscard]] auto worst_residual(Window const& window, MonotonicLine const& line) noexcept -> std::optional<Nanoseconds>
{
    Nanoseconds worst = Nanoseconds::zero();
    for (size_t i = 0; i < window.size(); ++i) {
        std::optional<Nanoseconds> const off = miss(line, window[i]);
        if (!off) {
            return std::nullopt;
        }
        worst = *off > worst ? *off : worst;
    }
    return worst;
}

/// How well the line just fitted is known: its worst residual and half the
/// read bracket at its anchor, growing at the system's figure, the spread
/// of the rate within the window and the line's own distance from rate
/// one, all three together.
[[nodiscard]] auto line_quality(
    Window const& window, MonotonicLine const& line, Nanoseconds const bracket, MonotonicLineConfig const& config) noexcept
    -> ClockQuality
{
    std::optional<Nanoseconds> const residual = worst_residual(window, line);
    Nanoseconds const half_bracket = bracket > Nanoseconds::zero() ? (bracket + Nanoseconds{1}) / 2 : Nanoseconds::zero();
    int64_t const drift =
        int64_t{config.drift_bound_ppb} + int64_t{detail::monotonic_rate_spread_ppb(window)} + deviation_ppb(line.rate);
    return {
        .synced_at = line.raw_anchor,
        .bound_at_sync = residual ? detail::add_accuracy(*residual, half_bracket) : UNBOUNDED_ACCURACY,
        .epoch = 0,
        .drift_bound_ppb = saturated_ppb(drift),
        .time_source = TimeSource::internal_oscillator};
}

}  // namespace

auto MonotonicLineTracker::push(MonotonicLineSample const sample, Nanoseconds const bracket) noexcept -> Status
{
    window_.push(sample);
    std::optional<MonotonicLine> line = fitted_line(window_, sample.raw, config_.max_rate_ppb);
    if (!line) {
        return failure(std::errc::result_out_of_range);
    }
    line->quality = line_quality(window_, *line, bracket, config_);
    line_->store(*line);
    return success();
}

auto sleep_margin(
    MonotonicLine const& line,
    MonotonicRawClock::time_point const target_raw,
    MonotonicRawClock::time_point const raw_now,
    uint32_t const sleep_rate_margin_ppb) noexcept -> Nanoseconds
{
    uint32_t const slew_ppb = saturated_ppb(deviation_ppb(line.rate) + int64_t{sleep_rate_margin_ppb});
    bool const fitted = line.quality.is_bounded();
    // A span too long to count in nanoseconds is the longest there is.
    Nanoseconds const span =
        checked_subtract(target_raw.time_since_epoch(), (fitted ? line.quality.synced_at : raw_now).time_since_epoch())
            .value_or(Nanoseconds::max());
    Nanoseconds const slew = accumulated_drift(span, slew_ppb);
    return fitted ? detail::add_accuracy(line.quality.bound_at_sync, slew) : slew;
}

}  // namespace statusbar::realtime
