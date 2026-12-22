// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/realtime/realtime_monotonic_raw_line.hpp"

#include "statusbar/realtime/realtime_monotonic_fit.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <optional>

namespace statusbar::realtime {

namespace {

using Fit = MonotonicRawLine::RateOffset;

/// `(value * numerator) / denominator` without overflow for any uptime.
[[nodiscard]] auto scale(int64_t value, int64_t numerator, int64_t denominator) noexcept -> int64_t
{
    __int128 const product = static_cast<__int128>(value) * static_cast<__int128>(numerator);
    return static_cast<int64_t>(product / static_cast<__int128>(denominator));
}

using Sample = MonotonicRawTracker::Sample;
using Window = TimingSampleWindow<Sample>;

/// The shared fit (realtime_monotonic_fit.hpp), put back on the absolute
/// clocks in integers: `mono = rate*raw + offset` passes through the first
/// sample plus the fitted delta. Empty = nothing; one sample, or samples
/// that span no time, = the offset at rate 1.
[[nodiscard]] auto fit_window(Window const& window) noexcept -> std::optional<Fit>
{
    auto const fit = detail::fit_monotonic_line(window);
    if (!fit) {
        return std::nullopt;
    }
    int64_t const offset = MonotonicClock::to_ns(fit->first.mono) + std::llround(fit->intercept) -
        scale(MonotonicRawClock::to_ns(fit->first.raw),
              MonotonicRawLine::slope_numerator(fit->rate),
              MonotonicRawLine::SLOPE_DENOMINATOR);
    return Fit{.rate = fit->rate, .offset_ns = offset};
}

[[nodiscard]] auto rate_in_range(double rate, double max_rate_ppm) noexcept -> bool
{
    return std::fabs(rate - 1.0) <= max_rate_ppm * 1e-6;
}

/// The furthest any sample of the window lies from the line, in whole
/// nanoseconds rounded up: the fit's worst case over what it was fitted to.
[[nodiscard]] auto worst_residual(Window const& window, MonotonicRawLine const& line) noexcept -> Nanoseconds
{
    int64_t worst = 0;
    for (size_t i = 0; i < window.size(); ++i) {
        int64_t const miss = MonotonicClock::to_ns(line.to_monotonic(window[i].raw)) - MonotonicClock::to_ns(window[i].mono);
        worst = std::max(worst, miss < 0 ? -miss : miss);
    }
    return Nanoseconds{worst};
}

/// A sum of rates in parts per billion as a drift bound: saturates.
[[nodiscard]] auto saturated_ppb(int64_t const sum) noexcept -> uint32_t
{
    return sum >= int64_t{UINT32_MAX} ? UINT32_MAX : static_cast<uint32_t>(sum);
}

/// The line's drift bound: the range of the system clock's frequency
/// correction (the line's configured figure), the line's own distance from
/// rate one and the spread seen in the window, all three together.
[[nodiscard]] auto drift_bound_ppb(uint32_t const base_ppb, uint32_t const spread_ppb, int64_t const deviation_ppb) noexcept
    -> uint32_t
{
    return saturated_ppb(int64_t{base_ppb} + int64_t{spread_ppb} + deviation_ppb);
}

}  // namespace

auto MonotonicRawLine::slope_numerator(double rate) noexcept -> int64_t
{
    return std::llround(rate * static_cast<double>(SLOPE_DENOMINATOR));
}

auto MonotonicRawLine::to_monotonic_ns(int64_t raw_ns) const noexcept -> int64_t
{
    auto const line = consume_fixed();
    return scale(raw_ns, line.slope_numerator, SLOPE_DENOMINATOR) + line.offset_ns;
}

auto MonotonicRawLine::from_monotonic_ns(int64_t mono_ns) const noexcept -> int64_t
{
    auto const line = consume_fixed();
    return scale(mono_ns - line.offset_ns, SLOPE_DENOMINATOR, line.slope_numerator);
}

auto MonotonicRawLine::sleep_margin(
    MonotonicRawClock::time_point const target_raw, MonotonicRawClock::time_point const raw_now) const noexcept -> Nanoseconds
{
    uint32_t const slew_ppb = saturated_ppb(rate_deviation_ppb() + int64_t{config_.sleep_rate_margin_ppb});
    ClockQuality const known = quality();
    if (!known.is_bounded()) {
        return accumulated_drift(target_raw - raw_now, slew_ppb);
    }
    return known.bound_at_sync + accumulated_drift(target_raw - known.synced_at, slew_ppb);
}

auto MonotonicRawTracker::push(
    MonotonicRawClock::time_point const raw, MonotonicClock::time_point const mono, Nanoseconds const bracket) noexcept -> bool
{
    window_.push({.raw = raw, .mono = mono});
    auto const fit = fit_window(window_);
    if (!fit || !rate_in_range(fit->rate, line_->config().max_rate_ppm)) {
        return false;
    }
    line_->publish(*fit);
    // The quality of what was just published: fitted on the writer's side,
    // so that a reader's uncertainty() stays integer arithmetic.
    line_->publish_quality(
        {.synced_at = raw,
         .bound_at_sync = worst_residual(window_, *line_) +
             (bracket > Nanoseconds::zero() ? (bracket + Nanoseconds{1}) / 2 : Nanoseconds::zero()),
         .epoch = 0,
         .drift_bound_ppb = drift_bound_ppb(
             line_->config().drift_bound_ppb, detail::monotonic_rate_spread_ppb(window_), line_->rate_deviation_ppb()),
         .time_source = TimeSource::internal_oscillator});
    return true;
}

auto MonotonicRawTracker::sample() noexcept -> Nanoseconds
{
    auto const raw_before = read_monotonic_raw();
    auto const mono = read_monotonic();
    auto const raw_after = read_monotonic_raw();
    Nanoseconds const bracket = raw_after - raw_before;
    (void)push(raw_before + (bracket / 2), mono, bracket);
    return bracket;
}

}  // namespace statusbar::realtime
