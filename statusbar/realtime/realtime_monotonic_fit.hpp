#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The least-squares fit of the CLOCK_MONOTONIC_RAW -> CLOCK_MONOTONIC line
/// through paired readings of the two clocks. MonotonicLineTracker and the
/// retiring MonotonicRawTracker both fit with it, so the two lines come from
/// the same arithmetic on the same readings and differ only in the form each
/// publishes.
///
/// The fit is centred on the window's first reading: the floating point
/// works on deltas of a few seconds, never on a count of uptime. Each
/// tracker puts the centred line back on the absolute clocks in integers.

#include "statusbar/realtime/realtime_timing_sample_window.hpp"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace statusbar::realtime::detail {

/// A line through paired readings, as deltas from the first of them:
/// `mono - first.mono = intercept + rate x (raw - first.raw)`.
/// @tparam SampleT A paired reading: `raw` and `mono` time points
template <typename SampleT>
struct CentredMonotonicFit
{
    SampleT first{};
    double rate{1.0};
    double intercept{0.0};
};

/// Least-squares sums over a window, as deltas from its first reading.
struct MonotonicFitSums
{
    double n{0.0};
    double sx{0.0};
    double sy{0.0};
    double sxx{0.0};
    double sxy{0.0};
};

/// The sums over a window that is not empty.
template <typename SampleT>
[[nodiscard]] auto monotonic_fit_sums(TimingSampleWindow<SampleT> const& window) noexcept -> MonotonicFitSums
{
    SampleT const& first = window[0];
    MonotonicFitSums sums{.n = static_cast<double>(window.size())};
    for (size_t i = 0; i < window.size(); ++i) {
        auto const dx = static_cast<double>((window[i].raw - first.raw).count());
        auto const dy = static_cast<double>((window[i].mono - first.mono).count());
        sums.sx += dx;
        sums.sy += dy;
        sums.sxx += dx * dx;
        sums.sxy += dx * dy;
    }
    return sums;
}

/// The line the sums give, or nothing when the readings span no time.
template <typename SampleT>
[[nodiscard]] auto solve_monotonic_fit(MonotonicFitSums const& s, SampleT const& first) noexcept
    -> std::optional<CentredMonotonicFit<SampleT>>
{
    double const denominator = (s.n * s.sxx) - (s.sx * s.sx);
    if (denominator <= 0.0) {
        return std::nullopt;
    }
    double const rate = ((s.n * s.sxy) - (s.sx * s.sy)) / denominator;
    return CentredMonotonicFit<SampleT>{.first = first, .rate = rate, .intercept = (s.sy - (rate * s.sx)) / s.n};
}

/// The line through the readings of @p window. One reading, or readings
/// that span no time, give the line through the first at rate one; an
/// empty window gives nothing.
template <typename SampleT>
[[nodiscard]] auto fit_monotonic_line(TimingSampleWindow<SampleT> const& window) noexcept
    -> std::optional<CentredMonotonicFit<SampleT>>
{
    if (window.empty()) {
        return std::nullopt;
    }
    CentredMonotonicFit<SampleT> const through_first{.first = window[0], .rate = 1.0, .intercept = 0.0};
    auto const solved = window.size() > 1 ? solve_monotonic_fit(monotonic_fit_sums(window), window[0]) : std::nullopt;
    return solved ? *solved : through_first;
}

/// The spread of the slope over the window's two halves, in parts per
/// billion: how far the rate a line now holds may be from the rate it
/// would be given next. Zero until both halves span some time.
template <typename SampleT>
[[nodiscard]] auto monotonic_rate_spread_ppb(TimingSampleWindow<SampleT> const& window) noexcept -> uint32_t
{
    size_t const half = window.size() / 2;
    if (half < 2) {
        return 0;
    }
    auto const slope_ppb = [&window](size_t const from, size_t const to) -> double {
        auto const dx = static_cast<double>((window[to].raw - window[from].raw).count());
        auto const dy = static_cast<double>((window[to].mono - window[from].mono).count());
        return dx > 0.0 ? (dy / dx) * 1e9 : 1e9;
    };
    double const spread = std::fabs(slope_ppb(0, half - 1) - slope_ppb(half, window.size() - 1));
    return spread >= 4e9 ? UINT32_MAX : static_cast<uint32_t>(std::ceil(spread));
}

}  // namespace statusbar::realtime::detail
