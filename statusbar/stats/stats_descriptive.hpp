#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Descriptive statistics for post-hoc analysis of measurement datasets.

#include <cstddef>
#include <span>
#include <vector>

namespace statusbar::stats {

struct DescriptiveStats
{
    double mean{0.0};        ///< Average value
    double median{0.0};      ///< Median value (50th percentile)
    double stddev{0.0};      ///< Standard deviation
    double min{0.0};         ///< Minimum value
    double max{0.0};         ///< Maximum value
    double p95{0.0};         ///< 95th percentile
    double p99{0.0};         ///< 99th percentile
    size_t sample_count{0};  ///< Number of samples
};

/// Compute descriptive stats. The vector is sorted in place.
[[nodiscard]] auto analyze(std::vector<double> measurements) -> DescriptiveStats;

/// Whether @p p is a fraction a percentile can be asked for: 0 to 1, both
/// included. A NaN is not.
[[nodiscard]] constexpr auto is_fraction(double const p) noexcept -> bool
{
    return (p >= 0.0) && (p <= 1.0);
}

/// Compute a specific percentile from pre-sorted ascending data.
/// @param sorted The values, ascending
/// @param p The fraction of the values below the one wanted, 0 to 1
/// @return The value; 0 for no values; a NaN when @p p is not a fraction
[[nodiscard]] auto percentile(std::span<double const> sorted, double p) -> double;

}  // namespace statusbar::stats
