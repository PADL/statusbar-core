// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/stats/stats_descriptive.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <limits>

namespace statusbar::stats {

auto percentile(std::span<double const> sorted, double p) -> double
{
    if (sorted.empty()) {
        return 0.0;
    }
    if (!is_fraction(p)) {
        // The index below can be formed only from a fraction.
        return std::numeric_limits<double>::quiet_NaN();
    }
    auto const idx = static_cast<size_t>(static_cast<double>(sorted.size()) * p);
    return sorted[std::min(idx, sorted.size() - 1)];
}

namespace {

/// The arithmetic mean of a non-empty set of values.
[[nodiscard]] auto mean_of(std::span<double const> const values) -> double
{
    double sum = 0.0;
    for (auto const val : values) {
        sum += val;
    }
    return sum / static_cast<double>(values.size());
}

/// The population standard deviation of a non-empty set of values about
/// their mean.
[[nodiscard]] auto stddev_of(std::span<double const> const values, double const mean) -> double
{
    double variance_sum = 0.0;
    for (auto const val : values) {
        double const diff = val - mean;
        variance_sum += diff * diff;
    }
    return std::sqrt(variance_sum / static_cast<double>(values.size()));
}

/// The median (50th percentile) of a non-empty sorted set of values: the
/// middle value, or the mean of the two middle values of an even count.
[[nodiscard]] auto median_of(std::span<double const> const sorted) -> double
{
    size_t const mid = sorted.size() / 2;
    if ((sorted.size() % 2) == 0) {
        return (sorted[mid - 1] + sorted[mid]) / 2.0;
    }
    return sorted[mid];
}

/// Set the statistics that depend on the order of the values: min, max,
/// median and the 95th and 99th percentiles.
auto set_order_statistics(DescriptiveStats& stats, std::span<double const> const sorted) -> void
{
    stats.min = sorted.front();
    stats.max = sorted.back();
    stats.median = median_of(sorted);
    stats.p95 = percentile(sorted, 0.95);
    stats.p99 = percentile(sorted, 0.99);
}

/// Describe a non-empty sorted set of values.
[[nodiscard]] auto describe_sorted(std::span<double const> const sorted) -> DescriptiveStats
{
    DescriptiveStats stats;
    stats.sample_count = sorted.size();
    stats.mean = mean_of(sorted);
    stats.stddev = stddev_of(sorted, stats.mean);
    set_order_statistics(stats, sorted);
    return stats;
}

}  // namespace

auto analyze(std::vector<double> measurements) -> DescriptiveStats
{
    if (measurements.empty()) {
        return DescriptiveStats{};
    }
    // Sorted for the median and the percentiles.
    std::ranges::sort(measurements);
    return describe_sorted(measurements);
}

}  // namespace statusbar::stats
