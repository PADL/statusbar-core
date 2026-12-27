#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Thread-safe atomic histogram for lock-free live data collection.
/// Designed for realtime use — all operations are lock-free using atomic int64_t.
/// Uniform bins with configurable range, plus underflow/overflow tracking.

#include "statusbar/safe_arith/safe_arith.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <limits>
#include <string>

namespace statusbar::stats {

/// Configuration for an atomic histogram.
struct AtomicHistogramConfig
{
    int64_t low_ns{-50'000};     ///< Low end of range (values below go to underflow bin)
    int64_t high_ns{50'000};     ///< High end of range (values above go to overflow bin)
    int64_t bin_width_ns{1000};  ///< Width of each bin

    /// Whether the width of the range, high_ns - low_ns, is a value an
    /// int64_t holds. The three values can come from a command line.
    [[nodiscard]] constexpr auto range_fits() const noexcept -> bool { return can_subtract(high_ns, low_ns); }

    /// Whether the three values give a range to cut into bins: a positive
    /// bin width, and a high end above the low end by a width that fits.
    [[nodiscard]] constexpr auto has_range() const noexcept -> bool
    {
        return (bin_width_ns > 0) && (high_ns > low_ns) && range_fits();
    }

    /// Calculate number of bins (excluding underflow/overflow): 0 for a
    /// configuration that has no range.
    [[nodiscard]] constexpr auto num_bins() const noexcept -> int64_t
    {
        if (!has_range()) {
            return 0;
        }
        return (high_ns - low_ns) / bin_width_ns;
    }

    /// The number of bins a histogram of @p max_bins bins keeps for this
    /// configuration: never below 0 and never above @p max_bins.
    [[nodiscard]] constexpr auto num_bins_held(size_t const max_bins) const noexcept -> size_t
    {
        int64_t const wanted = num_bins();
        if (wanted <= 0) {
            return 0;
        }
        return std::min(max_bins, static_cast<size_t>(wanted));
    }

    /// Check if configuration is valid
    [[nodiscard]] constexpr auto is_valid() const noexcept -> bool { return has_range() && (num_bins() > 0); }
};

/// Non-template base class for AtomicHistogram.
/// Holds atomic state with implementations in .cpp to avoid module inlining issues.
class AtomicHistogramBase
{
  public:
    static constexpr size_t max_bins = 1024;

    AtomicHistogramBase() noexcept;
    ~AtomicHistogramBase() = default;

    AtomicHistogramBase(AtomicHistogramBase const&) = delete;
    auto operator=(AtomicHistogramBase const&) -> AtomicHistogramBase& = delete;
    AtomicHistogramBase(AtomicHistogramBase&&) = delete;
    auto operator=(AtomicHistogramBase&&) -> AtomicHistogramBase& = delete;

  protected:
    auto reset_atomics() noexcept -> void;
    auto increment_underflow() noexcept -> void;
    auto increment_overflow() noexcept -> void;
    auto increment_bin(size_t index) noexcept -> void;
    [[nodiscard]] auto load_underflow() const noexcept -> int64_t;
    [[nodiscard]] auto load_overflow() const noexcept -> int64_t;
    [[nodiscard]] auto load_bin(size_t index) const noexcept -> int64_t;

  private:
    std::atomic<int64_t> underflow_{0};
    std::atomic<int64_t> overflow_{0};
    std::array<std::atomic<int64_t>, max_bins> bins_{};
};

/// Thread-safe histogram with configurable range and bin width.
/// Uses atomic operations for lock-free updates from RT threads.
///
/// @tparam MaxBins Maximum number of bins (compile-time constant for fixed-size array)
template <size_t MaxBins = 128>
class AtomicHistogram : public AtomicHistogramBase
{
    static_assert(MaxBins <= max_bins, "MaxBins exceeds AtomicHistogramBase::max_bins");

  public:
    /// Snapshot of histogram data for consistent reading.
    struct Snapshot
    {
        AtomicHistogramConfig config;
        int64_t underflow = 0;
        int64_t overflow = 0;
        std::array<int64_t, MaxBins> bins{};
        size_t num_bins = 0;

        [[nodiscard]] auto total_count() const noexcept -> int64_t
        {
            int64_t total = underflow + overflow;
            for (size_t i = 0; i < num_bins; ++i) {
                total += bins[i];
            }
            return total;
        }

        [[nodiscard]] auto bin_low(size_t const bin_index) const noexcept -> int64_t
        {
            return config.low_ns + (static_cast<int64_t>(bin_index) * config.bin_width_ns);
        }

        [[nodiscard]] auto bin_high(size_t const bin_index) const noexcept -> int64_t
        {
            return bin_low(bin_index) + config.bin_width_ns;
        }

        /// The largest count of any bin, the underflow and overflow bins
        /// included: the count that fills a whole bar.
        [[nodiscard]] auto max_count() const noexcept -> int64_t
        {
            int64_t largest = underflow;
            largest = std::max(largest, overflow);
            for (size_t i = 0; i < num_bins; ++i) {
                largest = std::max(largest, bins[i]);
            }
            return largest;
        }

        /// Whether a bin has a row in the bar chart: it holds samples, or a
        /// bin beside it does.
        [[nodiscard]] auto is_bin_displayed(size_t const bin_index) const noexcept -> bool
        {
            return (bins[bin_index] > 0) || ((bin_index > 0) && (bins[bin_index - 1] > 0)) ||
                (((bin_index + 1) < num_bins) && (bins[bin_index + 1] > 0));
        }

        /// What a count is drawn against in the bar chart.
        struct BarScale
        {
            int64_t total = 0;      ///< The count of all samples.
            int64_t max_count = 0;  ///< The count that fills a whole bar.
            int bar_width = 0;      ///< The width of a whole bar in characters.

            /// The bar for a count: '#' for its share of max_count, padded
            /// with spaces to bar_width.
            [[nodiscard]] auto bar(int64_t const count) const -> std::string
            {
                if (max_count == 0) {
                    return std::string(bar_width, ' ');
                }
                int const filled = static_cast<int>((count * bar_width) / max_count);
                return std::string(filled, '#') + std::string(bar_width - filled, ' ');
            }

            /// A count as a percentage of all samples.
            [[nodiscard]] auto percent(int64_t const count) const noexcept -> double
            {
                return (total > 0) ? (100.0 * static_cast<double>(count) / static_cast<double>(total)) : 0.0;
            }
        };

        /// Format histogram as ASCII bar chart.
        template <typename OutputIt>
        auto format_to(OutputIt out, int const bar_width = 40) const -> OutputIt
        {
            if (num_bins == 0) {
                return std::format_to(out, "  (histogram not configured)\n");
            }
            int64_t const total = total_count();
            if (total == 0) {
                return std::format_to(out, "  (no samples)\n");
            }
            return format_rows_to(out, BarScale{.total = total, .max_count = max_count(), .bar_width = bar_width});
        }

        /// Format the rows of the bar chart: the underflow row, the bins
        /// that are displayed, then the overflow row.
        template <typename OutputIt>
        auto format_rows_to(OutputIt out, BarScale const& scale) const -> OutputIt
        {
            out = format_underflow_to(out, scale);
            for (size_t i = 0; i < num_bins; ++i) {
                out = format_bin_to(out, i, scale);
            }
            return format_overflow_to(out, scale);
        }

        /// Format the row of the samples below the range, when there are any.
        template <typename OutputIt>
        auto format_underflow_to(OutputIt out, BarScale const& scale) const -> OutputIt
        {
            if (underflow > 0) {
                out = std::format_to(
                    out,
                    "  < {:+8} ns: |{}| {:6} ({:5.1f}%)\n",
                    config.low_ns,
                    scale.bar(underflow),
                    underflow,
                    scale.percent(underflow));
            }
            return out;
        }

        /// Format the row of one bin, when the bin is displayed.
        template <typename OutputIt>
        auto format_bin_to(OutputIt out, size_t const bin_index, BarScale const& scale) const -> OutputIt
        {
            int64_t const low = bin_low(bin_index);
            int64_t const count = bins[bin_index];
            if (is_bin_displayed(bin_index)) {
                out = std::format_to(out, "  {:+8} ns: |{}| {:6} ({:5.1f}%)\n", low, scale.bar(count), count, scale.percent(count));
            }
            return out;
        }

        /// Format the row of the samples at or above the range, when there
        /// are any.
        template <typename OutputIt>
        auto format_overflow_to(OutputIt out, BarScale const& scale) const -> OutputIt
        {
            if (overflow > 0) {
                out = std::format_to(
                    out,
                    "  >= {:+7} ns: |{}| {:6} ({:5.1f}%)\n",
                    config.high_ns,
                    scale.bar(overflow),
                    overflow,
                    scale.percent(overflow));
            }
            return out;
        }
    };

    AtomicHistogram() noexcept = default;

    explicit AtomicHistogram(AtomicHistogramConfig config) noexcept
        : config_{config}
        , num_bins_{config.num_bins_held(MaxBins)}
    {
        reset();
    }

    void reset() noexcept { reset_atomics(); }

    void configure(AtomicHistogramConfig config) noexcept
    {
        config_ = config;
        // The fixed bin array is MaxBins long. We honor the requested
        // bin_width_ns exactly and narrow the configured range to
        // [low, low + MaxBins * bin_width) when the request would
        // otherwise need more bins than the storage can hold. Caller
        // gets the resolution they asked for; values beyond the
        // shrunken range route to the overflow bin. Snapshot's
        // (low_ns, high_ns, bin_width_ns) reflects the actual storage.
        num_bins_ = config_.num_bins_held(MaxBins);
        if (num_bins_ > 0) {
            config_.high_ns = config_.low_ns + static_cast<int64_t>(num_bins_) * config_.bin_width_ns;
        }
        reset();
    }

    void update(int64_t value_ns) noexcept
    {
        if (num_bins_ == 0) {
            return;
        }
        if (value_ns < config_.low_ns) {
            increment_underflow();
            return;
        }
        if (value_ns >= config_.high_ns) {
            increment_overflow();
            return;
        }
        size_t const bin_index = static_cast<size_t>((value_ns - config_.low_ns) / config_.bin_width_ns);
        if (bin_index < num_bins_) {
            increment_bin(bin_index);
            return;
        }
        // Defense in depth: configure() truncates config_.high_ns to
        // num_bins_*bin_width_ns so this branch is normally unreachable.
        // Route to overflow rather than silently dropping if bin_width
        // is ever mutated between configure calls.
        increment_overflow();
    }

    [[nodiscard]] auto config() const noexcept -> AtomicHistogramConfig const& { return config_; }
    [[nodiscard]] auto num_bins() const noexcept -> size_t { return num_bins_; }
    [[nodiscard]] auto is_configured() const noexcept -> bool { return num_bins_ > 0; }

    [[nodiscard]] auto snapshot() const noexcept -> Snapshot
    {
        Snapshot s;
        s.config = config_;
        s.underflow = load_underflow();
        s.overflow = load_overflow();
        s.num_bins = num_bins_;
        for (size_t i = 0; i < num_bins_; ++i) {
            s.bins[i] = load_bin(i);
        }
        return s;
    }

  private:
    AtomicHistogramConfig config_{};
    size_t num_bins_{0};
};

}  // namespace statusbar::stats
