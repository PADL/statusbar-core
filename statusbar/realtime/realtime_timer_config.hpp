#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/args/args.hpp"
#include "statusbar/logging/logging.hpp"
#include "statusbar/realtime/realtime_base.hpp"
#include "statusbar/realtime/realtime_monotonic_line.hpp"
#include "statusbar/realtime/realtime_monotonic_raw_line.hpp"
#include "statusbar/stats/stats.hpp"

#include <cstddef>
#include <cstdint>
#include <print>
#include <string_view>

namespace statusbar::realtime {

/// Configuration for the realtime Timer
struct TimerConfig
{
    std::string_view name{};                          ///< Timer name for logging/debugging
    int64_t period_ns{500'000'000};                   ///< Wake period in nanoseconds
    int64_t compensation_ns{0};                       ///< Compensation offset in nanoseconds
    int64_t busy_wait_threshold_ns{200'000};          ///< With busy_wait: how early, in ns, to wake and start spinning
    int cpu{3};                                       ///< CPU number for affinity (-1 to disable)
    int priority{49};                                 ///< SCHED_FIFO priority (1-99, default 49)
    bool busy_wait{false};                            ///< Widen the spin from raw_spin_guard_ns to busy_wait_threshold_ns
    bool strict_affinity{false};                      ///< Fail if CPU affinity cannot be set
    size_t stack_prefault_bytes{size_t{128} * 1024};  ///< Stack bytes to prefault before RT loop (0 = skip)
    /// Lock the process's memory (mlockall(MCL_CURRENT)) when the timer thread
    /// starts. The lock is process-wide and takes in every mapping of the
    /// moment, a large mapped file included, so a process that maps files
    /// and locks ranges of them itself sets this false and locks once, at
    /// startup, with lock_memory() or prepare_realtime_system().
    bool lock_memory{true};
    int64_t start_offset_cycles{2};  ///< Cycles ahead of now to schedule the first wake (>=2 avoids a startup race)
    int64_t resync_interval_cycles{
        1000};  ///< Wakes between fresh conversions of the RAW deadline from the adapter's time (0 = never)
    /// How early, in ns, to wake on CLOCK_MONOTONIC before spinning on CLOCK_MONOTONIC_RAW
    /// to the deadline. busy_wait timers use busy_wait_threshold_ns instead.
    int64_t raw_spin_guard_ns{50'000};
    /// How often, in ns of RAW time, the timer
    /// thread re-samples its RAW->MONOTONIC line (0 = only once, at the start).
    int64_t raw_line_sample_interval_ns{100'000'000};
    /// How fast CLOCK_MONOTONIC may move against RAW while the timer's line
    /// is not being sampled, in parts per billion: an operating-system
    /// figure, Linux's by default (MonotonicLineConfig::drift_bound_ppb).
    uint32_t raw_line_drift_bound_ppb{MonotonicLineConfig{}.drift_bound_ppb};
    /// The rate error allowed for when the early wake is sized, in parts
    /// per billion (MonotonicLineConfig::sleep_rate_margin_ppb).
    uint32_t raw_line_sleep_rate_margin_ppb{MonotonicLineConfig{}.sleep_rate_margin_ppb};

    /// Keep the last calls of a timer with a contract, to be taken with Timer::take_evidence()
    /// after the contract was blown or nearly so.
    bool keep_call_history{false};

    /// Histogram configuration for wake error distribution
    stats::AtomicHistogramConfig error_histogram{
        .low_ns = -10'000,     // -10 us
        .high_ns = 200'000,    // 200 us
        .bin_width_ns = 5'000  // 5 us bins
    };

    /// Histogram configuration for callback duration distribution
    stats::AtomicHistogramConfig duration_histogram{
        .low_ns = 0,           // 0 ns (durations are always positive)
        .high_ns = 200'000,    // 200 us
        .bin_width_ns = 5'000  // 5 us bins
    };
};

/// Build argument specs for a stats::AtomicHistogramConfig
/// Returns a standalone ArgumentSpecs that can be merged with a prefix
/// @param config stats::AtomicHistogramConfig to bind argument specs to
auto build_histogram_arg_specs(stats::AtomicHistogramConfig& config) -> args::ArgumentSpecs;

/// Build argument specs for a TimerConfig
/// Returns a standalone ArgumentSpecs that can be merged with a prefix
/// @param config TimerConfig to bind argument specs to
auto build_timer_arg_specs(TimerConfig& config) -> args::ArgumentSpecs;

/// Validate the range of one of a TimerConfig's histograms
/// @param config The histogram configuration to validate
/// @param error_prefix Prefix of the timer's options in error messages (e.g., "timer.")
/// @param name The histogram's own prefix (e.g., "error_histogram")
/// @return true if high_ns - low_ns can be formed, false if not (error printed to stderr)
inline auto validate_histogram_range(
    stats::AtomicHistogramConfig const& config, std::string_view error_prefix, std::string_view name) -> bool
{
    if (!config.range_fits()) {
        std::println(stderr, "Error: --{0}{1}.low_ns and --{0}{1}.high_ns are too far apart", error_prefix, name);
        return false;
    }
    return true;
}

/// Validate a TimerConfig
/// @param config The configuration to validate
/// @param error_prefix Optional prefix for error messages (e.g., "timer.")
/// @return true if valid, false if invalid (error printed to stderr)
inline auto validate_timer_config(TimerConfig const& config, std::string_view error_prefix = "") -> bool
{
    if (config.period_ns <= 0) {
        std::println(stderr, "Error: --{}period_ns must be positive", error_prefix);
        return false;
    }
    if (config.cpu > MAX_CPU_NUMBER) {
        std::println(stderr, "Error: --{}cpu must be at most {} (negative for no affinity)", error_prefix, MAX_CPU_NUMBER);
        return false;
    }
    return validate_histogram_range(config.error_histogram, error_prefix, "error_histogram") &&
        validate_histogram_range(config.duration_histogram, error_prefix, "duration_histogram");
}

/// Log a TimerConfig summary, through the console logger
/// @param config The configuration to print
inline auto print_timer_config(TimerConfig const& config) -> void
{
    logging::console().status(
        "{}: period={}ns, cpu={}, compensation={}ns, mode={}",
        logging::embed<24>(config.name.empty() ? std::string_view{"Timer"} : std::string_view{config.name}),
        config.period_ns,
        config.cpu,
        config.compensation_ns,
        logging::static_str(config.busy_wait ? "wide spin" : "short spin"));
}

}  // namespace statusbar::realtime
