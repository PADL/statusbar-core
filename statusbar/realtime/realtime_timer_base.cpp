// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Implementation of TimerBase
///
/// Everything here is intentionally non-template so each translation unit
/// links against one copy instead of instantiating per clock adapter. The
/// atomic operations live here so they are not inlined across module
/// boundaries.

#include "statusbar/realtime/realtime_timer_base.hpp"

#include "statusbar/realtime/realtime_base.hpp"
#include "statusbar/realtime/realtime_tripwire.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>

namespace statusbar::realtime {

namespace {

/// One reading of each clock, and how long the pair took to read.
struct BracketedPair
{
    MonotonicLineSample sample;
    Nanoseconds bracket;
};

/// RAW, MONOTONIC, RAW: the MONOTONIC reading paired with the RAW midpoint
/// of the bracket around it.
[[nodiscard]] auto read_bracketed_pair() noexcept -> BracketedPair
{
    auto const raw_before = read_monotonic_raw();
    auto const mono = read_monotonic();
    Nanoseconds const bracket = read_monotonic_raw() - raw_before;
    return {.sample = {.raw = raw_before + (bracket / 2), .mono = mono}, .bracket = bracket};
}

}  // namespace

TimerBase::TimerBase(TimerConfig config) noexcept
    : config_{config}
    , stats_{config_.error_histogram, config_.duration_histogram}
    , raw_line_{MonotonicRawLine::Config{
          .drift_bound_ppb = config_.raw_line_drift_bound_ppb, .sleep_rate_margin_ppb = config_.raw_line_sleep_rate_margin_ppb}}
    , monotonic_tracker_{
          monotonic_line_,
          MonotonicLineConfig{
              .drift_bound_ppb = config_.raw_line_drift_bound_ppb, .sleep_rate_margin_ppb = config_.raw_line_sleep_rate_margin_ppb},
          MonotonicLineTracker::DEFAULT_WINDOW}
{}

TimerBase::~TimerBase() noexcept
{
    // Timer's own destructor has stopped the thread by now; this is the net
    // under a derived class that did not, for the thread that left on its
    // own (see stop()): a joinable std::thread destructs into std::terminate.
    stop();
}

auto TimerBase::is_running_atomic() const noexcept -> bool
{
    return running_.load(std::memory_order_acquire);
}

auto TimerBase::set_running(bool value) noexcept -> void
{
    running_.store(value, std::memory_order_release);
}

auto TimerBase::try_start() noexcept -> bool
{
    bool expected = false;
    return running_.compare_exchange_strong(expected, true, std::memory_order_acq_rel);
}

auto TimerBase::try_stop() noexcept -> bool
{
    bool expected = true;
    return running_.compare_exchange_strong(expected, false, std::memory_order_acq_rel);
}

auto TimerBase::should_run() const noexcept -> bool
{
    if (!is_running_atomic()) {
        return false;
    }
    if ((shutdown_token_ != nullptr) && shutdown_token_->stop_requested()) {
        return false;
    }
    return true;
}

auto TimerBase::start(statusbar::itc::StopToken* shutdown_token) -> void
{
    if (config_.period_ns <= 0) {
        // No grid of wakes can be laid on such a period, which can be asked
        // for on a command line (see validate_timer_config).
        logging::console().error("Error: timer period_ns is not positive - timer not started");
        return;
    }
    if (!try_start()) {
        return;  // Already running
    }
    // A thread that left on its own (see stop()) cleared the flag and is
    // still joinable: assigning over it would terminate the process.
    if (timer_thread_.joinable()) {
        timer_thread_.join();
    }
    shutdown_token_ = shutdown_token;
    timer_thread_ = std::thread([this]() -> void {
        // Named before anything else can fail, so a thread that dies during
        // preparation is still identifiable in a core dump.
        set_current_thread_name("rt-timer");
#if __cpp_exceptions
        try {
#endif
            if (!prepare_thread()) {
                set_running(false);
                return;  // Exit thread if preparation failed in strict mode
            }
            if (!wait_until_ready()) {
                set_running(false);
                return;  // Shutdown requested during readiness wait
            }
            run_loop();
#if __cpp_exceptions
        } catch (TripwireFiredException const&) {  // NOLINT(bugprone-empty-catch)
            // Tripwire framework has already signalled shutdown; let the
            // thread exit and rely on stop() to join. Other threads (monitor
            // thread, main thread) drive the orderly teardown from here.
        } catch (...) {
            std::terminate();
        }
#endif
    });
}

auto TimerBase::stop() noexcept -> void
{
    // Clearing the flag asks a running thread to leave. A thread that left on
    // its own (preparation failed, the readiness wait was cut short, a
    // tripwire fired) cleared it already, and it is joined all the same:
    // the join cannot wait on whether the flag was ours to clear.
    (void)try_stop();
    if (timer_thread_.joinable()) {
        timer_thread_.join();
    }
}

auto TimerBase::prepare_cpu() -> bool
{
    if (config_.cpu < 0) {
        return true;
    }
    // Prepare isolated CPU (sets governor, timer slack, etc.), then pin to it.
    (void)prepare_isolated_cpu(config_.cpu);
    auto affinity_result = set_realtime_affinity_ex(config_.cpu);
    if (!affinity_result) {
        affinity_result.log_if_failed("Timer CPU affinity");
        if (config_.strict_affinity) {
            logging::console().error("Error: strict_affinity is set but CPU affinity failed - timer thread exiting");
            return false;
        }
    }
    return true;
}

auto TimerBase::prepare_thread() -> bool
{
    stats_.reset();

    // Pre-fault stack to avoid page faults in the RT loop (nothing when 0).
    prefault_stack(config_.stack_prefault_bytes);

    if (!prepare_cpu()) {
        return false;
    }

    // Set realtime priority (SCHED_FIFO)
    (void)set_realtime_priority_logged(config_.priority, "Timer");

    // Lock memory to prevent page faults. mlockall is process-wide and takes
    // in every mapping of the moment, so a process that maps large files and
    // locks ranges of them itself turns this off and locks once at startup.
    if (config_.lock_memory) {
        (void)lock_memory_ex();
    }

    return true;
}

auto TimerBase::wait_until_absolute(MonotonicClock::time_point const deadline) noexcept -> Nanoseconds
{
    // A signal that cuts the sleep short is not a wake: sleep again to the
    // same deadline. Any other failure returns at once and the caller sees
    // the early wake in the error it is handed.
    int sleep_result = 0;
    do {
        sleep_result = sleep_until_monotonic(deadline);
    } while (sleep_result == EINTR);

    return read_monotonic() - deadline;
}

auto TimerBase::wait_until_raw_deadline(MonotonicRawClock::time_point const raw_deadline) noexcept -> WaitResult
{
    for (;;) {
        if (auto const result = wait_slice(raw_deadline)) {
            return *result;
        }
    }
}

auto TimerBase::wait_slice(MonotonicRawClock::time_point const raw_deadline, Nanoseconds const slice) noexcept
    -> std::optional<WaitResult>
{
    auto const target_raw = wake_target(raw_deadline);
    if (!sleep_toward(target_raw, slice)) {
        return std::nullopt;
    }
    return wait_outcome(raw_deadline, spin_until_raw(target_raw));
}

auto TimerBase::sleep_toward(MonotonicRawClock::time_point const target_raw, Nanoseconds const slice) noexcept -> bool
{
    track_raw_line(read_monotonic_raw());
    auto const wake = early_wake(target_raw, read_monotonic_raw());
    if (!wake) {
        return true;
    }
    auto const slice_end = read_monotonic() + slice;
    (void)wait_until_absolute(std::min(*wake, slice_end));
    return *wake <= slice_end;
}

auto TimerBase::prime_raw_line() noexcept -> void
{
    // Two samples a millisecond apart give a rate good to ~100 ppm, which
    // the slew margin in early_wake covers; one sample alone would
    // leave the first sleep trusting rate 1.0 against a clock phc2sys may be
    // railing at 10%.
    sample_lines();
    (void)wait_until_absolute(read_monotonic() + Nanoseconds{1'000'000});
    sample_lines();
    raw_line_sampled_ = read_monotonic_raw();
}

auto TimerBase::track_raw_line(MonotonicRawClock::time_point const raw_now) noexcept -> void
{
    if (!raw_line_sampled_) {
        prime_raw_line();
        return;
    }
    Nanoseconds const interval{config_.raw_line_sample_interval_ns};
    if ((interval <= Nanoseconds::zero()) || ((raw_now - *raw_line_sampled_) < interval)) {
        return;
    }
    sample_lines();
    raw_line_sampled_ = raw_now;
}

auto TimerBase::sample_lines() noexcept -> void
{
    BracketedPair const pair = read_bracketed_pair();
    tell_lines(pair.sample, pair.bracket);
}

auto TimerBase::tell_lines(MonotonicLineSample const sample, Nanoseconds const bracket) noexcept -> void
{
    // A fit refused for its rate leaves either line as it stood; the next
    // sample tries again.
    (void)monotonic_tracker_.push(sample, bracket);
    (void)raw_tracker_.push(sample.raw, sample.mono, bracket);
}

auto TimerBase::early_wake(MonotonicRawClock::time_point const target_raw, MonotonicRawClock::time_point const raw_now)
    const noexcept -> std::optional<MonotonicClock::time_point>
{
    MonotonicLine const line = monotonic_line_.load();
    // The sum saturates: a margin too long to count is a wait spun through.
    Nanoseconds const guard = detail::add_accuracy(
        Nanoseconds{std::max<int64_t>(config_.busy_wait ? config_.busy_wait_threshold_ns : config_.raw_spin_guard_ns, 0)},
        sleep_margin(line, target_raw, raw_now, config_.raw_line_sleep_rate_margin_ppb));
    std::optional<Nanoseconds> const target_mono = line.other_ns(target_raw);
    if ((!target_mono) || ((target_raw - raw_now) <= guard)) {
        return std::nullopt;
    }
    return MonotonicClock::time_point{*target_mono} - guard;
}

auto TimerBase::spin_until_raw(MonotonicRawClock::time_point const target_raw) noexcept -> MonotonicRawClock::time_point
{
    auto now = read_monotonic_raw();
    while (now < target_raw) {
        cpu_relax();
        now = read_monotonic_raw();
    }
    return now;
}

}  // namespace statusbar::realtime
