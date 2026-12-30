#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/itc/itc_seqlock_value.hpp"
#include "statusbar/realtime/realtime_call_history.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_clock_line.hpp"
#include "statusbar/realtime/realtime_contract_schedule.hpp"
#include "statusbar/realtime/realtime_late_decider.hpp"
#include "statusbar/realtime/realtime_timer_base.hpp"
#include "statusbar/realtime/realtime_timer_config.hpp"
#include "statusbar/realtime/realtime_timer_event.hpp"
#include "statusbar/realtime/realtime_timer_schedule.hpp"
#include "statusbar/realtime/realtime_timing_contract.hpp"
#include "statusbar/realtime/realtime_tripwire.hpp"
#include "statusbar/stats/stats.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iterator>
#include <optional>
#include <print>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>

namespace statusbar::realtime {

/// High-precision periodic timer with realtime scheduling.
/// Templated on clock adapter type for type-safe time_point values and clock domain conversion.
///
/// This timer runs in a dedicated thread with SCHED_FIFO priority and optional CPU affinity.
/// It calls a user-provided callback on each wake, providing timing statistics.
///
/// The schedule is a grid of period boundaries in the adapter's clock domain (a gPTP
/// domain, say). Each boundary is converted to a CLOCK_MONOTONIC_RAW deadline through the
/// adapter, and the timer waits for that: it sleeps early on CLOCK_MONOTONIC and spins on
/// RAW to the exact instant (TimerBase::wait_until_raw_deadline).
///
/// The arithmetic of that (the grid, the two instants of each deadline, the resync, the
/// accuracy told with each wake) is TimerSchedule, which is told the time and reads no
/// clock; this class is the thread around it.
///
/// When the adapter's clock moves to another timeline (a new grandmaster, a step) the
/// wakes go on at the old grid's pace, each telling UNBOUNDED_ACCURACY, until the new
/// timeline claims a bound; the grid is then laid again on it and the event's
/// scheduled.epoch changes. stop() returns within WAIT_SLICE of being called whatever the period; a stop
/// asked for more than a slice before a wake leaves without that wake's callback.
///
/// A timer constructed with a CheckedContract keeps its terms: a late call is caught up with or
/// dropped as the contract says, and a blown contract is told to the application. One constructed
/// without runs a late cycle once and drops the periods that passed meanwhile.
///
/// @tparam ClockAdapterT The clock the timer is laid on (TimerClockType): a clock adapter
///         (e.g., MonotonicRawClockAdapter, ClockAdapter<GptpClock<0>, PtpTimeBridge>), or a
///         clock known by a published line (e.g., LineClock<GptpClock0>)
template <TimerClockType ClockAdapterT = MonotonicRawClockAdapter>
class Timer : public TimerBase
{
  public:
    using adapter_type = ClockAdapterT;
    using clock_type = ClockAdapterT::clock_type;
    using time_point = clock_type::time_point;
    using duration = clock_type::duration;
    using event_type = TimerEvent<clock_type>;
    using callback_type = TimerCallback<clock_type>;

    /// Construct a realtime timer.
    /// The caller is responsible for validating @p config (see validate_timer_config)
    /// before construction. start() does not start a timer whose period is not positive.
    /// @param config Timer configuration (period, compensation, CPU, busy-wait mode, histograms)
    /// @param callback Function to call on each wake
    /// @param adapter Clock adapter for time reading and conversion (timer takes ownership);
    ///                defaults to a value-initialized adapter — valid only when that default
    ///                represents a usable runtime state (e.g. MonotonicRawClockAdapter).
    Timer(TimerConfig const& config, callback_type callback, ClockAdapterT adapter = ClockAdapterT{})
        : TimerBase{config}
        , schedule_{
              std::move(adapter),
              {.period = period(),
               .start_offset_cycles = config.start_offset_cycles,
               .resync_interval_cycles = config.resync_interval_cycles}}
        , callback_{std::move(callback)}
    {}

    /// Construct a realtime timer that keeps @p contract.
    /// @param config Timer configuration. The contract's period takes the place of period_ns, and
    ///               a compensation that would wake before the contract's early limit is cut to it.
    /// @param contract The terms, accepted by check_contract()
    /// @param calls The functions to call for each cycle and when the contract is blown
    /// @param adapter Clock adapter, as for the constructor above
    Timer(
        TimerConfig const& config,
        CheckedContract const& contract,
        ContractCalls<clock_type> calls,
        ClockAdapterT adapter = ClockAdapterT{})
        : Timer{under_contract(config, contract), std::move(calls.call.value), std::move(adapter)}
    {
        kept_.emplace(LateDecider{contract}, std::move(calls.blown.value));
        if (config.keep_call_history) {
            history_.emplace();
        }
    }

    ~Timer() noexcept override { stop(); }

    Timer(Timer const&) = delete;
    auto operator=(Timer const&) -> Timer& = delete;
    Timer(Timer&&) = delete;
    auto operator=(Timer&&) -> Timer& = delete;

    /// The schedule this timer's thread is working through. The thread
    /// writes it; read it from another thread only while the timer is stopped.
    [[nodiscard]] auto schedule() const noexcept -> TimerSchedule<ClockAdapterT> const& { return schedule_; }

    /// What this timer has been through under its contract, as of its last wait. Any thread may
    /// ask. All zero for a timer without one, whose stats() say how its wakes went. The stats() of a
    /// timer with one are of the calls it made: a cycle that was dropped is only here.
    [[nodiscard]] auto late_record() const noexcept -> LateRecord { return late_record_.load(); }

    /// The calls that led up to a contract that was blown or nearly so, if any wait to be taken.
    /// One thread besides the timer's may ask. Always empty without a contract, or where
    /// TimerConfig::keep_call_history is false.
    [[nodiscard]] auto take_evidence() noexcept -> std::optional<Evidence> { return history_ ? history_->take() : std::nullopt; }

  protected:
    /// Block until the adapter's clock is ready (for clocks like gPTP that
    /// need to synchronise before producing valid timestamps). The timer
    /// only waits here, once: after it has started it keeps its schedule
    /// through a loss of sync and reports the accuracy in every event.
    /// Returns false if shutdown was requested before the adapter became ready.
    [[nodiscard]] auto wait_until_ready() -> bool override
    {
        while (should_run() && (!schedule_.is_ready())) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return should_run();
    }

    /// Build the event for the wake the schedule is at, stamp the RAW
    /// instant of entry, invoke the user callback, measure its duration,
    /// and feed the error / duration / skipped counts into the wake stats.
    /// A TripwireFiredException thrown by the callback (via
    /// ScopedTripwireObserver) is allowed to propagate — it aborts the
    /// stats update for this tick and is caught in TimerBase::start()'s
    /// thread lambda, which lets the thread exit while the tripwire machinery
    /// drives shutdown from the monitor/main threads.
    /// @return how long the callback took
    auto invoke_callback(WaitResult const& wait) -> Nanoseconds
    {
        Nanoseconds callback_duration{0};
        if (callback_) {
            event_type event = schedule_.event(wait);
            event.wake_raw = read_monotonic_raw();
            callback_(event, stats_.snapshot());
            callback_duration = read_monotonic_raw() - event.wake_raw;
        }
        stats_.update_with_duration(wait.error.count(), callback_duration.count(), wait.skipped_counts);
        return callback_duration;
    }

    /// The loop. A deadline further off than WAIT_SLICE is waited for in
    /// slices, and between slices the thread looks at whether it should
    /// still run and whether its clock has moved to another timeline: so
    /// stop() never waits on a far deadline, and a grid left behind by a
    /// timeline change is laid again however far off its next wake was.
    auto run_loop() -> void override
    {
        prime_raw_line();
        schedule_.begin(start_time());
        while (should_run()) {
            if (auto const wait = wait_slice(schedule_.deadline().raw_deadline)) {
                serve(*wait);
            } else {
                (void)schedule_.follow_timeline(read_monotonic_raw());
            }
        }
    }

  private:
    /// What a timer with a contract holds beside one without.
    struct Kept
    {
        LateDecider decider;
        BlownCallback<clock_type> blown;
    };

    /// The timer's thread, as serve_due() sees it.
    struct Port
    {
        Timer& timer;

        auto call(WaitResult const& wait) -> Nanoseconds
        {
            int64_t const cycle = timer.schedule_.wake_count();
            Nanoseconds const duration = timer.invoke_callback(wait);
            if (timer.history_) {
                timer.history_->note({.cycle = cycle, .lateness = wait.error, .duration = duration, .missed = wait.skipped_counts});
            }
            return duration;
        }
        [[nodiscard]] auto raw_now() const -> MonotonicRawClock::time_point { return read_monotonic_raw(); }
        [[nodiscard]] auto keep_going() const -> bool { return timer.should_run(); }
    };

    [[nodiscard]] static auto under_contract(TimerConfig config, CheckedContract const& contract) noexcept -> TimerConfig
    {
        config.period_ns = contract.period().count();
        config.compensation_ns = std::max(config.compensation_ns, -contract.early().count());
        return config;
    }

    /// Do what the wake that ended as @p wait is for, and move the schedule on.
    auto serve(WaitResult const& wait) -> void
    {
        if (!kept_) {
            invoke_callback(wait);
            schedule_.advance(wait);
            return;
        }
        serve_contract(wait.error);
    }

    /// The same for a timer with a contract, @p lateness past its deadline.
    auto serve_contract(Nanoseconds const lateness) -> void
    {
        Port port = port_for_wake();
        LateRecord const before = kept_->decider.record();
        auto const decision = serve_due(schedule_, kept_->decider, lateness, port);
        late_record_.store(kept_->decider.record());
        keep_evidence(worth_keeping(decision, before, kept_->decider.record()), decision);
        if (decision.action == LateAction::blown) {
            tell_blown(decision.missed);
        }
    }

    /// The port that makes the calls of one wake. The history keeps the first of them by itself.
    [[nodiscard]] auto port_for_wake() noexcept -> Port
    {
        if (history_) {
            history_->begin_wake();
        }
        return Port{*this};
    }

    /// Set the calls so far aside, where there is a @p reason to. The wake ended as @p ended.
    auto keep_evidence(std::optional<EvidenceReason> const reason, LateDecision const& ended) noexcept -> void
    {
        if (history_ && reason) {
            // Evidence that has to be given up is counted by the history.
            (void)history_->set_aside(*reason, kept_->decider.record(), ended);
        }
    }

    /// The contract was blown and the schedule moved on past the @p missed cycles.
    auto tell_blown(int64_t const missed) -> void
    {
        if (kept_->blown) {
            auto const next = schedule_.event(WaitResult{});
            kept_->blown(
                {.missed = missed, .next_cycle = next.wake_count, .next = next.scheduled, .record = kept_->decider.record()});
        }
        if (kept_->decider.contract().blown_action() == BlownAction::tripwire) {
            set_running(false);
        }
    }

    /// The time on the timer's clock as its loop starts. An adapter is
    /// asked for it; a line clock has no now(), so the RAW clock is read
    /// here, in the timer's own loop, and converted.
    [[nodiscard]] auto start_time() const -> time_point
    {
        if constexpr (LineClockType<ClockAdapterT>) {
            return schedule_.adapter().from_raw(read_monotonic_raw()).time;
        } else {
            return schedule_.adapter().now();
        }
    }

    TimerSchedule<ClockAdapterT> schedule_;
    callback_type callback_;
    std::optional<Kept> kept_{};  ///< empty for a timer without a contract
    itc::SeqlockValue<LateRecord> late_record_{};
    std::optional<CallHistory> history_{};  ///< empty unless asked for
};

/// Print timer statistics report to stdout
/// @param timer The timer to print statistics for
inline auto print_timer_stats(TimerBase const& timer) -> void
{
    std::string report;
    timer.stats().format_report_to(std::back_inserter(report), timer.compensation_ns());
    std::print("{}", report);
}

}  // namespace statusbar::realtime
