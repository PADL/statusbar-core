#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file realtime_contract_schedule.hpp
/// @brief One wake of a timer that keeps a contract, from the first call to the next wait.

#include "statusbar/params/params_required.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_late_decider.hpp"
#include "statusbar/realtime/realtime_timer_event.hpp"
#include "statusbar/realtime/realtime_timer_schedule.hpp"
#include "statusbar/sg14/inplace_function.h"

#include <concepts>
#include <cstdint>

namespace statusbar::realtime {

/// What the application is told when its contract is blown.
template <ClockType ClockT = MonotonicRawClock>
struct ContractBlown
{
    /// The cycles dropped, which are never called.
    int64_t missed{0};

    /// The cycle the schedule goes on at: its number, and its scheduled time as the event of that
    /// call will tell it.
    int64_t next_cycle{0};
    BoundedTime<ClockT> next{};

    /// What the timer has been through, this included.
    LateRecord record{};
};

template <ClockType ClockT = MonotonicRawClock>
using BlownCallback = statusbar::sg14::inplace_function<void(ContractBlown<ClockT> const&), 64>;

/// The two functions of a timer with a contract, both called on the timer's thread.
template <ClockType ClockT = MonotonicRawClock>
struct ContractCalls
{
    /// Made for each cycle. The event's skipped_counts are the cycles dropped since the call
    /// before, so wake_count is always one more than that call's plus skipped_counts, as long as
    /// the clock stays on its timeline.
    params::Required<TimerCallback<ClockT>> call;

    /// Made when the contract is blown. With BlownAction::tripwire the timer stops after it.
    params::Required<BlownCallback<ClockT>> blown;
};

/// What serve_due() needs of the thread it runs on.
template <typename T>
concept ContractPort = requires(T& port, WaitResult const& wait) {
    /// Make the call for the schedule's current cycle, and return how long it took.
    { port.call(wait) } -> std::same_as<Nanoseconds>;
    { port.raw_now() } -> std::same_as<MonotonicRawClock::time_point>;
    /// False when no further call is to be made.
    { port.keep_going() } -> std::same_as<bool>;
};

/// Serve a wake that came @p lateness past the deadline of @p schedule: make each call that
/// @p decider says is due, every one for its own cycle, and leave the schedule at the cycle to
/// wait for next.
/// @return the decision that ended it. Its action is LateAction::call only where the port did not
///         want to go on.
template <TimerClockType ClockAdapterT, ContractPort PortT>
auto serve_due(TimerSchedule<ClockAdapterT>& schedule, LateDecider& decider, Nanoseconds lateness, PortT& port) -> LateDecision
{
    LateDecision decision = decider.woken(lateness);
    while (decision.action == LateAction::call) {
        decider.took(port.call(WaitResult{.error = lateness, .skipped_counts = decision.missed}));
        schedule.advance(WaitResult{.error = lateness, .skipped_counts = 0});
        if (!port.keep_going()) {
            return decision;
        }
        lateness = port.raw_now() - schedule.deadline().raw_deadline;
        decision = decider.returned(lateness);
    }
    if (decision.missed > 0) {
        schedule.advance(WaitResult{.error = lateness, .skipped_counts = decision.missed - 1});
    }
    return decision;
}

}  // namespace statusbar::realtime
