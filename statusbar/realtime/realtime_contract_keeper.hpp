#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file realtime_contract_keeper.hpp
/// @brief Keeps a timing contract for the loop of a timer: serves each wake as the contract says,
///        counts, sets evidence aside, and tells the application when the contract is blown.
///
/// Timer uses it, and so can any other timer whose thread has a sleep of its own. It has no
/// thread and reads no clock: the loop tells it how late each wake was, and its port is asked for
/// the time between two calls.

#include "statusbar/itc/itc_seqlock_value.hpp"
#include "statusbar/realtime/realtime_call_history.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_contract_schedule.hpp"
#include "statusbar/realtime/realtime_late_decider.hpp"
#include "statusbar/realtime/realtime_timer_schedule.hpp"
#include "statusbar/realtime/realtime_timing_contract.hpp"

#include <cstdint>
#include <optional>
#include <type_traits>
#include <utility>

namespace statusbar::realtime {

/// The timer's thread serves wakes; late_record() may be asked from any thread, and
/// take_evidence() from one thread besides the timer's.
/// @tparam ClockT The clock the timer is laid on
template <ClockType ClockT = MonotonicRawClock>
class ContractKeeper
{
  public:
    /// @param contract The terms, accepted by check_contract()
    /// @param blown Called on the timer's thread each time the contract is blown
    /// @param keep_call_history Whether to keep the calls that lead up to a violation
    ContractKeeper(CheckedContract const& contract, BlownCallback<ClockT> blown, bool const keep_call_history)
        : decider_{contract}
        , blown_{std::move(blown)}
    {
        if (keep_call_history) {
            history_.emplace();
        }
    }

    [[nodiscard]] auto contract() const noexcept -> CheckedContract const& { return decider_.contract(); }

    /// What the timer has been through under its contract, as of its last wake.
    [[nodiscard]] auto late_record() const noexcept -> LateRecord { return published_.load(); }

    /// The calls that led up to a contract that was blown or nearly so, if any wait to be taken.
    [[nodiscard]] auto take_evidence() noexcept -> std::optional<Evidence> { return history_ ? history_->take() : std::nullopt; }

    /// Serve a wake that came @p lateness past the deadline of @p schedule, as serve_due() does,
    /// and tell the application when that blew the contract.
    /// @return the decision that ended it
    template <TimerClockType ClockAdapterT, ContractPort PortT>
        requires std::is_same_v<typename ClockAdapterT::clock_type, ClockT>
    auto serve(TimerSchedule<ClockAdapterT>& schedule, Nanoseconds const lateness, PortT& port) -> LateDecision
    {
        LateRecord const before = decider_.record();
        auto const decision = serve_calls(schedule, lateness, port);
        published_.store(decider_.record());
        keep_evidence(worth_keeping(decision, before, decider_.record()), decision);
        if (decision.action == LateAction::blown) {
            tell_blown(schedule, decision.missed);
        }
        return decision;
    }

    /// Whether the timer has to stop after a wake that ended as @p decision.
    [[nodiscard]] auto stops_after(LateDecision const& decision) const noexcept -> bool
    {
        return (decision.action == LateAction::blown) && (contract().blown_action() == BlownAction::tripwire);
    }

  private:
    /// The timer's own port, with each call noted in the history.
    template <typename ScheduleT, ContractPort PortT>
    struct NotingPort
    {
        ScheduleT const& schedule;
        CallHistory& history;
        PortT& port;

        auto call(WaitResult const& wait) -> Nanoseconds
        {
            int64_t const cycle = schedule.wake_count();
            Nanoseconds const duration = port.call(wait);
            history.note({.cycle = cycle, .lateness = wait.error, .duration = duration, .missed = wait.skipped_counts});
            return duration;
        }
        [[nodiscard]] auto raw_now() -> MonotonicRawClock::time_point { return port.raw_now(); }
        [[nodiscard]] auto keep_going() -> bool { return port.keep_going(); }
    };

    /// Make the calls of one wake. The history keeps the first of them by itself.
    template <typename ScheduleT, ContractPort PortT>
    auto serve_calls(ScheduleT& schedule, Nanoseconds const lateness, PortT& port) -> LateDecision
    {
        if (!history_) {
            return serve_due(schedule, decider_, lateness, port);
        }
        history_->begin_wake();
        NotingPort<ScheduleT, PortT> noting{schedule, *history_, port};
        return serve_due(schedule, decider_, lateness, noting);
    }

    /// Set the calls so far aside, where there is a @p reason to. The wake ended as @p ended.
    auto keep_evidence(std::optional<EvidenceReason> const reason, LateDecision const& ended) noexcept -> void
    {
        if (history_ && reason) {
            // Evidence that has to be given up is counted by the history.
            (void)history_->set_aside(*reason, decider_.record(), ended);
        }
    }

    /// The contract was blown and @p schedule moved on past the @p missed cycles.
    template <typename ScheduleT>
    auto tell_blown(ScheduleT const& schedule, int64_t const missed) -> void
    {
        if (blown_) {
            auto const next = schedule.event(WaitResult{});
            blown_({.missed = missed, .next_cycle = next.wake_count, .next = next.scheduled, .record = decider_.record()});
        }
    }

    LateDecider decider_;
    BlownCallback<ClockT> blown_;
    itc::SeqlockValue<LateRecord> published_{};
    std::optional<CallHistory> history_{};  ///< empty unless asked for
};

}  // namespace statusbar::realtime
