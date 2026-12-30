#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file realtime_late_decider.hpp
/// @brief What a timer does next, told how late it is.
///
/// A timer has two moments to decide at: it woke for a cycle, or a call returned and the next
/// cycle may already be due. LateDecider answers both from a CheckedContract and counts what it
/// saw. It is told the lateness and reads no clock, so a test or a replay gets the same answers
/// from the same numbers.

#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_timing_contract.hpp"
#include "statusbar/safe_arith/safe_arith.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>

namespace statusbar::realtime {

/// What the timer does next.
enum class LateAction : uint8_t
{
    wait,       ///< the cycle is not due: wait for its scheduled time
    call,       ///< make the cycle's call now
    pass_over,  ///< drop the cycles due and wait for the next one ahead
    blown,      ///< as pass_over, and the contract is blown
};

/// An action with the cycles it is about.
struct LateDecision
{
    LateAction action{LateAction::wait};

    /// For pass_over and blown, the cycles to drop, the one asked about being the first. For a
    /// call, the cycles dropped since the call before it, which the call is to be told.
    int64_t missed{0};

    /// For pass_over and blown, how far past its scheduled time the first cycle to drop is.
    Nanoseconds lateness{0};

    auto operator==(LateDecision const&) const noexcept -> bool = default;
};

/// What a timer has been through.
struct LateRecord
{
    uint64_t calls{0};        ///< calls made
    uint64_t early{0};        ///< wakes earlier than the contract allows, which waited on
    uint64_t late{0};         ///< cycles that came up too late to meet their deadline
    uint64_t over_budget{0};  ///< calls that ran longer than the budget
    uint64_t catch_up_episodes{0};
    uint64_t catch_up_calls{0};  ///< calls made straight after another, the schedule being behind
    int64_t longest_episode{0};  ///< the most catch-up calls in one episode
    uint64_t skips{0};           ///< stalls that a contract that skips passed over
    uint64_t almost_blown{0};    ///< stalls past the contract's almost blown line, recovered from
    uint64_t blown{0};
    uint64_t held_too_long{0};  ///< of those blown, episodes whose calls took too long and not too many
    uint64_t missed{0};         ///< cycles dropped
    /// The furthest past its scheduled time that a cycle came up, whether it was called or dropped.
    Nanoseconds latest{0};
};

/// Decides for one timer. Integers only, no allocation. Single-threaded: the timer's thread asks,
/// and publishes the record for others.
///
/// A lateness is the actual time less the scheduled time, both on one clock: negative before the
/// scheduled time.
class LateDecider
{
  public:
    explicit constexpr LateDecider(CheckedContract const& contract) noexcept
        : contract_{contract}
    {}

    /// The timer woke for a cycle and is @p lateness past its scheduled time.
    /// This begins an episode, also where the thread left off in the middle of the last one.
    [[nodiscard]] constexpr auto woken(Nanoseconds const lateness) noexcept -> LateDecision
    {
        if (lateness < -contract_.early()) {
            ++record_.early;
            return {};
        }
        count_episode();
        behind_ = lateness;
        came_up(lateness);
        return start(lateness);
    }

    /// A call returned, and the time is @p lateness past the next cycle's scheduled time.
    [[nodiscard]] constexpr auto returned(Nanoseconds const lateness) noexcept -> LateDecision
    {
        // Behind by this much more than a call that began on time and took its budget.
        int64_t const slack = (contract_.period() - contract_.budget()).count();
        behind_ = std::max(behind_, Nanoseconds{add_or_max(std::max(lateness.count(), -slack), slack)});
        came_up(lateness);
        if (lateness < Nanoseconds{0}) {
            end_episode();
            return {};
        }
        return go_on(lateness);
    }

    /// The call that just returned took @p duration.
    constexpr void took(Nanoseconds const duration) noexcept
    {
        if (duration > contract_.budget()) {
            ++record_.over_budget;
        }
        // The call a wake begins with may be the one that stalled. How long a stall may be is a
        // term of its own, so that call is held to its budget here and only those that catch up
        // after it count for as long as they took.
        held_ = episode_calls_ == 0 ? contract_.budget() : Nanoseconds{add_or_max(held_.count(), duration.count())};
    }

    [[nodiscard]] constexpr auto contract() const noexcept -> CheckedContract const& { return contract_; }
    [[nodiscard]] constexpr auto record() const noexcept -> LateRecord const& { return record_; }

  private:
    /// The next cycle is @p lateness past its scheduled time, or not due yet.
    constexpr void came_up(Nanoseconds const lateness) noexcept { record_.latest = std::max(record_.latest, lateness); }

    constexpr auto start(Nanoseconds const lateness) noexcept -> LateDecision
    {
        if (lateness > contract_.latest_start()) {
            ++record_.late;
            if (!contract_.catches_up()) {
                return skip(lateness);
            }
        }
        ++record_.calls;
        return {.action = LateAction::call, .missed = std::exchange(untold_, 0)};
    }

    /// The next cycle is due already: make its call at once, unless it came too late or the episode
    /// has had all it is allowed.
    constexpr auto go_on(Nanoseconds const lateness) noexcept -> LateDecision
    {
        if ((!contract_.catches_up()) && (lateness > contract_.latest_start())) {
            return start(lateness);
        }
        if (contract_.catches_up() && (episode_calls_ >= contract_.catch_up_calls())) {
            return blow(lateness);
        }
        if (held_ > (contract_.hold_limit() - contract_.budget())) {
            ++record_.held_too_long;
            return blow(lateness);
        }
        ++episode_calls_;
        ++record_.catch_up_calls;
        return start(lateness);
    }

    constexpr auto skip(Nanoseconds const lateness) noexcept -> LateDecision
    {
        if (lateness > contract_.longest_stall()) {
            return blow(lateness);
        }
        ++record_.skips;
        if (lateness > contract_.almost_blown_past()) {
            ++record_.almost_blown;
        }
        count_episode();
        return drop(LateAction::pass_over, lateness);
    }

    constexpr auto blow(Nanoseconds const lateness) noexcept -> LateDecision
    {
        ++record_.blown;
        count_episode();
        return drop(LateAction::blown, lateness);
    }

    /// Drop the cycle that is @p lateness past its time and all that are due after it.
    constexpr auto drop(LateAction const action, Nanoseconds const lateness) noexcept -> LateDecision
    {
        int64_t const missed = add_or_max(lateness / contract_.period(), 1);
        untold_ = add_or_max(untold_, missed);
        record_.missed += static_cast<uint64_t>(missed);
        return {.action = action, .missed = missed, .lateness = lateness};
    }

    /// The schedule was reached: an episode that ends here was recovered from.
    constexpr void end_episode() noexcept
    {
        bool const slow = episode_calls_ > contract_.almost_blown_calls();
        if (slow || (behind_ > contract_.almost_blown_past())) {
            ++record_.almost_blown;
        }
        count_episode();
    }

    constexpr void count_episode() noexcept
    {
        if (episode_calls_ > 0) {
            ++record_.catch_up_episodes;
        }
        record_.longest_episode = std::max(record_.longest_episode, std::exchange(episode_calls_, 0));
    }

    /// The sum of two counts that are not negative, or the largest count.
    [[nodiscard]] static constexpr auto add_or_max(int64_t const a, int64_t const b) noexcept -> int64_t
    {
        return can_add(a, b) ? (a + b) : std::numeric_limits<int64_t>::max();
    }

    CheckedContract contract_;
    LateRecord record_{};
    int64_t episode_calls_{0};
    Nanoseconds behind_{0};  ///< the furthest behind its schedule since the last wake
    Nanoseconds held_{0};    ///< the time the calls since the last wake have held the core
    int64_t untold_{0};      ///< cycles dropped that no call has been told of
};

}  // namespace statusbar::realtime
