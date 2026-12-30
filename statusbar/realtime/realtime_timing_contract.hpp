#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file realtime_timing_contract.hpp
/// @brief What the user of a timer and the timer agree on.
///
/// The user says how often the call comes, how early it may be, when its work must be finished,
/// how long it is expected to run, and what happens when it is late. check_contract() refuses
/// terms that cannot be kept, before anything runs, and works out the figures that follow from
/// them.
///
/// The budget is a design figure and not a property of the code: caches, buses, clock changes and
/// other threads all lengthen a call. LateDecider (realtime_late_decider.hpp) counts what really
/// happened against it.

#include "statusbar/params/params_required.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/safe_arith/safe_arith.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <variant>

namespace statusbar::realtime {

/// Late work is worthless: a cycle that can no longer meet its deadline is not called, and the
/// schedule goes on at the next cycle ahead. A late cycle that still can is called at once.
struct SkipLate
{
    /// The longest stall passed over without the contract being blown. Zero: any missed cycle
    /// blows it.
    params::Required<Nanoseconds> longest_stall;
};

/// Every cycle counts: the calls that a stall held up are made one after the other, each told its
/// own scheduled time.
struct CatchUp
{
    /// The longest stall to recover from. The catch-up calls allowed in one episode are worked
    /// out from it.
    params::Required<Nanoseconds> longest_stall;
};

/// What to do about a late call.
using LatePolicy = std::variant<SkipLate, CatchUp>;

/// What a blown contract leads to.
enum class BlownAction : uint8_t
{
    tripwire,          ///< tell the application, and stop the timer
    tell_application,  ///< tell the application, and go on at the next cycle ahead
};

/// The terms of a periodic call. The late policy and the blown action have no default.
struct TimingContract
{
    params::Required<Nanoseconds> period;

    /// The most a call may come before its scheduled time.
    Nanoseconds early{0};

    /// How long after its scheduled time a call's work must be finished. Longer than the period
    /// where a buffer covers it.
    params::Required<Nanoseconds> deadline;

    /// The longest one call is expected to run.
    params::Required<Nanoseconds> budget;

    /// The longest that calls made one after the other, to get back on schedule, may keep the core
    /// from the threads below the timer's. A contract whose calls could take longer within their
    /// budget is refused. While the timer runs the time the calls really take is added up, and
    /// the contract is blown before a call that would go past this with its whole budget.
    params::Required<Nanoseconds> longest_hold;

    params::Required<LatePolicy> late;
    params::Required<BlownAction> blown;

    /// The longest stall that is nothing unusual in the system the timer is part of. One that was
    /// longer and still recovered from counts as almost blown. It changes no call. Empty: half of
    /// the longest stall, or what the platform claims where that is longer.
    std::optional<Nanoseconds> almost_blown_past{};
};

/// How far from the scheduled time the platform says it wakes a thread: measured, with a margin.
struct WakeClaim
{
    params::Required<Nanoseconds> earliest;  ///< the most it wakes before the time, not negative
    params::Required<Nanoseconds> latest;    ///< the most it wakes after the time, not negative
};

/// Why a contract was refused.
enum class ContractFault : uint8_t
{
    period_not_positive,
    early_out_of_range,
    budget_out_of_range,
    deadline_before_budget,
    stall_out_of_range,
    hold_too_long,
    too_large,
    claim_negative,
    wakes_too_early,
    wakes_too_late,
    almost_blown_out_of_range,
};

/// @p fault in words.
[[nodiscard]] constexpr auto describe(ContractFault const fault) noexcept -> std::string_view
{
    constexpr std::array<std::string_view, 11> WORDS{
        "the period is not positive",
        "the early limit is negative or not shorter than the period",
        "the budget is not positive or not shorter than the period",
        "the deadline is shorter than the budget",
        "the longest stall is out of range",
        "getting back on schedule could hold the core longer than allowed",
        "the budget is too large to work with",
        "the platform's claim is negative",
        "the platform may wake earlier than the early limit",
        "the platform may wake too late to meet the deadline",
        "the almost blown line is not between the platform's claim and the longest stall"};
    auto const i = static_cast<size_t>(fault);
    return i < WORDS.size() ? WORDS.at(i) : std::string_view{"unknown fault"};
}

namespace detail {

/// What follows from a contract's terms.
struct ContractFigures
{
    int64_t catch_up_calls{0};
    Nanoseconds longest_hold{0};
    int64_t load_ppm{0};
    Nanoseconds almost_blown_past{0};
};

/// The longest stall that @p policy survives.
[[nodiscard]] constexpr auto longest_stall_of(LatePolicy const& policy) noexcept -> Nanoseconds
{
    if (auto const* const catch_up = std::get_if<CatchUp>(&policy)) {
        return catch_up->longest_stall.value;
    }
    auto const* const skip = std::get_if<SkipLate>(&policy);
    return skip != nullptr ? skip->longest_stall.value : Nanoseconds{0};
}

/// @p a / @p b rounded up, for a @p a that is not negative and a positive @p b.
[[nodiscard]] constexpr auto divide_up(int64_t const a, int64_t const b) noexcept -> int64_t
{
    return (a / b) + ((a % b) != 0 ? 1 : 0);
}

[[nodiscard]] constexpr auto terms_fault(TimingContract const& c) noexcept -> std::optional<ContractFault>
{
    constexpr Nanoseconds ZERO{0};
    if (c.period.value <= ZERO) {
        return ContractFault::period_not_positive;
    }
    if ((c.early < ZERO) || (c.early >= c.period.value)) {
        return ContractFault::early_out_of_range;
    }
    // A call as long as its period never lets the schedule recover, nor another thread run.
    if ((c.budget.value <= ZERO) || (c.budget.value >= c.period.value)) {
        return ContractFault::budget_out_of_range;
    }
    return c.deadline.value < c.budget.value ? std::optional{ContractFault::deadline_before_budget} : std::nullopt;
}

/// Whether the platform's @p claim keeps to the terms of @p c, which are in range.
[[nodiscard]] constexpr auto claim_fault(TimingContract const& c, WakeClaim const& claim) noexcept -> std::optional<ContractFault>
{
    if ((claim.earliest.value < Nanoseconds{0}) || (claim.latest.value < Nanoseconds{0})) {
        return ContractFault::claim_negative;
    }
    if (claim.earliest.value > c.early) {
        return ContractFault::wakes_too_early;
    }
    bool const too_late = claim.latest.value > (c.deadline.value - c.budget.value);
    return too_late ? std::optional{ContractFault::wakes_too_late} : std::nullopt;
}

/// The catch-up calls that the longest stall of @p c takes, whose terms are in range.
[[nodiscard]] constexpr auto catch_up_calls_of(TimingContract const& c) noexcept -> int64_t
{
    return divide_up(longest_stall_of(c.late.value).count(), (c.period.value - c.budget.value).count());
}

/// The most calls that @p c, which skips late work, makes straight after one that stalled: the
/// first of them may start as late as the latest start, and each brings the next one nearer to its
/// scheduled time by what the budget leaves of the period.
[[nodiscard]] constexpr auto calls_in_time_of(TimingContract const& c) noexcept -> int64_t
{
    return ((c.deadline.value - c.budget.value) / (c.period.value - c.budget.value)) + 1;
}

/// The figures of a contract that makes up to @p calls after a first one, @p catch_up of them to
/// catch up.
[[nodiscard]] constexpr auto hold_figures(TimingContract const& c, int64_t const calls, int64_t const catch_up) noexcept
    -> std::expected<ContractFigures, ContractFault>
{
    int64_t const budget = c.budget.value.count();
    if ((!can_add(calls, int64_t{1})) || (!can_multiply(calls + 1, budget))) {
        return std::unexpected{ContractFault::hold_too_long};
    }
    ContractFigures const figures{.catch_up_calls = catch_up, .longest_hold = Nanoseconds{(calls + 1) * budget}};
    return figures.longest_hold <= c.longest_hold.value ? std::expected<ContractFigures, ContractFault>{figures}
                                                        : std::unexpected{ContractFault::hold_too_long};
}

/// The calls and the hold that the policy of @p c leads to, whose other terms are in range.
[[nodiscard]] constexpr auto policy_figures(TimingContract const& c) noexcept -> std::expected<ContractFigures, ContractFault>
{
    bool const catches_up = std::holds_alternative<CatchUp>(c.late.value);
    Nanoseconds const shortest{catches_up ? 1 : 0};
    if (longest_stall_of(c.late.value) < shortest) {
        return std::unexpected{ContractFault::stall_out_of_range};
    }
    int64_t const catch_up = catches_up ? catch_up_calls_of(c) : 0;
    return hold_figures(c, catches_up ? catch_up : calls_in_time_of(c), catch_up);
}

/// The stall past which @p c, whose policy is in range, counts as almost blown on a platform that
/// wakes as @p claim says. A line that the platform's ordinary wakes could pass is refused.
[[nodiscard]] constexpr auto almost_blown_line(TimingContract const& c, WakeClaim const& claim) noexcept
    -> std::expected<Nanoseconds, ContractFault>
{
    Nanoseconds const longest = longest_stall_of(c.late.value);
    if (!c.almost_blown_past) {
        return std::max(longest / 2, claim.latest.value);
    }
    Nanoseconds const line = *c.almost_blown_past;
    bool const in_range = (line > claim.latest.value) && (line <= longest);
    return in_range ? std::expected<Nanoseconds, ContractFault>{line} : std::unexpected{ContractFault::almost_blown_out_of_range};
}

/// The figures of @p c on a platform that wakes as @p claim says, or why there are none.
[[nodiscard]] constexpr auto figures_of(TimingContract const& c, WakeClaim const& claim) noexcept
    -> std::expected<ContractFigures, ContractFault>
{
    return policy_figures(c).and_then([&](ContractFigures figures) {
        return almost_blown_line(c, claim).transform([&figures](Nanoseconds const line) {
            figures.almost_blown_past = line;
            return figures;
        });
    });
}

}  // namespace detail

/// A contract that check_contract() accepted, with the figures that follow from it. There is no
/// other way to make one, so code that takes one need not check it again.
class CheckedContract
{
  public:
    [[nodiscard]] constexpr auto period() const noexcept -> Nanoseconds { return terms_.period.value; }
    [[nodiscard]] constexpr auto early() const noexcept -> Nanoseconds { return terms_.early; }
    [[nodiscard]] constexpr auto deadline() const noexcept -> Nanoseconds { return terms_.deadline.value; }
    [[nodiscard]] constexpr auto budget() const noexcept -> Nanoseconds { return terms_.budget.value; }
    [[nodiscard]] constexpr auto blown_action() const noexcept -> BlownAction { return terms_.blown.value; }

    /// The latest a call may start after its scheduled time and still finish by the deadline.
    [[nodiscard]] constexpr auto latest_start() const noexcept -> Nanoseconds { return deadline() - budget(); }

    [[nodiscard]] constexpr auto catches_up() const noexcept -> bool { return std::holds_alternative<CatchUp>(terms_.late.value); }

    [[nodiscard]] constexpr auto longest_stall() const noexcept -> Nanoseconds
    {
        return detail::longest_stall_of(terms_.late.value);
    }

    /// A stall longer than this that was recovered from counts as almost blown.
    [[nodiscard]] constexpr auto almost_blown_past() const noexcept -> Nanoseconds { return figures_.almost_blown_past; }

    /// The catch-up calls that such a stall takes. An episode of more than these counts as almost
    /// blown too: its calls were slow, and it got no further behind.
    [[nodiscard]] constexpr auto almost_blown_calls() const noexcept -> int64_t
    {
        return almost_blown_past() / (period() - budget());
    }

    /// The catch-up calls allowed in one episode: 0 where late work is skipped.
    [[nodiscard]] constexpr auto catch_up_calls() const noexcept -> int64_t { return figures_.catch_up_calls; }

    /// The longest an episode holds the core while its calls keep to the budget.
    [[nodiscard]] constexpr auto longest_hold() const noexcept -> Nanoseconds { return figures_.longest_hold; }

    /// The longest an episode may hold the core, however long its calls take.
    [[nodiscard]] constexpr auto hold_limit() const noexcept -> Nanoseconds { return terms_.longest_hold.value; }

    /// The part of the core that calls of the budget's length take, in parts per million.
    [[nodiscard]] constexpr auto load_ppm() const noexcept -> int64_t { return figures_.load_ppm; }

  private:
    friend constexpr auto check_contract(TimingContract const& terms, WakeClaim const& claim) noexcept
        -> std::expected<CheckedContract, ContractFault>;

    constexpr CheckedContract(TimingContract const& terms, detail::ContractFigures const& figures) noexcept
        : terms_{terms}
        , figures_{figures}
    {}

    TimingContract terms_;
    detail::ContractFigures figures_;
};

/// Accept @p terms, or say why they cannot be kept on a platform that wakes as @p claim says.
/// A program whose terms are constants can ask in a static_assert.
[[nodiscard]] constexpr auto check_contract(TimingContract const& terms, WakeClaim const& claim) noexcept
    -> std::expected<CheckedContract, ContractFault>
{
    if (auto const fault = detail::terms_fault(terms)) {
        return std::unexpected{*fault};
    }
    if (auto const fault = detail::claim_fault(terms, claim)) {
        return std::unexpected{*fault};
    }
    constexpr int64_t MILLION = 1'000'000;
    if (!can_multiply(terms.budget.value.count(), MILLION)) {
        return std::unexpected{ContractFault::too_large};
    }
    return detail::figures_of(terms, claim).transform([&terms](detail::ContractFigures figures) {
        figures.load_ppm = detail::divide_up(terms.budget.value.count() * MILLION, terms.period.value.count());
        return CheckedContract{terms, figures};
    });
}

/// Whether @p contracts together take at most @p limit_ppm of one core.
[[nodiscard]] constexpr auto fit_on_one_core(std::span<CheckedContract const> const contracts, int64_t const limit_ppm) noexcept
    -> bool
{
    // Each load is at most a million, so what is left never overflows.
    int64_t left = limit_ppm;
    for (auto const& contract : contracts) {
        if (contract.load_ppm() > left) {
            return false;
        }
        left -= contract.load_ppm();
    }
    return left >= 0;
}

}  // namespace statusbar::realtime
