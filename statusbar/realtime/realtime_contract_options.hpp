#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/args/args.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_timing_contract.hpp"

#include <cstdint>
#include <expected>
#include <optional>
#include <string_view>

namespace statusbar::realtime {

/// A timing contract as a command line or a configuration file gives it. Nothing here is checked:
/// contract_of() hands it all to check_contract().
struct ContractOptions
{
    int64_t period_ns{1'000'000};
    int64_t early_ns{0};
    int64_t deadline_ns{1'000'000};
    int64_t budget_ns{100'000};
    bool catch_up{true};
    int64_t longest_stall_ns{5'000'000};
    int64_t longest_hold_ns{5'000'000};  ///< read only where late work is caught up with
    int64_t almost_blown_past_ns{0};     ///< 0: the contract's own default
    bool tripwire{false};
    int64_t claim_earliest_ns{0};
    int64_t claim_latest_ns{50'000};
};

[[nodiscard]] constexpr auto late_policy_of(ContractOptions const& options) noexcept -> LatePolicy
{
    if (options.catch_up) {
        return CatchUp{
            .longest_stall = Nanoseconds{options.longest_stall_ns}, .longest_hold = Nanoseconds{options.longest_hold_ns}};
    }
    return SkipLate{.longest_stall = Nanoseconds{options.longest_stall_ns}};
}

/// The contract that @p options ask for, or why there is none.
[[nodiscard]] constexpr auto contract_of(ContractOptions const& options) noexcept -> std::expected<CheckedContract, ContractFault>
{
    std::optional<Nanoseconds> const line =
        options.almost_blown_past_ns != 0 ? std::optional{Nanoseconds{options.almost_blown_past_ns}} : std::nullopt;
    return check_contract(
        {.period = Nanoseconds{options.period_ns},
         .early = Nanoseconds{options.early_ns},
         .deadline = Nanoseconds{options.deadline_ns},
         .budget = Nanoseconds{options.budget_ns},
         .late = late_policy_of(options),
         .blown = options.tripwire ? BlownAction::tripwire : BlownAction::tell_application,
         .almost_blown_past = line},
        {.earliest = Nanoseconds{options.claim_earliest_ns}, .latest = Nanoseconds{options.claim_latest_ns}});
}

namespace detail {

inline auto add_nanoseconds(args::ArgumentSpecs& specs, std::string_view const name, std::string_view const help, int64_t& value)
    -> void
{
    specs.add<int64_t>(name, help, value, [&value](auto const v) -> void { value = v; });
}

}  // namespace detail

/// The specs that fill in @p options, to be merged with a prefix. @p options must outlive them.
[[nodiscard]] inline auto build_contract_arg_specs(ContractOptions& options) -> args::ArgumentSpecs
{  // NOLINT(statusbar-block-statements) one table of specs, one per term, read top to bottom
    using detail::add_nanoseconds;
    args::ArgumentSpecs specs;
    add_nanoseconds(specs, "period_ns", "Time from one call to the next", options.period_ns);
    add_nanoseconds(specs, "early_ns", "The most a call may come before its scheduled time", options.early_ns);
    add_nanoseconds(specs, "deadline_ns", "Time from a call's scheduled time to the end of its work", options.deadline_ns);
    add_nanoseconds(specs, "budget_ns", "The longest one call is expected to run", options.budget_ns);
    specs.add_choice(
        "late",
        "What to do about late calls",
        {"catch_up", "skip"},
        options.catch_up ? "catch_up" : "skip",
        [&options](std::string_view const v) -> void { options.catch_up = (v == "catch_up"); });
    add_nanoseconds(specs, "longest_stall_ns", "The longest stall survived", options.longest_stall_ns);
    add_nanoseconds(specs, "longest_hold_ns", "With catch_up: the longest an episode holds the core", options.longest_hold_ns);
    add_nanoseconds(
        specs, "almost_blown_past_ns", "A longer stall counts as almost blown (0 = the default)", options.almost_blown_past_ns);
    specs.add_choice(
        "blown",
        "What a blown contract leads to: go on, or stop the timer",
        {"go_on", "stop"},
        options.tripwire ? "stop" : "go_on",
        [&options](std::string_view const v) -> void { options.tripwire = (v == "stop"); });
    add_nanoseconds(specs, "claim_earliest_ns", "The most this platform wakes before the time", options.claim_earliest_ns);
    add_nanoseconds(specs, "claim_latest_ns", "The most this platform wakes after the time", options.claim_latest_ns);
    return specs;
}

}  // namespace statusbar::realtime
