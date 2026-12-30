#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/realtime/realtime_call_history.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_late_decider.hpp"
#include "statusbar/realtime/realtime_timing_contract.hpp"

#include <algorithm>
#include <cstddef>
#include <format>
#include <iterator>
#include <span>
#include <string>
#include <string_view>

// Words for people about a timer's contract. They allocate, so they are for a thread that has no
// deadline.
namespace statusbar::realtime {

/// @p span in microseconds, to the nanosecond.
[[nodiscard]] inline auto microseconds_text(Nanoseconds const span) -> std::string
{
    return std::format("{:.3f} us", static_cast<double>(span.count()) / 1000.0);
}

/// The terms of @p contract and the figures that follow from them.
[[nodiscard]] inline auto contract_text(CheckedContract const& contract) -> std::string
{
    std::string text = std::format(
        "contract: every {}, done within {}, budget {} ({:.1f}% of the core)\n",
        microseconds_text(contract.period()),
        microseconds_text(contract.deadline()),
        microseconds_text(contract.budget()),
        static_cast<double>(contract.load_ppm()) / 10'000.0);
    std::format_to(
        std::back_inserter(text),
        "  a call may start up to {} late; a stall past {} counts as almost blown, one of up to {} is survived\n",
        microseconds_text(contract.latest_start()),
        microseconds_text(contract.almost_blown_past()),
        microseconds_text(contract.longest_stall()));
    std::string const policy =
        contract.catches_up() ? std::format("caught up with, up to {} in an episode", contract.catch_up_calls()) : "skipped";
    std::format_to(
        std::back_inserter(text),
        "  late calls are {}; calls straight after another hold the core for up to {}\n",
        policy,
        microseconds_text(contract.hold_limit()));
    return text;
}

/// The counts of @p record, one to a line.
[[nodiscard]] inline auto record_text(LateRecord const& record) -> std::string
{
    return std::format(
        "calls {}\n"
        "  too late to meet the deadline {}\n"
        "  over budget {}\n"
        "  woken too early {}\n"
        "catch-up episodes {} ({} calls, the longest {})\n"
        "stalls skipped {}\n"
        "almost blown {}\n"
        "blown {} ({} held the core too long)\n"
        "cycles missed {}\n"
        "latest a cycle came up {}\n",
        record.calls,
        record.late,
        record.over_budget,
        record.early,
        record.catch_up_episodes,
        record.catch_up_calls,
        record.longest_episode,
        record.skips,
        record.almost_blown,
        record.blown,
        record.held_too_long,
        record.missed,
        microseconds_text(record.latest));
}

[[nodiscard]] inline auto call_text(CallRecord const& call) -> std::string
{
    return std::format(
        "cycle {} began {} late, took {}, {} missed before it",
        call.cycle,
        microseconds_text(call.lateness),
        microseconds_text(call.duration),
        call.missed);
}

/// How the wake of @p evidence went: the call it began with and what it dropped.
[[nodiscard]] inline auto wake_text(Evidence const& evidence) -> std::string
{
    std::string text = evidence.began ? "it began with " + call_text(*evidence.began) : std::string{"the wake made no call"};
    if (evidence.ended.missed > 0) {
        std::format_to(
            std::back_inserter(text),
            "; it dropped {}, the first {} late",
            evidence.ended.missed,
            microseconds_text(evidence.ended.lateness));
    }
    return text;
}

/// Why @p evidence was kept, how its wake went, and the last @p most calls.
[[nodiscard]] inline auto evidence_text(Evidence const& evidence, size_t const most) -> std::string
{
    std::string text =
        std::format("{}: {}\n", evidence.reason == EvidenceReason::blown ? "BLOWN" : "almost blown", wake_text(evidence));
    size_t const filled = std::min(evidence.count, evidence.calls.size());
    for (auto const& call : std::span{evidence.calls}.first(filled).last(std::min(filled, most))) {
        text += "    " + call_text(call) + "\n";
    }
    return text;
}

}  // namespace statusbar::realtime
