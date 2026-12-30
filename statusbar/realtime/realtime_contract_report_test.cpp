// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/realtime/realtime_contract_report.hpp"

#include "statusbar/realtime/realtime_contract_options.hpp"
#include "statusbar/test/test.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

using namespace statusbar::realtime;

namespace {

auto has(std::string const& text, std::string const& part) -> bool
{
    return text.find(part) != std::string::npos;
}

/// Evidence of @p count calls, cycles 1 and on.
auto evidence_of(size_t const count) -> Evidence
{
    Evidence evidence{
        .reason = EvidenceReason::blown, .began = CallRecord{.cycle = 1, .lateness = Nanoseconds{1500}}, .count = count};
    for (size_t i = 0; i < count; ++i) {
        evidence.calls.at(i) = {.cycle = static_cast<int64_t>(i) + 1};
    }
    return evidence;
}

}  // namespace

TEST(contract_report, times_are_told_to_the_nanosecond)
{
    EXPECT_EQ(microseconds_text(Nanoseconds{1'234'567}), std::string{"1234.567 us"});
    EXPECT_EQ(microseconds_text(Nanoseconds{-1}), std::string{"-0.001 us"});
}

TEST(contract_report, the_contract_says_its_figures)
{
    auto const text = contract_text(contract_of(ContractOptions{}).value());
    EXPECT_TRUE(has(text, "every 1000.000 us, done within 1000.000 us, budget 100.000 us (10.0% of the core)"));
    EXPECT_TRUE(
        has(text, "up to 900.000 us late; a stall past 2500.000 us counts as almost blown, one of up to 5000.000 us is survived"));
    EXPECT_TRUE(has(
        text,
        "late calls are caught up with, up to 6 in an episode; calls straight after another hold the core for up to 5000.000 us"));
    EXPECT_TRUE(
        has(contract_text(contract_of({.catch_up = false}).value()),
            "late calls are skipped; calls straight after another hold the core for up to 5000.000 us"));
}

TEST(contract_report, every_count_is_in_its_place)
{
    auto const text = record_text(
        {.calls = 1,
         .early = 2,
         .late = 3,
         .over_budget = 4,
         .catch_up_episodes = 5,
         .catch_up_calls = 6,
         .longest_episode = 7,
         .skips = 8,
         .almost_blown = 9,
         .blown = 10,
         .held_too_long = 11,
         .missed = 12,
         .latest = Nanoseconds{13}});
    EXPECT_EQ(
        text,
        std::string{"calls 1\n"
                    "  too late to meet the deadline 3\n"
                    "  over budget 4\n"
                    "  woken too early 2\n"
                    "catch-up episodes 5 (6 calls, the longest 7)\n"
                    "stalls skipped 8\n"
                    "almost blown 9\n"
                    "blown 10 (11 held the core too long)\n"
                    "cycles missed 12\n"
                    "latest a cycle came up 0.013 us\n"});
}

TEST(contract_report, evidence_shows_how_it_began_and_the_last_calls)
{
    auto const text = evidence_text(evidence_of(5), 2);
    EXPECT_TRUE(has(text, "BLOWN: it began with cycle 1 began 1.500 us late"));
    EXPECT_FALSE(has(text, "cycle 3 "));
    EXPECT_TRUE(has(text, "cycle 4 "));
    EXPECT_TRUE(has(text, "cycle 5 "));
}

TEST(contract_report, evidence_says_what_was_dropped)
{
    auto evidence = evidence_of(1);
    EXPECT_FALSE(has(evidence_text(evidence, 1), "dropped"));
    evidence.ended = {.action = LateAction::blown, .missed = 8, .lateness = Nanoseconds{7'500'000}};
    EXPECT_TRUE(
        has(evidence_text(evidence, 1),
            "1.500 us late, took 0.000 us, 0 missed before it; it dropped 8, the first 7500.000 us late\n"));
    evidence.began.reset();
    EXPECT_TRUE(has(evidence_text(evidence, 1), "BLOWN: the wake made no call; it dropped 8, the first 7500.000 us late\n"));
}

TEST(contract_report, evidence_of_fewer_calls_shows_them_all)
{
    auto evidence = evidence_of(1);
    evidence.reason = EvidenceReason::almost_blown;
    auto const text = evidence_text(evidence, 100);
    EXPECT_TRUE(text.starts_with("almost blown: "));
    EXPECT_TRUE(has(text, "    cycle 1 "));
}

TEST_MAIN(statusbar_realtime, realtime_contract_report_test)
