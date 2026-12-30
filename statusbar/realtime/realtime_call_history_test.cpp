// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// CallHistory: what is kept of a timer's calls, and what a second thread is
// handed. Every call here is made up.

#include "statusbar/realtime/realtime_call_history.hpp"

#include "statusbar/realtime/realtime_timer.hpp"
#include "statusbar/test/test.hpp"

#include <chrono>
#include <cstdint>

using namespace statusbar::realtime;
using namespace std::chrono_literals;

namespace {

constexpr auto call(int64_t const cycle) -> CallRecord
{
    return {.cycle = cycle, .lateness = Nanoseconds{cycle * 10}, .duration = Nanoseconds{cycle * 100}, .missed = cycle % 3};
}

void note_from(CallHistory& history, int64_t const first, int64_t const count)
{
    for (int64_t cycle = first; cycle < (first + count); ++cycle) {
        history.note(call(cycle));
    }
}

}  // namespace

TEST(call_history, nothing_is_there_until_it_is_set_aside)
{
    CallHistory history;
    note_from(history, 1, 5);
    EXPECT_FALSE(history.take().has_value());
}

TEST(call_history, a_few_calls_come_back_as_they_were_noted)
{
    CallHistory history;
    note_from(history, 1, 5);
    EXPECT_TRUE(history.set_aside(EvidenceReason::almost_blown, {.calls = 5, .almost_blown = 1}, {}));
    auto const evidence = history.take().value();
    EXPECT_TRUE(evidence.reason == EvidenceReason::almost_blown);
    EXPECT_EQ(evidence.record.calls, 5U);
    EXPECT_EQ(evidence.count, 5U);
    for (size_t i = 0; i < evidence.count; ++i) {
        EXPECT_TRUE(evidence.calls[i] == call(1 + static_cast<int64_t>(i)));
    }
    EXPECT_FALSE(history.take().has_value());
}

TEST(call_history, only_the_last_calls_are_kept_and_the_oldest_comes_first)
{
    CallHistory history;
    note_from(history, 1, 100);
    EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {}, {}));
    auto const evidence = history.take().value();
    EXPECT_EQ(evidence.count, Evidence::MAX_CALLS);
    EXPECT_EQ(evidence.calls.front().cycle, 37);
    EXPECT_EQ(evidence.calls.back().cycle, 100);
}

TEST(call_history, the_call_a_wake_began_with_is_kept_however_many_followed)
{
    CallHistory history;
    history.begin_wake();
    note_from(history, 1, 1);
    history.begin_wake();
    note_from(history, 2, 200);
    EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {}, {}));
    auto const evidence = history.take().value();
    EXPECT_TRUE(evidence.began == call(2));
    EXPECT_EQ(evidence.calls.front().cycle, 138);
}

TEST(call_history, the_first_violation_is_kept_until_it_is_taken)
{
    CallHistory history;
    note_from(history, 1, 3);
    EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {}, {}));
    note_from(history, 10, 3);
    EXPECT_FALSE(history.set_aside(EvidenceReason::blown, {}, {}));
    EXPECT_EQ(history.lost(), 1U);
    auto const first = history.take().value();
    EXPECT_TRUE(first.reason == EvidenceReason::blown);
    EXPECT_EQ(first.calls.front().cycle, 1);
    // What came since is still noted, and is the next evidence's.
    EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {}, {}));
    auto const second = history.take().value();
    EXPECT_EQ(second.count, 3U);
    EXPECT_EQ(second.calls.front().cycle, 10);
}

TEST(call_history, a_blown_contract_takes_the_place_of_an_almost_blown_one)
{
    CallHistory history;
    note_from(history, 1, 3);
    EXPECT_TRUE(history.set_aside(EvidenceReason::almost_blown, {.almost_blown = 1}, {}));
    note_from(history, 10, 2);
    EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {.blown = 1}, {}));
    EXPECT_EQ(history.lost(), 1U);
    auto const evidence = history.take().value();
    EXPECT_TRUE(evidence.reason == EvidenceReason::blown);
    EXPECT_EQ(evidence.record.blown, 1U);
    EXPECT_EQ(evidence.count, 2U);
    EXPECT_EQ(evidence.calls.front().cycle, 10);
    EXPECT_FALSE(history.take().has_value());
}

TEST(call_history, an_almost_blown_contract_takes_no_place)
{
    for (auto const there : {EvidenceReason::almost_blown, EvidenceReason::blown}) {
        CallHistory history;
        note_from(history, 1, 3);
        EXPECT_TRUE(history.set_aside(there, {}, {}));
        note_from(history, 10, 3);
        EXPECT_FALSE(history.set_aside(EvidenceReason::almost_blown, {}, {}));
        EXPECT_EQ(history.lost(), 1U);
        auto const evidence = history.take().value();
        EXPECT_TRUE(evidence.reason == there);
        EXPECT_EQ(evidence.calls.front().cycle, 1);
    }
}

TEST(call_history, taking_turns_goes_on_after_a_place_was_taken)
{
    CallHistory history;
    for (int64_t round = 0; round < 5; ++round) {
        note_from(history, round * 10, 2);
        EXPECT_TRUE(history.set_aside(EvidenceReason::almost_blown, {}, {}));
        note_from(history, (round * 10) + 5, 1);
        EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {}, {}));
        auto const evidence = history.take().value();
        EXPECT_EQ(evidence.count, 1U);
        EXPECT_EQ(evidence.calls.front().cycle, (round * 10) + 5);
    }
    EXPECT_EQ(history.lost(), 5U);
}

TEST(call_history, a_wake_that_made_no_call_says_how_late_it_was)
{
    LateDecision const dropped{.action = LateAction::blown, .missed = 8, .lateness = Nanoseconds{7'500'000}};
    CallHistory history;
    history.begin_wake();
    note_from(history, 1, 1);
    history.begin_wake();
    EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {}, dropped));
    auto const evidence = history.take().value();
    // The call before it was on time and is no part of what went wrong.
    EXPECT_FALSE(evidence.began.has_value());
    EXPECT_TRUE(evidence.ended == dropped);
    EXPECT_EQ(evidence.count, 1U);
}

TEST(call_history, what_a_wake_began_with_does_not_outlive_it)
{
    CallHistory history;
    for (int64_t round = 0; round < 3; ++round) {
        history.begin_wake();
        note_from(history, round, 1);
        EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {}, {}));
        EXPECT_EQ(history.take().value().began.value().cycle, round);
        history.begin_wake();
        EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {}, {}));
        EXPECT_FALSE(history.take().value().began.has_value());
    }
}

TEST(call_history, each_evidence_begins_after_the_one_before)
{
    CallHistory history;
    for (int64_t round = 0; round < 5; ++round) {
        note_from(history, round * 10, 2);
        EXPECT_TRUE(history.set_aside(EvidenceReason::blown, {}, {}));
        auto const evidence = history.take().value();
        EXPECT_EQ(evidence.count, 2U);
        EXPECT_EQ(evidence.calls.front().cycle, round * 10);
    }
}

TEST(call_history, a_blown_contract_and_a_nearly_blown_one_are_worth_keeping)
{
    LateRecord const before{.almost_blown = 3};
    LateRecord const nearly{.almost_blown = 4};
    EXPECT_FALSE(worth_keeping({.action = LateAction::wait}, before, before).has_value());
    EXPECT_FALSE(worth_keeping({.action = LateAction::pass_over, .missed = 1}, before, before).has_value());
    EXPECT_TRUE(worth_keeping({.action = LateAction::wait}, before, nearly) == EvidenceReason::almost_blown);
    EXPECT_TRUE(worth_keeping({.action = LateAction::blown, .missed = 1}, before, before) == EvidenceReason::blown);
    EXPECT_TRUE(worth_keeping({.action = LateAction::blown, .missed = 1}, before, nearly) == EvidenceReason::blown);
}

TEST(call_history, a_timer_without_a_contract_has_no_evidence)
{
    EXPECT_TRUE(TimerConfig{}.keep_call_history);
    Timer<> timer{TimerConfig{}, [](TimerEvent<> const&, statusbar::stats::AtomicWakeStats::Snapshot const&) {}};
    EXPECT_FALSE(timer.take_evidence().has_value());
}

TEST_MAIN(statusbar_realtime, realtime_call_history_test)
