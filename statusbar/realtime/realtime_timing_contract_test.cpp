// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// TimingContract and LateDecider: what is refused before a timer runs, and what
// a late timer does. Every time here is made up, so each case is exact.

#include "statusbar/realtime/realtime_timing_contract.hpp"

#include "statusbar/realtime/realtime_late_decider.hpp"
#include "statusbar/test/test.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <type_traits>

using namespace statusbar::realtime;
using namespace std::chrono_literals;

namespace {

constexpr WakeClaim PUNCTUAL{.earliest = 0ns, .latest = 0ns};
constexpr Nanoseconds LONGEST{std::numeric_limits<int64_t>::max()};

/// A 125 us call of 25 us that recovers from a 1 ms stall.
constexpr auto catching_up() -> TimingContract
{
    return {
        .period = 125us,
        .early = 5us,
        .deadline = 100us,
        .budget = 25us,
        .longest_hold = 275us,
        .late = CatchUp{.longest_stall = 1ms},
        .blown = BlownAction::tell_application};
}

/// The same call where late work is worthless.
constexpr auto skipping() -> TimingContract
{
    auto terms = catching_up();
    terms.late = SkipLate{.longest_stall = 1ms};
    return terms;
}

template <typename Edit>
constexpr auto fault_of(Edit const edit, WakeClaim const& claim = PUNCTUAL) -> ContractFault
{
    auto terms = catching_up();
    edit(terms);
    return check_contract(terms, claim).error();
}

constexpr auto call(int64_t const missed = 0) -> LateDecision
{
    return {.action = LateAction::call, .missed = missed};
}

constexpr LateDecision WAIT{};

/// Make every call that is due from a wake @p stall late, each taking @p duration, and return the
/// decision that ended it.
auto run_out(LateDecider& decider, Nanoseconds const stall, Nanoseconds const duration) -> LateDecision
{
    Nanoseconds lateness = stall;
    auto decision = decider.woken(lateness);
    while (decision.action == LateAction::call) {
        decider.took(duration);
        lateness += duration - decider.contract().period();
        decision = decider.returned(lateness);
    }
    return decision;
}

/// The same from the moment a call returned, @p lateness past the next cycle's time.
auto run_on(LateDecider& decider, Nanoseconds lateness) -> LateDecision
{
    auto decision = decider.returned(lateness);
    while (decision.action == LateAction::call) {
        decider.took(decider.contract().budget());
        lateness += decider.contract().budget() - decider.contract().period();
        decision = decider.returned(lateness);
    }
    return decision;
}

// A program with constant terms can have them checked by the compiler.
static_assert(check_contract(catching_up(), PUNCTUAL).has_value());
static_assert(!std::is_constructible_v<CheckedContract, TimingContract>);
static_assert(!std::is_default_constructible_v<CheckedContract>);

}  // namespace

TEST(timing_contract, the_figures_follow_from_the_terms)
{
    auto const contract = check_contract(catching_up(), PUNCTUAL).value();
    EXPECT_TRUE(contract.latest_start() == 75us);
    EXPECT_TRUE(contract.catches_up());
    EXPECT_EQ(contract.catch_up_calls(), 10);
    EXPECT_TRUE(contract.longest_hold() == 275us);
    EXPECT_EQ(contract.load_ppm(), 200'000);
    EXPECT_TRUE(contract.blown_action() == BlownAction::tell_application);
}

TEST(timing_contract, a_part_of_a_call_is_a_whole_one)
{
    auto terms = catching_up();
    terms.late = CatchUp{.longest_stall = 1ms + 1ns};
    terms.longest_hold = 1ms;
    EXPECT_EQ(check_contract(terms, PUNCTUAL).value().catch_up_calls(), 11);
    terms.period = 3us;
    terms.early = 0ns;
    terms.budget = 1us;
    EXPECT_EQ(check_contract(terms, PUNCTUAL).value().load_ppm(), 333'334);
}

TEST(timing_contract, the_hold_that_is_allowed_is_the_one_in_the_terms)
{
    auto terms = catching_up();
    terms.late = CatchUp{.longest_stall = 1ms};
    terms.longest_hold = 1ms;
    auto const contract = check_contract(terms, PUNCTUAL).value();
    EXPECT_TRUE(contract.longest_hold() == 275us);
    EXPECT_TRUE(contract.hold_limit() == 1ms);
    EXPECT_TRUE(check_contract(skipping(), PUNCTUAL).value().hold_limit() == 275us);
}

TEST(timing_contract, skipping_holds_the_core_for_the_call_that_stalled_and_one_in_time)
{
    auto const contract = check_contract(skipping(), PUNCTUAL).value();
    EXPECT_FALSE(contract.catches_up());
    EXPECT_EQ(contract.catch_up_calls(), 0);
    EXPECT_TRUE(contract.longest_stall() == 1ms);
    EXPECT_TRUE(contract.longest_hold() == 50us);
}

TEST(timing_contract, skipping_holds_the_core_for_the_calls_that_are_still_in_time)
{
    // The call that stalled, and ten from 975 us late on, each 100 us nearer to the schedule.
    auto terms = skipping();
    terms.deadline = 1ms;
    EXPECT_TRUE(check_contract(terms, PUNCTUAL).value().longest_hold() == 275us);
    terms.longest_hold = 275us;
    EXPECT_TRUE(check_contract(terms, PUNCTUAL).has_value());
    terms.longest_hold = 275us - 1ns;
    EXPECT_TRUE(check_contract(terms, PUNCTUAL).error() == ContractFault::hold_too_long);
    // A deadline of one period: a call that starts at the last moment ends as the next is due.
    terms.longest_hold = 275us;
    terms.deadline = 125us;
    EXPECT_TRUE(check_contract(terms, PUNCTUAL).value().longest_hold() == 75us);
}

TEST(timing_contract, terms_out_of_range_are_refused)
{
    using enum ContractFault;
    EXPECT_TRUE(fault_of([](auto& t) { t.period = 0ns; }) == period_not_positive);
    EXPECT_TRUE(fault_of([](auto& t) { t.early = -1ns; }) == early_out_of_range);
    EXPECT_TRUE(fault_of([](auto& t) { t.early = 125us; }) == early_out_of_range);
    EXPECT_TRUE(fault_of([](auto& t) { t.budget = 0ns; }) == budget_out_of_range);
    EXPECT_TRUE(fault_of([](auto& t) { t.budget = 125us; }) == budget_out_of_range);
    EXPECT_TRUE(fault_of([](auto& t) { t.deadline = 25us - 1ns; }) == deadline_before_budget);
}

TEST(timing_contract, a_policy_that_cannot_be_kept_is_refused)
{
    using enum ContractFault;
    EXPECT_TRUE(fault_of([](auto& t) {
                    t.late = CatchUp{.longest_stall = 0ns};
                    t.longest_hold = 1ms;
                }) == stall_out_of_range);
    EXPECT_TRUE(fault_of([](auto& t) { t.late = SkipLate{.longest_stall = -1ns}; }) == stall_out_of_range);
    EXPECT_TRUE(fault_of([](auto& t) {
                    t.late = CatchUp{.longest_stall = 1ms};
                    t.longest_hold = 275us - 1ns;
                }) == hold_too_long);
}

TEST(timing_contract, terms_too_large_to_multiply_are_refused)
{
    using enum ContractFault;
    // One nanosecond is left of each period, so a long stall asks for more calls than can be held.
    EXPECT_TRUE(fault_of([](auto& t) {
                    t.budget = 125us - 1ns;
                    t.deadline = 125us;
                    t.late = CatchUp{.longest_stall = LONGEST};
                    t.longest_hold = LONGEST;
                }) == hold_too_long);
    // The calls can be counted here, and the time they hold the core cannot.
    EXPECT_TRUE(fault_of([](auto& t) {
                    t.budget = 125us - 2ns;
                    t.deadline = 125us;
                    t.late = CatchUp{.longest_stall = LONGEST};
                    t.longest_hold = LONGEST;
                }) == hold_too_long);
    // As many calls as can be counted, and the one that stalled is one more.
    EXPECT_TRUE(fault_of([](auto& t) {
                    t.period = 2ns;
                    t.early = 0ns;
                    t.budget = 1ns;
                    t.late = CatchUp{.longest_stall = LONGEST};
                    t.longest_hold = LONGEST;
                }) == hold_too_long);
    EXPECT_TRUE(fault_of([](auto& t) {
                    t.period = LONGEST;
                    t.budget = LONGEST - 1ns;
                    t.deadline = LONGEST;
                }) == too_large);
}

TEST(timing_contract, a_platform_that_wakes_outside_the_terms_is_refused)
{
    using enum ContractFault;
    auto const as_is = [](auto&) {};
    EXPECT_TRUE(check_contract(catching_up(), {.earliest = 5us, .latest = 75us}).has_value());
    EXPECT_TRUE(fault_of(as_is, {.earliest = 5us + 1ns, .latest = 0ns}) == wakes_too_early);
    EXPECT_TRUE(fault_of(as_is, {.earliest = 0ns, .latest = 75us + 1ns}) == wakes_too_late);
    EXPECT_TRUE(fault_of(as_is, {.earliest = -1ns, .latest = 0ns}) == claim_negative);
    EXPECT_TRUE(fault_of(as_is, {.earliest = 0ns, .latest = -1ns}) == claim_negative);
}

TEST(timing_contract, the_almost_blown_line_is_half_the_stall_unless_it_is_given)
{
    auto terms = catching_up();
    EXPECT_TRUE(check_contract(terms, PUNCTUAL).value().almost_blown_past() == 500us);
    EXPECT_EQ(check_contract(terms, PUNCTUAL).value().almost_blown_calls(), 5);
    terms.almost_blown_past = 300us;
    EXPECT_TRUE(check_contract(terms, PUNCTUAL).value().almost_blown_past() == 300us);
    EXPECT_EQ(check_contract(terms, PUNCTUAL).value().almost_blown_calls(), 3);
}

TEST(timing_contract, the_line_that_is_not_given_is_past_what_the_platform_claims)
{
    WakeClaim const late{.earliest = 0ns, .latest = 75us};
    auto terms = skipping();
    terms.late = SkipLate{.longest_stall = 100us};
    EXPECT_TRUE(check_contract(terms, late).value().almost_blown_past() == 75us);
    terms.late = SkipLate{.longest_stall = 0ns};
    EXPECT_TRUE(check_contract(terms, late).value().almost_blown_past() == 75us);
}

TEST(timing_contract, a_line_outside_the_claim_and_the_longest_stall_is_refused)
{
    using enum ContractFault;
    WakeClaim const claim{.earliest = 0ns, .latest = 50us};
    auto const line = [](Nanoseconds const at) { return [at](auto& t) { t.almost_blown_past = at; }; };
    EXPECT_TRUE(fault_of(line(50us), claim) == almost_blown_out_of_range);
    EXPECT_TRUE(fault_of(line(-1ns)) == almost_blown_out_of_range);
    EXPECT_TRUE(fault_of(line(1ms + 1ns), claim) == almost_blown_out_of_range);
    for (Nanoseconds const at : {Nanoseconds{50us + 1ns}, Nanoseconds{1ms}}) {
        auto terms = catching_up();
        terms.almost_blown_past = at;
        EXPECT_TRUE(check_contract(terms, claim).has_value());
    }
}

TEST(timing_contract, every_fault_has_words_of_its_own)
{
    for (uint8_t i = 0; i <= static_cast<uint8_t>(ContractFault::almost_blown_out_of_range); ++i) {
        EXPECT_TRUE(describe(static_cast<ContractFault>(i)) != "unknown fault");
    }
    EXPECT_TRUE(describe(ContractFault::wakes_too_late) == "the platform may wake too late to meet the deadline");
    EXPECT_TRUE(describe(static_cast<ContractFault>(200)) == "unknown fault");
}

TEST(timing_contract, contracts_share_a_core_up_to_the_limit)
{
    auto const one = check_contract(catching_up(), PUNCTUAL).value();
    std::array const three{one, one, one};
    EXPECT_TRUE(fit_on_one_core(three, 600'000));
    EXPECT_FALSE(fit_on_one_core(three, 599'999));
    EXPECT_TRUE(fit_on_one_core({}, 0));
    EXPECT_FALSE(fit_on_one_core({}, -1));
}

TEST(late_decider, a_call_on_time_is_made_and_the_next_waited_for)
{
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    EXPECT_TRUE(decider.woken(2us) == call());
    decider.took(25us);
    EXPECT_TRUE(decider.returned(-98us) == WAIT);
    EXPECT_EQ(decider.record().calls, 1U);
    EXPECT_EQ(decider.record().late, 0U);
    EXPECT_EQ(decider.record().over_budget, 0U);
    EXPECT_EQ(decider.record().catch_up_episodes, 0U);
    EXPECT_EQ(decider.record().almost_blown, 0U);
}

TEST(late_decider, a_wake_before_the_early_limit_waits_on)
{
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    EXPECT_TRUE(decider.woken(-5us - 1ns) == WAIT);
    EXPECT_EQ(decider.record().early, 1U);
    EXPECT_TRUE(decider.woken(-5us) == call());
    EXPECT_EQ(decider.record().early, 1U);
}

TEST(late_decider, a_start_past_the_latest_and_a_long_call_are_counted)
{
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    EXPECT_TRUE(decider.woken(75us) == call());
    EXPECT_EQ(decider.record().late, 0U);
    EXPECT_TRUE(decider.woken(75us + 1ns) == call());
    EXPECT_EQ(decider.record().late, 1U);
    decider.took(25us + 1ns);
    EXPECT_EQ(decider.record().over_budget, 1U);
}

TEST(late_decider, the_longest_stall_is_caught_up_with_and_no_cycle_missed)
{
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    EXPECT_TRUE(run_out(decider, 1ms, 25us) == WAIT);
    EXPECT_EQ(decider.record().calls, 11U);
    EXPECT_EQ(decider.record().catch_up_calls, 10U);
    EXPECT_EQ(decider.record().longest_episode, 10);
    EXPECT_EQ(decider.record().catch_up_episodes, 1U);
    EXPECT_EQ(decider.record().almost_blown, 1U);
    EXPECT_EQ(decider.record().blown, 0U);
    EXPECT_EQ(decider.record().missed, 0U);
}

TEST(late_decider, no_stall_within_the_contract_blows_it)
{
    auto const contract = check_contract(catching_up(), PUNCTUAL).value();
    for (Nanoseconds stall = 0ns; stall <= contract.longest_stall(); stall += 997ns) {
        LateDecider decider{contract};
        EXPECT_TRUE(run_out(decider, stall, contract.budget()) == WAIT);
        EXPECT_EQ(decider.record().blown, 0U);
    }
}

TEST(late_decider, almost_blown_is_past_half_of_the_calls_allowed)
{
    auto const contract = check_contract(catching_up(), PUNCTUAL).value();
    LateDecider half{contract};
    EXPECT_TRUE(run_out(half, 500us, 25us) == WAIT);
    EXPECT_EQ(half.record().longest_episode, 5);
    EXPECT_EQ(half.record().almost_blown, 0U);
    LateDecider more{contract};
    EXPECT_TRUE(run_out(more, 600us, 25us) == WAIT);
    EXPECT_EQ(more.record().longest_episode, 6);
    EXPECT_EQ(more.record().almost_blown, 1U);
}

TEST(late_decider, a_line_that_is_given_says_what_is_almost_blown)
{
    auto terms = catching_up();
    terms.almost_blown_past = 300us;
    auto const contract = check_contract(terms, PUNCTUAL).value();
    LateDecider at{contract};
    EXPECT_TRUE(run_out(at, 300us, 25us) == WAIT);
    EXPECT_EQ(at.record().almost_blown, 0U);
    LateDecider past{contract};
    EXPECT_TRUE(run_out(past, 300us + 1ns, 25us) == WAIT);
    EXPECT_EQ(past.record().almost_blown, 1U);
}

TEST(late_decider, a_stall_inside_a_call_is_measured_as_one_before_it)
{
    auto terms = catching_up();
    terms.almost_blown_past = 300us;
    auto const contract = check_contract(terms, PUNCTUAL).value();
    // A call that takes a stall and its budget, and those that catch up after it.
    auto const stalled_for = [&contract](Nanoseconds const stall) {
        LateDecider decider{contract};
        (void)decider.woken(0ns);  // the call it asks for is the one below
        decider.took(stall + 25us);
        (void)run_on(decider, stall - 100us);  // the counts are what is looked at
        return decider.record().almost_blown;
    };
    EXPECT_EQ(stalled_for(300us), 0U);
    EXPECT_EQ(stalled_for(300us + 1ns), 1U);
}

TEST(late_decider, a_late_wake_that_delays_no_other_call_goes_by_the_line)
{
    auto terms = catching_up();
    terms.almost_blown_past = 50us;
    LateDecider decider{check_contract(terms, PUNCTUAL).value()};
    EXPECT_TRUE(run_out(decider, 50us, 25us) == WAIT);
    EXPECT_EQ(decider.record().almost_blown, 0U);
    EXPECT_TRUE(run_out(decider, 50us + 1ns, 25us) == WAIT);
    EXPECT_EQ(decider.record().almost_blown, 1U);
    EXPECT_EQ(decider.record().catch_up_calls, 0U);
}

TEST(late_decider, slow_calls_that_take_long_to_catch_up_are_almost_blown)
{
    auto terms = catching_up();
    terms.late = CatchUp{.longest_stall = 1ms};
    terms.longest_hold = 2ms;
    LateDecider decider{check_contract(terms, PUNCTUAL).value()};
    // 125 us behind at the worst, and 5 us nearer with every call.
    EXPECT_TRUE(run_out(decider, 30us, 120us) == WAIT);
    EXPECT_EQ(decider.record().longest_episode, 6);
    EXPECT_EQ(decider.record().almost_blown, 1U);
}

TEST(late_decider, the_latest_a_cycle_came_up_is_kept_whatever_became_of_it)
{
    LateDecider catches{check_contract(catching_up(), PUNCTUAL).value()};
    (void)catches.woken(30us);
    EXPECT_TRUE(catches.record().latest == 30us);
    catches.took(25us);
    (void)catches.returned(70us);
    EXPECT_TRUE(catches.record().latest == 70us);
    catches.took(25us);
    (void)catches.returned(-1us);
    (void)catches.woken(0ns);
    EXPECT_TRUE(catches.record().latest == 70us);

    auto terms = catching_up();
    terms.late = SkipLate{.longest_stall = 1ms};
    LateDecider skips{check_contract(terms, PUNCTUAL).value()};
    EXPECT_TRUE(skips.woken(900us).lateness == 900us);
    EXPECT_TRUE(skips.woken(3ms).lateness == 3ms);
    EXPECT_TRUE(skips.record().latest == 3ms);
    EXPECT_EQ(skips.record().calls, 0U);
}

TEST(late_decider, each_wake_is_measured_by_itself)
{
    auto terms = catching_up();
    terms.almost_blown_past = 50us;
    LateDecider decider{check_contract(terms, PUNCTUAL).value()};
    // Late, though the call was so short that it ended as early as one on time.
    EXPECT_TRUE(run_out(decider, 60us, 1us) == WAIT);
    EXPECT_EQ(decider.record().almost_blown, 1U);
    EXPECT_TRUE(run_out(decider, 0ns, 25us) == WAIT);
    EXPECT_EQ(decider.record().almost_blown, 1U);
}

TEST(late_decider, a_line_at_the_longest_stall_is_never_passed)
{
    auto terms = catching_up();
    terms.almost_blown_past = 1ms;
    LateDecider decider{check_contract(terms, PUNCTUAL).value()};
    EXPECT_TRUE(run_out(decider, 1ms, 25us) == WAIT);
    EXPECT_EQ(decider.record().almost_blown, 0U);
}

TEST(late_decider, a_contract_that_skips_goes_by_its_line_too)
{
    auto terms = skipping();
    terms.almost_blown_past = 200us;
    LateDecider decider{check_contract(terms, PUNCTUAL).value()};
    EXPECT_TRUE(decider.woken(200us).action == LateAction::pass_over);
    EXPECT_EQ(decider.record().almost_blown, 0U);
    EXPECT_TRUE(decider.woken(200us + 1ns).action == LateAction::pass_over);
    EXPECT_EQ(decider.record().almost_blown, 1U);
}

TEST(late_decider, too_long_a_stall_blows_the_contract_and_the_next_call_is_told)
{
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    // After the eleven calls the next cycle is 900 us late: it, and the seven due after it.
    auto const blown = run_out(decider, 2ms, 25us);
    EXPECT_TRUE(blown == (LateDecision{.action = LateAction::blown, .missed = 8, .lateness = 900us}));
    EXPECT_EQ(decider.record().calls, 11U);
    EXPECT_EQ(decider.record().blown, 1U);
    EXPECT_EQ(decider.record().almost_blown, 0U);
    EXPECT_EQ(decider.record().catch_up_episodes, 1U);
    EXPECT_EQ(decider.record().missed, 8U);
    EXPECT_TRUE(decider.woken(0ns) == call(8));
    EXPECT_TRUE(decider.returned(-100us) == WAIT);
    EXPECT_TRUE(decider.woken(0ns) == call());
}

TEST(late_decider, slow_calls_blow_the_contract_before_they_hold_the_core_too_long)
{
    // Calls four times their budget: after the first, which counts as 25 us, two of them make
    // 225 us, and a third may start since 25 us more keep to the 275.
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    EXPECT_TRUE(run_out(decider, 1ms, 100us).action == LateAction::blown);
    EXPECT_EQ(decider.record().calls, 4U);
    EXPECT_EQ(decider.record().blown, 1U);
    EXPECT_EQ(decider.record().held_too_long, 1U);
}

TEST(late_decider, a_longer_hold_lets_slow_calls_catch_up)
{
    auto terms = catching_up();
    terms.late = CatchUp{.longest_stall = 1ms};
    terms.longest_hold = 500us;
    LateDecider decider{check_contract(terms, PUNCTUAL).value()};
    EXPECT_TRUE(run_out(decider, 100us, 100us) == WAIT);
    EXPECT_EQ(decider.record().longest_episode, 4);
    EXPECT_EQ(decider.record().blown, 0U);
}

TEST(late_decider, the_call_that_stalled_counts_as_one_budget)
{
    // The stall is inside the call that a punctual wake made: 1 ms and then what is due after it.
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    EXPECT_TRUE(decider.woken(0ns) == call());
    decider.took(1ms);
    EXPECT_TRUE(run_on(decider, 1ms - 125us) == WAIT);
    EXPECT_EQ(decider.record().longest_episode, 9);
    EXPECT_EQ(decider.record().blown, 0U);
}

TEST(late_decider, a_call_may_start_while_its_whole_budget_fits_in_the_hold)
{
    // 25 us for the first call, and 25 us for the one asked about: 225 us are left of 275.
    auto const next_after = [](Nanoseconds const duration) {
        LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
        (void)decider.woken(0ns);  // the first call, which catches up nothing
        decider.took(25us);
        (void)decider.returned(0ns);  // the call that takes the duration
        decider.took(duration);
        return decider.returned(0ns).action;
    };
    EXPECT_TRUE(next_after(225us) == LateAction::call);
    EXPECT_TRUE(next_after(225us + 1ns) == LateAction::blown);
}

TEST(late_decider, each_episode_has_the_whole_hold)
{
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    for (int i = 0; i < 5; ++i) {
        EXPECT_TRUE(run_out(decider, 1ms, 25us) == WAIT);
    }
    EXPECT_EQ(decider.record().blown, 0U);
    EXPECT_EQ(decider.record().held_too_long, 0U);
}

TEST(late_decider, a_wake_begins_an_episode_of_its_own)
{
    // The thread left off in the middle of catching up, as one does whose clock was lost.
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    EXPECT_TRUE(decider.woken(1ms) == call());
    for (int i = 0; i < 9; ++i) {
        decider.took(25us);
        EXPECT_TRUE(decider.returned(500us) == call());
    }
    decider.took(25us);
    EXPECT_TRUE(run_out(decider, 1ms, 25us) == WAIT);
    EXPECT_EQ(decider.record().blown, 0U);
    EXPECT_EQ(decider.record().catch_up_episodes, 2U);
    EXPECT_EQ(decider.record().longest_episode, 10);
}

TEST(late_decider, too_many_calls_are_not_a_hold_that_was_too_long)
{
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    EXPECT_TRUE(run_out(decider, 2ms, 25us).action == LateAction::blown);
    EXPECT_EQ(decider.record().held_too_long, 0U);
}

TEST(late_decider, the_longest_call_does_not_overflow_the_hold)
{
    LateDecider decider{check_contract(catching_up(), PUNCTUAL).value()};
    EXPECT_TRUE(decider.woken(0ns) == call());
    decider.took(LONGEST);
    EXPECT_TRUE(decider.returned(0ns) == call());
    decider.took(LONGEST);
    decider.took(LONGEST);
    EXPECT_TRUE(decider.returned(0ns).action == LateAction::blown);
    EXPECT_EQ(decider.record().held_too_long, 1U);
}

TEST(late_decider, calls_that_never_fit_blow_the_contract_again_and_again)
{
    auto terms = catching_up();
    terms.late = CatchUp{.longest_stall = 1ms};
    terms.longest_hold = 2ms;
    LateDecider decider{check_contract(terms, PUNCTUAL).value()};
    EXPECT_TRUE(run_out(decider, 0ns, 130us).action == LateAction::blown);
    EXPECT_TRUE(run_out(decider, 0ns, 130us).action == LateAction::blown);
    EXPECT_EQ(decider.record().longest_episode, 10);
    EXPECT_EQ(decider.record().catch_up_episodes, 2U);
    EXPECT_EQ(decider.record().over_budget, 22U);
}

TEST(late_decider, a_contract_that_skips_drops_what_cannot_meet_its_deadline)
{
    LateDecider decider{check_contract(skipping(), PUNCTUAL).value()};
    EXPECT_TRUE(decider.woken(75us) == call());
    EXPECT_TRUE(
        decider.returned(75us + 1ns) == (LateDecision{.action = LateAction::pass_over, .missed = 1, .lateness = 75us + 1ns}));
    // A cycle due at this very instant is dropped too: the next one is ahead.
    EXPECT_TRUE(decider.woken(250us) == (LateDecision{.action = LateAction::pass_over, .missed = 3, .lateness = 250us}));
    EXPECT_TRUE(decider.woken(0ns) == call(4));
    EXPECT_EQ(decider.record().skips, 2U);
    EXPECT_EQ(decider.record().late, 2U);
    EXPECT_EQ(decider.record().missed, 4U);
    EXPECT_EQ(decider.record().almost_blown, 0U);
}

TEST(late_decider, a_contract_that_skips_is_blown_when_its_calls_hold_the_core_too_long)
{
    // Calls as long as the period get no nearer to the schedule, and none is ever too late. From
    // the deadline's latest start on they are as late as a call may be.
    for (Nanoseconds const late : {Nanoseconds{10us}, Nanoseconds{100us}}) {
        auto terms = skipping();
        terms.deadline = 125us;
        LateDecider decider{check_contract(terms, PUNCTUAL).value()};
        EXPECT_TRUE(run_out(decider, late, 125us) == (LateDecision{.action = LateAction::blown, .missed = 1, .lateness = late}));
        // 25 us for the first call, and two of 125 us: a budget more would pass the 275.
        EXPECT_EQ(decider.record().calls, 3U);
        EXPECT_EQ(decider.record().held_too_long, 1U);
        EXPECT_EQ(decider.record().skips, 0U);
    }
}

TEST(late_decider, a_contract_that_skips_catches_up_with_what_is_still_in_time)
{
    auto terms = skipping();
    terms.deadline = 1ms;
    LateDecider decider{check_contract(terms, PUNCTUAL).value()};
    EXPECT_TRUE(run_out(decider, 975us, 25us) == WAIT);
    EXPECT_EQ(decider.record().calls, 10U);
    EXPECT_EQ(decider.record().longest_episode, 9);
    EXPECT_EQ(decider.record().missed, 0U);
}

TEST(late_decider, a_hold_that_was_accepted_is_enough_for_every_stall_that_is_still_in_time)
{
    for (Nanoseconds const deadline :
         {Nanoseconds{25us}, Nanoseconds{100us}, Nanoseconds{125us}, Nanoseconds{310us}, Nanoseconds{1ms}}) {
        auto terms = skipping();
        terms.deadline = deadline;
        terms.longest_hold = 10ms;
        terms.longest_hold = check_contract(terms, PUNCTUAL).value().longest_hold();
        auto const contract = check_contract(terms, PUNCTUAL).value();
        for (Nanoseconds late{0}; late <= contract.latest_start(); late += 5us) {
            LateDecider woke_late{contract};
            EXPECT_TRUE(run_out(woke_late, late, 25us) == WAIT);
            LateDecider stalled_in_a_call{contract};
            EXPECT_TRUE(stalled_in_a_call.woken(0ns) == call());
            stalled_in_a_call.took(125us + late);
            EXPECT_TRUE(run_on(stalled_in_a_call, late) == WAIT);
        }
    }
}

TEST(late_decider, a_cycle_that_is_skipped_ends_the_episode)
{
    LateDecider decider{check_contract(skipping(), PUNCTUAL).value()};
    for (uint64_t round = 1; round <= 5; ++round) {
        EXPECT_TRUE(decider.woken(0ns).action == LateAction::call);
        decider.took(125us);
        EXPECT_TRUE(decider.returned(0ns) == call());
        decider.took(201us);
        EXPECT_TRUE(decider.returned(76us).action == LateAction::pass_over);
        EXPECT_EQ(decider.record().catch_up_episodes, round);
        EXPECT_EQ(decider.record().longest_episode, 1);
    }
    EXPECT_EQ(decider.record().blown, 0U);
}

TEST(late_decider, a_contract_that_skips_is_blown_past_its_longest_stall)
{
    LateDecider decider{check_contract(skipping(), PUNCTUAL).value()};
    EXPECT_TRUE(decider.woken(500us).action == LateAction::pass_over);
    EXPECT_EQ(decider.record().almost_blown, 0U);
    EXPECT_TRUE(decider.woken(1ms).action == LateAction::pass_over);
    EXPECT_EQ(decider.record().almost_blown, 1U);
    EXPECT_TRUE(decider.woken(1ms + 1ns) == (LateDecision{.action = LateAction::blown, .missed = 9, .lateness = 1ms + 1ns}));
    EXPECT_EQ(decider.record().blown, 1U);
    EXPECT_EQ(decider.record().skips, 2U);
}

TEST(late_decider, the_largest_lateness_does_not_overflow)
{
    auto terms = skipping();
    terms.period = 2ns;
    terms.early = 0ns;
    terms.budget = 1ns;
    LateDecider decider{check_contract(terms, PUNCTUAL).value()};
    for (int i = 0; i < 3; ++i) {
        EXPECT_TRUE(decider.woken(LONGEST).action == LateAction::blown);
    }
    EXPECT_TRUE(decider.woken(0ns) == call(std::numeric_limits<int64_t>::max()));
}

TEST_MAIN(statusbar_realtime, realtime_timing_contract_test)
