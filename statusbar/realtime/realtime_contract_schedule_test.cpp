// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// A timer that keeps a contract, without its thread: the schedule, the decider
// and a port whose clock only moves when a call is made.

#include "statusbar/realtime/realtime_contract_schedule.hpp"

#include "statusbar/realtime/realtime_contract_keeper.hpp"
#include "statusbar/realtime/realtime_timer.hpp"
#include "statusbar/test/test.hpp"

#include <chrono>
#include <cstdint>
#include <vector>

using namespace statusbar::realtime;
using namespace std::chrono_literals;

namespace {

constexpr Nanoseconds PERIOD = 125us;
constexpr WakeClaim PUNCTUAL{.earliest = 0ns, .latest = 0ns};

/// A clock that is on whichever timeline the test last said, at RAW's own time.
struct ToldSource
{
    uint64_t epoch{1};

    [[nodiscard]] auto now_ns() const noexcept -> int64_t { return 0; }
    [[nodiscard]] auto to_raw_ns(int64_t const ns) const noexcept -> int64_t { return ns; }
    [[nodiscard]] auto from_raw_ns(int64_t const ns) const noexcept -> int64_t { return ns; }
    [[nodiscard]] auto is_healthy() const noexcept -> bool { return true; }
    [[nodiscard]] auto quality() const noexcept -> ClockQuality
    {
        return {.synced_at = {}, .bound_at_sync = 1us, .epoch = epoch, .time_source = TimeSource::ptp};
    }
};

using Schedule = TimerSchedule<ClockAdapter<GptpClock0, ToldSource>>;

auto contract(LatePolicy const& late, BlownAction const blown = BlownAction::tell_application) -> CheckedContract
{
    return check_contract(
               {.period = PERIOD,
                .early = 5us,
                .deadline = 100us,
                .budget = 25us,
                .longest_hold = 1ms,
                .late = late,
                .blown = blown},
               PUNCTUAL)
        .value();
}

constexpr CatchUp CATCHING_UP{.longest_stall = 1ms};
constexpr SkipLate SKIPPING{.longest_stall = 1ms};

/// What one call was told.
struct Told
{
    int64_t cycle;
    int64_t scheduled_ns;
    Nanoseconds lateness;
    int64_t missed;
};

/// A timer's thread with made-up time: each call takes `duration`, and nothing else takes any.
struct Bench
{
    explicit Bench(LatePolicy const& late)
        : decider{contract(late)}
    {
        schedule.begin(GptpClock0::from_ns(10 * PERIOD.count()));
    }

    auto call(WaitResult const& wait) -> Nanoseconds
    {
        auto const event = schedule.event(wait);
        told.push_back({event.wake_count, GptpClock0::to_ns(event.scheduled.time), event.error, event.skipped_counts});
        if (told.size() == new_timeline_at) {
            ++source.epoch;
        }
        now += duration;
        return duration;
    }
    [[nodiscard]] auto raw_now() const -> MonotonicRawClock::time_point { return now; }
    [[nodiscard]] auto keep_going() const -> bool { return told.size() < stop_after; }

    /// Wake @p lateness past the deadline and serve what is due.
    auto wake(Nanoseconds const lateness) -> LateDecision
    {
        now = schedule.deadline().raw_deadline + lateness;
        return serve_due(schedule, decider, lateness, *this);
    }

    ToldSource source{};
    Schedule schedule{ClockAdapter<GptpClock0, ToldSource>{source}, {.period = PERIOD}};
    LateDecider decider;
    std::vector<Told> told{};
    MonotonicRawClock::time_point now{};
    Nanoseconds duration{25us};
    size_t stop_after{1'000};
    size_t new_timeline_at{0};
};

}  // namespace

TEST(serve_due, a_wake_on_time_makes_one_call_and_waits_for_the_next_cycle)
{
    Bench bench{CATCHING_UP};
    EXPECT_TRUE(bench.wake(2us).action == LateAction::wait);
    EXPECT_EQ(bench.told.size(), 1U);
    EXPECT_EQ(bench.told[0].cycle, 12);
    EXPECT_TRUE(bench.told[0].lateness == 2us);
    EXPECT_EQ(bench.told[0].missed, 0);
    EXPECT_EQ(bench.schedule.wake_count(), 13);
}

TEST(serve_due, a_wake_before_the_early_limit_leaves_the_schedule_where_it_was)
{
    Bench bench{CATCHING_UP};
    EXPECT_TRUE(bench.wake(-6us).action == LateAction::wait);
    EXPECT_TRUE(bench.told.empty());
    EXPECT_EQ(bench.schedule.wake_count(), 12);
}

TEST(serve_due, catching_up_calls_every_cycle_with_its_own_scheduled_time)
{
    Bench bench{CATCHING_UP};
    EXPECT_TRUE(bench.wake(1ms).action == LateAction::wait);
    EXPECT_EQ(bench.told.size(), 11U);
    for (size_t i = 0; i < bench.told.size(); ++i) {
        auto const cycle = 12 + static_cast<int64_t>(i);
        EXPECT_EQ(bench.told[i].cycle, cycle);
        EXPECT_EQ(bench.told[i].scheduled_ns, cycle * PERIOD.count());
        EXPECT_TRUE(bench.told[i].lateness == (1ms - (static_cast<int64_t>(i) * 100us)));
        EXPECT_EQ(bench.told[i].missed, 0);
    }
    EXPECT_EQ(bench.schedule.wake_count(), 23);
    EXPECT_TRUE(bench.schedule.deadline().raw_deadline > bench.now);
}

TEST(serve_due, a_blown_contract_goes_on_at_the_next_cycle_ahead)
{
    Bench bench{CATCHING_UP};
    auto const decision = bench.wake(2ms);
    EXPECT_TRUE(decision == (LateDecision{.action = LateAction::blown, .missed = 8, .lateness = 900us}));
    EXPECT_EQ(bench.told.size(), 11U);
    // Cycles 12 to 22 were called and 23 to 30 dropped.
    EXPECT_EQ(bench.schedule.wake_count(), 31);
    auto const ahead = bench.schedule.deadline().raw_deadline - bench.now;
    EXPECT_TRUE((ahead > 0ns) && (ahead <= PERIOD));
    EXPECT_TRUE(bench.wake(0ns).action == LateAction::wait);
    EXPECT_EQ(bench.told.back().cycle, 31);
    EXPECT_EQ(bench.told.back().missed, 8);
}

TEST(serve_due, skipping_drops_the_late_cycle_and_tells_the_next_call)
{
    Bench bench{SKIPPING};
    EXPECT_TRUE(bench.wake(300us) == (LateDecision{.action = LateAction::pass_over, .missed = 3, .lateness = 300us}));
    EXPECT_TRUE(bench.told.empty());
    EXPECT_EQ(bench.schedule.wake_count(), 15);
    EXPECT_TRUE(bench.schedule.deadline().raw_deadline > bench.now);
    EXPECT_TRUE(bench.wake(0ns).action == LateAction::wait);
    EXPECT_EQ(bench.told[0].cycle, 15);
    EXPECT_EQ(bench.told[0].missed, 3);
}

TEST(serve_due, one_dropped_cycle_moves_the_schedule_one_on)
{
    Bench bench{SKIPPING};
    EXPECT_TRUE(bench.wake(100us) == (LateDecision{.action = LateAction::pass_over, .missed = 1, .lateness = 100us}));
    EXPECT_EQ(bench.schedule.wake_count(), 13);
}

TEST(serve_due, a_call_that_took_longer_than_the_budget_is_counted)
{
    Bench bench{CATCHING_UP};
    bench.duration = 26us;
    (void)bench.wake(0ns);  // what it decides is not asked about here
    EXPECT_EQ(bench.decider.record().over_budget, 1U);
}

TEST(serve_due, a_timer_told_to_stop_leaves_between_two_calls)
{
    Bench bench{CATCHING_UP};
    bench.stop_after = 3;
    EXPECT_TRUE(bench.wake(1ms).action == LateAction::call);
    EXPECT_EQ(bench.told.size(), 3U);
}

TEST(serve_due, a_new_timeline_ends_the_catching_up_on_a_grid_that_is_ahead)
{
    Bench bench{CATCHING_UP};
    bench.new_timeline_at = 2;
    EXPECT_TRUE(bench.wake(1ms).action == LateAction::wait);
    EXPECT_EQ(bench.told.size(), 2U);
    EXPECT_EQ(bench.schedule.timeline(), 2U);
    EXPECT_TRUE(bench.schedule.deadline().raw_deadline > bench.now);
    EXPECT_EQ(bench.decider.record().blown, 0U);
}

TEST(contract_keeper, a_blown_contract_is_told_counted_and_kept)
{
    Bench bench{CATCHING_UP};
    std::vector<ContractBlown<GptpClock0>> told;
    ContractKeeper<GptpClock0> keeper{
        contract(CATCHING_UP), [&told](ContractBlown<GptpClock0> const& blown) { told.push_back(blown); }, true};
    bench.now = bench.schedule.deadline().raw_deadline + 3ms;
    auto const decision = keeper.serve(bench.schedule, 3ms, bench);
    EXPECT_TRUE(decision.action == LateAction::blown);
    EXPECT_FALSE(keeper.stops_after(decision));
    EXPECT_EQ(told.size(), 1U);
    EXPECT_EQ(told[0].missed, decision.missed);
    EXPECT_EQ(told[0].next_cycle, bench.schedule.wake_count());
    EXPECT_TRUE(told[0].next.time == bench.schedule.deadline().scheduled);
    EXPECT_EQ(keeper.late_record().blown, 1U);
    EXPECT_EQ(told[0].record.blown, 1U);
    auto const evidence = keeper.take_evidence();
    EXPECT_TRUE(evidence.has_value() && (evidence->reason == EvidenceReason::blown));
    EXPECT_TRUE(evidence->began.has_value() && (evidence->began->cycle == 12));
    EXPECT_FALSE(keeper.take_evidence().has_value());
}

TEST(contract_keeper, a_wake_on_time_leaves_nothing_but_its_count)
{
    Bench bench{CATCHING_UP};
    bool told = false;
    ContractKeeper<GptpClock0> keeper{contract(CATCHING_UP), [&told](ContractBlown<GptpClock0> const&) { told = true; }, true};
    bench.now = bench.schedule.deadline().raw_deadline;
    auto const decision = keeper.serve(bench.schedule, 0ns, bench);
    EXPECT_TRUE(decision.action == LateAction::wait);
    EXPECT_FALSE(told);
    EXPECT_FALSE(keeper.stops_after(decision));
    EXPECT_EQ(keeper.late_record().calls, 1U);
    EXPECT_FALSE(keeper.take_evidence().has_value());
}

TEST(contract_keeper, a_tripwire_stops_the_timer_only_when_the_contract_is_blown)
{
    // No history, and nobody to tell.
    ContractKeeper<GptpClock0> keeper{contract(CATCHING_UP, BlownAction::tripwire), nullptr, false};
    Bench bench{CATCHING_UP};
    bench.now = bench.schedule.deadline().raw_deadline;
    EXPECT_FALSE(keeper.stops_after(keeper.serve(bench.schedule, 0ns, bench)));
    bench.now = bench.schedule.deadline().raw_deadline + 3ms;
    EXPECT_TRUE(keeper.stops_after(keeper.serve(bench.schedule, 3ms, bench)));
    EXPECT_FALSE(keeper.take_evidence().has_value());
}

TEST(contract_timer, the_contract_sets_the_period_and_cuts_the_compensation)
{
    TimerConfig config;
    config.period_ns = 7;
    config.compensation_ns = -20'000;
    ContractCalls<> const calls{
        .call = [](TimerEvent<> const&, statusbar::stats::AtomicWakeStats::Snapshot const&) {},
        .blown = [](ContractBlown<> const&) {}};
    Timer<> const early{config, contract(CATCHING_UP), calls};
    EXPECT_TRUE(early.period() == PERIOD);
    EXPECT_TRUE(early.compensation() == -5us);
    EXPECT_EQ(early.late_record().calls, 0U);
    config.compensation_ns = -3'000;
    Timer<> const within{config, contract(CATCHING_UP), calls};
    EXPECT_TRUE(within.compensation() == -3us);
}

TEST_MAIN(statusbar_realtime, realtime_contract_schedule_test)
