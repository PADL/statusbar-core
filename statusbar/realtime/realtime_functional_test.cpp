// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// The realtime module against the real clocks and a real thread: the
// sleeps, the RAW wait, the sampled line and a running timer. Every other
// realtime test is told its time; these few are the asking forms tried on
// the host. None of them says how long anything took, only what no amount
// of load can change.

#include "statusbar/realtime/realtime.hpp"
#include "statusbar/test/test.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>

using namespace statusbar::realtime;
using namespace statusbar::stats;

namespace {

/// TimerBase with its waits made callable and its thread preparation left
/// out (no stack prefault, no scheduling change).
class WaitingTimerBase : public TimerBase
{
  public:
    using TimerBase::TimerBase;
    using TimerBase::wait_slice;
    using TimerBase::wait_until_absolute;
    using TimerBase::wait_until_raw_deadline;

  protected:
    auto run_loop() -> void override {}
    auto prepare_thread() -> bool override { return true; }
};

/// A Timer<> that skips the thread preparation, so it runs unprivileged
/// with the default thread stack.
class PlainTimer : public Timer<>
{
  public:
    using Timer<>::Timer;

  protected:
    auto prepare_thread() -> bool override { return true; }
};

/// The same on a clock known by a published line.
class PlainLineTimer : public Timer<LineClock<GptpClock0>>
{
  public:
    using Timer<LineClock<GptpClock0>>::Timer;

  protected:
    auto prepare_thread() -> bool override { return true; }
};

}  // namespace

TEST(clock_reads, sleeping_to_a_monotonic_deadline_reaches_it)
{
    auto const deadline = read_monotonic() + Nanoseconds{2'000'000};
    EXPECT_EQ(sleep_until_monotonic(deadline), 0);
    EXPECT_TRUE(read_monotonic() >= deadline);

    // A deadline already passed returns at once.
    EXPECT_EQ(sleep_until_monotonic(read_monotonic() - Nanoseconds{1'000'000}), 0);
}

TEST(realtime_timer_base_wait, absolute_future_deadline_sleeps_until_reached)
{
    auto const deadline = read_monotonic() + Nanoseconds{2'000'000};
    (void)WaitingTimerBase::wait_until_absolute(deadline);
    // Slept at least until the deadline. By how much it was overshot
    // depends on the host's load and is not asserted.
    EXPECT_TRUE(read_monotonic() >= deadline);
}

TEST(realtime_timer_base_wait, a_real_wait_never_ends_before_its_deadline)
{
    WaitingTimerBase base{TimerConfig{.period_ns = 1'000'000'000, .cpu = -1}};
    auto const deadline = read_monotonic_raw() + Nanoseconds{2'000'000};
    auto const result = base.wait_until_raw_deadline(deadline);

    EXPECT_TRUE(read_monotonic_raw() >= deadline);
    EXPECT_TRUE(result.error >= Nanoseconds::zero());
    // The thread kept a line for the sleep, and the line says how good it is.
    EXPECT_NE(base.raw_line().consume().offset_ns, int64_t{0});
    EXPECT_TRUE(base.raw_line().quality().is_bounded());

    // The line the sleep went by was fitted from the same readings: at the
    // deadline the two forms agree to within the old one's rate step and
    // the rounding of each.
    MonotonicLine const line = base.monotonic_line().load();
    EXPECT_TRUE(line.quality.is_bounded());
    int64_t const apart =
        base.raw_line().to_monotonic_ns(MonotonicRawClock::to_ns(deadline)) - MonotonicClock::to_ns(line.to_other(deadline).time);
    EXPECT_TRUE((apart >= -4) && (apart <= 4));
}

TEST(realtime_timer_base_wait, a_slice_of_a_long_wait_returns_with_the_deadline_still_ahead)
{
    WaitingTimerBase base{TimerConfig{.period_ns = 1'000'000'000, .cpu = -1}};
    auto const deadline = read_monotonic_raw() + std::chrono::hours{1};

    // An hour to go and 5 ms to sleep: no result, and the hour is not over.
    auto const before = read_monotonic();
    EXPECT_FALSE(base.wait_slice(deadline, Nanoseconds{5'000'000}).has_value());
    EXPECT_TRUE(read_monotonic() >= (before + Nanoseconds{5'000'000}));
    EXPECT_TRUE(read_monotonic_raw() < deadline);

    // A deadline inside the slice is the whole wait.
    auto const near = read_monotonic_raw() + Nanoseconds{2'000'000};
    auto const result = base.wait_slice(near, Nanoseconds{50'000'000});
    EXPECT_TRUE(result.has_value());
    EXPECT_TRUE(read_monotonic_raw() >= near);
}

TEST(monotonic_raw_tracker, sampling_the_clocks_gives_a_line_through_the_live_offset)
{
    MonotonicRawLine line;
    MonotonicRawTracker tracker{line};
    auto const sampled = read_monotonic_raw();
    int64_t const bracket = tracker.sample().count();
    EXPECT_TRUE(bracket >= 0);
    // The line says how good it is: half the bracket it was read in.
    EXPECT_TRUE(line.quality().is_bounded());
    EXPECT_EQ(line.quality().bound_at_sync.count(), (bracket + 1) / 2);

    // A second pairing, read between two RAW reads, puts the live offset
    // in a range. One sample makes a line at rate one, so its offset lies
    // in that range give or take the first bracket and what a slewed
    // CLOCK_MONOTONIC gained since: at most a fifth of the time that
    // passed, the widest rate the tracker itself accepts. Every term is
    // measured, so a loaded host widens the range instead of failing; the
    // one constant covers the step the clocks count in (CLOCK_MONOTONIC
    // counts whole microseconds on macOS).
    int64_t const raw_before = read_monotonic_raw_ns();
    int64_t const mono = read_monotonic_ns();
    int64_t const raw_after = read_monotonic_raw_ns();
    int64_t const slack = bracket + ((raw_after - MonotonicRawClock::to_ns(sampled)) / 5) + 2'000;
    int64_t const offset = line.consume_fixed().offset_ns;
    EXPECT_TRUE(offset >= (mono - raw_after - slack));
    EXPECT_TRUE(offset <= (mono - raw_before + slack));
}

TEST(clock_sample, a_bounded_read_of_the_real_clocks_lies_between_two_reads_of_raw)
{
    // How well the clock is known is told, so the bound is this figure and
    // the bracket the read measured for itself: nothing here depends on load.
    ClockQuality const known{.synced_at = read_monotonic_raw(), .bound_at_sync = std::chrono::milliseconds{2}, .epoch = 1};
    auto const before = read_monotonic_raw();
    ClockSample<UtcClock> const sample = read_clock_sample(read_utc, known);
    auto const after = read_monotonic_raw();

    EXPECT_TRUE((sample.raw >= before) && (sample.raw <= after));
    EXPECT_TRUE(sample.reading.accuracy >= known.bound_at_sync);
    EXPECT_TRUE(sample.reading.accuracy <= (known.bound_at_sync + (after - before) + Nanoseconds{1}));
    EXPECT_EQ(sample.reading.epoch, uint64_t{1});
}

TEST(clock_sample, the_best_of_several_real_reads_is_as_good_as_any_one_could_be)
{
    ClockQuality const known{.synced_at = read_monotonic_raw(), .bound_at_sync = std::chrono::milliseconds{2}, .epoch = 1};
    auto const before = read_monotonic_raw();
    ClockSample<UtcClock> const sample = read_clock_sample(read_utc, known, 5);
    auto const after = read_monotonic_raw();

    EXPECT_TRUE((sample.raw >= before) && (sample.raw <= after));
    EXPECT_TRUE(sample.reading.accuracy >= known.bound_at_sync);
    EXPECT_TRUE(sample.reading.accuracy <= (known.bound_at_sync + (after - before) + Nanoseconds{1}));
}

TEST(clock_sample, any_clock_with_a_read_function_can_be_sampled)
{
    ClockQuality const known{.synced_at = read_monotonic_raw(), .bound_at_sync = std::chrono::microseconds{5}, .epoch = 3};
    auto const before = read_monotonic_raw();
    ClockSample<MonotonicClock> const sample = read_clock_sample([]() noexcept { return read_monotonic(); }, known, 2);
    auto const after = read_monotonic_raw();

    EXPECT_TRUE((sample.raw >= before) && (sample.raw <= after));
    EXPECT_TRUE(sample.reading.within(known.bound_at_sync + (after - before) + Nanoseconds{1}));
    EXPECT_EQ(sample.reading.epoch, uint64_t{3});
}

TEST(raw_sample, a_value_that_is_not_a_clock_is_sampled_between_two_real_reads_of_raw)
{
    uint32_t reg = 7;
    auto const before = read_monotonic_raw();
    RawSample<uint32_t> const sample = read_raw_sample([&reg]() noexcept { return reg++; }, 3);
    auto const after = read_monotonic_raw();

    EXPECT_EQ(reg, uint32_t{10});
    EXPECT_TRUE((sample.value >= 7) && (sample.value <= 9));
    EXPECT_TRUE((sample.when.time >= before) && (sample.when.time <= after));
    EXPECT_TRUE(sample.when.within((after - before) + Nanoseconds{1}));
}

// Whether this machine is synchronized, and what its clock does between two
// reads, are not this test's business: it only checks that what the tracker
// says agrees with itself.
TEST(clock_quality_tracker, sampling_the_real_system_clock_gives_a_reading_that_agrees_with_itself)
{
    UtcClockQualityTracker tracker;
    tracker.sample();
    auto const quality = tracker.quality();
    auto const now = tracker.read_bounded(2);

    EXPECT_EQ(now.is_bounded(), quality.is_bounded());
    if (quality.is_bounded()) {
        EXPECT_TRUE(now.accuracy >= quality.bound_at_sync);
    }
    EXPECT_EQ(quality.epoch, uint64_t{0});
}

TEST(clock_quality_tracker, a_clock_with_given_reads_is_sampled_on_the_real_raw_clock)
{
    // CLOCK_MONOTONIC stands in for a clock some servo holds to 80 ns.
    ClockQualityTracker<MonotonicClock> tracker{{.drift_bound_ppb = 10'000}};
    auto const report = []() noexcept {
        return ClockErrorReport{.synchronized = true, .max_error = Nanoseconds{80}, .estimated_error = Nanoseconds{20}};
    };
    auto const before = read_monotonic_raw();
    tracker.sample(read_monotonic, report, 3);
    auto const after = read_monotonic_raw();

    EXPECT_TRUE(tracker.quality().is_bounded());
    EXPECT_EQ(tracker.quality().bound_at_sync, Nanoseconds{80});
    EXPECT_TRUE((tracker.quality().synced_at >= before) && (tracker.quality().synced_at <= after));
    EXPECT_TRUE(tracker.read_bounded(read_monotonic).accuracy >= Nanoseconds{80});
}

TEST(realtime_timer_event, a_running_timer_tells_the_raw_instant_it_entered_the_callback)
{
    TimerConfig config;
    config.period_ns = 1'000'000;  // 1 ms
    config.cpu = -1;

    std::atomic<int64_t> told_raw{0};
    std::atomic<int64_t> read_raw{0};
    std::atomic<bool> told{false};
    int64_t const raw_before_start = read_monotonic_raw_ns();
    PlainTimer timer(config, [&](TimerEvent<MonotonicRawClock> const& event, AtomicWakeStats::Snapshot const&) {
        if (!told.load()) {
            told_raw.store(event.wake_raw_ns());
            read_raw.store(read_monotonic_raw_ns());
            told.store(true);
            told.notify_all();
        }
    });
    timer.start();
    // Block until the first wake has been told, however long that takes.
    told.wait(false);
    timer.stop();

    // An instant of the RAW clock, between the start of the timer and the
    // callback's own read. Nothing here says how far apart those were.
    EXPECT_TRUE(told_raw.load() >= raw_before_start);
    EXPECT_TRUE(read_raw.load() >= told_raw.load());
}

TEST(realtime_timer_line_clock, a_timer_on_a_line_clock_reads_raw_to_start_and_wakes_on_the_line)
{
    TimerConfig config;
    config.period_ns = 1'000'000;  // 1 ms
    config.cpu = -1;

    // A gPTP clock that is RAW itself, known exactly from now on.
    int64_t const raw_before_start = read_monotonic_raw_ns();
    PublishedLine<RawClockToClock<GptpClock0>> const published{RawClockToClock<GptpClock0>{
        .raw_anchor = MonotonicRawClock::from_ns(raw_before_start),
        .other_anchor = GptpClock0::from_ns(raw_before_start),
        .quality = ClockQuality::exact()}};

    std::atomic<int64_t> scheduled_ns{0};
    std::atomic<int64_t> read_raw{0};
    std::atomic<bool> bounded{false};
    std::atomic<bool> told{false};
    PlainLineTimer timer(
        config,
        [&](TimerEvent<GptpClock0> const& event, AtomicWakeStats::Snapshot const&) {
            if (!told.load()) {
                scheduled_ns.store(GptpClock0::to_ns(event.scheduled.time));
                bounded.store(event.scheduled.is_bounded());
                read_raw.store(read_monotonic_raw_ns());
                told.store(true);
                told.notify_all();
            }
        },
        LineClock<GptpClock0>{published});
    timer.start();
    // Block until the first wake has been told, however long that takes.
    told.wait(false);
    timer.stop();

    // The grid was laid from the RAW instant the loop started at, through
    // the line: the first wake is a period boundary after it, and the
    // callback ran no earlier than that boundary.
    EXPECT_TRUE(bounded.load());
    EXPECT_EQ(scheduled_ns.load() % config.period_ns, int64_t{0});
    EXPECT_TRUE(scheduled_ns.load() > raw_before_start);
    EXPECT_TRUE(read_raw.load() >= scheduled_ns.load());
}

TEST(realtime_timer_stop, a_timer_an_hour_from_its_first_wake_stops)
{
    // The first wake is two periods off. stop() must not wait for it: the
    // thread looks at its running flag between slices of the wait. Were it
    // parked on the deadline, this test would not come back.
    TimerConfig config;
    config.period_ns = 1'800'000'000'000;  // half an hour
    config.cpu = -1;

    std::atomic<int> wakes{0};
    PlainTimer timer(config, [&](TimerEvent<MonotonicRawClock> const&, AtomicWakeStats::Snapshot const&) { ++wakes; });
    timer.start();
    timer.stop();
    EXPECT_FALSE(timer.is_running());
    EXPECT_EQ(wakes.load(), 0);
}

namespace {

/// A 1 ms call that recovers from a stall of ten.
auto one_millisecond(BlownAction const blown) -> CheckedContract
{
    using namespace std::chrono_literals;
    return check_contract(
               {.period = 1ms,
                .deadline = 1ms,
                .budget = 100us,
                .longest_hold = 10ms,
                .late = CatchUp{.longest_stall = 10ms},
                .blown = blown},
               {.earliest = 0ns, .latest = 0ns})
        .value();
}

}  // namespace

TEST(contract_timer, every_cycle_is_called_or_told_as_missed)
{
    TimerConfig config;
    config.cpu = -1;
    std::atomic<int> calls{0};
    std::atomic<int> gaps{0};
    int64_t expected = 0;
    PlainTimer timer(
        config,
        one_millisecond(BlownAction::tell_application),
        {.call =
             [&](TimerEvent<MonotonicRawClock> const& event, AtomicWakeStats::Snapshot const&) {
                 int const n = calls.load();
                 if ((n > 0) && (event.wake_count != (expected + event.skipped_counts))) {
                     ++gaps;
                 }
                 expected = event.wake_count + 1;
                 if (n == 3) {
                     std::this_thread::sleep_for(std::chrono::milliseconds(4));
                 }
                 calls.store(n + 1);
                 calls.notify_all();
             },
         .blown = [](ContractBlown<MonotonicRawClock> const&) {}});
    timer.start();
    // Wait for twenty calls, however long they take: how late the host is does not matter here.
    for (int n = calls.load(); n < 20; n = calls.load()) {
        calls.wait(n);
    }
    timer.stop();
    EXPECT_EQ(gaps.load(), 0);
    // The fourth call overran three deadlines at least, and what was due after it was caught up.
    EXPECT_TRUE(timer.late_record().catch_up_calls >= 1U);
    EXPECT_TRUE(timer.late_record().over_budget >= 1U);
}

namespace {

/// Run a timer whose every call takes longer than its period until its tripwire stops it, and
/// return the evidence it kept.
auto evidence_of_a_tripwire(bool const keep) -> std::optional<Evidence>
{
    TimerConfig config;
    config.cpu = -1;
    config.keep_call_history = keep;
    std::atomic<int> blown{0};
    std::atomic<int64_t> missed{0};
    PlainTimer timer(
        config,
        one_millisecond(BlownAction::tripwire),
        {.call = [](TimerEvent<MonotonicRawClock> const&,
                    AtomicWakeStats::Snapshot const&) { std::this_thread::sleep_for(std::chrono::milliseconds(2)); },
         .blown =
             [&](ContractBlown<MonotonicRawClock> const& what) {
                 missed.store(what.missed);
                 ++blown;
             }});
    timer.start();
    // The thread leaves by itself.
    while (timer.is_running()) {
        std::this_thread::yield();
    }
    timer.stop();
    EXPECT_EQ(blown.load(), 1);
    EXPECT_TRUE(missed.load() >= 1);
    EXPECT_EQ(timer.late_record().blown, 1U);
    return timer.take_evidence();
}

}  // namespace

TEST(contract_timer, a_tripwire_tells_the_application_and_stops_the_timer)
{
    EXPECT_FALSE(evidence_of_a_tripwire(false).has_value());
}

TEST(contract_timer, the_calls_before_a_tripwire_are_kept_when_asked_for)
{
    auto const evidence = evidence_of_a_tripwire(true).value();
    EXPECT_TRUE(evidence.reason == EvidenceReason::blown);
    EXPECT_EQ(evidence.record.blown, 1U);
    EXPECT_TRUE(evidence.count >= 3U);
    EXPECT_TRUE(evidence.began == evidence.calls[0]);
    for (size_t i = 1; i < evidence.count; ++i) {
        auto const& call = evidence.calls[i];
        auto const& before = evidence.calls[i - 1];
        EXPECT_EQ(call.cycle, before.cycle + 1);
        EXPECT_TRUE(call.duration >= std::chrono::milliseconds{2});
        // Each began after the one before it ended, a period further on in the schedule.
        EXPECT_TRUE(call.lateness >= (before.lateness + before.duration - std::chrono::milliseconds{1}));
    }
}

TEST(contract_timer, an_any_timer_tells_of_its_contract)
{
    TimerConfig config;
    config.cpu = -1;
    auto timer = AnyTimer::create(
        config,
        one_millisecond(BlownAction::tripwire),
        {.call = [](TimerEvent<MonotonicRawClock> const&,
                    AtomicWakeStats::Snapshot const&) { std::this_thread::sleep_for(std::chrono::milliseconds(2)); },
         .blown = [](ContractBlown<MonotonicRawClock> const&) {}});
    timer.start();
    // Every call takes longer than its period, so the contract is blown and the thread leaves by itself.
    while (timer.is_running()) {
        std::this_thread::yield();
    }
    timer.stop();
    EXPECT_EQ(timer.late_record().blown, 1U);
    EXPECT_TRUE(timer.take_evidence().value().reason == EvidenceReason::blown);
}

TEST(call_history, evidence_taken_by_another_thread_is_whole)
{
    CallHistory history;
    std::atomic<bool> done{false};
    std::thread timer{[&] {
        for (int64_t cycle = 0; cycle < 200'000; ++cycle) {
            history.note({.cycle = cycle, .lateness = Nanoseconds{cycle}});
            if ((cycle % 7) == 0) {
                // Refused while the other thread is still busy with the last.
                (void)history.set_aside(EvidenceReason::blown, {.calls = static_cast<uint64_t>(cycle)}, {});
            }
        }
        done.store(true);
    }};
    int torn = 0;
    int64_t last = -1;
    while (!done.load()) {
        if (auto const evidence = history.take()) {
            for (size_t i = 0; i < evidence->count; ++i) {
                auto const& call = evidence->calls[i];
                torn += ((call.cycle > last) && (call.lateness.count() == call.cycle)) ? 0 : 1;
                last = call.cycle;
            }
            torn += (evidence->record.calls == static_cast<uint64_t>(last)) ? 0 : 1;
        }
    }
    timer.join();
    EXPECT_EQ(torn, 0);
}

TEST(call_history, evidence_that_gives_way_while_another_thread_takes_it_is_whole)
{
    CallHistory history;
    std::atomic<bool> done{false};
    constexpr int64_t CYCLES = 200'000;
    std::thread timer{[&] {
        for (int64_t cycle = 0; cycle < CYCLES; ++cycle) {
            history.note({.cycle = cycle, .lateness = Nanoseconds{cycle}});
            // Odd cycles are blown, and take the place of the even one before where they can.
            auto const reason = (cycle % 2) == 0 ? EvidenceReason::almost_blown : EvidenceReason::blown;
            (void)history.set_aside(reason, {.calls = static_cast<uint64_t>(cycle)}, {});  // lost ones are counted below
        }
        done.store(true);
    }};
    int torn = 0;
    int64_t last = -1;
    uint64_t taken = 0;
    auto const look = [&](Evidence const& evidence) {
        ++taken;
        for (size_t i = 0; i < evidence.count; ++i) {
            auto const& call = evidence.calls[i];
            torn += ((call.cycle > last) && (call.lateness.count() == call.cycle)) ? 0 : 1;
            last = call.cycle;
        }
        bool const odd = (last % 2) != 0;
        torn += (odd == (evidence.reason == EvidenceReason::blown)) ? 0 : 1;
        torn += (evidence.record.calls == static_cast<uint64_t>(last)) ? 0 : 1;
    };
    while (!done.load()) {
        if (auto const evidence = history.take()) {
            look(*evidence);
        }
    }
    timer.join();
    if (auto const evidence = history.take()) {
        look(*evidence);
    }
    EXPECT_EQ(torn, 0);
    // Every violation was either taken or counted as lost.
    EXPECT_EQ(taken + history.lost(), static_cast<uint64_t>(CYCLES));
}

TEST_MAIN(statusbar_realtime, realtime_functional_test)
