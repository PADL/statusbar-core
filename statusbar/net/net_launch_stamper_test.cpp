// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/net/net_launch_stamper.hpp"

#include "statusbar/net/net_launch_order.hpp"
#include "statusbar/test/test.hpp"

#include <atomic>
#include <cstdint>
#include <limits>
#include <optional>

using namespace statusbar;
using namespace statusbar::net;
using realtime::Nanoseconds;

namespace {

using Clock = realtime::TaiClock;
using Time = Clock::time_point;
using Maybe = std::optional<Time>;

/// A plausible TAI count, far from zero and from the limits.
constexpr std::int64_t T0 = 1'800'000'000LL * 1'000'000'000LL;
constexpr Maybe NONE{};

/// The time @p offset_ns past T0.
constexpr auto at(std::int64_t const offset_ns) -> Time
{
    return Clock::from_ns(T0 + offset_ns);
}
constexpr auto ns(std::int64_t const count) -> Nanoseconds
{
    return Nanoseconds{count};
}
auto commit(Maybe const wanted, Maybe const now) -> launch::Commit<Clock>
{
    return {.wanted = wanted, .now = now};
}
auto with_phc(Maybe const wanted, Maybe const phc) -> launch::Commit<Clock>
{
    return {.wanted = wanted, .now = NONE, .phc = phc};
}

/// A stamper with @p window in force.
auto set(launch::Stamper<Clock>& stamper, launch::Window const& window) -> bool
{
    return stamper.set_window(window);
}

constexpr Time FIRST{Nanoseconds::min()};
constexpr Time LAST{Nanoseconds::max()};

}  // namespace

TEST(launch_helpers, elapsed_is_the_signed_difference)
{
    EXPECT_EQ(launch::elapsed(at(0), at(250)), ns(250));
    EXPECT_EQ(launch::elapsed(at(250), at(0)), ns(-250));
    EXPECT_EQ(launch::elapsed(at(7), at(7)), ns(0));
}

TEST(launch_helpers, elapsed_that_does_not_fit_is_held_at_the_limits)
{
    EXPECT_EQ(launch::elapsed(FIRST, LAST), Nanoseconds::max());
    EXPECT_EQ(launch::elapsed(LAST, FIRST), Nanoseconds::min());
    EXPECT_EQ(launch::elapsed(FIRST, at(0)), Nanoseconds::max());
}

TEST(launch_helpers, moved_is_empty_where_the_sum_does_not_fit)
{
    EXPECT_EQ(launch::moved(at(0), ns(40)), Maybe{at(40)});
    EXPECT_EQ(launch::moved(at(0), ns(-40)), Maybe{at(-40)});
    EXPECT_EQ(launch::moved(LAST, ns(1)), NONE);
    EXPECT_EQ(launch::moved(FIRST, ns(-1)), NONE);
    EXPECT_EQ(launch::moved(LAST, ns(0)), Maybe{LAST});
}

TEST(launch_helpers, raise_keeps_the_larger)
{
    std::atomic<std::int64_t> most{0};
    launch::raise(most, ns(300));
    launch::raise(most, ns(200));
    EXPECT_EQ(most.load(), std::int64_t{300});
    launch::raise(most, ns(301));
    EXPECT_EQ(most.load(), std::int64_t{301});
}

TEST(launch_helpers, on_time_at_commit_needs_a_departure_a_reading_and_the_departure_not_before_it)
{
    EXPECT_TRUE(launch::on_time_at_commit(commit(at(10), at(10))));
    EXPECT_TRUE(launch::on_time_at_commit(commit(at(11), at(10))));
    EXPECT_FALSE(launch::on_time_at_commit(commit(at(9), at(10))));
    EXPECT_FALSE(launch::on_time_at_commit(commit(NONE, at(10))));
    EXPECT_FALSE(launch::on_time_at_commit(commit(at(10), NONE)));
    EXPECT_FALSE(launch::on_time_at_commit(commit(NONE, NONE)));
}

TEST(launch_window, stamps_past_phc_needs_the_restart_no_send_untimed_and_a_lead)
{
    EXPECT_TRUE((launch::Window{.untimed_lead = ns(1), .restart_unclocked = true}).stamps_past_phc());
    EXPECT_FALSE((launch::Window{.untimed_lead = ns(1), .restart_unclocked = false}).stamps_past_phc());
    EXPECT_FALSE((launch::Window{.send_untimed = true, .untimed_lead = ns(1), .restart_unclocked = true}).stamps_past_phc());
    EXPECT_FALSE((launch::Window{.untimed_lead = ns(0), .restart_unclocked = true}).stamps_past_phc());
}

TEST(launch_window, a_zero_or_negative_horizon_and_a_negative_lead_are_not_valid)
{
    EXPECT_TRUE(launch::Window{}.valid());
    EXPECT_TRUE((launch::Window{.horizon = ns(1), .untimed_lead = ns(0)}).valid());
    EXPECT_FALSE((launch::Window{.horizon = ns(0)}).valid());
    EXPECT_FALSE((launch::Window{.horizon = ns(-1)}).valid());
    EXPECT_FALSE((launch::Window{.untimed_lead = ns(-1)}).valid());
    EXPECT_FALSE((launch::Window{.horizon = ns(0), .untimed_lead = ns(-1)}).valid());
}

TEST(launch_window, sent_at_once_is_send_untimed_with_no_departure_or_no_reading)
{
    launch::Window const untimed{.send_untimed = true};
    EXPECT_TRUE(launch::sent_at_once(untimed, commit(NONE, at(0))));
    EXPECT_TRUE(launch::sent_at_once(untimed, commit(at(0), NONE)));
    EXPECT_TRUE(launch::sent_at_once(untimed, commit(NONE, NONE)));
    EXPECT_FALSE(launch::sent_at_once(untimed, commit(at(0), at(0))));
    EXPECT_FALSE(launch::sent_at_once(launch::Window{}, commit(NONE, at(0))));
    EXPECT_FALSE(launch::sent_at_once(launch::Window{}, commit(at(0), NONE)));
}

TEST(launch_window, led_is_no_departure_a_reading_and_a_lead)
{
    launch::Window const lead{.untimed_lead = ns(50'000)};
    EXPECT_TRUE(launch::led(lead, commit(NONE, at(0))));
    EXPECT_FALSE(launch::led(lead, commit(at(0), at(0))));
    EXPECT_FALSE(launch::led(lead, commit(NONE, NONE)));
    EXPECT_FALSE(launch::led(launch::Window{}, commit(NONE, at(0))));
}

TEST(launch_typed_order, a_time_after_the_last_one_passes_through)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(0), at(0))), Maybe{at(0)});
    EXPECT_EQ(order.next(commit(at(1'000'000), at(0))), Maybe{at(1'000'000)});
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
    EXPECT_EQ(order.steps(), std::uint64_t{0});
    EXPECT_EQ(order.max_clamp(), ns(0));
}

TEST(launch_typed_order, a_time_before_the_last_one_is_held_at_it)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(0), at(0))), Maybe{at(0)});
    EXPECT_EQ(order.next(commit(at(-300'000), at(0))), Maybe{at(0)});
    EXPECT_EQ(order.next(commit(at(-1'000), at(0))), Maybe{at(0)});
}

TEST(launch_typed_order, a_frame_with_no_departure_is_sent_at_the_reading)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(NONE, at(0))), Maybe{at(0)});
    EXPECT_EQ(order.next(commit(at(-500'000), at(0))), Maybe{at(0)});
    EXPECT_EQ(order.next(commit(NONE, at(-200'000))), Maybe{at(0)});  // its reading went back: held
}

TEST(launch_typed_order, a_clamp_over_one_packet_is_counted_and_the_longest_remembered)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(1'000'000), at(0))), Maybe{at(1'000'000)});
    EXPECT_EQ(order.next(commit(at(1'000'000 - 125'000), at(0))), Maybe{at(1'000'000)});
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
    EXPECT_EQ(order.next(commit(at(1'000'000 - 125'001), at(0))), Maybe{at(1'000'000)});
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
    EXPECT_EQ(order.next(commit(at(600'000), at(0))), Maybe{at(1'000'000)});
    EXPECT_EQ(order.next(commit(at(800'000), at(0))), Maybe{at(1'000'000)});
    EXPECT_EQ(order.clamped(), std::uint64_t{3});
    EXPECT_EQ(order.max_clamp(), ns(400'000));
}

TEST(launch_typed_order, a_stale_frame_a_second_or_more_behind_is_still_held)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(0), at(0))), Maybe{at(0)});
    EXPECT_EQ(order.next(commit(at(-2'000'000'000), at(0))), Maybe{at(0)});
    EXPECT_EQ(order.steps(), std::uint64_t{0});
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
}

TEST(launch_typed_order, the_clock_going_back_a_second_is_a_step_and_the_order_follows_it)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(0), at(0))), Maybe{at(0)});
    EXPECT_EQ(order.next(commit(at(-999'999'999), at(-999'999'999))), Maybe{at(0)});  // one short of a step
    EXPECT_EQ(order.steps(), std::uint64_t{0});
    EXPECT_EQ(order.next(commit(at(-1'000'000'000), at(-1'000'000'000))), Maybe{at(-1'000'000'000)});
    EXPECT_EQ(order.steps(), std::uint64_t{1});
    EXPECT_EQ(order.next(commit(at(-999'000'000), at(-1'000'000'000))), Maybe{at(-999'000'000)});
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
}

TEST(launch_typed_order, a_failed_read_leaves_an_untimed_frame_untimed_and_holds_a_timed_one)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(500), at(0))), Maybe{at(500)});
    EXPECT_EQ(order.next(commit(NONE, NONE)), NONE);
    EXPECT_EQ(order.next(commit(at(100), NONE)), Maybe{at(500)});
    EXPECT_EQ(order.next(commit(at(900), NONE)), Maybe{at(900)});
    EXPECT_EQ(order.next(commit(at(-2'000'000'000), NONE)), Maybe{at(900)});
    EXPECT_EQ(order.steps(), std::uint64_t{0});
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
}

TEST(launch_typed_order, a_frame_committed_after_its_time_is_late_and_keeps_its_time)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(-40'000), at(0))), Maybe{at(-40'000)});
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    EXPECT_EQ(order.max_late(), ns(40'000));
    EXPECT_EQ(order.next(commit(at(-10'000), at(0))), Maybe{at(-10'000)});
    EXPECT_EQ(order.launched_late(), std::uint64_t{2});
    EXPECT_EQ(order.max_late(), ns(40'000));
}

TEST(launch_typed_order, on_time_untimed_and_a_second_behind_are_not_late)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(0), at(0))), Maybe{at(0)});
    EXPECT_EQ(order.next(commit(NONE, at(10))), Maybe{at(10)});
    EXPECT_EQ(order.next(commit(at(20 - 1'000'000'000), at(20))), Maybe{at(10)});  // a step forward, held
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
    EXPECT_EQ(order.next(commit(at(30 - 999'999'999), at(30))), Maybe{at(10)});
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    EXPECT_EQ(order.max_late(), ns(999'999'999));
}

TEST(launch_typed_order, reset_clears_the_counters_but_not_the_ordering)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(1'000'000), at(0))), Maybe{at(1'000'000)});
    EXPECT_EQ(order.next(commit(at(-5), at(0))), Maybe{at(1'000'000)});
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    order.reset();
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
    EXPECT_EQ(order.max_clamp(), ns(0));
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
    EXPECT_EQ(order.max_late(), ns(0));
    EXPECT_EQ(order.next(commit(at(5), at(0))), Maybe{at(1'000'000)});
}

TEST(launch_typed_order, a_withdrawn_time_holds_back_no_later_frame)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(100), at(0))), Maybe{at(100)});
    EXPECT_EQ(order.next(commit(at(900), at(0))), Maybe{at(900)});
    order.withdraw();
    order.withdraw();
    EXPECT_EQ(order.next(commit(at(300), at(0))), Maybe{at(300)});
    EXPECT_EQ(order.next(commit(NONE, NONE)), NONE);
    order.withdraw();
    EXPECT_EQ(order.next(commit(at(200), at(0))), Maybe{at(300)});
}

TEST(launch_typed_order, a_withdrawn_frame_after_a_step_counts_no_second_step)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(0), at(0))), Maybe{at(0)});
    EXPECT_EQ(order.next(commit(at(-3'000'000'000), at(-3'000'000'000))), Maybe{at(-3'000'000'000)});
    order.withdraw();
    EXPECT_EQ(order.next(commit(at(-3'000'000'000), at(-3'000'000'000))), Maybe{at(-3'000'000'000)});
    EXPECT_EQ(order.steps(), std::uint64_t{1});
}

TEST(launch_typed_order, a_restart_forgets_the_order_and_keeps_the_counters)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(at(1'000'000), at(0))), Maybe{at(1'000'000)});
    EXPECT_EQ(order.next(commit(at(0), at(0))), Maybe{at(1'000'000)});
    order.restart();
    order.withdraw();  // nothing from before the restart comes back
    EXPECT_EQ(order.next(commit(at(5), at(0))), Maybe{at(5)});
    order.withdraw();
    order.restart();
    order.withdraw();
    EXPECT_EQ(order.next(commit(at(1), at(0))), Maybe{at(1)});
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
}

TEST(launch_typed_order, times_at_the_limits_of_the_clock_neither_wrap_nor_count_a_step)
{
    launch::Order<Clock> order;
    EXPECT_EQ(order.next(commit(LAST, LAST)), Maybe{LAST});
    EXPECT_EQ(order.next(commit(FIRST, LAST)), Maybe{LAST});  // a stale frame: held, its clamp at the limit
    EXPECT_EQ(order.max_clamp(), Nanoseconds::max());
    EXPECT_EQ(order.steps(), std::uint64_t{0});
    EXPECT_EQ(order.next(commit(FIRST, FIRST)), Maybe{FIRST});  // the clock itself went back
    EXPECT_EQ(order.steps(), std::uint64_t{1});
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
}

namespace {

/// A talker's commit with a kick check beside its order.
auto record(launch::Order<Clock>& order, launch::KickCheck<Clock>& check, Maybe const wanted, Maybe const now) -> Maybe
{
    auto const frame = commit(wanted, now);
    Maybe const given = order.next(frame);
    check.record(given, frame);
    return given;
}

}  // namespace

TEST(launch_typed_kick_check, a_frame_kicked_after_its_time_is_late)
{
    launch::Order<Clock> order;
    launch::KickCheck<Clock> check;
    EXPECT_FALSE(check.holding());
    EXPECT_EQ(record(order, check, at(100), at(0)), Maybe{at(100)});
    EXPECT_EQ(record(order, check, at(200), at(0)), Maybe{at(200)});
    EXPECT_TRUE(check.holding());
    check.kicked(at(130));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{1});
    EXPECT_EQ(check.max_kicked_late(), ns(30));
    EXPECT_FALSE(check.holding());
}

TEST(launch_typed_kick_check, a_time_equal_to_the_kick_is_on_time)
{
    launch::Order<Clock> order;
    launch::KickCheck<Clock> check;
    EXPECT_EQ(record(order, check, at(100), at(0)), Maybe{at(100)});
    check.kicked(at(100));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
}

TEST(launch_typed_kick_check, a_frame_late_untimed_or_unclocked_at_its_commit_is_not_held)
{
    launch::Order<Clock> order;
    launch::KickCheck<Clock> check;
    EXPECT_EQ(record(order, check, at(-50), at(0)), Maybe{at(-50)});
    EXPECT_EQ(record(order, check, NONE, at(0)), Maybe{at(0)});
    EXPECT_EQ(record(order, check, at(10), NONE), Maybe{at(10)});
    EXPECT_FALSE(check.holding());
    check.kicked(at(5'000));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
}

TEST(launch_typed_kick_check, a_withdrawn_frame_is_forgotten_and_one_never_held_forgets_nothing)
{
    launch::Order<Clock> order;
    launch::KickCheck<Clock> check;
    EXPECT_EQ(record(order, check, at(100), at(0)), Maybe{at(100)});
    EXPECT_EQ(record(order, check, at(50), at(60)), Maybe{at(100)});  // late at its commit: not held
    check.withdraw();
    check.withdraw();
    EXPECT_TRUE(check.holding());
    EXPECT_EQ(record(order, check, at(200), at(60)), Maybe{at(200)});
    check.withdraw();
    check.kicked(at(1'000));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{1});
    EXPECT_EQ(check.max_kicked_late(), ns(900));
}

TEST(launch_typed_kick_check, a_kick_with_no_reading_and_a_forget_count_nothing)
{
    launch::Order<Clock> order;
    launch::KickCheck<Clock> check;
    EXPECT_EQ(record(order, check, at(100), at(0)), Maybe{at(100)});
    check.kicked(NONE);
    EXPECT_FALSE(check.holding());
    EXPECT_EQ(record(order, check, at(200), at(0)), Maybe{at(200)});
    check.forget();
    check.kicked(at(9'000));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
}

TEST(launch_typed_kick_check, a_clock_step_either_way_is_not_a_late_frame)
{
    launch::Order<Clock> order;
    launch::KickCheck<Clock> check;
    EXPECT_EQ(record(order, check, at(100), at(0)), Maybe{at(100)});
    check.kicked(at(100 + 1'000'000'000));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
    EXPECT_EQ(record(order, check, at(200), at(0)), Maybe{at(200)});
    check.kicked(at(-5'000'000'000));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
    EXPECT_EQ(record(order, check, at(300), at(0)), Maybe{at(300)});
    check.kicked(at(300 + 999'999'999));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{1});
    EXPECT_EQ(check.max_kicked_late(), ns(999'999'999));
}

TEST(launch_typed_kick_check, the_overflow_counts_all_none_or_one_by_its_range)
{
    launch::Order<Clock> order;
    launch::KickCheck<Clock> check;
    auto const fill = [&](std::int64_t const count) {
        for (std::int64_t i = 0; i < count; ++i) {
            EXPECT_EQ(record(order, check, at(1'000 + i), at(0)), Maybe{at(1'000 + i)});
        }
    };
    fill(64 + 10);  // overflow holds 1064..1073
    check.kicked(at(1'070));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{64 + 1});  // only the overflow's first is late: one
    EXPECT_EQ(check.overflowed(), std::uint64_t{10});
    order.restart();
    fill(64 + 10);
    check.kicked(at(2'000));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{65 + 74});  // both ends late: all ten
    EXPECT_EQ(check.max_kicked_late(), ns(1'000));
    order.restart();
    fill(64 + 10);
    check.kicked(at(1'064));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{65 + 74 + 64});  // neither end late: none
}

TEST(launch_typed_kick_check, a_withdrawn_overflow_frame_and_a_reset_keep_the_counts_right)
{
    launch::Order<Clock> order;
    launch::KickCheck<Clock> check;
    for (std::int64_t i = 0; i < 67; ++i) {
        EXPECT_EQ(record(order, check, at(1'000 + i), at(0)), Maybe{at(1'000 + i)});
    }
    check.withdraw();  // the third overflow frame: the range ends at the second again
    check.reset();
    check.kicked(at(1'066));
    EXPECT_EQ(check.kicked_late(), std::uint64_t{64 + 2});  // 1064 and 1065 both late: both counted
    EXPECT_EQ(check.overflowed(), std::uint64_t{2});
    EXPECT_EQ(check.max_kicked_late(), ns(66));
}

// The typed classes give what the count-based ones do, commit for commit: a
// count of zero there is an empty optional here.
TEST(launch_typed_order, it_agrees_with_the_count_based_order_and_kick_check)
{
    LaunchOrder old_order;
    LaunchKickCheck old_check;
    launch::Order<Clock> order;
    launch::KickCheck<Clock> check;
    std::uint64_t seed = 0x9E3779B97F4A7C15ULL;
    auto const roll = [&seed](std::uint64_t const sides) {
        seed = (seed * 6364136223846793005ULL) + 1442695040888963407ULL;
        return (seed >> 33U) % sides;
    };
    auto const typed = [](std::uint64_t const count) {
        return count == 0 ? NONE : Maybe{Clock::from_ns(static_cast<std::int64_t>(count))};
    };
    auto now = static_cast<std::uint64_t>(T0);
    std::uint64_t disagreements = 0;
    for (int i = 0; i < 40'000; ++i) {
        std::uint64_t const kind = roll(100);
        now += roll(300'000);
        now -= (kind == 0) ? 2'500'000'000ULL : 0ULL;                   // the clock steps back
        now += (kind == 1) ? 2'500'000'000ULL : 0ULL;                   // and forward
        std::uint64_t const read = (kind < 6) && (kind > 1) ? 0 : now;  // a failed read
        std::uint64_t wanted = (now + roll(1'000'000)) - 400'000;
        wanted = (kind >= 6) && (kind < 12) ? 0 : wanted;                        // no departure
        wanted = (kind >= 12) && (kind < 15) ? now - 1'500'000'000ULL : wanted;  // a stale frame
        std::uint64_t const old_given = old_order.next(wanted, read);
        old_check.record(old_given, wanted, read);
        auto const frame = commit(typed(wanted), typed(read));
        Maybe const given = order.next(frame);
        check.record(given, frame);
        disagreements += (given == typed(old_given)) ? 0U : 1U;
        if (kind >= 90) {
            old_order.withdraw();
            old_check.withdraw();
            order.withdraw();
            check.withdraw();
        }
        if (kind % 7 == 0) {
            std::uint64_t const kick = roll(20) == 0 ? 0 : now + roll(400'000);
            old_check.kicked(kick);
            check.kicked(typed(kick));
        }
        disagreements += (check.holding() == old_check.holding()) ? 0U : 1U;
    }
    EXPECT_EQ(disagreements, std::uint64_t{0});
    EXPECT_EQ(order.clamped(), old_order.clamped());
    EXPECT_EQ(order.max_clamp(), ns(static_cast<std::int64_t>(old_order.max_clamp_ns())));
    EXPECT_EQ(order.steps(), old_order.steps());
    EXPECT_EQ(order.launched_late(), old_order.launched_late());
    EXPECT_EQ(order.max_late(), ns(static_cast<std::int64_t>(old_order.max_late_ns())));
    EXPECT_EQ(check.kicked_late(), old_check.kicked_late());
    EXPECT_EQ(check.max_kicked_late(), ns(static_cast<std::int64_t>(old_check.max_kicked_late_ns())));
    EXPECT_EQ(check.overflowed(), old_check.overflowed());
    EXPECT_TRUE(order.clamped() > 1'000);
    EXPECT_TRUE(order.steps() > 100);
    EXPECT_TRUE(order.launched_late() > 1'000);
    EXPECT_TRUE(check.kicked_late() > 1'000);
}

TEST(launch_stamper, without_a_window_or_kick_check_it_stamps_as_the_order_does)
{
    launch::Stamper<Clock> stamper;
    auto const first = stamper.stamp(commit(at(100), at(0)));
    EXPECT_EQ(first.time, Maybe{at(100)});
    EXPECT_TRUE(first.ordered);
    EXPECT_FALSE(first.outside);
    EXPECT_EQ(stamper.stamp(commit(at(40), at(0))).time, Maybe{at(100)});
    EXPECT_EQ(stamper.stamp(commit(NONE, at(300))).time, Maybe{at(300)});
    EXPECT_EQ(stamper.stamp(commit(at(300), at(900))).time, Maybe{at(300)});  // late, and it keeps its time
    auto const unread = stamper.stamp(commit(NONE, NONE));
    EXPECT_EQ(unread.time, NONE);
    EXPECT_TRUE(unread.ordered);
    EXPECT_EQ(stamper.stamp(commit(at(10), NONE)).time, Maybe{at(300)});
    EXPECT_FALSE(stamper.kick_check().holding());
    EXPECT_EQ(stamper.window(), launch::Window{});
}

TEST(launch_stamper, a_window_that_is_not_valid_is_refused_and_the_one_in_force_kept)
{
    launch::Stamper<Clock> stamper;
    launch::Window const good{.horizon = ns(1'000'000), .send_untimed = true};
    EXPECT_TRUE(set(stamper, good));
    EXPECT_FALSE(set(stamper, {.horizon = ns(0)}));
    EXPECT_FALSE(set(stamper, {.untimed_lead = ns(-1)}));
    EXPECT_EQ(stamper.window(), good);
}

TEST(launch_stamper, a_kick_is_checked_only_with_late_at_kick)
{
    launch::Stamper<Clock> stamper;
    EXPECT_FALSE(stamper.late_at_kick());
    EXPECT_EQ(stamper.stamp(commit(at(100), at(0))).time, Maybe{at(100)});
    EXPECT_FALSE(stamper.wants_kick_time(launch::Kick::accepted));
    stamper.kicked(launch::Kick::accepted, at(500));
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{0});
    stamper.set_late_at_kick(true);
    EXPECT_TRUE(stamper.late_at_kick());
    EXPECT_EQ(stamper.stamp(commit(at(600), at(0))).time, Maybe{at(600)});
    EXPECT_TRUE(stamper.wants_kick_time(launch::Kick::accepted));
    stamper.kicked(launch::Kick::accepted, at(650));
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{1});
    EXPECT_EQ(stamper.kick_check().max_kicked_late(), ns(50));
}

TEST(launch_stamper, a_reading_is_wanted_only_for_an_accepted_kick_with_a_frame_held)
{
    launch::Stamper<Clock> stamper;
    stamper.set_late_at_kick(true);
    EXPECT_FALSE(stamper.wants_kick_time(launch::Kick::accepted));
    EXPECT_EQ(stamper.stamp(commit(at(100), at(0))).time, Maybe{at(100)});
    EXPECT_TRUE(stamper.wants_kick_time(launch::Kick::accepted));
    EXPECT_FALSE(stamper.wants_kick_time(launch::Kick::refused));
    EXPECT_FALSE(stamper.wants_kick_time(launch::Kick::busy_polled));
    stamper.kicked(launch::Kick::refused, at(900));  // the frame waits for the next kick
    EXPECT_TRUE(stamper.wants_kick_time(launch::Kick::accepted));
    stamper.kicked(launch::Kick::accepted, at(900));
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{1});
    EXPECT_FALSE(stamper.wants_kick_time(launch::Kick::accepted));
}

TEST(launch_stamper, a_busy_polled_queue_and_a_forget_drop_the_frames_uncounted)
{
    launch::Stamper<Clock> stamper;
    stamper.set_late_at_kick(true);
    EXPECT_EQ(stamper.stamp(commit(at(100), at(0))).time, Maybe{at(100)});
    stamper.kicked(launch::Kick::busy_polled, at(900));
    EXPECT_FALSE(stamper.kick_check().holding());
    EXPECT_EQ(stamper.stamp(commit(at(200), at(0))).time, Maybe{at(200)});
    stamper.forget();
    EXPECT_FALSE(stamper.kick_check().holding());
    EXPECT_EQ(stamper.stamp(commit(at(300), at(0))).time, Maybe{at(300)});
    stamper.set_late_at_kick(true);  // set again: the frames held are forgotten
    stamper.kicked(launch::Kick::accepted, at(900));
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{0});
}

TEST(launch_stamper, a_withdrawn_frame_holds_back_nothing_and_is_not_checked)
{
    launch::Stamper<Clock> stamper;
    stamper.set_late_at_kick(true);
    EXPECT_EQ(stamper.stamp(commit(at(100), at(0))).time, Maybe{at(100)});
    EXPECT_EQ(stamper.stamp(commit(at(900), at(0))).time, Maybe{at(900)});
    stamper.withdraw();
    stamper.withdraw();
    EXPECT_EQ(stamper.stamp(commit(at(300), at(0))).time, Maybe{at(300)});
    stamper.kicked(launch::Kick::accepted, at(800));
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{2});
    EXPECT_EQ(stamper.kick_check().max_kicked_late(), ns(700));
}

TEST(launch_stamper, a_time_past_the_horizon_is_untimed_counted_and_withdrawn)
{
    launch::Stamper<Clock> stamper;
    EXPECT_TRUE(set(stamper, {.horizon = ns(1'000'000)}));
    EXPECT_EQ(stamper.stamp(commit(at(1'000'000), at(0))).time, Maybe{at(1'000'000)});  // at the horizon: inside
    auto const far = stamper.stamp(commit(at(1'000'001 + 50), at(50)));
    EXPECT_EQ(far.time, NONE);
    EXPECT_TRUE(far.outside);
    EXPECT_FALSE(far.ordered);
    EXPECT_EQ(stamper.out_of_window(), std::uint64_t{1});
    EXPECT_EQ(stamper.stamp(commit(at(1'000'020), at(50))).time, Maybe{at(1'000'020)});  // the far time holds nothing back
    stamper.withdraw();
    EXPECT_EQ(stamper.stamp(commit(at(1'000'010), at(50))).time, Maybe{at(1'000'010)});
    EXPECT_EQ(stamper.stamp(commit(LAST, at(50))).outside, true);  // a span that does not fit is past any horizon
    EXPECT_EQ(stamper.out_of_window(), std::uint64_t{2});
}

TEST(launch_stamper, send_untimed_sends_unplaced_and_late_frames_untimed)
{
    launch::Stamper<Clock> stamper;
    EXPECT_TRUE(set(stamper, {.send_untimed = true}));
    EXPECT_EQ(stamper.stamp(commit(at(500), at(0))).time, Maybe{at(500)});
    auto const untimed = stamper.stamp(commit(NONE, at(0)));
    EXPECT_EQ(untimed.time, NONE);
    EXPECT_FALSE(untimed.ordered);
    EXPECT_FALSE(untimed.outside);
    EXPECT_FALSE(stamper.stamp(commit(at(900), NONE)).ordered);
    stamper.withdraw();  // after a stamp that was not ordered: the frame at 500 stays
    EXPECT_EQ(stamper.stamp(commit(at(100), at(0))).time, Maybe{at(500)});
    auto const late = stamper.stamp(commit(at(400), at(600)));
    EXPECT_EQ(late.time, NONE);  // held at 500, behind the reading: untimed but in the order
    EXPECT_TRUE(late.ordered);
    EXPECT_EQ(stamper.order().launched_late(), std::uint64_t{1});
    EXPECT_EQ(stamper.stamp(commit(at(450), at(600))).time, NONE);
    EXPECT_EQ(stamper.stamp(commit(at(700), at(600))).time, Maybe{at(700)});
    EXPECT_EQ(stamper.stamp(commit(at(800), at(800))).time, Maybe{at(800)});  // at the reading is not behind it
}

TEST(launch_stamper, an_untimed_lead_stamps_a_frame_with_no_departure_ahead_of_its_reading)
{
    launch::Stamper<Clock> stamper;
    EXPECT_TRUE(set(stamper, {.untimed_lead = ns(50'000)}));
    EXPECT_EQ(stamper.stamp(commit(NONE, at(0))).time, Maybe{at(50'000)});
    EXPECT_EQ(stamper.stamp(commit(at(70'000), at(0))).time, Maybe{at(70'000)});
    EXPECT_EQ(stamper.stamp(commit(NONE, at(10'000))).time, Maybe{at(70'000)});  // led to 60000: held
    EXPECT_EQ(stamper.stamp(commit(NONE, NONE)).time, NONE);
    EXPECT_EQ(stamper.stamp(commit(NONE, LAST)).time, Maybe{LAST});  // a lead that does not fit: at the reading
    EXPECT_EQ(stamper.order().launched_late(), std::uint64_t{0});
}

TEST(launch_stamper, with_send_untimed_the_untimed_lead_changes_nothing)
{
    launch::Stamper<Clock> stamper;
    EXPECT_TRUE(set(stamper, {.send_untimed = true, .untimed_lead = ns(50'000)}));
    auto const untimed = stamper.stamp(commit(NONE, at(0)));
    EXPECT_EQ(untimed.time, NONE);
    EXPECT_FALSE(untimed.ordered);
    EXPECT_EQ(stamper.stamp(commit(at(10), at(0))).time, Maybe{at(10)});
}

TEST(launch_stamper, with_restart_unclocked_a_frame_with_no_reading_is_refused_and_restarts_the_order)
{
    launch::Stamper<Clock> stamper;
    stamper.set_late_at_kick(true);
    EXPECT_TRUE(set(stamper, {.restart_unclocked = true}));
    EXPECT_EQ(stamper.stamp(commit(at(5'000'000), at(0))).time, Maybe{at(5'000'000)});
    EXPECT_TRUE(stamper.kick_check().holding());
    auto const refused = stamper.stamp(commit(at(6'000'000), NONE));
    EXPECT_EQ(refused.time, NONE);
    EXPECT_TRUE(refused.outside);
    EXPECT_FALSE(refused.ordered);
    EXPECT_FALSE(stamper.kick_check().holding());  // the run forgot the frames held for the kick
    EXPECT_TRUE(stamper.stamp(commit(NONE, NONE)).outside);
    EXPECT_EQ(stamper.refused_unclocked(), std::uint64_t{2});
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{1});
    stamper.withdraw();                                                     // nothing to withdraw after a refusal
    EXPECT_EQ(stamper.stamp(commit(at(100), at(0))).time, Maybe{at(100)});  // the order began again
    EXPECT_TRUE(stamper.stamp(commit(at(200), NONE)).outside);
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{2});
    EXPECT_EQ(stamper.untimed_unclocked(), std::uint64_t{0});
}

TEST(launch_stamper, with_restart_unclocked_and_send_untimed_such_a_frame_goes_untimed)
{
    launch::Stamper<Clock> stamper;
    EXPECT_TRUE(set(stamper, {.send_untimed = true, .untimed_lead = ns(50'000), .restart_unclocked = true}));
    auto const untimed = stamper.stamp(with_phc(at(10), at(0)));
    EXPECT_EQ(untimed.time, NONE);
    EXPECT_FALSE(untimed.outside);
    EXPECT_FALSE(untimed.ordered);
    EXPECT_EQ(stamper.untimed_unclocked(), std::uint64_t{1});
    EXPECT_EQ(stamper.refused_unclocked(), std::uint64_t{0});
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{1});
}

TEST(launch_stamper, with_a_phc_reading_a_frame_with_no_reading_is_stamped_the_untimed_lead_past_it)
{
    launch::Stamper<Clock> stamper;
    EXPECT_TRUE(set(stamper, {.horizon = ns(1'000'000), .untimed_lead = ns(50'000), .restart_unclocked = true}));
    EXPECT_EQ(stamper.stamp(commit(at(9'000'000'000), at(9'000'000'000))).time, Maybe{at(9'000'000'000)});
    auto const first = stamper.stamp(with_phc(at(123), at(1'000)));
    EXPECT_EQ(first.time, Maybe{at(51'000)});  // past the PHC, not at its departure, and not held at the old order
    EXPECT_TRUE(first.ordered);
    EXPECT_EQ(stamper.stamp(with_phc(NONE, at(900))).time, Maybe{at(51'000)});  // same run: ordered
    EXPECT_EQ(stamper.stamp(with_phc(NONE, at(1'500))).time, Maybe{at(51'500)});
    EXPECT_EQ(stamper.untimed_unclocked(), std::uint64_t{3});
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{1});
    EXPECT_TRUE(stamper.stamp(with_phc(NONE, NONE)).outside);  // no PHC reading: refused
    EXPECT_EQ(stamper.refused_unclocked(), std::uint64_t{1});
    stamper.withdraw();  // after a refusal: the frame at 51500 stays in the order
    EXPECT_EQ(stamper.stamp(with_phc(NONE, at(500))).time, Maybe{at(51'500)});
    EXPECT_EQ(stamper.stamp(with_phc(NONE, at(2'000))).time, Maybe{at(52'000)});
    EXPECT_EQ(stamper.stamp(with_phc(NONE, LAST)).time, Maybe{LAST});  // a lead that does not fit: at the PHC
}

TEST(launch_stamper, a_stamp_past_the_phc_and_past_the_horizon_is_refused)
{
    launch::Stamper<Clock> stamper;
    EXPECT_TRUE(set(stamper, {.horizon = ns(40'000), .untimed_lead = ns(50'000), .restart_unclocked = true}));
    auto const refused = stamper.stamp(with_phc(NONE, at(0)));
    EXPECT_TRUE(refused.outside);
    EXPECT_EQ(refused.time, NONE);
    EXPECT_EQ(stamper.refused_unclocked(), std::uint64_t{1});
    EXPECT_EQ(stamper.out_of_window(), std::uint64_t{1});
    EXPECT_EQ(stamper.untimed_unclocked(), std::uint64_t{0});
}

TEST(launch_stamper, a_reading_ends_a_run_with_none)
{
    launch::Stamper<Clock> stamper;
    EXPECT_TRUE(set(stamper, {.restart_unclocked = true}));
    EXPECT_TRUE(stamper.stamp(commit(at(1), NONE)).outside);
    EXPECT_TRUE(stamper.stamp(commit(at(2), NONE)).outside);
    EXPECT_EQ(stamper.stamp(commit(at(3), at(0))).time, Maybe{at(3)});
    EXPECT_TRUE(stamper.stamp(commit(at(4), NONE)).outside);
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{2});
}

TEST(launch_stamper, reset_clears_every_counter_and_is_counted)
{
    launch::Stamper<Clock> stamper;
    stamper.set_late_at_kick(true);
    EXPECT_TRUE(set(stamper, {.horizon = ns(1'000'000), .restart_unclocked = true}));
    EXPECT_EQ(stamper.stamp(commit(at(500'000), at(0))).time, Maybe{at(500'000)});
    EXPECT_EQ(stamper.stamp(commit(at(-5), at(0))).time, Maybe{at(500'000)});
    EXPECT_TRUE(stamper.stamp(commit(at(9'000'000), at(0))).outside);
    stamper.kicked(launch::Kick::accepted, at(600'000));
    EXPECT_TRUE(stamper.stamp(commit(at(1), NONE)).outside);
    EXPECT_EQ(stamper.resets(), std::uint64_t{0});
    stamper.reset();
    stamper.reset();
    EXPECT_EQ(stamper.resets(), std::uint64_t{2});
    EXPECT_EQ(stamper.order().clamped(), std::uint64_t{0});
    EXPECT_EQ(stamper.order().launched_late(), std::uint64_t{0});
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{0});
    EXPECT_EQ(stamper.out_of_window(), std::uint64_t{0});
    EXPECT_EQ(stamper.refused_unclocked(), std::uint64_t{0});
    EXPECT_EQ(stamper.untimed_unclocked(), std::uint64_t{0});
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{0});
}

TEST(launch_stamper, a_gptp_domain_is_a_launch_clock_too)
{
    using Phc = realtime::GptpClock<3>;
    launch::Stamper<Phc> stamper;
    auto const given = stamper.stamp({.wanted = Phc::from_ns(700), .now = Phc::from_ns(100)});
    EXPECT_EQ(given.time, std::optional{Phc::from_ns(700)});
}

TEST_MAIN(statusbar_net, net_launch_stamper_test)
