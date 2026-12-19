// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Tests for the difference of two bounded times
/// Verifies that the errors of both ends add, that a bound is refused
/// across a change of timeline and for arithmetic that does not fit, and
/// that "which came first" has a third answer.

#include "statusbar/realtime/realtime_bounded_delta.hpp"

#include "statusbar/test/test.hpp"

#include <chrono>
#include <cstdint>
#include <type_traits>

using namespace statusbar::realtime;
using namespace std::chrono_literals;

namespace {

using GptpTime = GptpClock0::time_point;

/// A frame sent at 10 ms and heard at 12 ms, on timeline 7.
constexpr BoundedTime<GptpClock0> SENT{.time = GptpTime{10ms}, .accuracy = 500ns, .epoch = 7};
constexpr BoundedTime<GptpClock0> HEARD{.time = GptpTime{12ms}, .accuracy = 800ns, .epoch = 7};
constexpr BoundedDeltaTime TRANSIT = HEARD - SENT;

/// The same instant as HEARD, after the grandmaster changed.
constexpr BoundedTime<GptpClock0> AFTER_STEP{.time = GptpTime{12ms}, .accuracy = 800ns, .epoch = 8};

/// A time nobody bounded.
constexpr BoundedTime<GptpClock0> UNKNOWN{.time = GptpTime{11ms}};

}  // namespace

//
// The Difference
//

TEST(bounded_delta_time, a_default_delta_is_zero_and_claims_nothing)
{
    constexpr BoundedDeltaTime nothing{};
    static_assert(nothing.value == 0ns && !nothing.is_bounded());
    static_assert(!nothing.within(UNBOUNDED_ACCURACY));
    static_assert(!BoundedDeltaTime{.value = 1ms, .accuracy = -1ns}.is_bounded());  // a negative accuracy is none
    static_assert(std::is_trivially_copyable_v<BoundedDeltaTime> && sizeof(BoundedDeltaTime) == 16);
}

TEST(bounded_delta_time, the_errors_of_both_ends_add)
{
    static_assert(TRANSIT.value == 2ms && TRANSIT.accuracy == 1'300ns);
    static_assert(TRANSIT.is_bounded() && TRANSIT.within(2us) && !TRANSIT.within(1us));
    static_assert((SENT - HEARD).value == -2ms && (SENT - HEARD).accuracy == 1'300ns);  // signed: earlier minus later
    static_assert((SENT - SENT).value == 0ns && (SENT - SENT).accuracy == 1us);         // one reading, counted twice
    static_assert(std::is_same_v<decltype(HEARD - SENT), BoundedDeltaTime>);
}

TEST(bounded_delta_time, an_unbounded_end_makes_an_unbounded_difference)
{
    static_assert((HEARD - UNKNOWN).value == 1ms);
    static_assert(!(HEARD - UNKNOWN).is_bounded() && !(UNKNOWN - HEARD).is_bounded());
    constexpr BoundedTime<GptpClock0> nonsense{.time = GptpTime{11ms}, .accuracy = -5ns, .epoch = 7};
    static_assert(!(HEARD - nonsense).is_bounded());
}

TEST(bounded_delta_time, across_a_change_of_timeline_there_is_no_bound)
{
    // The numbers subtract, and mean nothing: the two are not the same clock.
    static_assert((AFTER_STEP - SENT).value == 2ms);
    static_assert(!(AFTER_STEP - SENT).is_bounded());
    static_assert(!(AFTER_STEP - SENT).within(1s));
    static_assert((AFTER_STEP - AFTER_STEP).is_bounded());
}

TEST(bounded_delta_time, a_difference_that_does_not_fit_is_zero_and_unbounded)
{
    constexpr BoundedTime<GptpClock0> first{.time = GptpTime::min(), .accuracy = 1ns};
    constexpr BoundedTime<GptpClock0> last{.time = GptpTime::max(), .accuracy = 1ns};
    static_assert((last - first).value == 0ns && !(last - first).is_bounded());
    static_assert((first - last).value == 0ns && !(first - last).is_bounded());
    // Accuracies whose sum does not fit claim nothing either.
    constexpr BoundedTime<GptpClock0> vague{.time = GptpTime{1ms}, .accuracy = UNBOUNDED_ACCURACY - 1ns};
    static_assert(!(vague - vague).is_bounded());
}

TEST(bounded_delta_time, times_on_different_clocks_do_not_subtract)
{
    constexpr auto subtracts = [](auto const a, auto const b) { return requires { a - b; }; };
    static_assert(subtracts(HEARD, SENT));
    static_assert(!subtracts(HEARD, BoundedTime<MonotonicRawClock>{}));
    static_assert(!subtracts(BoundedTime<GptpClock<1>>{}, SENT));
}

//
// The Sum
//

TEST(bounded_delta_time, a_delta_added_to_a_time_adds_its_error_and_keeps_the_timeline)
{
    constexpr BoundedTime<GptpClock0> arrival = SENT + TRANSIT;
    static_assert(arrival.time == HEARD.time);
    static_assert(arrival.accuracy == 1'800ns);  // SENT's 500 ns, and the delta's 1300
    static_assert(arrival.epoch == 7);
    static_assert((SENT + BoundedDeltaTime{.value = -3ms, .accuracy = 0ns}).time == GptpTime{7ms});
    static_assert(!(SENT + BoundedDeltaTime{.value = 1ms}).is_bounded());  // a delta nobody bounded
}

TEST(bounded_delta_time, a_sum_that_does_not_fit_leaves_the_time_and_claims_nothing)
{
    constexpr BoundedTime<GptpClock0> last{.time = GptpTime::max(), .accuracy = 1ns, .epoch = 7};
    constexpr BoundedTime<GptpClock0> sum = last + BoundedDeltaTime{.value = 1ns, .accuracy = 1ns};
    static_assert(sum.time == GptpTime::max() && !sum.is_bounded() && sum.epoch == 7);
    static_assert((last + BoundedDeltaTime{.value = -1ns, .accuracy = 1ns}).accuracy == 2ns);
}

//
// Which Came First
//

TEST(bounded_order, further_apart_than_the_errors_has_an_answer)
{
    static_assert(order(SENT, HEARD) == Order::before);
    static_assert(order(HEARD, SENT) == Order::after);
}

TEST(bounded_order, closer_than_the_errors_cannot_be_said)
{
    // 1 us apart, and 1 us of doubt between them.
    constexpr BoundedTime<GptpClock0> nearly{.time = GptpTime{10ms + 1us}, .accuracy = 500ns, .epoch = 7};
    static_assert(order(SENT, nearly) == Order::cannot_say && order(nearly, SENT) == Order::cannot_say);
    // A nanosecond more, and it can.
    constexpr BoundedTime<GptpClock0> just{.time = GptpTime{10ms + 1us + 1ns}, .accuracy = 500ns, .epoch = 7};
    static_assert(order(SENT, just) == Order::before && order(just, SENT) == Order::after);
    static_assert(order(SENT, SENT) == Order::cannot_say);
}

TEST(bounded_order, unbounded_or_on_two_timelines_cannot_be_said)
{
    static_assert(order(SENT, AFTER_STEP) == Order::cannot_say);
    static_assert(order(SENT, UNKNOWN) == Order::cannot_say);
    static_assert(order(UNKNOWN, HEARD) == Order::cannot_say);
}

TEST(bounded_order, exact_times_order_as_plain_times_do)
{
    constexpr BoundedTime<MonotonicRawClock> one{.time = MonotonicRawClock::from_ns(1), .accuracy = 0ns};
    constexpr BoundedTime<MonotonicRawClock> two{.time = MonotonicRawClock::from_ns(2), .accuracy = 0ns};
    static_assert(order(one, two) == Order::before && order(two, one) == Order::after);
    static_assert(order(one, one) == Order::cannot_say);  // the same instant is neither before nor after
}

TEST(bounded_delta_time, the_same_arithmetic_at_run_time)
{
    // Where a compiler could not have folded it: times that arrive in variables.
    BoundedTime<GptpClock0> sent = SENT;
    BoundedTime<GptpClock0> heard = HEARD;
    heard.time += 5ms;
    EXPECT_EQ((heard - sent).value.count(), int64_t{7'000'000});
    EXPECT_EQ((heard - sent).accuracy.count(), int64_t{1'300});
    EXPECT_TRUE(order(sent, heard) == Order::before);
    heard.epoch = 8;
    EXPECT_TRUE(order(sent, heard) == Order::cannot_say);
}

TEST_MAIN(statusbar_realtime, realtime_bounded_delta_test)
