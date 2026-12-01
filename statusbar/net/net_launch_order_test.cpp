// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/net/net_launch_order.hpp"

#include "statusbar/test/test.hpp"

#include <cstdint>
#include <functional>

using namespace statusbar;
using namespace statusbar::net;

namespace {

/// A plausible TAI nanosecond count: far enough from zero that subtracting
/// seconds from it cannot underflow, so a test reads as it would in service.
constexpr std::uint64_t T = 1'800'000'000ULL * 1'000'000'000ULL;

}  // namespace

// A time that is already in the future of everything handed out goes through
// untouched: the ordinary case costs nothing and reports nothing.
TEST(launch_order, a_time_after_the_last_one_passes_through)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(T + 1'000'000, T), T + 1'000'000);
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
    EXPECT_EQ(order.steps(), std::uint64_t{0});
    EXPECT_EQ(order.max_clamp_ns(), std::uint64_t{0});
}

// A launch-time queue is a FIFO: a frame committed after another cannot be
// given an earlier time, or the NIC holds the whole queue behind it.
TEST(launch_order, a_time_before_the_last_one_is_held_at_it)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(T - 300'000, T), T);
    EXPECT_EQ(order.next(T - 1'000, T), T);
}

// Zero means the caller has no departure for this frame: it goes at now, and
// now is what the ordering remembers.
TEST(launch_order, a_wanted_time_of_zero_is_sent_at_now)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(0, T), T);
    EXPECT_EQ(order.next(T - 500'000, T), T);  // held at the now it just used
}

// Two senders committing in the same tick land within a packet of each other,
// which is ordinary and must not look like a late frame. A clamp of more than
// one packet is a frame that missed its slot, and that is worth counting.
TEST(launch_order, a_clamp_under_one_packet_is_not_counted_but_a_longer_one_is)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(T - 50'000, T), T);
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
    EXPECT_EQ(order.max_clamp_ns(), std::uint64_t{0});
    EXPECT_EQ(order.next(T - 200'000, T), T);
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
    EXPECT_EQ(order.max_clamp_ns(), std::uint64_t{200'000});
}

// The largest clamp is kept, not the latest.
TEST(launch_order, the_largest_clamp_is_the_one_remembered)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(T - 800'000, T), T);
    EXPECT_EQ(order.max_clamp_ns(), std::uint64_t{800'000});
    EXPECT_EQ(order.next(T - 300'000, T), T);
    EXPECT_EQ(order.clamped(), std::uint64_t{2});
    EXPECT_EQ(order.max_clamp_ns(), std::uint64_t{800'000});
}

// A wanted time far behind the last one, with the clock where it was, is a
// stale frame: a talker that stalled and then committed the departures it
// had queued. Those are held like any late frame, or the FIFO would stall
// behind every one of them.
TEST(launch_order, a_stale_frame_a_second_or_more_behind_is_still_held)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(T - 1'200'000'000ULL, T), T);
    EXPECT_EQ(order.steps(), std::uint64_t{0});
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
    EXPECT_EQ(order.max_clamp_ns(), std::uint64_t{1'200'000'000ULL});
}

// A clock step is the clock itself moving back under the ordering: a PTP
// resync, a domain change, a grandmaster handing over to another with its own
// timebase. Holding every frame at the old time would stall the talker for the
// length of the step, so the ordering follows the clock and says so.
TEST(launch_order, a_backwards_jump_of_the_clock_is_a_step_not_a_clamp)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    std::uint64_t const stepped = T - 3'000'000'000ULL;  // the clock now reads three seconds earlier
    EXPECT_EQ(order.next(stepped, stepped), stepped);
    EXPECT_EQ(order.steps(), std::uint64_t{1});
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
    // The new timebase is what the ordering now holds to.
    EXPECT_EQ(order.next(stepped - 100'000, stepped), stepped);
}

// The boundary itself: the clock a second behind the last time is a step,
// just under it is not.
TEST(launch_order, the_step_threshold_is_one_second)
{
    LaunchOrder under;
    EXPECT_EQ(under.next(T, T), T);
    std::uint64_t const just_under = T - (LaunchOrder::STEP_NS - 1);
    EXPECT_EQ(under.next(just_under, just_under), T);
    EXPECT_EQ(under.steps(), std::uint64_t{0});

    LaunchOrder at;
    EXPECT_EQ(at.next(T, T), T);
    std::uint64_t const exactly = T - LaunchOrder::STEP_NS;
    EXPECT_EQ(at.next(exactly, exactly), exactly);
    EXPECT_EQ(at.steps(), std::uint64_t{1});
}

// An untimed frame is still ordered: now going backwards across a step would
// otherwise hand the NIC a time behind the queue.
TEST(launch_order, an_untimed_frame_whose_now_went_backwards_is_held)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(0, T - 100'000), T);
    EXPECT_EQ(order.clamped(), std::uint64_t{0});  // a clamp under a packet
}

// Counters are a soak-test readout, so they must be clearable without
// building a new ordering around a live socket.
TEST(launch_order, a_failed_clock_read_leaves_an_untimed_frame_untimed)
{
    // tai_now_ns() and a PHC read answer 0 when the read fails. An untimed
    // frame then stays untimed - the NIC sends it at once - and the ordering
    // and the counters are untouched: nothing was learned about the clock.
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(0, 0), 0ULL);
    EXPECT_EQ(order.steps(), 0ULL);
    EXPECT_EQ(order.clamped(), 0ULL);
    // The last time handed out is still T: a later frame behind it is held.
    EXPECT_EQ(order.next(T - 10 * LaunchOrder::PACKET_NS, T + LaunchOrder::PACKET_NS), T);
    EXPECT_EQ(order.clamped(), 1ULL);
}

TEST(launch_order, a_failed_clock_read_holds_a_timed_frame_at_the_last_time)
{
    // Two timed frames queued, then a commit whose clock read fails: the
    // frame must not launch ahead of them, and no step is counted (before,
    // a 0 now read as the clock stepping back an epoch and the stale time
    // went through as asked, stalling the FIFO).
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(T + LaunchOrder::PACKET_NS, T), T + LaunchOrder::PACKET_NS);
    EXPECT_EQ(order.next(T - 2 * LaunchOrder::STEP_NS, 0), T + LaunchOrder::PACKET_NS);
    EXPECT_EQ(order.steps(), 0ULL);
    EXPECT_EQ(order.clamped(), 0ULL);
    // A timed frame ahead of the last one passes through and becomes the last.
    EXPECT_EQ(order.next(T + 3 * LaunchOrder::PACKET_NS, 0), T + 3 * LaunchOrder::PACKET_NS);
    EXPECT_EQ(order.next(T + 2 * LaunchOrder::PACKET_NS, T + 4 * LaunchOrder::PACKET_NS), T + 3 * LaunchOrder::PACKET_NS);
    EXPECT_EQ(order.steps(), 0ULL);
    // The callable form takes the same path when its clock answers 0.
    EXPECT_EQ(order.next(T + 2 * LaunchOrder::PACKET_NS, [] { return std::uint64_t{0}; }), T + 3 * LaunchOrder::PACKET_NS);
}

TEST(launch_order, reset_clears_the_counters_but_not_the_ordering)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(T - 400'000, T), T);
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
    order.reset();
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
    EXPECT_EQ(order.max_clamp_ns(), std::uint64_t{0});
    EXPECT_EQ(order.steps(), std::uint64_t{0});
    EXPECT_EQ(order.next(T - 400'000, T), T);  // still ordered behind T
}

// CLOCK_TAI, not CLOCK_REALTIME: a launch time is compared against the clock
// the NIC keeps, and TAI has no leap seconds to step over.
TEST(launch_order, tai_now_is_a_plausible_monotonically_rising_tai_count)
{
    auto const first = tai_now_ns();
    auto const second = tai_now_ns();
    EXPECT_TRUE(second >= first);
    // After 2001 and before 2200, so a wrong clock or wrong units shows up.
    EXPECT_TRUE(first > 1'000'000'000ULL * 1'000'000'000ULL);
    EXPECT_TRUE(first < 7'000'000'000ULL * 1'000'000'000ULL);
}

// The told form is the ordering; the callable form is for a caller that
// holds a clock rather than a time, and reads it exactly once per call.
TEST(launch_order, the_callable_form_reads_its_clock_once_and_forwards)
{
    LaunchOrder order;
    int reads = 0;
    auto const clock = [&reads] {
        ++reads;
        return T;
    };
    EXPECT_EQ(order.next(0, clock), T);
    EXPECT_EQ(reads, 1);
    EXPECT_EQ(order.next(T - 300'000, clock), T);
    EXPECT_EQ(reads, 2);
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
    EXPECT_EQ(order.next(T + 1, tai_now_ns), T + 1);  // a free function is a clock too
}

// A frame committed after its own departure is late: it keeps its time, as
// the NIC sends such a frame at once, and the lateness is counted and kept.
TEST(launch_order, a_frame_committed_after_its_time_is_counted_late_and_keeps_its_time)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T - 400'000, T), T - 400'000);
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    EXPECT_EQ(order.max_late_ns(), std::uint64_t{400'000});
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
}

// The largest lateness is the one remembered; a smaller one later keeps it.
TEST(launch_order, the_largest_lateness_is_the_one_remembered)
{
    LaunchOrder order;
    (void)order.next(T - 100'000, T);
    (void)order.next(T + 1'000'000 - 900'000, T + 1'000'000);
    (void)order.next(T + 2'000'000 - 50'000, T + 2'000'000);
    EXPECT_EQ(order.launched_late(), std::uint64_t{3});
    EXPECT_EQ(order.max_late_ns(), std::uint64_t{900'000});
}

// A frame on time or ahead of now, and an untimed one, are not late.
TEST(launch_order, a_frame_on_time_or_untimed_is_not_late)
{
    LaunchOrder order;
    (void)order.next(T, T);
    (void)order.next(T + 250'000, T);
    (void)order.next(0, T);
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
    EXPECT_EQ(order.max_late_ns(), std::uint64_t{0});
}

// A failed clock read says nothing about lateness: with no `now` there is
// nothing to be late against, and nothing is counted.
TEST(launch_order, a_failed_clock_read_counts_no_frame_late)
{
    LaunchOrder order;
    (void)order.next(T, T);
    (void)order.next(T - 700'000, 0);
    (void)order.next(T + 5'000'000, 0);
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
    EXPECT_EQ(order.max_late_ns(), std::uint64_t{0});
}

// A wanted time a second or more behind now is the clock having stepped
// forward over a stale queue, which steps() and the clamp already describe;
// it is not a late frame. Just under the threshold still is.
TEST(launch_order, a_second_or_more_behind_is_a_step_not_a_late_frame)
{
    LaunchOrder order;
    (void)order.next(T - LaunchOrder::STEP_NS, T);
    (void)order.next(T - LaunchOrder::STEP_NS - 1, T);
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
    (void)order.next(T - LaunchOrder::STEP_NS + 1, T);
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    EXPECT_EQ(order.max_late_ns(), LaunchOrder::STEP_NS - 1);
}

// reset() zeroes the late counters with the others.
TEST(launch_order, reset_clears_the_late_counters_too)
{
    LaunchOrder order;
    (void)order.next(T - 300'000, T);
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    order.reset();
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
    EXPECT_EQ(order.max_late_ns(), std::uint64_t{0});
}

// A PHC read is the clock's own positive count, as a nanosecond count the
// ordering can be told.
TEST(launch_order, phc_now_reads_the_clock_once)
{
    int reads = 0;
    auto const phc = [&reads]() -> std::int64_t {
        ++reads;
        return static_cast<std::int64_t>(T);
    };
    EXPECT_EQ(phc_now_ns(phc), T);
    EXPECT_EQ(reads, 1);
}

// A read of 0 or below is a failed read, and answers 0 as tai_now_ns() does:
// the commit is unclocked, and the caller sends untimed.
TEST(launch_order, a_phc_read_that_is_not_positive_is_a_failed_read)
{
    EXPECT_EQ(phc_now_ns([]() -> std::int64_t { return 0; }), std::uint64_t{0});
    EXPECT_EQ(phc_now_ns([]() -> std::int64_t { return -5; }), std::uint64_t{0});
}

// No clock at all - the nullable callable is empty - is 0 as well, and the
// callable is not invoked.
TEST(launch_order, no_phc_at_all_is_a_failed_read)
{
    std::function<std::int64_t()> const none;
    EXPECT_EQ(phc_now_ns(none), std::uint64_t{0});
    std::function<std::int64_t()> const some = []() -> std::int64_t { return 42; };
    EXPECT_EQ(phc_now_ns(some), std::uint64_t{42});
}

// A frame the talker's ring refused is withdrawn: the next frame is ordered as
// though it had never been timed, and what its next() counted stays counted.
TEST(launch_order, a_withdrawn_time_holds_back_no_later_frame)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T + 100'000, T), T + 100'000);
    EXPECT_EQ(order.next(T + 500'000, T), T + 500'000);
    order.withdraw();
    EXPECT_EQ(order.next(T + 150'000, T), T + 150'000);  // not held at the refused T + 500 us
    EXPECT_EQ(order.clamped(), std::uint64_t{0});
    (void)order.next(T + 140'000, T + 145'000);  // held, and late at its commit
    order.withdraw();
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    EXPECT_EQ(order.clamped(), std::uint64_t{0});  // held by under a packet
}

// withdraw() undoes the last next() only, and twice is once: an untimed frame
// with no clock reading never moved the ordering, so nothing goes back.
TEST(launch_order, a_withdrawn_untimed_unclocked_frame_leaves_the_order_alone)
{
    LaunchOrder order;
    EXPECT_EQ(order.next(T + 100'000, T), T + 100'000);
    EXPECT_EQ(order.next(0, 0), std::uint64_t{0});
    order.withdraw();
    order.withdraw();
    EXPECT_EQ(order.next(T + 50'000, T), T + 100'000);  // still held at the committed frame's time
}

// A frame that followed a clock step back and was then withdrawn leaves no time
// on the old timescale behind: the next frame is not counted as another step.
TEST(launch_order, a_withdrawn_frame_after_a_step_counts_no_second_step)
{
    LaunchOrder order;
    std::uint64_t const back = T - (2 * LaunchOrder::STEP_NS);
    EXPECT_EQ(order.next(T, T), T);
    EXPECT_EQ(order.next(back + 50'000, back), back + 50'000);
    EXPECT_EQ(order.steps(), std::uint64_t{1});
    order.withdraw();
    EXPECT_EQ(order.next(back + 10'000, back), back + 10'000);
    EXPECT_EQ(order.steps(), std::uint64_t{1});
}

TEST_MAIN(statusbar_net, net_launch_order_test)
