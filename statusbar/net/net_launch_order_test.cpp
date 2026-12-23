// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/net/net_launch_order.hpp"

#include "statusbar/test/test.hpp"

#include <array>
#include <cstdint>
#include <functional>

using namespace statusbar;
using namespace statusbar::net;

namespace {

/// A plausible TAI nanosecond count: far enough from zero that subtracting
/// seconds from it cannot underflow, so a test reads as it would in service.
constexpr std::uint64_t T = 1'800'000'000ULL * 1'000'000'000ULL;

/// A talker's commit with a kick check beside its order: the time next() gives, recorded.
auto commit(LaunchOrder& order, LaunchKickCheck& check, std::uint64_t const wanted_ns, std::uint64_t const now_ns) -> std::uint64_t
{
    std::uint64_t const given = order.next(wanted_ns, now_ns);
    check.record(given, wanted_ns, now_ns);
    return given;
}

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
    EXPECT_TRUE(first > (1'000'000'000ULL * 1'000'000'000ULL));
    EXPECT_TRUE(first < (7'000'000'000ULL * 1'000'000'000ULL));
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

// A frame committed before its time but kicked after it is late at the kick; one
// kicked before its time is not, and the frames are forgotten once kicked.
TEST(launch_kick_check, a_frame_kicked_after_its_time_is_late)
{
    LaunchOrder order;
    LaunchKickCheck check;
    EXPECT_FALSE(check.holding());
    EXPECT_EQ(commit(order, check, T + 50'000, T), T + 50'000);
    EXPECT_EQ(commit(order, check, T + 70'833, T), T + 70'833);
    EXPECT_TRUE(check.holding());
    check.kicked(T + 60'000);  // the first one's time passed, the second's not
    EXPECT_EQ(check.kicked_late(), std::uint64_t{1});
    EXPECT_EQ(check.max_kicked_late_ns(), std::uint64_t{10'000});
    EXPECT_FALSE(check.holding());
    (void)commit(order, check, T + 175'000, T + 125'000);
    check.kicked(T + 160'000);
    EXPECT_EQ(check.kicked_late(), std::uint64_t{1});
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
}

// A frame late at its commit is the order's to count and is not held, so it is
// counted once; an untimed frame has no time to be late for.
TEST(launch_kick_check, a_frame_late_at_its_commit_is_counted_by_the_order_alone)
{
    LaunchOrder order;
    LaunchKickCheck check;
    (void)commit(order, check, T, T + 10'000);
    (void)commit(order, check, 0, T + 10'000);
    EXPECT_FALSE(check.holding());
    check.kicked(T + 20'000);
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
}

// The boundary is the commit's: a time equal to now is on time, at the commit
// (held) and at the kick (not late); a nanosecond before it is late.
TEST(launch_kick_check, a_time_equal_to_the_kick_is_on_time)
{
    LaunchOrder order;
    LaunchKickCheck check;
    (void)commit(order, check, T, T);
    EXPECT_TRUE(check.holding());
    EXPECT_EQ(order.launched_late(), std::uint64_t{0});
    check.kicked(T);
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
    (void)commit(order, check, T + 1'000, T + 500);
    check.kicked(T + 1'001);
    EXPECT_EQ(check.kicked_late(), std::uint64_t{1});
    EXPECT_EQ(check.max_kicked_late_ns(), std::uint64_t{1});
}

// A kick refused or skipped is not reported: its frames wait for the next kick,
// which counts them; a failed clock read after a kick forgets them uncounted.
TEST(launch_kick_check, a_refused_kick_s_frames_wait_for_the_next)
{
    LaunchOrder order;
    LaunchKickCheck check;
    (void)commit(order, check, T + 50'000, T);
    (void)commit(order, check, T + 175'000, T + 125'000);  // the first tick's kick was refused
    check.kicked(T + 200'000);
    EXPECT_EQ(check.kicked_late(), std::uint64_t{2});
    EXPECT_EQ(check.max_kicked_late_ns(), std::uint64_t{150'000});
    (void)commit(order, check, T + 300'000, T + 250'000);
    check.kicked(0);
    EXPECT_FALSE(check.holding());
    check.kicked(T + 400'000);
    EXPECT_EQ(check.kicked_late(), std::uint64_t{2});
}

// withdraw() forgets only a frame the last record() held: after an untimed or an
// unclocked frame (never held) it leaves the timed one before; twice is once.
TEST(launch_kick_check, a_withdrawn_frame_that_was_never_held_forgets_nothing)
{
    LaunchOrder order;
    LaunchKickCheck check;
    (void)commit(order, check, T + 50'000, T);
    (void)commit(order, check, 0, T);  // untimed
    check.withdraw();
    (void)commit(order, check, T + 60'000, 0);  // unclocked
    check.withdraw();
    check.withdraw();
    check.kicked(T + 100'000);
    EXPECT_EQ(check.kicked_late(), std::uint64_t{1});
    (void)commit(order, check, T + 150'000, T + 125'000);
    (void)commit(order, check, T + 160'000, T + 125'000);
    check.withdraw();
    check.withdraw();
    check.kicked(T + 200'000);
    EXPECT_EQ(check.kicked_late(), std::uint64_t{2});  // the withdrawn one alone left
}

// Frames past CAPACITY are counted by the first and last overflowing times: all when
// both are late, none when neither, one (a lower bound) when only the first is.
TEST(launch_kick_check, the_overflow_counts_all_none_or_one_by_its_range)
{
    auto const fill = [](LaunchOrder& order, LaunchKickCheck& check) {
        for (std::uint64_t i = 0; i < (LaunchKickCheck::CAPACITY + 10); ++i) {
            (void)commit(order, check, T + 100'000 + (i * 1'000), T);
        }
    };
    std::uint64_t const first_overflow = T + 100'000 + (LaunchKickCheck::CAPACITY * 1'000);
    LaunchOrder order;
    LaunchKickCheck all;
    fill(order, all);
    all.kicked(first_overflow + 20'000);
    EXPECT_EQ(all.kicked_late(), std::uint64_t{LaunchKickCheck::CAPACITY + 10});
    EXPECT_EQ(all.overflowed(), std::uint64_t{10});
    LaunchOrder again;
    LaunchKickCheck one;
    fill(again, one);
    one.kicked(first_overflow + 5'000);  // the first overflowing time late, the last (9 us on) not
    EXPECT_EQ(one.kicked_late(), std::uint64_t{LaunchKickCheck::CAPACITY + 1});
    LaunchOrder third;
    LaunchKickCheck none;
    fill(third, none);
    none.kicked(first_overflow);
    EXPECT_EQ(none.kicked_late(), std::uint64_t{LaunchKickCheck::CAPACITY});
}

// A withdrawn overflowing frame is never counted, and the overflow counter only
// rises: added at the kick, it cannot wrap below a reset() in between.
TEST(launch_kick_check, a_withdrawn_overflow_frame_and_a_reset_keep_the_counters_monotonic)
{
    LaunchOrder order;
    LaunchKickCheck check;
    for (std::uint64_t i = 0; i < (LaunchKickCheck::CAPACITY + 2); ++i) {
        (void)commit(order, check, T + 100'000 + i, T);
    }
    check.withdraw();  // the second overflowing frame never reached the ring
    check.reset();
    EXPECT_EQ(check.overflowed(), std::uint64_t{0});
    check.kicked(T + 200'000);
    EXPECT_EQ(check.overflowed(), std::uint64_t{1});
    EXPECT_EQ(check.kicked_late(), std::uint64_t{LaunchKickCheck::CAPACITY + 1});
    EXPECT_EQ(check.max_kicked_late_ns(), std::uint64_t{100'000});
    check.reset();
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
    EXPECT_EQ(check.overflowed(), std::uint64_t{0});
}

// A clock step between the commit and the kick is not a late frame. Back: the times
// held are ahead of the kick. Forward a second or more: not counted, while a frame
// behind it by less still is.
TEST(launch_kick_check, a_clock_step_either_way_is_not_a_late_frame)
{
    LaunchOrder order;
    LaunchKickCheck check;
    (void)commit(order, check, T + 50'000, T);
    check.kicked(T - (2 * LaunchOrder::STEP_NS));  // the clock went back two seconds
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
    (void)commit(order, check, T + 100'000, T + 60'000);
    (void)commit(order, check, T + (2 * LaunchOrder::STEP_NS), T + 60'000);
    check.kicked(T + (2 * LaunchOrder::STEP_NS) + 5'000);  // the first 2 s behind: a step; the second 5 us late
    EXPECT_EQ(check.kicked_late(), std::uint64_t{1});
    EXPECT_EQ(check.max_kicked_late_ns(), std::uint64_t{5'000});
}

// forget() drops the frames held, uncounted, and adds their overflow to its counter.
TEST(launch_kick_check, forgotten_frames_are_not_counted_late)
{
    LaunchOrder order;
    LaunchKickCheck check;
    for (std::uint64_t i = 0; i < (LaunchKickCheck::CAPACITY + 3); ++i) {
        (void)commit(order, check, T + 100'000 + i, T);
    }
    check.forget();
    EXPECT_FALSE(check.holding());
    EXPECT_EQ(check.overflowed(), std::uint64_t{3});
    check.withdraw();  // nothing held since the forget: nothing to withdraw
    check.kicked(T + 200'000);
    EXPECT_EQ(check.kicked_late(), std::uint64_t{0});
}

// restart() forgets the times handed out and keeps the counters: after a 200 ms step back with no reading to tell, the
// next frame goes at its own time rather than held at the last one, and no step is counted (no reading showed one)
TEST(launch_order, a_restart_forgets_the_order_and_keeps_the_counters)
{
    constexpr std::uint64_t BACK = 200'000'000;
    LaunchOrder order;
    EXPECT_EQ(order.next(T + 125'000, T), T + 125'000);
    EXPECT_EQ(order.next(T - 10'000, T), T + 125'000);  // late, and held
    order.restart();
    order.restart();
    EXPECT_EQ(order.next(T - BACK + 125'000, T - BACK), T - BACK + 125'000);
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    EXPECT_EQ(order.clamped(), std::uint64_t{1});
    EXPECT_EQ(order.steps(), std::uint64_t{0});
}

// A stamper with no window and no kick check gives the times a bare order does, frame for frame: equal times, a
// short and a long hold, an untimed frame, an unclocked timed and untimed frame, a backward clock step and a late
// frame after it, with the same counters.
TEST(launch_stamper, without_a_window_or_kick_check_it_stamps_as_the_order_does)
{
    constexpr std::uint64_t BACK = T - 2'000'000'000;  // the clock stepped back two seconds
    struct Commit
    {
        std::uint64_t wanted_ns;
        std::uint64_t now_ns;
    };
    constexpr std::array<Commit, 11> sequence{{
        {.wanted_ns = T + 500'000, .now_ns = T},
        {.wanted_ns = T + 500'000, .now_ns = T},  // equal: neither held nor counted
        {.wanted_ns = T + 400'000, .now_ns = T},  // held under a packet: not counted
        {.wanted_ns = T + 100'000, .now_ns = T},  // held over a packet: counted
        {.wanted_ns = 0, .now_ns = T},            // untimed: now, held
        {.wanted_ns = T + 300'000, .now_ns = 0},  // unclocked, timed before the last: held, not counted
        {.wanted_ns = 0, .now_ns = 0},            // unclocked and untimed
        {.wanted_ns = BACK + 100'000, .now_ns = BACK},
        {.wanted_ns = BACK + 100'000, .now_ns = BACK},
        {.wanted_ns = BACK - 50'000, .now_ns = BACK},  // late
        {.wanted_ns = BACK + 200'000, .now_ns = BACK},
    }};
    LaunchOrder order;
    LaunchStamper stamper;
    std::array<std::uint64_t, sequence.size()> given{};
    for (std::size_t i = 0; i < sequence.size(); ++i) {
        auto const stamp = stamper.stamp(sequence[i].wanted_ns, sequence[i].now_ns);
        given[i] = order.next(sequence[i].wanted_ns, sequence[i].now_ns);
        EXPECT_EQ(stamp.time_ns, given[i]);
        EXPECT_TRUE(stamp.ordered);
        EXPECT_FALSE(stamp.outside);
    }
    EXPECT_EQ(given[5], T + 500'000);  // the unclocked frame held at the last time given
    EXPECT_EQ(stamper.order().clamped(), order.clamped());
    EXPECT_EQ(stamper.order().max_clamp_ns(), order.max_clamp_ns());
    EXPECT_EQ(stamper.order().steps(), order.steps());
    EXPECT_EQ(stamper.order().launched_late(), order.launched_late());
    EXPECT_EQ(stamper.order().max_late_ns(), order.max_late_ns());
    EXPECT_EQ(order.steps(), std::uint64_t{1});
    EXPECT_EQ(order.launched_late(), std::uint64_t{1});
    EXPECT_EQ(order.clamped(), std::uint64_t{3});
    EXPECT_EQ(stamper.out_of_window(), std::uint64_t{0});
}

// Off by default, the kick check holds nothing, so a late kick counts nothing and reads no clock.
TEST(launch_stamper, a_kick_is_checked_only_with_late_at_kick)
{
    LaunchStamper stamper;
    int reads = 0;
    auto const clock = [&reads] {
        ++reads;
        return static_cast<std::int64_t>(T + 300'000);
    };
    (void)stamper.stamp(T + 200'000, T);
    stamper.kicked(LaunchKick::accepted, clock);
    EXPECT_EQ(reads, 0);
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{0});
    stamper.set_late_at_kick(true);
    (void)stamper.stamp(T + 400'000, T + 100'000);
    stamper.kicked(LaunchKick::accepted, clock);
    EXPECT_EQ(reads, 1);
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{0});  // on time at the kick
    (void)stamper.stamp(T + 450'000, T + 100'000);
    stamper.kicked(LaunchKick::accepted, [&reads] {
        ++reads;
        return static_cast<std::int64_t>(T + 500'000);
    });
    EXPECT_EQ(reads, 2);
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{1});
    EXPECT_EQ(stamper.kick_check().max_kicked_late_ns(), std::uint64_t{50'000});
}

// The clock is read once after an accepted kick with a frame held, never after a refused one.
TEST(launch_stamper, the_clock_is_read_once_per_accepted_kick_with_a_frame_held)
{
    LaunchStamper stamper;
    stamper.set_late_at_kick(true);
    int reads = 0;
    auto const clock = [&reads] {
        ++reads;
        return static_cast<std::int64_t>(T + 300'000);
    };
    stamper.kicked(LaunchKick::accepted, clock);
    EXPECT_EQ(reads, 0);  // nothing held
    (void)stamper.stamp(T + 200'000, T);
    (void)stamper.stamp(T + 250'000, T);
    stamper.kicked(LaunchKick::refused, clock);
    EXPECT_EQ(reads, 0);  // refused: the frames wait for the next kick
    stamper.kicked(LaunchKick::accepted, clock);
    EXPECT_EQ(reads, 1);
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{2});
}

// A busy-polled zero-copy queue's frames are forgotten, uncounted and unread.
TEST(launch_stamper, a_busy_polled_queue_forgets_its_frames)
{
    LaunchStamper stamper;
    stamper.set_late_at_kick(true);
    int reads = 0;
    (void)stamper.stamp(T + 200'000, T);
    stamper.kicked(LaunchKick::busy_polled, [&reads] {
        ++reads;
        return static_cast<std::int64_t>(T + 300'000);
    });
    EXPECT_EQ(reads, 0);
    EXPECT_FALSE(stamper.kick_check().holding());
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{0});
}

// A withdrawn frame leaves neither the order nor the kick check holding it.
TEST(launch_stamper, a_withdrawn_frame_holds_back_nothing_and_is_not_checked)
{
    LaunchStamper stamper;
    stamper.set_late_at_kick(true);
    (void)stamper.stamp(T + 900'000, T);
    stamper.withdraw();
    EXPECT_FALSE(stamper.kick_check().holding());
    EXPECT_EQ(stamper.stamp(T + 200'000, T).time_ns, T + 200'000);
    EXPECT_EQ(stamper.order().clamped(), std::uint64_t{0});
}

// Past the horizon a frame is untimed, counted and out of the order: the next is not held behind it.
TEST(launch_stamper, a_time_past_the_horizon_is_untimed_counted_and_withdrawn)
{
    LaunchStamper stamper;
    stamper.set_late_at_kick(true);
    stamper.set_window({.horizon_ns = 1'000'000});
    auto const far = stamper.stamp(T + 2'000'000, T);
    EXPECT_TRUE(far.outside);
    EXPECT_FALSE(far.ordered);
    EXPECT_EQ(far.time_ns, std::uint64_t{0});
    EXPECT_EQ(stamper.out_of_window(), std::uint64_t{1});
    EXPECT_FALSE(stamper.kick_check().holding());
    EXPECT_EQ(stamper.stamp(T + 500'000, T).time_ns, T + 500'000);
    EXPECT_EQ(stamper.stamp(T + 1'000'000, T).time_ns, T + 1'000'000);  // at the horizon: inside
}

// With send_untimed, a frame with no wanted time or reading, or late at its commit, goes untimed.
TEST(launch_stamper, send_untimed_sends_untimed_and_late_frames_untimed)
{
    LaunchStamper stamper;
    stamper.set_window({.send_untimed = true});
    auto const untimed = stamper.stamp(0, T);
    EXPECT_EQ(untimed.time_ns, std::uint64_t{0});
    EXPECT_FALSE(untimed.ordered);
    EXPECT_FALSE(stamper.stamp(T + 100'000, 0).ordered);
    auto const late = stamper.stamp(T - 10'000, T);
    EXPECT_EQ(late.time_ns, std::uint64_t{0});
    EXPECT_TRUE(late.ordered);
    EXPECT_EQ(stamper.order().launched_late(), std::uint64_t{1});
    EXPECT_EQ(stamper.stamp(T + 100'000, T).time_ns, T + 100'000);
}

// A withdraw after a stamp the window left out of the order leaves the frame before it in place.
TEST(launch_stamper, a_withdraw_after_an_unordered_stamp_leaves_the_last_frame)
{
    LaunchStamper stamper;
    stamper.set_late_at_kick(true);
    stamper.set_window({.horizon_ns = 1'000'000, .send_untimed = true});
    EXPECT_EQ(stamper.stamp(T + 500'000, T).time_ns, T + 500'000);
    EXPECT_FALSE(stamper.stamp(0, T).ordered);
    stamper.withdraw();
    EXPECT_TRUE(stamper.kick_check().holding());
    EXPECT_EQ(stamper.stamp(T + 100'000, T).time_ns, T + 500'000);  // still held at the committed frame's time
    EXPECT_TRUE(stamper.stamp(T + 3'000'000, T).outside);
    stamper.withdraw();
    EXPECT_EQ(stamper.stamp(T + 200'000, T).time_ns, T + 500'000);
}

// Without send_untimed, an untimed lead stamps a frame with no wanted time that far past its commit's reading, so a NIC
// that fetches it up to a tick later never finds it behind its time, nor does the kick. Such frames are ordered and
// checked like any timed frame; a wanted time is kept, and a frame with no reading stays untimed.
TEST(launch_stamper, an_untimed_lead_stamps_a_frame_with_no_wanted_time_ahead_of_its_fetch)
{
    constexpr std::uint64_t TICK = 125'000;
    constexpr std::uint64_t FETCH = 90'000;  // the NIC fetches a tick's frames this long after the tick's reading
    LaunchStamper stamper;
    stamper.set_late_at_kick(true);
    stamper.set_window({.untimed_lead_ns = TICK});
    for (std::uint64_t tick = 0; tick < 16; ++tick) {
        std::uint64_t const now = T + (tick * TICK);
        auto const stamp = stamper.stamp(0, now);
        EXPECT_TRUE(stamp.ordered);
        EXPECT_EQ(stamp.time_ns, now + TICK);
        EXPECT_TRUE(stamp.time_ns >= now + FETCH);
        stamper.kicked(LaunchKick::accepted, [now] { return static_cast<std::int64_t>(now + FETCH); });
    }
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{0});
    EXPECT_EQ(stamper.order().launched_late(), std::uint64_t{0});
    EXPECT_EQ(stamper.order().clamped(), std::uint64_t{0});
    constexpr std::uint64_t LATER = T + (32 * TICK);
    EXPECT_EQ(stamper.stamp(LATER + 300'000, LATER).time_ns, LATER + 300'000);
    EXPECT_EQ(stamper.stamp(0, LATER).time_ns, LATER + 300'000);  // held behind the frame before, as any time
    EXPECT_EQ(stamper.stamp(0, 0).time_ns, std::uint64_t{0});
}

// The untimed lead is off by default: a frame with no wanted time is stamped at the reading, which a NIC fetching it
// later finds behind its time. With send_untimed the lead is not read: such a frame goes untimed.
TEST(launch_stamper, by_default_or_with_send_untimed_the_untimed_lead_changes_nothing)
{
    LaunchStamper plain;
    EXPECT_EQ(plain.window().untimed_lead_ns, std::uint64_t{0});
    EXPECT_EQ(plain.stamp(0, T).time_ns, T);
    LaunchStamper untimed;
    untimed.set_window({.send_untimed = true, .untimed_lead_ns = 125'000});
    auto const stamp = untimed.stamp(0, T);
    EXPECT_EQ(stamp.time_ns, std::uint64_t{0});
    EXPECT_FALSE(stamp.ordered);
}

// By default a timed frame with no reading is held at the last time handed out: after the clock stepped back 200 ms,
// the time from before the step would hold the next frame 200 ms late. With restart_unclocked the frame with no reading
// is refused (untimed with send_untimed) and the ordering starts again, once for the run, so the next frame goes at its
// own time; the run is counted, not as a step.
TEST(launch_stamper, with_restart_unclocked_a_frame_with_no_reading_is_never_timed_and_restarts_the_order)
{
    constexpr std::uint64_t BACK = 200'000'000;
    LaunchStamper held;
    EXPECT_EQ(held.stamp(T + 125'000, T).time_ns, T + 125'000);
    EXPECT_EQ(held.stamp(T - BACK + 250'000, 0).time_ns, T + 125'000);         // no reading: held at the last time
    EXPECT_EQ(held.stamp(T - BACK + 375'000, T - BACK).time_ns, T + 125'000);  // stepped back under a second: still held

    LaunchStamper refused;
    refused.set_window({.restart_unclocked = true});
    EXPECT_EQ(refused.stamp(T + 125'000, T).time_ns, T + 125'000);
    auto const unclocked = refused.stamp(T - BACK + 250'000, 0);
    EXPECT_TRUE(unclocked.outside);
    EXPECT_FALSE(unclocked.ordered);
    EXPECT_TRUE(refused.stamp(0, 0).outside);  // a frame with no wanted time too: the NIC needs every frame timed
    EXPECT_EQ(refused.refused_unclocked(), std::uint64_t{2});
    EXPECT_EQ(refused.unclocked_runs(), std::uint64_t{1});  // one run, one restart
    EXPECT_EQ(refused.order().steps(), std::uint64_t{0});   // no reading showed a step
    EXPECT_EQ(refused.stamp(T - BACK + 375'000, T - BACK).time_ns, T - BACK + 375'000);
    EXPECT_EQ(refused.order().clamped(), std::uint64_t{0});

    LaunchStamper untimed;
    untimed.set_window({.send_untimed = true, .restart_unclocked = true});
    EXPECT_EQ(untimed.stamp(T + 125'000, T).time_ns, T + 125'000);
    auto const sent = untimed.stamp(T - BACK + 250'000, 0);
    EXPECT_EQ(sent.time_ns, std::uint64_t{0});
    EXPECT_FALSE(sent.outside || sent.ordered);
    EXPECT_EQ(untimed.stamp(T - BACK + 375'000, T - BACK).time_ns, T - BACK + 375'000);
    EXPECT_EQ(untimed.refused_unclocked(), std::uint64_t{0});
    EXPECT_EQ(untimed.untimed_unclocked(), std::uint64_t{1});
}

// Given the NIC's PHC, a frame with no reading on a NIC without send_untimed is stamped the untimed lead past it rather
// than refused: counted untimed, ordered within the run, the order restarted once, and timed by the reading again after
TEST(launch_stamper, with_the_phc_given_a_frame_with_no_reading_is_stamped_the_untimed_lead_past_it)
{
    constexpr std::uint64_t BACK = 200'000'000;
    constexpr std::uint64_t LEAD = 125'000;
    constexpr std::uint64_t PHC = T - BACK;
    LaunchStamper stamper;
    stamper.set_window({.untimed_lead_ns = LEAD, .restart_unclocked = true});
    EXPECT_EQ(stamper.stamp(T + LEAD, T).time_ns, T + LEAD);
    auto const first = stamper.stamp(T + (2 * LEAD), 0, PHC);
    EXPECT_EQ(first.time_ns, PHC + LEAD);  // the PHC's time, not the order's: the run restarted it
    EXPECT_TRUE(first.ordered);
    EXPECT_FALSE(first.outside);
    EXPECT_EQ(stamper.stamp(0, 0, PHC - 1'000).time_ns, PHC + LEAD);  // never before the last time in the run
    EXPECT_EQ(stamper.untimed_unclocked(), std::uint64_t{2});
    EXPECT_EQ(stamper.refused_unclocked(), std::uint64_t{0});
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{1});
    EXPECT_EQ(stamper.order().steps(), std::uint64_t{0});
    EXPECT_EQ(stamper.stamp(PHC + (3 * LEAD), PHC + LEAD).time_ns, PHC + (3 * LEAD));  // a reading again: timed
    EXPECT_EQ(stamper.order().launched_late(), std::uint64_t{0});
}

// The PHC changes nothing where it is not read: with send_untimed the frame still goes untimed, without
// restart_unclocked (or with a reading) the order stamps as before, and without an untimed lead it is refused
TEST(launch_stamper, the_phc_is_read_only_for_a_frame_with_no_reading_and_no_send_untimed)
{
    constexpr std::uint64_t PHC = T - 1'000'000;
    LaunchStamper untimed;
    untimed.set_window({.send_untimed = true, .untimed_lead_ns = 125'000, .restart_unclocked = true});
    auto const sent = untimed.stamp(T, 0, PHC);
    EXPECT_EQ(sent.time_ns, std::uint64_t{0});
    EXPECT_FALSE(sent.ordered);
    LaunchStamper held;
    EXPECT_EQ(held.stamp(T + 125'000, T, PHC).time_ns, T + 125'000);
    EXPECT_EQ(held.stamp(T + 250'000, 0, PHC).time_ns, T + 250'000);  // no restart_unclocked: as the order holds it
    LaunchStamper refused;
    refused.set_window({.restart_unclocked = true});
    EXPECT_TRUE(refused.stamp(T, 0).outside);       // no PHC given: refused as before
    EXPECT_TRUE(refused.stamp(T, 0, PHC).outside);  // no untimed lead: a time at the PHC is past at the fetch
    EXPECT_EQ(refused.refused_unclocked(), std::uint64_t{2});
}

// A run with no reading forgets the frames held for the kick with the order: one timed from before the step is not
// counted late by a reading on the stepped timescale after the run
TEST(launch_stamper, a_run_with_no_reading_forgets_the_frames_held_for_the_kick)
{
    LaunchStamper stamper;
    stamper.set_late_at_kick(true);
    stamper.set_window({.send_untimed = true, .restart_unclocked = true});
    EXPECT_EQ(stamper.stamp(T + 125'000, T).time_ns, T + 125'000);  // held for the kick
    EXPECT_EQ(stamper.stamp(T + 250'000, 0).time_ns, std::uint64_t{0});
    stamper.kicked(LaunchKick::accepted, [] { return static_cast<std::int64_t>(T + 2'000'000); });
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{0});
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{1});
}

// reset() zeroes the window's count with the order's and the kick check's.
TEST(launch_stamper, reset_clears_every_counter)
{
    LaunchStamper stamper;
    stamper.set_late_at_kick(true);
    stamper.set_window({.horizon_ns = 1'000'000, .restart_unclocked = true});
    (void)stamper.stamp(T + 2'000'000, T);
    (void)stamper.stamp(T - 10'000, T);
    (void)stamper.stamp(T + 200'000, T);
    stamper.kicked(LaunchKick::accepted, [] { return static_cast<std::int64_t>(T + 300'000); });
    (void)stamper.stamp(T + 325'000, 0);  // a run with no reading, refused
    stamper.set_window({.send_untimed = true, .restart_unclocked = true});
    (void)stamper.stamp(T + 450'000, 0);  // and one sent untimed
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{1});
    stamper.reset();
    EXPECT_EQ(stamper.out_of_window(), std::uint64_t{0});
    EXPECT_EQ(stamper.refused_unclocked(), std::uint64_t{0});
    EXPECT_EQ(stamper.untimed_unclocked(), std::uint64_t{0});
    EXPECT_EQ(stamper.unclocked_runs(), std::uint64_t{0});
    EXPECT_EQ(stamper.order().launched_late(), std::uint64_t{0});
    EXPECT_EQ(stamper.kick_check().kicked_late(), std::uint64_t{0});
}

// Each reset() is counted, and resets() is never zeroed: a reader that saw 7 refused, then 9, knows whether a reset came
// between (9 since it) or not (2 more).
TEST(launch_stamper, each_reset_is_counted)
{
    LaunchStamper stamper;
    stamper.set_window({.horizon_ns = 1'000'000, .restart_unclocked = true});
    EXPECT_EQ(stamper.resets(), std::uint64_t{0});
    (void)stamper.stamp(T, 0);
    stamper.reset();
    stamper.reset();
    EXPECT_EQ(stamper.resets(), std::uint64_t{2});
    EXPECT_EQ(stamper.refused_unclocked(), std::uint64_t{0});
}

TEST_MAIN(statusbar_net, net_launch_order_test)
