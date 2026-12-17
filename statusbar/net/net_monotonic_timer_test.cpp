// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// MonotonicTimer against the kernel: what timerfd_gettime() says it is armed
// for, and when it reads as expired and drained.

#include "statusbar/net/net_monotonic_timer.hpp"

#include "statusbar/net/net_error.hpp"
#include "statusbar/net/net_message_reactor.hpp"
#include "statusbar/test/test.hpp"

#include <cstdint>

#if defined(__linux__)
#    include <poll.h>

#    include <sys/timerfd.h>
#endif

using statusbar::net::MonotonicTimer;

#if defined(__linux__)

namespace {

constexpr int64_t S = 1'000'000'000;

/// The kernel's view of a timer: ns to its next expiry (0 disarmed) and its interval.
struct KernelTimer
{
    int64_t left_ns{-1};
    int64_t interval_ns{-1};
};

auto kernel_timer(MonotonicTimer const& timer) -> KernelTimer
{
    itimerspec spec{};
    if (::timerfd_gettime(timer.fd(), &spec) != 0) {
        return {};
    }
    return {
        .left_ns = (spec.it_value.tv_sec * S) + spec.it_value.tv_nsec,
        .interval_ns = (spec.it_interval.tv_sec * S) + spec.it_interval.tv_nsec};
}

/// Whether @p timer expires within a second: the kernel's expiry is asynchronous.
auto expires_soon(MonotonicTimer const& timer) -> bool
{
    pollfd ready{.fd = timer.fd(), .events = POLLIN, .revents = 0};
    return ::poll(&ready, 1, 1000) == 1;
}

}  // namespace

TEST(net_monotonic_timer, a_deadline_arms_it_once_and_disarm_stops_it)
{
    MonotonicTimer timer;
    EXPECT_TRUE(timer.valid());
    EXPECT_FALSE(timer.armed());
    EXPECT_TRUE(timer.arm_at_deadline(statusbar::net::monotonic_ns() + (10 * S)).has_value());
    auto const at = kernel_timer(timer);
    EXPECT_TRUE(at.left_ns > 9 * S && at.left_ns <= 10 * S);
    EXPECT_EQ(at.interval_ns, int64_t{0});
    EXPECT_TRUE(timer.armed());
    EXPECT_FALSE(timer.expired());
    EXPECT_EQ(timer.drain(), uint64_t{0});
    EXPECT_TRUE(timer.disarm().has_value());
    EXPECT_EQ(kernel_timer(timer).left_ns, int64_t{0});
    EXPECT_FALSE(timer.armed());
}

TEST(net_monotonic_timer, a_passed_deadline_expires_at_once_and_drains_once)
{
    MonotonicTimer timer;
    EXPECT_TRUE(timer.arm_at_deadline(statusbar::net::monotonic_ns() - S).has_value());
    EXPECT_TRUE(expires_soon(timer));
    EXPECT_TRUE(timer.expired());
    EXPECT_TRUE(timer.expired());  // a query: still expired
    EXPECT_FALSE(timer.armed());
    EXPECT_EQ(timer.drain(), uint64_t{1});
    EXPECT_FALSE(timer.expired());
    EXPECT_EQ(timer.drain(), uint64_t{0});
    EXPECT_TRUE(timer.arm_at_deadline(0).has_value());  // the epoch: long passed, not a disarm
    EXPECT_TRUE(expires_soon(timer));
}

TEST(net_monotonic_timer, an_interval_repeats_and_must_be_positive)
{
    MonotonicTimer timer;
    EXPECT_TRUE(timer.arm_every_interval(S / 16).has_value());
    auto const every = kernel_timer(timer);
    EXPECT_TRUE(every.left_ns > 0 && every.left_ns <= S / 16);
    EXPECT_EQ(every.interval_ns, S / 16);
    EXPECT_TRUE(timer.armed());
    auto const refused = timer.arm_every_interval(0);
    EXPECT_TRUE(!refused && refused.error() == statusbar::net::NetError::invalid_argument);
    EXPECT_EQ(kernel_timer(timer).interval_ns, S / 16);  // a refusal leaves it running
}

#endif  // __linux__

TEST_MAIN(statusbar_net, net_monotonic_timer_test)
