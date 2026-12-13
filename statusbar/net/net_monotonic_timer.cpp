// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/net/net_monotonic_timer.hpp"

#include "statusbar/net/net_error.hpp"

#include <algorithm>

#if defined(__linux__)
#    include <poll.h>
#    include <unistd.h>

#    include <cerrno>
#    include <system_error>

#    include <sys/timerfd.h>
#endif

namespace statusbar::net {

#if defined(__linux__)

namespace {

constexpr int64_t NS_PER_S = 1'000'000'000;

[[nodiscard]] constexpr auto to_timespec(int64_t const ns) noexcept -> timespec
{
    return {.tv_sec = ns / NS_PER_S, .tv_nsec = ns % NS_PER_S};
}

}  // namespace

MonotonicTimer::MonotonicTimer() noexcept
    : fd_{::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)}
{}

auto MonotonicTimer::armed() const noexcept -> bool
{
    itimerspec spec{};
    bool const read = fd_.valid() && ::timerfd_gettime(fd_.get(), &spec) == 0;
    return read && (spec.it_value.tv_sec != 0 || spec.it_value.tv_nsec != 0);
}

auto MonotonicTimer::expired() const noexcept -> bool
{
    pollfd ready{.fd = fd_.get(), .events = POLLIN, .revents = 0};
    return fd_.valid() && ::poll(&ready, 1, 0) == 1;
}

auto MonotonicTimer::drain() noexcept -> uint64_t
{
    uint64_t expiries = 0;
    bool const read = ::read(fd_.get(), &expiries, sizeof(expiries)) == static_cast<ssize_t>(sizeof(expiries));
    return read ? expiries : 0;
}

auto MonotonicTimer::set(int64_t const first_ns, int64_t const interval_ns, bool const absolute) noexcept -> Status
{
    if (!fd_.valid()) {
        return failure(NetError::invalid_handle);
    }
    itimerspec const spec{.it_interval = to_timespec(interval_ns), .it_value = to_timespec(first_ns)};
    if (::timerfd_settime(fd_.get(), absolute ? TFD_TIMER_ABSTIME : 0, &spec, nullptr) != 0) {
        return failure(std::error_code{errno, std::system_category()});
    }
    return success();
}

#else

MonotonicTimer::MonotonicTimer() noexcept = default;

auto MonotonicTimer::armed() const noexcept -> bool
{
    return false;
}

auto MonotonicTimer::expired() const noexcept -> bool
{
    return false;
}

auto MonotonicTimer::drain() noexcept -> uint64_t
{
    return 0;
}

auto MonotonicTimer::set(int64_t /*first_ns*/, int64_t /*interval_ns*/, bool /*absolute*/) noexcept -> Status
{
    return failure(NetError::not_supported);
}

#endif  // __linux__

auto MonotonicTimer::arm_at_deadline(int64_t const deadline_ns) noexcept -> Status
{
    return set(std::max<int64_t>(deadline_ns, 1), 0, true);  // a zero time would disarm: 1 ns is as long passed
}

auto MonotonicTimer::arm_every_interval(int64_t const interval_ns) noexcept -> Status
{
    if (interval_ns <= 0) {
        return failure(NetError::invalid_argument);
    }
    return set(interval_ns, interval_ns, false);
}

auto MonotonicTimer::disarm() noexcept -> Status
{
    return set(0, 0, false);
}

}  // namespace statusbar::net
