// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The Zephyr side of realtime_clock.hpp (STATUSBAR_REALTIME_CLOCK=zephyr in
/// cmake/platform_choices.cmake), compiled in place of realtime_clock.cpp;
/// the header is the same for both.
///
/// Zephyr keeps one local count, so the monotonic and the monotonic raw
/// clocks are the same reading: the 64-bit cycle counter where the timer
/// driver has one, otherwise the kernel's uptime ticks. The UTC clock is the
/// kernel's realtime clock, which counts from boot until something sets it,
/// and nothing here can say how well it is synchronized.

#include "statusbar/realtime/realtime_clock.hpp"

#include <cstdint>
#include <ctime>

#include <zephyr/kernel.h>
#include <zephyr/sys/clock.h>

namespace statusbar::realtime {

namespace {

constexpr int64_t NS_PER_SECOND = 1'000'000'000;

[[nodiscard]] auto read_local_ns() noexcept -> int64_t
{
    if (IS_ENABLED(CONFIG_TIMER_HAS_64BIT_CYCLE_COUNTER)) {
        return static_cast<int64_t>(k_cyc_to_ns_floor64(k_cycle_get_64()));
    }
    return static_cast<int64_t>(k_ticks_to_ns_floor64(static_cast<uint64_t>(k_uptime_ticks())));
}

}  // namespace

auto read_monotonic_ns() noexcept -> int64_t
{
    return read_local_ns();
}

auto read_monotonic_raw_ns() noexcept -> int64_t
{
    return read_local_ns();
}

auto sleep_until_monotonic_ns(int64_t const deadline_ns) noexcept -> int
{
    int64_t const remaining_ns = deadline_ns - read_monotonic_ns();
    if (remaining_ns > 0) {
        (void)k_sleep(K_NSEC(remaining_ns));
    }
    return 0;
}

auto read_utc_ns() noexcept -> int64_t
{
    timespec ts{};
    (void)sys_clock_gettime(SYS_CLOCK_REALTIME, &ts);
    return (static_cast<int64_t>(ts.tv_sec) * NS_PER_SECOND) + ts.tv_nsec;
}

auto read_system_clock_error() noexcept -> SystemClockError
{
    return SystemClockError{};
}

}  // namespace statusbar::realtime
