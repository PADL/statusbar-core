#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// A timer a reactor polls: a non-blocking CLOCK_MONOTONIC timerfd, readable
/// once it expires, armed once at a deadline or every interval. Its clock is
/// monotonic_ns()'s, so a deadline is in the reactor's time. Linux only.

#include "statusbar/buffer/file_descriptor.hpp"
#include "statusbar/status/status.hpp"

#include <cstdint>

namespace statusbar::net {

/// One timerfd, disarmed until armed. One that could not be made is invalid
/// (fd() is -1, errno says why) and every arm fails with invalid_handle; off
/// Linux there is none and arming fails with not_supported. One thread arms,
/// polls and drains it.
class MonotonicTimer
{
  public:
    /// The timerfd made, disarmed; invalid when the kernel refuses one.
    MonotonicTimer() noexcept;

    /// The descriptor to poll for readability; -1 when invalid.
    [[nodiscard]] auto fd() const noexcept -> int { return fd_.get(); }
    /// Whether the timerfd was made.
    [[nodiscard]] auto valid() const noexcept -> bool { return fd_.valid(); }

    /// Expire once at @p deadline_ns on the monotonic clock; a deadline already
    /// passed expires at once. Forgets an expiry not yet drained.
    [[nodiscard]] auto arm_at_deadline(int64_t deadline_ns) noexcept -> Status;
    /// Expire every @p interval_ns from now; invalid_argument unless positive.
    /// Forgets an expiry not yet drained.
    [[nodiscard]] auto arm_every_interval(int64_t interval_ns) noexcept -> Status;
    /// Stop it, forgetting an expiry not yet drained.
    [[nodiscard]] auto disarm() noexcept -> Status;

    /// Whether it will expire: a deadline not yet reached, or an interval.
    [[nodiscard]] auto armed() const noexcept -> bool;
    /// Whether it expired since it was last armed or drained; it stays so.
    [[nodiscard]] auto expired() const noexcept -> bool;
    /// The expiries since it was last armed or drained, 0 for none; after
    /// this, expired() is false until the next.
    auto drain() noexcept -> uint64_t;

  private:
    /// The first expiry @p first_ns (absolute on the clock with @p absolute;
    /// 0 disarms), then every @p interval_ns (0: once).
    [[nodiscard]] auto set(int64_t first_ns, int64_t interval_ns, bool absolute) noexcept -> Status;

    FileDescriptor fd_;
};

}  // namespace statusbar::net
