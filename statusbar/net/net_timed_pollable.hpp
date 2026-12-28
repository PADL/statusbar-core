#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_timed_pollable.hpp
/// @brief A Pollable that is told the reactor's time as a time point.
///
/// MessageReactor hands every port one reading of its clock for the cycle, as a count of
/// nanoseconds. A port derived from TimedPollable gets that reading as a ReactorClock::time_point
/// and is added to the same reactor beside ports that take the count.

#include "statusbar/net/net_message_reactor.hpp"
#include "statusbar/realtime/realtime_clock.hpp"

#include <cstdint>

namespace statusbar::net {

/// Tag type for the clock a MessageReactor was constructed with.
struct ReactorClockTag
{};

/// The clock a MessageReactor was constructed with, whichever that is: a monotonic clock in most
/// programs, the time since the program started or a capture's timestamps in others. Its time
/// points compare with and subtract from each other and no other clock's.
using ReactorClock = realtime::Clock<ReactorClockTag>;

/// A port that takes the reactor's time as a time point: Pollable's three timed calls, each with a
/// typed twin to override in its place. The twins have names of their own, so that overriding one
/// hides nothing of Pollable's.
///
/// Threading: as Pollable's.
class TimedPollable : public Pollable
{
  public:
    /// Pollable::on_ready() at @p now.
    virtual void on_ready_at(ReactorClock::time_point now) = 0;

    /// Pollable::on_writable() at @p now. Only called if poll_events() includes POLLOUT.
    virtual void on_writable_at(ReactorClock::time_point now) { (void)now; }

    /// Pollable::tick() at @p now, the same time point the cycle's on_ready_at() calls were told.
    virtual void tick_at(ReactorClock::time_point now) = 0;

    void on_ready(int64_t const now_ns) final { on_ready_at(ReactorClock::from_ns(now_ns)); }
    void on_writable(int64_t const now_ns) final { on_writable_at(ReactorClock::from_ns(now_ns)); }
    void tick(int64_t const now_ns) final { tick_at(ReactorClock::from_ns(now_ns)); }
};

}  // namespace statusbar::net
