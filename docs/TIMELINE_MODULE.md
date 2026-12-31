[← back to module index](README.md)

# timeline

One type: `statusbar::timeline::ToldClock`, the time a program's logic is told.

## Overview

A state machine, a reactor port and a timer callback read no clock. They are
told the time. Which clock that time comes from is the program's choice, made
once where it makes its reactor or timer: a monotonic clock, a board's uptime,
the stamps of a capture, or the numbers of a test.

`ToldClock` names that timeline. Its time points compare with and subtract from
each other. A time point of `std::chrono::steady_clock`, of a gPTP domain or of
UTC does not convert to one, so passing the wrong clock's time does not compile.

A bare count of nanoseconds becomes a time point with `from_ns()`, and
`to_ns()` takes it out again. The compiler cannot check where such a count came
from, so there should be few of these calls, at the edge of the program.

## Who uses it

- `net::ReactorClock` is this clock. A `net::TimedPollable` is told its time
  points.
- `sm::Clock` is this clock since 5.0.0. In 4.x it was
  `std::chrono::steady_clock`.
- `pcap::ReplayTime` is a time point of this clock, so a state machine takes
  a replay's time as it is.

## Code that builds before and after 5.0.0

- Name a state machine's time `sm::TimePoint`, and not
  `std::chrono::steady_clock::time_point`.
- Where the program starts and stops, call `net::read_told_time()` in place of
  `sm::Clock::now()`, which 5.0.0 does not have. It gives an `sm::TimePoint` in
  both, for a reactor that runs on `net::monotonic_ns()`.
- Inside a callback, use the time the callback was given.
