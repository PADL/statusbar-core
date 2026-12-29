[← back to module index](README.md)

# The realtime clock API

How `statusbar/realtime/realtime_clock.hpp` models time, why it is built
that way, and how to use it. The module overview is
[REALTIME_MODULE.md](REALTIME_MODULE.md) and the project-wide rules are
in [TIME_POLICY.md](TIME_POLICY.md); this document is the long form for
the clock types themselves.

In one paragraph: every time domain is its own C++ type, one local clock
(`CLOCK_MONOTONIC_RAW`) is the reference that all the others are mapped
to and from, and each mapping reports how well it is known as a
worst-case error that grows while it is not being synchronized. Code
that uses a time decides for itself whether that error is small enough.

## Theory of operation

### Time is a measurement

A computer has oscillators, counters and an operating system that reads
them. "Now"
is a reading, and every reading carries an error: the crystal's
tolerance, its drift with temperature, the cost of the read itself. Two
clocks on one machine disagree, and they disagree by an amount that
changes. Two machines agree only as far as a protocol makes them.

So the API does three things with that fact:

1. It keeps the clocks apart, so a reading of one cannot be mistaken
   for a reading of another.
2. It picks one clock to measure with, and describes every other clock
   as a mapping to and from that one.
3. It carries the error of each mapping with the time, as a number,
   and lets the user of the time judge it.

### The domains

| Type | What it is | Used for |
|---|---|---|
| `MonotonicRawClock` | `CLOCK_MONOTONIC_RAW`: the local hardware counter, never slewed | The reference. Stamps, deadlines, intervals, measurements. |
| `MonotonicClock` | `CLOCK_MONOTONIC`: the same counter with NTP's or phc2sys's rate correction applied | Sleeping. It is the clock a sleep is made on (on Linux, the only one of the two the kernel can sleep to). |
| `GptpClock<N>` | The gPTP time of domain N, as a bridge to it maps it | Media time: presentation times, launch times. |
| `UtcClock` | The system clock (`CLOCK_REALTIME`), counted from 1970-01-01 UTC | Learning absolute time. |
| `TaiClock` | International Atomic Time, a constant 37 s from UTC | Absolute timestamps that must not see leap seconds. |

Each is an instantiation of `Clock<Tag>` and has its own `time_point`.
All of them count in one duration type, `Nanoseconds`
(`std::chrono::duration<int64_t, std::nano>`). That is deliberate: a
period is a period, and the same 125 µs is added to a gPTP schedule and
to a RAW deadline even though the two clocks tick a few ppm apart.

```mermaid
flowchart LR
    RAW["MonotonicRawClock<br/>the reference"]
    MONO["MonotonicClock<br/>sleep only"]
    GPTP["GptpClock&lt;N&gt;"]
    UTC["UtcClock"]
    TAI["TaiClock"]
    RAW <-- "MonotonicLine<br/>(sampled line)" --> MONO
    RAW <-- "ClockAdapter on a bridge<br/>(a ClockSource)" --> GPTP
    RAW <-- "paired read +<br/>UtcClockQualityTracker" --> UTC
    UTC <-- "to_tai / to_utc<br/>(constant 37 s)" --> TAI
```

There is no direct path between two outer domains. A gPTP time becomes
a UTC time by going through RAW, and the errors of both mappings add.

### Why `CLOCK_MONOTONIC_RAW` is the reference

`CLOCK_MONOTONIC` looks like the natural choice and is the wrong one for
timing. On Linux, whatever disciplines the system (NTP, chrony, phc2sys)
changes its rate: by up to 500 ppm in ordinary operation, and phc2sys
can drive it far harder. An interval measured on it is wrong by the slew in force
during the interval, and a rate ratio measured against it (a gPTP
neighbour rate, a media clock recovery) has the daemon's corrections
mixed into it.

`CLOCK_MONOTONIC_RAW` is the same counter with no correction applied. It
has a rate error of its own, but a constant one, which is what a
reference needs: everything else can be fitted against it.

RAW has one drawback: the Linux kernel cannot sleep on it
(`clock_nanosleep` takes `CLOCK_MONOTONIC` and refuses
`CLOCK_MONOTONIC_RAW`). That is the only reason `MonotonicClock` exists
in this API. A deadline on RAW is reached
by converting it to a coarse `CLOCK_MONOTONIC` instant, sleeping until a
little before that, and spinning on RAW for the last stretch (see
[Reaching a RAW deadline](#reaching-a-raw-deadline)).

### What is Linux here, and what is the model

The reasons just given are the Linux kernel's: its `CLOCK_MONOTONIC` is
slewed, its sleep takes that clock and no other of the two, and (further
down) it grows the system clock's error figure at 500 ppm. Linux is
where the real-time work runs, so the model is cut to fit it.

The API itself names no operating system. On any platform
`MonotonicRawClock` is the local counter with no correction applied,
`MonotonicClock` is the clock that platform's sleep is made on, and the
rule holds: time on the first, sleep on the second. Other systems keep
their clocks differently, and that difference lives in one file,
`realtime_clock.cpp` (see [Porting](#porting)). macOS is the second
platform today: both clocks are read with `clock_gettime`, the sleep is
a relative `mach_wait_until` over the time remaining, and the system
clock's error figure comes from `ntp_gettime`. On a platform with no
unslewed counter the two reads return the same clock, the line between
them is the identity, and everything built on it still works.

### Every other clock is a mapping against RAW

A source of time (a PHC bridge, a gPTP slave) keeps a line between its
domain and RAW: a rate and an offset, fitted from paired readings. It
presents that line as the `ClockSource` concept, in bare nanoseconds,
because the source does not know which `Clock` type its domain is. A
`ClockAdapter` gives it one. From then on conversions name the clock on
both sides and cannot be crossed by accident.

### A clock is known to within a bound

"Is the clock synchronized?" is a poor question, because the answer
changes the moment one protocol message is late while the clock itself
has barely moved. The API asks a different one: how far from true can
this clock be, at this instant?

A `ClockQuality` answers it:

```
uncertainty(now) = bound_at_sync + (now - synced_at) × drift_bound_ppb / 1e9
```

- `bound_at_sync` is the worst-case error at the last synchronization
  (a read bracket, a fit residual, what the upstream clock claimed).
- `synced_at` is when that was, on RAW.
- `drift_bound_ppb` is how fast the held rate may wander afterwards.
- `epoch` identifies the timeline. It changes when the clock itself
  becomes a different clock: a new grandmaster, a step. Times before
  and after are not comparable, however small the uncertainty.
- `time_source` says where the time ultimately comes from (the IEEE
  1588 `timeSource` values).

A source that is following its master refreshes the quality at every
sync. A source that loses its master does nothing special: it goes on
converting with the rate and offset it had, and its uncertainty grows.
This is coasting. With the default 15 ppm drift bound, a clock that was
within 200 ns at its last sync is within 15.2 µs one second later and
150.2 µs ten seconds later.

A default-constructed `ClockQuality` has never synchronized and claims
nothing (`UNBOUNDED_ACCURACY`).

### The user of the time decides

A source never says it is good enough. Each user has its own tolerance
and compares. A latency meter that needs 100 µs stops measuring about
six and a half seconds into a coast at 15 ppm; a media clock that tolerates 10 ms
carries on for eleven minutes. `AccuracyLimit` is that comparison, with
a record of how the clock has kept to the limit.

Two events stay hard: a clock that has never synchronized is unbounded,
and a change of `epoch` means whatever the user built on the old
timeline (an offset, a filter) starts over.

### Told the time

A function with a latency budget is told the time by its caller and
never reads a clock. The owner of a tick reads once, and everything it
calls receives that reading as a typed `time_point`. This is why
`ClockQuality::uncertainty()`, `AccuracyLimit::judge()` and the
conversions all take the instant as an argument: they read nothing, cost
only their arithmetic, and can be tested by handing them any instant.
The rule and its forms are in [TIME_POLICY.md](TIME_POLICY.md).

### Integers only

An absolute nanosecond count never goes into a `double`. A double holds
53 bits of integer, which is 104 days of nanoseconds; a TAI timestamp
is past 2^60, where adjacent doubles are 256 ns apart. Everything in
this header is 64-bit integer arithmetic, rounded toward the safe side
and saturating: `accumulated_drift()` rounds up, bounds add without
overflow, and a bound that cannot be represented becomes
`UNBOUNDED_ACCURACY`, which is inside no limit.

Times, deltas and rates are signed, so arithmetic on them has the sign
it has on paper, and signed overflow is undefined behaviour. A sum or a
difference that might not fit is therefore asked about before it is
made: `checked_add()` and `checked_subtract()` return the result, or no
value. A rate is an integer too (`ScaledRate`), and scaling a delta by
it is one multiply and a shift.

## Using the API

Everything below is in namespace `statusbar::realtime`, from
`#include "statusbar/realtime/realtime.hpp"`.

### Typed times

```cpp
MonotonicRawClock::time_point const t0 = read_monotonic_raw();
do_work();
Nanoseconds const took = read_monotonic_raw() - t0;   // same clock: a duration

GptpClock0::time_point const pts = GptpClock0::from_ns(wire_timestamp_ns);
// auto wrong = pts - t0;                             // does not compile: two clocks
```

A bare integer enters a domain through `Clock::from_ns()` and leaves
through `Clock::to_ns()`, and nowhere else. Those two calls are where a
reviewer looks: each one is a statement that "this number is a time on
that clock". Wire formats, system calls and log lines are the places
they belong.

`Clock<Tag>` has no `now()`. Most of these clocks need runtime state to
be read, and the two that do not are read with `read_monotonic_raw()`
and `read_monotonic()`, so every clock read in a program has a name that
can be searched for.

### The two local clocks and the sleep

| Call | Returns |
|---|---|
| `read_monotonic_raw()` | `MonotonicRawClock::time_point`: the reference, for timing |
| `read_monotonic()` | `MonotonicClock::time_point`: for sleeping only |
| `sleep_until_monotonic(deadline)` | 0 once the deadline has passed (at once, if it already had), `EINTR` when a signal cut the sleep short, or the `errno` of a failed sleep |

The `_ns` forms beside them (`read_monotonic_raw_ns()` and so on) are
the bare counts underneath, for the few places that hold integers.

### Sources and adapters

A source provides four calls, in bare nanoseconds:

```cpp
template <typename T>
concept ClockSource = requires(T const& t, int64_t ns) {
    { t.now_ns() } -> std::convertible_to<int64_t>;       // now, in the source's domain
    { t.to_raw_ns(ns) } -> std::convertible_to<int64_t>;   // source domain -> RAW
    { t.from_raw_ns(ns) } -> std::convertible_to<int64_t>; // RAW -> source domain
    { t.is_healthy() } -> std::convertible_to<bool>;       // is the mapping valid at all
};
```

A `QualifiedClockSource` adds `quality() -> ClockQuality`. A source
without it is still a source; it claims no accuracy.

The smallest source that means something is a domain that runs at RAW's
rate a fixed offset away. Real sources (`ptpclient::PtpTimeBridge`,
`gptp::GptpTimeBridge` in statusbar-avb) keep a fitted line and present
the same four calls.

```cpp
struct OffsetSource
{
    int64_t offset_ns{0};
    ClockQuality known{};

    auto now_ns() const noexcept -> int64_t { return read_monotonic_raw_ns() + offset_ns; }
    auto to_raw_ns(int64_t ns) const noexcept -> int64_t { return ns - offset_ns; }
    auto from_raw_ns(int64_t raw_ns) const noexcept -> int64_t { return raw_ns + offset_ns; }
    auto is_healthy() const noexcept -> bool { return known.is_bounded(); }
    auto quality() const noexcept -> ClockQuality { return known; }
};

OffsetSource source{.offset_ns = 1'000'000'000, .known = ClockQuality::exact()};   // a fixed offset is known exactly
ClockAdapter<GptpClock0, OffsetSource> gptp{source};   // the source must outlive the adapter

GptpClock0::time_point const now = gptp.now();
MonotonicRawClock::time_point const wake = gptp.to_raw(now + Nanoseconds{2'000'000});
GptpClock0::time_point const back = gptp.from_raw(wake);
```

The adapter is a copyable pointer to its source. It cannot be built from
a temporary.

`MonotonicRawClockAdapter` is the adapter for the reference itself: it
reads RAW, converts by identity, is always healthy and is exact.

### Times with their accuracy

`BoundedTime<ClockT>` is a `time` and an `accuracy`: the true time is
within `time ± accuracy`. The adapter's bounded forms carry the error
through a conversion and add the mapping's own:

```cpp
BoundedTime<GptpClock0> const now = gptp.now_bounded();
BoundedTime<MonotonicRawClock> const raw = gptp.to_raw(now);  // accuracy: now's plus the mapping's

if (now.within(Nanoseconds{100'000})) {
    // good to 100 µs
}
```

`adapter.accuracy_at(raw)` is the mapping's worst-case error at a told
RAW instant. It is `UNBOUNDED_ACCURACY` for a source that reports no
quality.

Bounds only ever add. Going gPTP to RAW to UTC adds the bridge's bound
and the system clock's bound, which is the right answer: the result can
be wrong by both.

A `BoundedTime` also says which timeline of its clock it is on, in
`epoch`: the `ClockQuality::epoch` of the mapping that made it. A time
on `CLOCK_MONOTONIC_RAW` is always on timeline 0, since RAW has only
one, and so is a time made by hand without one.

### Differences, and which came first

Subtracting two bounded times gives a `BoundedDeltaTime`
(`realtime_bounded_delta.hpp`): the difference, and an accuracy that is
the sum of the two:

```cpp
BoundedDeltaTime const transit = heard - sent;   // value: 2 ms, accuracy: sent's plus heard's
if (transit.within(Nanoseconds{2'000})) {
    report(transit.value);
}
BoundedTime<GptpClock0> const due = sent + transit;   // the errors add again; sent's timeline
```

The difference claims no accuracy when either time claims none, when
the two are on different timelines, or when it does not fit. Times on
different clocks do not subtract at all: it is a compile error.

With error bars, "which came first" has three answers. `order(a, b)`
returns `Order::before` or `Order::after` only when that holds whatever
the two errors are, and `Order::cannot_say` otherwise:

```cpp
if (order(deadline, now) == Order::before) {
    // late, whatever the errors are
}
```

### A line as a value

Every clock that is not RAW is known as a line against it: at this RAW
instant the other clock read that, and it runs at this rate against RAW.
`RawClockToClock<OtherClockT, RateT>` (`realtime_clock_line.hpp`) is
that line with its `ClockQuality`, as a plain value: trivially copyable,
`constexpr`, holding no pointer and no atomic, and reading no clock.

```cpp
RawClockToClock<GptpClock0> const line{
    .raw_anchor = sync_raw,        // the latest synchronization, on RAW
    .other_anchor = sync_gptp,     // what the gPTP clock read then
    .rate = *rate_ppb(2'000),      // it runs 2 ppm fast against RAW
    .quality = quality};

BoundedTime<GptpClock0> const media = line.to_other(raw_now);   // time, accuracy and timeline

ClockToRawClock<GptpClock0> const back = inverse(line);   // one division, once
BoundedTime<MonotonicRawClock> const launch = back.to_raw(presentation_time);
```

The rate is an integer, `ScaledRate<Shift>` (`realtime_scaled_rate.hpp`):
the ratio less one, times 2^Shift, in 32 bits. The shift is a template
argument, so each line pays for the range it needs and no more:

| Rate type | Step | Range | For |
|---|---|---|---|
| `RateOffset` (`ScaledRate<41>`) | 2^-41, 0.45 ppt | -975.6 to +976.6 ppm | a network clock; the form IEEE 802.1AS carries |
| `WideRateOffset` (`ScaledRate<34>`) | 2^-34, 0.058 ppb | -11.1 to +12.5 % | a clock a servo may hold far from nominal |
| `UnitRate` | none | exactly one | a ratio nobody measured |

A form holds only rates that have an inverse in it. Going back from a
slow clock takes a rate further from one than the clock's own (10 % slow
goes back 11.1 % fast), so the range ends a little sooner on the slow
side: at `MIN_SCALED`, the last rate whose inverse still fits. A value
outside the range cannot be made, so `inverse()` always answers and
every line has a way back.

`rate_ppb()` makes a rate from parts per billion, `rate_from_ratio()`
from a ratio a filter keeps in floating point, to the nearest step, and
`from_scaled()` from a scaled value off the wire. Each returns no value
for a rate outside the range; none truncates. `scale(delta, rate)` is
the delta times the ratio, rounded down, for a delta of up to 2^61 ns
(73 years) either way, and no value past that. A line built on
`UnitRate` stores no rate and multiplies nothing; what the unmeasured
ratio costs goes into the quality's `drift_bound_ppb`.

A conversion whose arithmetic would not fit returns the line's anchor
and `UNBOUNDED_ACCURACY`. It never returns a wrapped time that looks
like an answer.

The way back, `ClockToRawClock`, holds the inverse rate. Its bound is
the forward line's, widened by `inverse_error()`: one step of the rate
over the delta, and three nanoseconds for the roundings. Its result is
on RAW's one timeline, so it can be compared with any other RAW
instant.

Whoever follows the other clock makes a new line at each
synchronization and stores it in a `PublishedLine<LineT>`; a reader
loads one copy per cycle and converts with it. Neither blocks. The line
carries its quality in the same value, so a reader cannot pair one
line with another line's quality.

These types stand beside `ClockSource`, `ClockAdapter` and
`MonotonicRawLine`, which stay through 4.x and go in 5.0.0. New code
that needs a conversion takes a line, and a timer can be laid on one
(see "On a line" below).

### Judging a clock

```cpp
AccuracyLimit limit{Nanoseconds{100'000}};   // this user tolerates 100 µs

// once per tick, with the tick's own RAW reading:
AccuracyVerdict const verdict = limit.judge(gptp.quality(), raw_now);
if (verdict.timeline_changed) {
    restart_my_filter();       // what was built on the old timeline does not carry over
}
if (!verdict.usable) {
    return;                    // skip this measurement; the clock is not known well enough
}
```

`judge()` is told the instant and reads no clock. `limit.record()`
gives the count of excursions, the time spent outside the limit, the
changes of timeline and the largest error seen while usable, for the
user's report. This is what a user writes in place of an
`is_synchronized()` check.

### The system clock: UTC and TAI

`read_utc()` reads the system clock as a `UtcClock` time. It is stepped
and slewed by whatever disciplines it, so it is never a timing
reference; it is how absolute time is learned, and it is related to RAW
by reading the two together.

The operating system keeps a worst-case error for its clock, which the
time daemon sets at each update. `read_system_clock_error()` returns it
as a `ClockErrorReport` (`adjtimex` on Linux, `ntp_gettime` on macOS).
Between updates the
Linux kernel grows that figure at 500 ppm, which is the largest
frequency correction it can apply and far looser than a real
oscillator: one second without the time server costs 500 µs of claimed
accuracy. (The tracker tells the kernel's own growth from an update by
the time daemon by that figure. It is `Config::growth_per_second`,
Linux's by default for the system clock.)

`ClockQualityTracker<Clock>` (`realtime_clock_quality_tracker.hpp`) is
one tracker for every clock. It is told a reading of the clock, the RAW
instant it belongs to, and a `ClockErrorReport` from whatever keeps the
clock on its source. It takes the keeper's figure at each update as the
bound at that instant and grows it at the drift the deployment
configures. `ClockReporting<Clock>` says how a clock's keeper behaves,
and the system clock's is the one the library knows:
`UtcClockQualityTracker` is `ClockQualityTracker<UtcClock>`, and it can
do its own reading.

```cpp
UtcClockQualityTracker utc_quality{
    UtcClockQualityTracker::Config{.drift_bound_ppb = 5'000, .time_source = TimeSource::gnss}};

// at the owner's sampling rate (once a second is plenty; it is a system call):
utc_quality.sample();

BoundedTime<UtcClock> const utc = utc_quality.read_bounded();
if (utc.within(Nanoseconds{3'000'000})) {
    TaiClock::time_point const tai = to_tai(utc.time);   // exact: a constant offset
}
```

A clock held by something else, such as a hardware clock on a servo,
has the same tracker and is given its two reads. A keeper that does not
age its own figure (the default for a clock nobody described) vouches
for it at every report, so each report it gives while synchronized is an
update; it must report itself unsynchronized when it loses its source.

```cpp
ClockQualityTracker<GptpClock<0>> phc_quality{{.drift_bound_ppb = 10'000, .time_source = TimeSource::ptp}};

phc_quality.sample(read_phc, read_servo_report, 3);    // the best of three bracketed reads
BoundedTime<GptpClock<0>> const now = phc_quality.read_bounded(read_phc);
```

The reads are checked by type: a function that reads another clock does
not compile there.

A read of anything has an error of its own: it took time, and the
instant the value belongs to lies somewhere in that time. A thread
put aside in the middle of the read makes that time long. Two reads of
RAW around the read measure it (`realtime_clock_sample.hpp`):

- `raw_between(before, after)` is the bracket alone: a
  `BoundedTime<MonotonicRawClock>` at the middle of the two reads, known
  to half their distance. It says when anything between two RAW reads
  happened: a clock read, a register latched, a frame handed over. An
  interrupted thread shows as a wide accuracy and not as a time that is
  quietly late.
- `RawSample<Value>` is a value of any type with that instant: a
  hardware timestamp register, a performance counter, a struct of
  several. `raw_sample_between(before, value, after)` is told its three
  readings. `read_raw_sample(read, tries)` makes them: with more than
  one try the RAW read that ends one bracket begins the next, and the
  value with the narrowest bracket is kept (`better_sample()`), so one
  interrupted read costs nothing. The count of tries is the caller's and
  fixed: nothing waits for a good one.
  `take_raw_sample(read_raw, read, tries)` is the same loop with both
  reads given by the caller, which is how its tests play it a list of
  made-up readings.
- `ClockSample<Clock>` is a `RawSample` of a clock's `time_point` with
  how well the clock is known added: `clock_sample_of(sample, quality)`
  gives the RAW instant, and the reading with half the bracket added to
  the clock's own accuracy there. That pair is what a line from RAW to
  the clock is anchored on. `clock_sample_between()`,
  `take_clock_sample()` and `read_clock_sample(read, quality, tries)`
  are the two steps in one, for any clock with a read function:
  `read_utc` for the system clock, `read_monotonic`, or a PHC's.

A caller that cannot use a wide sample refuses it with `within(limit)`.

```cpp
RawSample<uint32_t> const latched = read_raw_sample(read_timestamp_register, 3);
if (latched.when.within(Nanoseconds{2'000})) {
    // latched.value was in the register at latched.when.time, give or take 2 us.
}

ClockSample<UtcClock> const sample = read_clock_sample(read_utc, utc_quality.quality(), 3);
if (sample.reading.within(Nanoseconds{3'000'000})) {
    // sample.raw and sample.reading.time are one instant on two clocks.
}
```

A step of the system clock is a new `epoch`. The type `UtcClock` names
the timescale only: whether a local GPS receiver or a distant NTP server
disciplines the clock is `ClockQuality::time_source`, and how well it is
known is the bound.

`TAI_MINUS_UTC` is 37 s, in force since 2017, and is a constant in the
code. Leap seconds have been ended: UTC is continuous from 20 May 2027
([28th CGPM, Resolution 5](https://www.bipm.org/en/cgpm-2026/resolution-5)),
and none is due before then.

### Reaching a RAW deadline

Linux sleeps to a `CLOCK_MONOTONIC` instant and cannot sleep to a RAW
one, so a RAW deadline is reached in two steps: a sleep to just before it, then a spin on RAW.
`MonotonicLine` is the line between the two clocks, a
`RawClockToClock<MonotonicClock, WideRateOffset>`: wide, because
phc2sys may rail `CLOCK_MONOTONIC` 10 % away from RAW. One writer tells
a `MonotonicLineTracker` paired readings of both clocks, and it
publishes the line whole with its quality; any thread loads a copy
without a lock.

```cpp
PublishedLine<MonotonicLine> published{MonotonicLine{}};
MonotonicLineTracker tracker{published, MonotonicLineConfig{}, MonotonicLineTracker::DEFAULT_WINDOW};
(void)tracker.push(pair, bracket);           // a refused fit leaves the line as it stood

MonotonicLine const line = published.load();
MonotonicRawClock::time_point const raw_now = read_monotonic_raw();
Nanoseconds const early =
    sleep_margin(line, deadline, raw_now, MonotonicLineConfig{}.sleep_rate_margin_ppb) + Nanoseconds{50'000};
(void)sleep_until_monotonic(line.to_other(deadline).time - early);
while (read_monotonic_raw() < deadline) {
}                                            // the last stretch, on the reference
```

The line only has to be good enough that "early" really is early; the
spin does the rest. `sleep_margin()` is how much earlier to aim so that
it is: the line's misfit when it was fitted plus the slew it could have
accrued since. A line that goes unsampled asks for a longer and longer
spin, so sample it (the timer does, every 100 ms by default).

`MonotonicRawLine` and `MonotonicRawTracker` are the retiring form of
the same line, with the rate as parts per billion and the quality kept
apart. Both trackers fit through the same code and agree to within a
step of the rate. A timer feeds both from each reading and sleeps by
the new one: `monotonic_line()` is the line it sleeps by, `raw_line()`
the old form, kept until 5.0.0.

You rarely write this yourself. `Timer` does it for every wake.

### With a timer

`Timer<ClockAdapterT>` keeps its schedule in the adapter's domain and
always waits and measures on RAW. Its callback is told the wake:

```cpp
using GptpAdapter = ClockAdapter<GptpClock0, OffsetSource>;

Timer<GptpAdapter> timer{
    TimerConfig{.name = "media", .period_ns = 125'000, .cpu = 3},
    [](TimerEvent<GptpClock0> const& ev, stats::AtomicWakeStats::Snapshot const&) {
        if (!ev.scheduled.within(Nanoseconds{1'000'000})) {
            return;            // an unbounded accuracy is within no limit, so it stops here too
        }
        // ev.scheduled.time: the gPTP instant this wake was scheduled for
        // ev.wake_raw:       the RAW instant the callback was entered
        // ev.error:          how late (positive) or early the wake was
        // Tell both times down. Read no clock in here.
    },
    GptpAdapter{source}};
timer.start();
```

| `TimerEvent` member | Meaning |
|---|---|
| `scheduled` | The scheduled wake, a `BoundedTime` on the schedule's clock |
| `scheduled.time` | The scheduled instant |
| `scheduled.accuracy` | Worst-case accuracy of the schedule at this wake |
| `scheduled.epoch` | The adapter's `ClockQuality::epoch` the grid is laid on |
| `error` | Wake error as a duration, positive when late |
| `wake_count` | The cycle number: the adapter's time over the period |
| `skipped_counts` | Wakes missed before this one |
| `wake_raw` | The RAW instant the callback was entered |

A timer on a qualified adapter waits for the first bounded quality and
then keeps its schedule while the source coasts, telling each wake the
accuracy. When `scheduled.epoch` differs from the wake before, the clock
moved to another timeline and the grid was laid again: `scheduled.time`
and `wake_count` are not comparable with the earlier ones.

### On a line

`LineClock<Clock, Rate>` points at a `PublishedLine` of a
`RawClockToClock` and converts both ways with the bound of each
answer: `from_raw(raw)` is the line's `to_other(raw)`, and
`to_raw(time)` goes back through the inverse made from the line. Each
answer loads the whole line once, so a time, its accuracy and its
timeline come from one line. It has no `now()`: whoever holds it reads
RAW, or is told it, and converts. It refuses a temporary line.

```cpp
PublishedLine<RawClockToClock<GptpClock0>> published{RawClockToClock<GptpClock0>{}};
// the writer stores a new line at each synchronization

LineClock<GptpClock0> const gptp{published};
BoundedTime<GptpClock0> const now = gptp.from_raw(raw_now);

Timer<LineClock<GptpClock0>> timer{config, on_wake, gptp};
```

`Timer`, `TimerSchedule` and `AnyTimer` take a `TimerClockType`: an
adapter, or a line clock. On a line clock the schedule goes by the
line's quality as it does on a qualified adapter: it waits for the
first bound, tells each wake its accuracy, and lays the grid again
when the line moves to another timeline. The timer reads RAW at the
start of its loop and converts it, where it asks an adapter for
`now()`.

`realtime_retiring_forms_test.cpp` uses the old forms the way code
outside these repositories does. Nothing in it changes before 5.0.0,
so a failure there is a client of the old forms broken.

`scheduled_time`, `accuracy`, `timeline` and `scheduled_time_ns()` are
the old forms of `scheduled.time`, `scheduled.accuracy`,
`scheduled.epoch` and `ClockT::to_ns(scheduled.time)`. A timer fills
both. An event built by hand has only the members its maker set: the old
ones and `scheduled` are not read from each other, so an event built
from the old members claims no accuracy in `scheduled`. The next major
release removes the old forms, and a build with
`ENABLE_DEPRECATED_API=OFF` has none of them.

`Timer<>` with no adapter argument schedules on RAW itself.

## What depends on the hardware

No accuracy in this API is a property of the code. Each bound is built
from figures, and the figures belong to the machine, the operating
system and the deployment. All of them are set at run time; the defaults
are cautious and claim nothing about the hardware.

| Figure | Whose it is | Where it is set | Default |
|---|---|---|---|
| Drift while coasting | The oscillator and its temperature range | `ClockQuality::drift_bound_ppb`, filled by each source from its configuration: `UtcClockQualityTracker::Config::drift_bound_ppb`, and in statusbar-avb `BridgeSamplingParams::holdover_drift_ppb` and `GptpTimeBridge::holdover_drift_ppb` | 15 ppm |
| Fixed error | The hardware between the time source and the reading: PHY latency asymmetry, timestamp granularity, a receiver's pulse offset and cable, a path taken as symmetric | `UtcClockQualityTracker::Config::fixed_error`, and in statusbar-avb `BridgeSamplingParams::fixed_error_ns` and `GptpTimeBridge::fixed_error_ns` | 0 |
| Bound at each sync | Measured on the running machine | Not set: the fit's worst miss plus half the bracket of the paired read, with the fixed error added | |
| The limit | Each user of the time | `AccuracyLimit` | |
| Wake margins | The machine's scheduling latency | `TimerConfig::raw_spin_guard_ns`, `busy_wait_threshold_ns`, `raw_line_sample_interval_ns` | 50 µs, 200 µs, 100 ms |
| How the system treats its clocks | The operating system | `MonotonicLineConfig` (`drift_bound_ppb`, `sleep_rate_margin_ppb`, `max_rate_ppb`), reached through `TimerConfig::raw_line_drift_bound_ppb` and `raw_line_sleep_rate_margin_ppb`; `ClockQualityTracker::Config` (`growth_per_second`, `step_rate_ppb`, `step_margin`), with `ClockReporting<UtcClock>` for the system clock | Linux's |
| TAI − UTC | Nobody's | A constant, 37 s | |

The fixed error deserves a word. A bound built from measurements
contains what the measurements scatter by. It cannot contain an error
that is the same every time: a fit through readings that are all 80 ns
late is a perfect fit. Such errors come from the hardware, are found on
a bench or in a data sheet, and are told to the source that suffers
them. Leaving the figure at zero is a claim that there is none.

```cpp
UtcClockQualityTracker utc_quality{UtcClockQualityTracker::Config{
    .drift_bound_ppb = 2'000,              // a temperature-compensated oscillator in a steady room
    .time_source = TimeSource::gnss,
    .fixed_error = Nanoseconds{250}}};     // the receiver's pulse offset and its cable

// On an operating system that corrects its clock by no more than 100 ppm:
MonotonicLineTracker tracker{published, MonotonicLineConfig{.drift_bound_ppb = 100'000}, MonotonicLineTracker::DEFAULT_WINDOW};
```

The tools in statusbar-avb expose the hardware figures as options
(`--ptp.holdover_drift_ppb` and `--ptp.fixed_error_ns` for the PHC link,
the same pair for the gPTP slave and for the system clock), so a
deployment states them in its configuration file.

## Rules of use

- Time with `MonotonicRawClock`. Sleep with `MonotonicClock`. Never the
  other way round.
- Read a clock once per tick, at the owner of the tick, and tell that
  reading down as a typed `time_point`.
- `from_ns()` and `to_ns()` only at a real boundary: a wire format, a
  system call, a log line.
- Never put an absolute nanosecond count in a `double` or a `float`.
  Subtract in integers first; a short difference may be floating point.
- Compare a time with its limit through `ClockQuality::within()`,
  `BoundedTime::within()` or an `AccuracyLimit`. Do not invent a
  "synchronized" flag.
- Treat a change of `epoch` (a `TimerEvent`'s `scheduled.epoch`, or
  `AccuracyVerdict::timeline_changed`) as a different clock. Do not
  subtract across it. Two `BoundedTime`s subtracted across it give a
  difference with no accuracy.
- Add or subtract times that came from outside (a wire format, a
  configuration file) with `checked_add()` and `checked_subtract()`.
- Configure the drift bound from what the deployment knows about its
  oscillator and its temperature range. 15 ppm
  (`DEFAULT_HOLDOVER_DRIFT_PPB`) is the figure when it knows nothing.
- Tell each source the fixed error of its hardware. A measured bound
  does not contain it.
- Durations are shared across domains on purpose. A `Nanoseconds` value
  is not tied to a clock; a `time_point` is.

## Testing with made-up time

Because nothing here reads a clock unless its name says so, the whole
model runs on instants a test invents:

```cpp
ClockQuality const q{
    .synced_at = MonotonicRawClock::from_ns(1'000'000'000),
    .bound_at_sync = Nanoseconds{200},
    .epoch = 1,
    .drift_bound_ppb = 15'000,
    .time_source = TimeSource::ptp};

EXPECT_EQ(q.uncertainty(MonotonicRawClock::from_ns(2'000'000'000)), Nanoseconds{15'200});
EXPECT_TRUE(q.within(Nanoseconds{100'000}, MonotonicRawClock::from_ns(2'000'000'000)));
EXPECT_FALSE(q.within(Nanoseconds{100'000}, MonotonicRawClock::from_ns(11'000'000'000)));
```

Each tracker has a told form (`MonotonicLineTracker::push()` has no
other), and the asking one beside it where it reads the clocks itself
(`TimerBase::tell_lines()` beside the timer's own sampling,
`MonotonicRawTracker::push()` beside `sample()`,
`ClockQualityTracker::observe()` beside `sample()`,
`raw_sample_between()` and `take_raw_sample()` beside
`read_raw_sample()`, `clock_sample_between()` and `take_clock_sample()`
beside `read_clock_sample()`), and the timer's
arithmetic is `TimerSchedule`, which is told the time and has no thread.
A line, a rate and a bounded difference are values, so most of what
they claim is a `static_assert`.
A unit test never sleeps and never asserts how long something took.

## Porting

`realtime_clock.hpp` includes no operating-system header. The platform
is named in one file per platform, which implements five functions: `read_monotonic_raw_ns()`, `read_monotonic_ns()`,
`sleep_until_monotonic_ns()`, `read_utc_ns()` and
`read_system_clock_error()`. The build picks the file with
`STATUSBAR_REALTIME_CLOCK` (`cmake/platform_choices.cmake`), so a port is
a new file and a new choice, with no preprocessor test in shared code.
`realtime_clock.cpp` serves Linux, with `clock_gettime`,
`clock_nanosleep(TIMER_ABSTIME)` and `adjtimex`, and Darwin, with
`clock_gettime`, `mach_wait_until` and `ntp_gettime`.
`realtime_clock_zephyr.cpp` reads the kernel's 64-bit cycle counter, or
its uptime where the timer has no such counter, sleeps with `k_sleep()`,
and reports its UTC clock as not synchronized. Where the platform
has no absolute sleep the wait is relative, over the time remaining on
entry. Where it has no `CLOCK_MONOTONIC_RAW`, both reads return
`CLOCK_MONOTONIC`.

One platform difference shows through: across a system sleep both local
clocks keep counting on macOS and both stop on Linux. They always agree
with each other on that, which is what the line between them needs.

## Where things are

- `realtime_clock.hpp`: `Clock<Tag>` and the clock aliases,
  `Nanoseconds`, the clock reads and the sleep, `accumulated_drift()`,
  `checked_add()` and `checked_subtract()`, `ClockQuality`,
  `BoundedTime`, `ClockSource`, `ClockAdapter`,
  `MonotonicRawClockAdapter` and the concepts.
- `realtime_bounded_delta.hpp`: `BoundedDeltaTime`, the difference and
  the sum of bounded times, `Order` and `order()`.
- `realtime_scaled_rate.hpp`: `ScaledRate`, `RateOffset`,
  `WideRateOffset`, `UnitRate`, `rate_ppb()`, `rate_from_ratio()`,
  `from_scaled()`, `scale()`, `inverse()`, `inverse_error()`.
- `realtime_clock_line.hpp`: `RawClockToClock`, `ClockToRawClock`,
  `inverse()` of a line, `PublishedLine`, `LineClock` and the
  `LineClockType` concept.
- `realtime_clock.cpp`, `realtime_clock_zephyr.cpp`: the
  platform's clock code, one file per platform.
- `realtime_monotonic_line.hpp`: `MonotonicLine`,
  `MonotonicLineTracker`, `MonotonicLineConfig`, `sleep_margin()`.
- `realtime_monotonic_raw_line.hpp`: `MonotonicRawLine` and
  `MonotonicRawTracker`, the retiring form.
- `realtime_monotonic_fit.hpp`: the fit both trackers use.
- `realtime_clock_sample.hpp`: `raw_between()`, `RawSample`,
  `raw_sample_between()`, `better_sample()`, `take_raw_sample()`,
  `read_raw_sample()`, `ClockSample`, `clock_sample_of()`,
  `clock_sample_between()`, `take_clock_sample()`,
  `read_clock_sample()`.
- `realtime_clock_quality_tracker.hpp`: `ClockQualityTracker`,
  `ClockReporting`, `UtcClockQualityTracker`.
- `realtime_accuracy_limit.hpp`: `AccuracyLimit`, `AccuracyVerdict`,
  `AccuracyRecord`.
- `realtime_timer*.hpp`: `Timer`, `TimerSchedule`, `TimerEvent`.
- [REALTIME_MODULE.md](REALTIME_MODULE.md): the whole module.
- [TIME_POLICY.md](TIME_POLICY.md): which clock is for what, and the
  "told the time" rule.
