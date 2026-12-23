[← back to module index](README.md)

# Time handling policy

How statusbar code reads, carries and compares time, in every repository
(core, avb, audio, atdecc-control). The types live in core's
[`realtime`](REALTIME_MODULE.md), [`net`](NET_MODULE.md) and
[`sm`](SM_MODULE.md) modules.

## Summary

- Every time value has a type that names its clock. Mixing two clocks does
  not compile; crossing from one to another is an explicit conversion at
  the edge.
- Measure and schedule against the **raw monotonic clock**. Nothing adjusts
  its rate, so a second on it is a second.
- Sleep on the **monotonic clock**, the one the OS can sleep on: aim early,
  then spin on the raw clock to the deadline.
- Protocol state machines run on the **control-plane clock**. Their timers
  are hundreds of milliseconds, so a small rate adjustment does no harm.
- **gPTP time** is the network's shared reference, not a media clock. Each
  AVB media clock is its own clock, described against gPTP: AVTP
  presentation times, CRF timestamps and launch times are gPTP instants,
  and a media clock's rate is measured against gPTP. One network can carry
  many media clocks. gPTP is reached from the raw clock through a bridge,
  never read on a hot path.
- **UTC and TAI** are wall-clock time: for output, and for the uses that tie
  a media clock to a timescale instead of to gPTP. They carry how well they
  are known. A bare wall-clock count is never compared with another clock.
- **A function with a latency budget is told the time by its caller.** Only
  the owner of a tick reads a clock, once per tick.
- **A measurement can be wildly wrong, not only inaccurate.** Whatever
  takes one checks that it is plausible. One that is not is treated as if
  it had never come; only a run of them changes any state.
- **Tests tell functions the time.** A unit test never sleeps and never
  checks how long something took.

## The clocks

| Role | Type | Use |
|---|---|---|
| Raw monotonic | `realtime::MonotonicRawClock` | The timing reference: every stamp, deadline, interval and measurement. |
| Monotonic | `realtime::MonotonicClock` | Sleeping only. A sleep to a raw deadline goes through `realtime::MonotonicLine`, the line from raw to monotonic. Never time anything with it. |
| Control plane | `sm::Clock` / `sm::TimePoint` (`std::chrono::steady_clock`) | ADP, ACMP, AECP, MRP, gPTP port state and the `net::MessageReactor` that drives them. Leave it as it is; do not switch it to raw. |
| gPTP / PHC | `realtime::GptpClock<N>`, PHC nanoseconds | The network's shared reference that media clocks are described against: AVTP presentation times, CRF timestamps and launch times are gPTP instants. gPTP is not itself a media clock. Reached through a bridge (`gptp::GptpTimeBridge`, `ptpclient::PtpTimeBridge`). |
| UTC, TAI | `realtime::UtcClock`, `realtime::TaiClock` | The system clock's timescale and TAI, 37 s apart (`realtime::to_tai()`). Wall-clock output, and media clocks tied to a timescale instead of gPTP, such as two sites joined over a WAN, each disciplined by local GPS. How well it is known is a `realtime::ClockQuality`, whatever disciplines it (local GPS, distant NTP). |
| Wall clock as a bare count | `int64_t` | Output only: log lines, LTC, scene stamps. Code that relates it to raw reads it as `UtcClock` with its quality (`realtime::UtcClockQualityTracker`). |

Each role is a distinct `Clock<Tag>` with its own `time_point`.

### On each platform

`STATUSBAR_REALTIME_CLOCK` (`posix` or `zephyr`) picks the source file
that reads the clocks; the header is the same for both.

| Role | Linux | macOS | Zephyr |
|---|---|---|---|
| Raw monotonic | `CLOCK_MONOTONIC_RAW` | `CLOCK_MONOTONIC_RAW` | the 64-bit cycle counter, or kernel uptime ticks without one |
| Monotonic | `CLOCK_MONOTONIC`, slewed by NTP and phc2sys | `CLOCK_MONOTONIC`, slewed | the same reading as raw: Zephyr keeps one local count |
| Sleep to a deadline | `clock_nanosleep(TIMER_ABSTIME)` | relative `mach_wait_until` | `k_sleep` |
| Control plane (`steady_clock`) | `CLOCK_MONOTONIC` | `CLOCK_MONOTONIC_RAW` (libc++) | the kernel's monotonic count |
| UTC | `CLOCK_REALTIME` | `CLOCK_REALTIME` | the kernel's realtime clock, which counts from boot until something sets it |
| Through a system sleep | raw and monotonic both stop (`CLOCK_BOOTTIME` does not) | raw and monotonic both keep counting | our boards do not sleep |

The sleep row is what each system's `clock_gettime` manual page says; we
have not measured it on every OS version.

Two rules follow from the table:

- A "monotonic" instant for a sleep or a line comes from
  `realtime::read_monotonic()` (`read_monotonic_ns()` for a bare count),
  never from `steady_clock`: on macOS `steady_clock` is the raw clock.
- All sleeping goes through `realtime::sleep_until_monotonic()`
  (`sleep_until_monotonic_ns()`). On macOS, Mach's own counter
  (`mach_absolute_time`, `CLOCK_UPTIME_RAW`) stops while the machine sleeps,
  so it never carries an absolute deadline.

## Told the time

**A bounded function is told the time by its caller. It never asks a clock.**

Bounded means anything with a latency budget: a media tick, an RX drain, a
state-machine action, a frame handler, a conversion. The caller owns the
tick and reads the clock once; everything below receives that reading as a
signed, typed `time_point` of the right clock and passes it on.

Why: a clock read costs a call and a cache miss, and one per tick is the
budget. Reads scattered through callees are unbudgeted, give one tick two
different "nows", and cannot be set by a test. A told function is
deterministic and its cost is its own.

What a told function looks like:

- **The told form is the API:** `rx_start(RxTimePoint now)`,
  `drain_rx(GptpClock0::time_point gptp_now, RxTimePoint rx_now)`,
  `process_audio(TimePoint time, MonotonicRawClock::time_point raw_now)`,
  `handle_event(ctx, event, TimePoint now)`.
- **An asking twin only where a real caller owns no tick.** `rx_start()`
  reads the RX clock once and forwards; a reactor adapter that drains a port
  from `on_ready` reads raw once per pass. It is documented as a
  convenience, never as the API.
- **No default argument reads a clock.** `start(reactor, TimePoint now)`
  has no default. A caller with a time tells it. A tool reacting to a
  keypress reads its clock at the call, where the read shows. A test names
  a fixed instant. Through 4.1.4, 56 declarations defaulted `now` to
  `Clock::now()`, and a unit test that left the argument out read the real
  clock without saying so.
- **A destructor is told no time.** One that has to stop a running object
  stops it at the latest time the object was told, which the object keeps
  for that one use. It reads no clock.
- **Callbacks fired from a state machine carry its time.** A handler stashes
  the time it was told (`last_event_time_`) and passes it to each hook:
  `on_connect(idx, stream, mac, now)`, `on_talker_listener(id, ready, now)`,
  `AemCommandResult::at`.
- **A wake is told on every clock its consumer needs.** Core's timer reports
  each wake as a `realtime::TimerEvent<ClockT>`: `scheduled` (one
  `BoundedTime`: the scheduled instant `time`, its `accuracy`, and `epoch`,
  the timeline the schedule is laid on), `error`, `wake_count` (the cycle
  number, which is the adapter's time over the period and not a count
  from 1), `skipped_counts` and `wake_raw` (the raw instant the callback
  was entered). avb's media tick runs on a timer of its own,
  `ptpclient::PtpTimer`, whose schedule is on the PHC's clock. It tells
  each wake as a `TimerWakeInfo`: `scheduled_time` and `actual_time` (gPTP
  instants), `error`, `wake_count` (there a count of wakes), `actual_raw`
  (the raw reading `actual_time` was converted from) and `spin_headroom`.
  The tick tells `actual_time` to the talkers and `actual_raw` to the
  transmit gate and the RX drain, and nothing under it reads a clock.
- **Control-plane adapters take the reactor's count.** `net::Pollable`
  gets `on_ready(int64_t now_ns)` / `tick(int64_t now_ns)` on the
  reactor's clock; the handler wraps it once into `sm::TimePoint` and tells
  it down.

## Measurements that cannot be right

**Check that a measurement is plausible before using it. One that is not is
treated as if it had never come.**

Every time measurement has two kinds of error:

- **Inaccuracy** is expected, and it has a size: a clock's resolution, the
  time a read took, jitter on the wire. A bound (`Accuracy`,
  `ClockQuality`) carries it, and filters average it down.
- **A wrong value** has no size. It can be off by a millisecond, an hour or
  a year. A bound does not cover it, and one of them can ruin an average.

Wrong values come from places we do not control: a timestamp unit that
returns the stamp of another frame, a driver that reads the two halves of a
counter around a carry, a race between an interrupt and a register read, a
thread stopped between two reads that belong together, a peer that sets its
clock or has a bug of its own. They are rare, they pass every test on the
bench, and they do arrive in a system that runs for months. We cannot fix
most of the causes, so the code that takes a measurement has to survive
them.

### The rules

1. **Say what is plausible, and where the limit comes from.** Good sources
   are a standard's limit, physics (an oscillator is off by parts per
   million, not percent; a cable has a longest length), or what the last
   good values predict. Leave room for inaccuracy: a measured delay a little
   below zero is an ordinary error on a short cable, not a wrong value. And
   leave room for silence: after an hour with no measurement, a timestamp an
   hour on is right. Compare the change with the time that went by on our
   own clock.
2. **Ignore all of an implausible measurement.** It is not used, not
   published, not averaged in, and above all **not kept as the last
   value**. A wrong value kept as the reference makes every good one after
   it look wrong.
3. **One changes no state.** A lock, a "capable" flag or a chosen source
   stays as it was after a single bad measurement.
4. **A run is information.** Several in a row that agree with each other
   mean the world has changed: the clock was set, the peer was replaced.
   Several that agree with nothing mean the source has failed. The length of
   the run is a named figure (three is common), or the one the standard
   gives.
5. **There is always a way back.** A monitor compares with its own last good
   state, and that state can be the part that is wrong. After the run it
   starts again from the new values. A monitor that can refuse good
   measurements for ever is worse than none.
6. **Coast while in doubt.** Keep the last good rate and offset, and let the
   bound grow (`ClockQuality` does this). The user of the time compares the
   bound with what it needs and decides when it is no longer good enough. In
   a deployed system that is often much later, and safer, than a fixed
   timeout.
7. **Leave a trace.** Count what was refused, where a person can read it.
   Ignored measurements that nobody can see hide failing hardware.
8. **Guard the arithmetic first.** A value from the network or a device can
   be anything its bits can hold. Check its range, or use the checked
   operations (`checked_subtract()`), before taking a difference, so that
   the plausibility check itself cannot overflow.

### Ways to do it

Use the simplest one that fits. They combine well.

| Mechanism | Good for | Used in |
|---|---|---|
| Fixed limits | A quantity with a known range: a link delay, a rate in parts per million | `MonotonicLine`: a fit whose rate is out of range is refused and the line stays |
| Limit on the change from the last good value | A timeline that moves on steadily | `ClockQualityTracker`: tells a step of the clock from a slew |
| Several tries, keep the best | A read that can be interrupted | `read_clock_sample()`: keeps the try with the narrowest bracket |
| Median of a few | Lone spikes, when no model is at hand and a little delay does no harm | |
| Kalman filter with a gate on the innovation | A clock's phase and rate, where the filter knows how far off a measurement may be | avb's `KalmanRatioTracker` |
| A second source | Values that look plausible and are still wrong | |

The innovation is the difference between what a Kalman filter predicted and
what was measured. The filter also knows how large that difference should
be, so the gate narrows as the clock becomes better known. **The filter does
not refuse anything without the gate:** a plain Kalman update takes a wild
value in with the same weight as a good one. The gate needs rule 5 as well.
A filter that has become too sure of itself refuses good values, so
`KalmanRatioTracker` widens its uncertainty after a run of refusals and
follows the clock again.

### Testing it

Tell the code good measurements with a wrong one among them, and check that:

- one wrong value, high and low, near the limit and at the extremes of its
  type, leaves the result as if it had not been there;
- wrong values with good ones between them never add up to a run;
- a run does change the state, at the count it should and not before;
- a real change is followed, and good values are taken again after it.

## Contracts worth knowing by name

- **RX timestamps** (`net_ethernet_port.hpp`): `RxClock` is the raw clock
  and is not configurable. A backend whose kernel or driver stamps the
  frame (`PACKET_MMAP`, the macOS BPF reader, Zephyr) keeps that stamp and
  uses the told `RxTimePoint` only when there is none. A drain loop reads
  `rx_clock_now()` once per pass and tells it to every `rx_start(now)`.
- **Deadlines are raw, sleeps are monotonic.** `realtime::Timer` and
  `PtpTimeBridge::sleep_until_ptp` plan a raw deadline, sleep to an early
  monotonic target through the line from raw to monotonic, then spin on raw.
- **The gPTP bridge is told its anchor.**
  `GptpTimeBridge::update_from_anchor(sync_rx_raw, tx_master)` takes the
  Sync's arrival as a raw instant (read once on receive and carried to its
  FollowUp) and the FollowUp's master time. Reading raw at the call would
  pair the master time with the FollowUp's processing time. The typed form
  is the API; `anchor_at()` beside it takes the same pair as bare
  nanosecond counts. The conversions
  (`to_gptp`, `from_gptp_rated`) are told an instant and read nothing.
- **The gPTP slave's bridge clock is raw**, with no option to choose
  another (`statusbar-gptp-slave --no-bridge` turns the bridge off).

## Known outlier

- `bpf::BpfDevice` on Linux (`BpfDeviceLinux::receive_pdus()` in
  `bpf_device_linux.cpp`) stamps each frame it reads with one user-space
  `CLOCK_MONOTONIC` reading. On macOS, `BpfDeviceDarwin` reads the raw
  clock once for each batch and hands it on beside each frame's kernel
  `bh_tstamp`. The capture tools that use it compare its stamps only with
  each other. It predates this policy. It is the only call of
  `clock_gettime(CLOCK_MONOTONIC)` in core outside the `realtime` module:
  `git grep -n 'CLOCK_MONOTONIC[,)]' -- statusbar` lists that line and
  files of `realtime`, and nothing else.

## Checklist for new code

1. Which clock is this time on? Use its typed `time_point`, not an
   `int64_t`, unless it leaves the process or the reactor handed it over.
2. Who owns the tick? That caller reads the clock once; everything below is
   told.
3. Does it fire callbacks from a state machine? Pass them the told time.
4. Is there a clock read in a bounded path? It must be the tick owner's one
   read, or the documented asking twin of a told form.
5. Does a sleep aim at a raw deadline? Go through the `MonotonicLine`,
   wake early, spin on raw.
6. Is it a measurement? Say what is plausible, ignore what is not, and make
   sure that good values are always taken again in the end.
7. Test it by telling it a time. A test that has to mock a clock is testing
   a function that asks.
8. A unit test never sleeps and never asserts how long something took. If
   it seems to need a thread running for a while, split the arithmetic from
   the thread (as `TimerSchedule` is split from `Timer`) and tell the
   arithmetic its instants.
