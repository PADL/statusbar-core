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
- **Tests tell functions the time.** A unit test never sleeps and never
  checks how long something took.

## The clocks

| Role | Type | Use |
|---|---|---|
| Raw monotonic | `realtime::MonotonicRawClock` | The timing reference: every stamp, deadline, interval and measurement. |
| Monotonic | `realtime::MonotonicClock` | Sleeping only. A sleep to a raw deadline goes through `realtime::MonotonicRawLine` (`monotonic = rate * raw + offset`). Never time anything with it. |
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
  each wake as a `realtime::TimerEvent<ClockT>`: `scheduled` (the scheduled
  instant with its accuracy and its timeline, one `BoundedTime`), `error`,
  `wake_count`, `skipped_counts` and `wake_raw` (the raw instant the
  callback was entered). avb's media tick builds
  `TimerWakeInfo{actual_time, actual_raw}` from it, tells gPTP time to the
  talkers and raw time to the transmit gate and the RX drain, and nothing
  under it reads a clock.
- **Control-plane adapters take the reactor's count.** `net::Pollable`
  gets `on_ready(int64_t now_ns)` / `tick(int64_t now_ns)` on the
  reactor's clock; the handler wraps it once into `sm::TimePoint` and tells
  it down.

## Contracts worth knowing by name

- **RX timestamps** (`net_ethernet_port.hpp`): `RxClock` is the raw clock
  and is not configurable. A backend whose kernel or driver stamps the
  frame (`PACKET_MMAP`, the macOS BPF reader, Zephyr) keeps that stamp and
  uses the told `RxTimePoint` only when there is none. A drain loop reads
  `rx_clock_now()` once per pass and tells it to every `rx_start(now)`.
- **Deadlines are raw, sleeps are monotonic.** `realtime::Timer` and
  `PtpTimeBridge::sleep_until_ptp` plan a raw deadline, sleep to an early
  monotonic target through the `MonotonicRawLine`, then spin on raw.
- **The gPTP bridge is told its anchor.**
  `GptpTimeBridge::update_from_anchor(sync_rx_raw, tx_master)` takes the
  Sync's arrival as a raw instant (read once on receive and carried to its
  FollowUp) and the FollowUp's master time. Reading raw at the call would
  pair the master time with the FollowUp's processing time. The conversions
  (`to_gptp`, `from_gptp_rated`) are told an instant and read nothing.
- **The gPTP slave's bridge clock is raw**, with no option to choose
  another (`statusbar-gptp-slave --no-bridge` turns the bridge off).

## Known outlier

- `bpf::BpfDevice` on Linux stamps each `recv()` with one user-space
  `CLOCK_MONOTONIC` reading (Darwin pairs the kernel's `bh_tstamp` with the
  raw clock). The capture tools that use it compare its stamps only with
  each other. It predates this policy and is the one raw exception left in
  core.

## Checklist for new code

1. Which clock is this time on? Use its typed `time_point`, not an
   `int64_t`, unless it leaves the process or the reactor handed it over.
2. Who owns the tick? That caller reads the clock once; everything below is
   told.
3. Does it fire callbacks from a state machine? Pass them the told time.
4. Is there a clock read in a bounded path? It must be the tick owner's one
   read, or the documented asking twin of a told form.
5. Does a sleep aim at a raw deadline? Go through the `MonotonicRawLine`,
   wake early, spin on raw.
6. Test it by telling it a time. A test that has to mock a clock is testing
   a function that asks.
7. A unit test never sleeps and never asserts how long something took. If
   it seems to need a thread running for a while, split the arithmetic from
   the thread (as `TimerSchedule` is split from `Timer`) and tell the
   arithmetic its instants.
