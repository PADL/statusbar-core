[← back to module index](README.md)

# Time handling policy

How statusbar code reads, carries and compares time, in every repository
(core, avb, audio, atdecc-control). The types live in core's
[`timeline`](TIMELINE_MODULE.md), [`realtime`](REALTIME_MODULE.md),
[`net`](NET_MODULE.md) and [`sm`](SM_MODULE.md) modules.

## Summary

- Every time value has a type that names its clock. Mixing two clocks does
  not compile; crossing from one to another is an explicit conversion at
  the edge.
- Measure and schedule against the **raw monotonic clock**. Nothing adjusts
  its rate, so a second on it is a second.
- Sleep on the **monotonic clock**, the one the OS can sleep on: aim early,
  then spin on the raw clock to the deadline.
- Protocol state machines run on the **control-plane clock**. It never
  jumps and never goes backwards, so it is never the wall clock or gPTP
  time. The monotonic clock is the default, and the raw one will do as well.
- **gPTP time** is the time a network shares. It is reached from the raw
  clock through a bridge, and never read on a hot path.
- **UTC and TAI** are wall-clock time, for output and for what has to agree
  with the outside world. TAI is ahead of UTC by a fixed 37 s, now that leap
  seconds have been ended. Both carry how well they are known. A bare
  wall-clock count is never compared with another clock.
- **A function with a latency budget is told the time by its caller.** Only
  the owner of a tick reads a clock, once per tick.
- **Periodic work is told when it was due, not when it ran.** The
  scheduled time is known in advance, so a test can use the numbers a real
  system uses.
- **Late is a case to design for.** A timer and the code it calls agree on
  a contract: how early and late a call may be, how long it may run, and
  what happens when that is broken. Every violation is counted.
- **Logic that is told everything can be replayed.** A run recorded on a
  real system can be repeated at a desk and must do the same.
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
| Control plane | `sm::Clock` / `sm::TimePoint` (`timeline::ToldClock`) | ADP, ACMP, AECP, MRP, gPTP port state and the `net::MessageReactor` that drives them. A state machine is told this time and cannot read it. Do not switch its source to raw. See [Told time has its own type](#told-time-has-its-own-type). |
| Told time | `timeline::ToldClock` (`net::ReactorClock` is the same type) | The time a program's logic is told, whichever clock the program took it from. It has no `now()`. |
| gPTP / PHC | `realtime::GptpClock<N>`, PHC nanoseconds | The time a network shares, for whatever has to happen together on it. It can jump when the grandmaster changes. In AVB it is the reference that media clocks are described against: AVTP presentation times, CRF timestamps and launch times are gPTP instants, and a media clock's rate is measured against gPTP. gPTP is not itself a media clock, and one network can carry many of those. Reached through a bridge (`gptp::GptpTimeBridge`, `ptpclient::PtpTimeBridge`). |
| UTC, TAI | `realtime::UtcClock`, `realtime::TaiClock` | The system clock's timescale and TAI, a fixed 37 s apart (`realtime::to_tai()`); see [The wall clock](#the-wall-clock). Wall-clock output, and media clocks tied to a timescale instead of gPTP, such as two sites joined over a WAN, each disciplined by local GPS. How well it is known is a `realtime::ClockQuality`, whatever disciplines it (local GPS, distant NTP). |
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
| Control plane (`net::monotonic_ns()`, which reads `steady_clock`) | `CLOCK_MONOTONIC` | `CLOCK_MONOTONIC_RAW` (libc++) | the kernel's monotonic count |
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

### The control-plane clock never jumps

A wall clock is set when a time server is first reached, and a gPTP time
when a grandmaster takes over. State machines on such a clock break both
ways:

- **a jump forward** makes every timer expire at once: registrations are
  dropped, entities time out, and commands look unanswered;
- **a jump back** stops every timer until the clock has caught up, which can
  take hours.

So a reactor is given a clock that only counts: `CLOCK_MONOTONIC`
(`net::monotonic_ns()`, the default) or `CLOCK_MONOTONIC_RAW`. NTP changes
the rate of the first one, sometimes by several percent while it corrects a
large error. The protocols' timers have room for that. What they have no
room for is a jump.

Nothing in the code checks this. It is up to the program that makes the
reactor. The stamps in a capture file are usually wall-clock time, so a tool
that runs on them can see a jump that was in the capture.

### The wall clock

TAI counts seconds without a break. UTC was kept near the Earth's rotation
by leap seconds, the last at the end of 2016, which left TAI 37 s ahead.
Leap seconds have been ended: UTC is continuous from 20 May 2027
([28th CGPM, Resolution 5](https://www.bipm.org/en/cgpm-2026/resolution-5)),
and none is due before then. The offset is therefore a constant,
`realtime::TAI_MINUS_UTC`, and `to_tai()` and `to_utc()` are exact.

**That the offset is fixed does not make the wall clock steady.** A system
clock still jumps when it is set.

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
- **A reactor port is told a time point.** Derive a new port from
  `net::TimedPollable`, whose `on_ready_at()` and `tick_at()` take a
  `net::ReactorClock::time_point`. `net::Pollable` beside it takes the same
  time as `int64_t now_ns`; its handler wraps the count once and tells it
  down. Both stay, and one reactor serves both.

### Told time has its own type

`timeline::ToldClock` means "the time this program was told". The program
picks the source once, where it makes its reactor or timer: a monotonic
clock, a board's uptime, the stamps of a capture, or a test's numbers. The
code below cannot tell which it is, and cannot ask, because the type has no
`now()`.

- A time point of another clock does not compile where told time is
  expected.
- **A bare count can still be wrapped by hand, and then nothing checks
  which clock it came from.** Keep `from_ns()` calls few and at the edge of
  the program.
- Told time never jumps and never goes backwards, for the reasons under
  [The control-plane clock never jumps](#the-control-plane-clock-never-jumps).
- Where a program starts and stops its state machines it calls
  `net::read_told_time()`.
- `sm::Clock` is this type since 5.0.0, and so is `pcap::ReplayTime`'s
  clock. In 4.x `sm::Clock` was `std::chrono::steady_clock` and had a
  `now()`. Code written with `net::read_told_time()` and `sm::TimePoint`
  builds on both.

## Scheduled time

**Work that runs on a timer is told the time its call was scheduled for.
How late the call was is told beside it, as data.**

A timer's cycles lie on a grid: cycle 41 is due at the start plus 41
periods, whatever happened to cycle 40. The scheduled time is therefore
exact and known in advance, while the time the call really began differs on
every run. Logic that goes by the scheduled time does the same thing on
every run, and three things follow:

- a unit test uses the same numbers as a real system, late calls included;
- a recorded run can be replayed exactly;
- a timer that fell behind can catch up, and the logic sees every cycle in
  order with no gap, as if it had never been late.

In a `TimerEvent` the scheduled time is `scheduled.time`, the lateness is
`error`, and the cycles dropped since the last call are `skipped_counts`.
`scheduled.accuracy` is something else: how wrong the clock may be. Keep the
two apart, because they have different causes.

Two things are not on scheduled time today:

- `net::MessageReactor` reads its clock once per cycle and tells every port
  that reading. It wakes for packets as well as for time, so its cycles lie
  on no grid.
- avb's media tick tells its talkers the actual time, as described above.

### The timing contract

The user of a timer and the timer agree on terms, in a
`realtime::TimingContract`:

| Term | Meaning |
|---|---|
| `period` | how often the call is scheduled |
| `early` | the most a call may come before its scheduled time |
| `deadline` | how long after its scheduled time a call's work must be finished; longer than the period where a buffer covers it |
| `budget` | the longest one call is expected to run |
| `longest_hold` | the longest that calls made one after the other may keep the core from lower priority work |
| `late` | what to do about a late call: `CatchUp` or `SkipLate` |
| `blown` | what to do when that gives up: `tell_application` or `tripwire` |
| `almost_blown_past` | the longest stall that is nothing unusual: half of the longest stall unless given |

The latest a call may start is the deadline less the budget. `late`,
`blown` and `longest_hold` have no default, so nobody gets a policy, or a
timer without a limit, without choosing it.

`check_contract()` refuses terms that cannot be kept, before anything runs:
a budget as long as the period, say, or a platform that wakes later than the
deadline allows. How far off a platform wakes is a measured figure with a
margin. On a general-purpose OS it is never a proof.

### Choosing what happens to a late call

- **Catch up** when every cycle counts: state machines, and anything that
  counts cycles. The late calls are made one after the other, each told its
  own scheduled time.
- **Skip** when late work is worthless. Cycles that can no longer meet
  their deadline are dropped, and the next call is told how many. Only a
  skip changes what the logic sees. A late cycle that can still meet its
  deadline is called at once, so with a deadline longer than the period
  several calls may follow one another here too.

**Getting back on schedule has a limit, whatever the policy.** A high
priority thread that makes one call after another keeps lower priority work
off its core, and the system needs that work to go on as well. Calls that
take as long as the period never get back on schedule, and without a limit
they would hold the core for ever. The limit is `longest_hold`. For a
contract that catches up, the longest stall to recover from says how many
calls that takes:

    catch-up calls = stall / (period - budget), rounded up
    time held      = (catch-up calls + 1) * budget

The one call more is the call that the stall held up. For a contract that
skips, the calls after a stall are those that can still start in time:

    calls in time = latest start / (period - budget), rounded down, plus one
    time held     = (calls in time + 1) * budget

`check_contract()` refuses a contract whose time held could pass the limit
with every call inside its budget. That is not enough on its own, because
calls run past their budget when something interferes, and that is when a
timer falls behind. So the timer also adds up the time these calls really
take, and the contract is blown before a call that would pass the limit if
it used its whole budget. The call that stalled counts as one budget here:
how long a stall may be is a term of its own.

A 1 ms stall with a 125 us period takes 10 calls and 0.275 ms with a 25 us
budget, and 40 calls and 4.1 ms with a 100 us budget. A budget close to the
period makes catching up a poor choice.

**Past the limit the contract is blown.** The missed cycles are never run.
With `tell_application` the timer goes on at the next cycle ahead; with
`tripwire` it stops. Either way the application is told how many cycles were
missed, so that it can mute an output, reset a state machine or raise an
alarm.

### Almost blown

**A contract that was almost blown is an assumption that did not hold.** The
timer recovered and the system seems to work, but something happened that
nobody planned for. A cooling fan that fails can show up here first: the
core's clock slows down, stalls get longer, and nothing has gone wrong yet.

On hardware that keeps perfect time there would be none of these. On an
elastic system the margin between almost blown and blown is what we trade
for it: the system does not fail on a hair trigger, and it still tells us
that something has changed.

- **The line belongs to the system the timer is part of**, so the client
  sets it, as a stall: `almost_blown_past`. Take it from the physical
  requirement. If a buffer covers 1 ms and using 300 us of it is already
  strange, the line is 300 us.
- **What is compared with it** is how far behind its schedule the timer got,
  whether the thread woke late or a call took too long. An episode of slow
  calls counts as well when it needs more of them than such a stall would.
- **It has a default**, half of the longest stall, because it changes what is
  counted and not what is called.
- **Ordinary running never passes it.** `check_contract()` refuses a line
  that the platform's own claim could reach, and one past the longest stall.
- **Look at the rate.** One in a week says little. None a week and then
  twenty an hour says that something broke. A thread of low priority reads
  the counts (`late_record()`) and can log them beside the temperature and
  the load.

### The budget is a design figure

On a DSP the worst case execution time could be counted. On the CPUs we use
now it depends on things the code cannot see: bandwidth shared on PCIe and
the memory bus, cache pressure and snoops from other cores, clock changes
from heat or from wide vector instructions nearby, idle states, interrupts,
the scheduler, page faults and TLB misses. So:

1. **Give every realtime callback a budget**, and measure it with
   interference running on purpose (below).
2. **Count every violation, in a shipping system too.** `LateRecord` counts
   calls that were late or over budget, stalls past the line above
   (`almost_blown`), contracts blown, those of them that held the core
   too long (`held_too_long`), cycles missed, and the latest a cycle came
   up (`latest`). The timer's wake statistics are of calls that were made,
   so a stall whose cycles were dropped is not in them. A system that is always
   slightly behind shows up here and nowhere else.
3. **Keep evidence.** The timer sets aside its last 64 calls when a contract
   is blown or nearly so; `take_evidence()` collects them. Evidence not
   collected yet is kept, since the first violation is the nearest to the
   cause, except that a blown contract takes the place of one that was only
   almost blown. A wake that came too late to call anything is told by how
   late it was and what it dropped. A call that began late, or no call at
   all, points to the scheduler, an
   interrupt or an idle state. One that began on time and ran long points to
   the code, memory or the core's clock.
4. **Recover, and tell the application.** Do not count on it never
   happening.

Kernel tracing costs time of its own and can cause the fault it looks for.
It is a build option, and off at run time until asked for.

### Packets and time-sensitive data

- **A packet is handled at once and told the latest time the logic has.**
  Its arrival stamp goes with it as data. A timeout that a packet starts can
  then run short by up to one period; one that must not be short adds a
  period.
- **After a stall, waiting packets come before ticks.** In the other order a
  request could time out while its answer sat in the queue. The reactor
  serves its ports in that order.
- **Data for a FIFO goes through a presentation time buffer.** Each sample
  is written to the place its own time names. A late or missed tick can then
  lose samples, and never puts the others at the wrong time. The buffer has
  to cover the latest start and the budget, and the longest stall as well
  where the timer catches up.

## Record and replay

**Logic that asks for nothing can be recorded and run again.** It is told
its time and its packets, and gets everything else, random octets included,
through one interface that can be recorded. The same inputs in the same
order must then give the same transitions and the same packets out. The
[`replay`](REPLAY_MODULE.md) module does both halves; avb's STUN client is
the first user.

- **What it is for:** finding out at a desk what a real system did, and
  checking a change to the logic against runs recorded before it.
- **What it does not show:** how long anything took. A timing fault needs
  the counts and the evidence above.
- **What breaks it:** a clock read, a random draw or a value shared by
  another thread that the logic takes without going through what is
  recorded.
- **Keys are never recorded.** Whoever replays a run supplies them again.
- **A recording is private data.** It holds a real network's packets. It
  stays out of the repository.

### Interference on purpose

**A budget measured on a quiet system is wrong.** Measure it while
something disturbs the realtime thread as badly as the hardware allows, and
write down what that was beside the figure. The same goes for the platform's
claim of how late it wakes.

- **Scatter over memory.** `statusbar-realtime-scatter` writes to random
  places of a large memory, then reads from other random places, as fast as
  it can and at the lowest priority. Nearly every access misses the caches
  and the TLB. Writes disturb more than reads: a line is read in before it is
  changed, and written back later.
- **Run it on the realtime thread's own core**, where it takes the time that
  is left over and leaves cold caches at every wake. On a system with one
  core that is the only place. **Run it on the other cores as well**, where
  it competes for the memory.
- **An example of how much it matters.** On a Raspberry Pi 5 a call that
  works on 32 KB took 1.5 us on a quiet system. With scattering on its own
  core it took 2.6 us, on all four cores 15 us, and with writes alone on all
  four 25 us. Those are averages of short runs. The longest was 34 us.
- **Different hardware has different weak places**, and needs other sources
  beside this one: DMA and interrupts from network and disk traffic, cache
  lines that several cores write, wide vector instructions that slow the
  clock, page mapping and system calls. Choose those that the target has.
- **It can run during development, and in a shipping system** where the
  margin has to be shown to hold. There it costs power and heat, and slows
  what the other cores do whatever its priority is, so somebody decides that
  it runs.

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
9. Does it run on a timer? Go by the scheduled time, and treat the lateness
   as data.
10. What should happen when a call is late, and when many are? Choose it,
    count it, and test it with made-up lateness.
11. Could a recorded run be replayed through it? If not, find what it takes
    without being told.

## Planned

Agreed, and not in the code yet:

- **Every realtime timer has a contract** in 5.0.0. In 4.x a timer without
  one behaves as before, and no program uses one yet.
- **A reactor can run on a grid**, so that its ports are told scheduled time.
  A program will turn that on.
- **Messages can be dropped under overload**, as if they had been lost on
  the network. Only kinds that somebody marked, only where the sender
  repeats them and handling one twice does no harm, and always counted.
