[← back to module index](README.md)

# replay

Records what a piece of logic was told and what it did, and goes through the
recording again to see that the logic still does the same.

## Overview

Logic that reads no clock, no socket and no random source of its own depends
only on what it is told. Told the same things in the same order, it does the
same things. The `replay` module, in namespace `statusbar::replay`, uses that
in both directions: a run on a real system can be repeated at a desk, and a
change to the logic can be checked against runs that were recorded before it.

A replay shows what the logic did. It does not show how long anything took.

## What the logic has to do

It is told the time and handed its packets, in two members:

```cpp
void tick(std::chrono::nanoseconds now);
void arrived(std::span<uint8_t const> packet, std::chrono::nanoseconds now);
```

Anything else goes through an `Outside`: random octets, a packet to send and
how that went, a transition of a state machine, and what it tells the
application. There are three kinds of `Outside`:

- the program's own, with a socket and `secure_random_bytes()`;
- `RecordedOutside`, which passes everything on to another one and records it;
- `ReplayedOutside`, which answers from a recording and compares.

## Recording

`Recording::create(capacity)` takes its storage once, and adding an entry
allocates nothing. A recording keeps the start of a run, because a replay has
to begin where the logic did. When it is full it takes nothing more, and
`full()` says so. What it holds up to there can be replayed.

The first entry is the configuration, in an encoding the logic chooses, so
that a recording says how to set the logic up again.

## Replaying

```cpp
auto const recording = replay::Recording::load(path);
replay::Replay replay{*recording};
replay::ReplayedOutside outside{replay};
MyLogic logic{decode(replay.configuration()), outside};
replay::run(replay, logic);
if (replay.difference()) {
    std::println("{}", replay.difference()->to_string());
}
```

The replay stops at the first difference, which names the entry, its time,
what was recorded and what the logic did.

## Private data

A recording holds the packets of a real system. `save()` makes a file that
only its owner can read, and a recording does not belong in a repository. The
logic leaves its keys out of the configuration it records, and whoever replays
it supplies them again. Random octets are recorded as they were, so logic that
draws a key from them must not record them.

## Files

- `statusbar/replay/replay.hpp`: everything below.
- `replay_recording.hpp`: `Recording`, `Entry`, `EntryKind`.
- `replay_replay.hpp`: `Replay`, `Difference`.
- `replay_outside.hpp`: `Outside`, `RecordedOutside`, `ReplayedOutside`, `run()`.
- `replay_error.hpp`: why a recording was refused.

A recording read from a file is checked whole before any of it is used, and a
fuzzer feeds that check arbitrary octets.
