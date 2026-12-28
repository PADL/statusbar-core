[← back to module index](README.md)

# logging

Logging that a realtime thread can call. The log call copies at most 64
bytes of argument values into a ring and returns: no formatting, no
allocation, no lock, no system call. Another thread formats and writes
the lines.

TL;DR: give each producer thread its own `LogChannel<N>`, hand its
`logger()` to the code that logs, register every channel with one
`LogCollector`, and run the collector on a thread of its own with a
`LogSink`. Code with no channel, off the realtime path, logs through
`logging::console()`. Build with `-DSTATUSBAR_LOGGING=OFF` and every log
call compiles away.

## Overview

A log call is three steps on the calling thread: a verbosity check (one
relaxed atomic load), a `memcpy` of the argument values into a
fixed-size `LogEntry`, and a publish into the channel's
single-producer/single-consumer ring (`itc::QueuedPipe`). The entry
carries the format string (a pointer to static storage) and the address
of a decode function made for that call site's argument types. The
consumer thread later unpacks the values with that function and renders
them with `std::format`, so the full `std::format` syntax works and the
format string is checked against the arguments at compile time.

Because the entry is rendered later, it may hold nothing that points
into the producer's memory. Arguments are passed by value: integers,
floating point, `bool`, `char`. A string goes in one of three ways:
`lit("...")` for a literal (checked at compile time), `static_str(p)`
for a pointer the caller promises is static (a name-table lookup), or
`embed<N>(text)` to copy up to `N - 1` characters into the entry. A
pointer, a `std::string` or a `std::string_view` is a compile error with
a message that says which of the three to use.

When a ring is full the entry is dropped and counted, never waited for.
The collector reports the count as a warning line, and each entry's
per-channel sequence number leaves a gap where the drops happened.

## Key types

- `LogLevel` — `None` (0), `Error` (1), `Warning` (2), `Status` (3), `Debug` (4). A message is emitted when its level is at or below the verbosity, so verbosity 0 is off and 4 is everything.
- `LogChannel<Capacity = 256>` — one ring, one producer thread. Built from a name (`lit("media")`) and an initial verbosity (`Status` by default). Pinned in memory: neither copyable nor movable. `logger()` returns its `Logger`. `Capacity` is a power of two and the ring holds all `Capacity` entries.
- `LogChannelBase` — the type-erased channel: `set_verbosity()` / `verbosity()` / `enabled(level)` from any thread, `set_clock(fn)` before logging starts, `drain_one()` and `take_dropped()` for the consumer.
- `Logger` — what a library takes by reference to log. One pointer, not a template, so a signature need not carry the ring size. `error()`, `warning()`, `status()` and `debug()` each take a `std::format_string` and arguments; `enabled(level)` says whether a level would be emitted, to skip computing a costly argument. A default-constructed `Logger` is the console.
- `console()` — the console logger: no channel, each message rendered at once and handed to the console writer.
- `LogCollector<MaxChannels = 16>` — the one consumer. `add(channel)` before the consumer starts (false when full); `poll(sink, batch = 64)` drains up to `batch` entries from each channel, then reports drops, and returns the lines written (0 means idle); `run(stop, sink, idle_sleep = 10 ms)` loops on `poll()` until the `itc::StopToken` is set, then drains once more.
- `LogSink` — where rendered lines go: `write(level, line)` and `flush()`, called only on the consumer thread, so a sink may block. Provided: `StderrSink`, `FileSink::create(path)` (appends; returns the sink, or why the file did not open), `FileSink(path)` for a sink that is a member (`open_status()` says why the file did not open, after which writes are dropped), and `SyslogSink` where `<syslog.h>` exists (levels map to `LOG_ERR`, `LOG_WARNING`, `LOG_INFO`, `LOG_DEBUG`; the caller calls `openlog()` if it wants an ident).
- `StrLit` / `lit()`, `StaticStr` / `static_str()`, `ShortStr<N>` / `embed<N>()` — the three ways to pass a string, above.
- `LogEntry` — the fixed-size, trivially copyable record in the ring. `message()` renders it (consumer side only: it allocates).
- `render_line(channel_name, entry)` — the standard line, used by the collector.

## Quick example

```cpp
#include "statusbar/itc/itc_stop_token.hpp"
#include "statusbar/logging/logging.hpp"
#include "statusbar/logging/logging_collector.hpp"
#include "statusbar/logging/logging_sink.hpp"

#include <thread>

using namespace statusbar;
using namespace statusbar::logging;

// A library function logs through the Logger it is handed.
void connect(Logger& log, int stream, bool encrypted)
{
    log.status("stream {} connected, encryption {}", stream, encrypted ? lit("on") : lit("off"));
}

int main()
{
    LogChannel<256> media{lit("media")};
    LogChannel<64> control{lit("control"), LogLevel::Debug};

    LogCollector<4> collector;
    (void)collector.add(media);
    (void)collector.add(control);

    StderrSink sink;
    itc::StopToken stop;
    std::thread consumer{[&] { collector.run(stop, sink); }};

    auto log = control.logger();
    connect(log, 0, true);
    log.debug("queue {:>4} of {}", 12, 64);

    stop.request_stop();
    consumer.join();
}
```

The collector writes each entry as one line:

```
<seconds>.<microseconds> <E|W|S|D> [<channel>] <message>
```

for example `12.345678 S [control] stream 0 connected, encryption on`.
The time is the channel clock's nanosecond count shown in seconds,
split in integers. The default clock is `steady_clock`, so it reads as
time since boot; `set_clock()` installs another (a gPTP timeline, say)
before the channel's first log call.

`statusbar-logging-example` (`logging/logging_example.cpp`) runs the
full picture: two producer threads, verbosity changed at run time, a
library function handed a `Logger&`, and a burst that overflows a small
ring.

## The console

Library code that has no channel and is not on a realtime path logs
through `logging::console()` (or a `Logger{}`) where it would once have
printed with `std::print`. The console renders the message at once,
adds a newline if there is none, and hands the line to the console
writer: by default one `fwrite()` to stderr, which is unbuffered, so a
terminal or the journal sees each line as it is logged. The console
allocates and blocks on stdio, so it is not for a realtime thread.

- `set_console_writer(fn)` replaces the writer (any thread; `nullptr`
  puts the default back). The writer is a
  `void (*)(LogLevel, std::string_view line) noexcept` and runs on
  whichever thread logged, so it must cope with calls from several
  threads at once.
- `set_console_verbosity(level)` and `console_verbosity()` — `Debug`
  (everything) by default.

In core, the bpf callback errors, `MessageReactor`'s `poll()` error and
realtime's preparation warnings, capabilities summary, timer summaries
and tripwire lines go through the console. Output that is the point of
a call still prints directly: usage text, CLI errors, multi-line
reports, generated documents, the test and benchmark runners.

## Compiling logging out: `STATUSBAR_LOGGING`

The CMake option `STATUSBAR_LOGGING` (default `ON`, declared in
`cmake/logging.cmake`) decides whether the libraries' logging is
compiled in. `OFF` compiles every log call away, and the build links no
formatting code for it: no `std::format` or `std::vformat`, no locale,
no Unicode tables. It is for a build that cannot spend the flash, such
as a microcontroller entity, and any build may take it, so Linux and
macOS build and test it too.

No source tests a macro. The configure step writes
`statusbar/logging/logging_config.hpp` from `logging_config.hpp.in`,
under core's generated include root, and installs it with the other
headers. It holds one constant:

```cpp
namespace statusbar::logging {
inline constexpr bool compiled_in = true;  // false with STATUSBAR_LOGGING=OFF
}
```

The logging headers read it with `if constexpr`. With `OFF`,
`Logger::post()` discards the branch that takes the address of the
decode function, so no call site instantiates `std::vformat`;
`Logger::enabled()` and `console_enabled()` answer false;
`LogCollector::poll()` returns 0 and `render_line()` returns an empty
string. Call sites do not change, and they are still checked: an `OFF`
build rejects any argument type or format string an `ON` build would,
and the 64-byte payload limit still applies. Code outside the logging
module does not test `compiled_in`.

One setting per build. `statusbar-coreConfig.cmake` passes the value
core was built with to a dependent package as `STATUSBAR_LOGGING_CORE`;
it becomes that package's default, and asking for the other value is a
configure error, since core's headers and compiled code already carry
it. A build that compiles core's sources itself (a Zephyr application)
includes `cmake/logging.cmake` and writes the header with
`statusbar_logging_config_header(<dir>)`; the Zephyr preset sets the
option `OFF`. See [BUILD_SYSTEM.md](BUILD_SYSTEM.md) and
[PLATFORM_CHOICES.md](PLATFORM_CHOICES.md).

The tests follow the option. With `ON`, `logging_test` and
`logging_console_test` check what is rendered and where it goes. With
`OFF`, `logging_off_test` checks that nothing is published, rendered or
written, and `statusbar/logging/no_formatting_symbols` reads the symbols
of `logging_off_link_check`, a program that logs through every path,
with `nm` and fails on any formatting code. `local-build-alternatives.sh`
builds and unit-tests `build-nolog/` this way.

## Headers

- `statusbar/logging/logging.hpp` — `LogLevel`, the string wrappers, `LogEntry`, `LogChannelBase`, `LogChannel`, `Logger`, `console()` and the console settings.
- `statusbar/logging/logging_collector.hpp` — `LogCollector`.
- `statusbar/logging/logging_sink.hpp` — `LogSink`, `render_line()`, `StderrSink`, `FileSink`, `SyslogSink`.
- `statusbar/logging/logging_config.hpp` — generated: `compiled_in`.

The module is header-only (`statusbar-logging`, an INTERFACE target).

## Dependencies

- **Statusbar modules:** [`itc`](ITC_MODULE.md) (`QueuedPipe` for the ring, `StopToken` for `run()`); `statusbar/sg14/inplace_vector.h` for the collector's channel list.
- **System / external:** `<format>` on the consumer side, `<atomic>`, `<chrono>`, and `<syslog.h>` where present.

## Notes & caveats

- **One producer per channel.** A channel is SPSC: two threads logging on one channel race. Make a channel per thread context. The console is the exception: any thread may log to it.
- **One consumer.** `poll()` and `run()` must run on one thread, and it must be the only consumer of every channel it holds. Register channels before it starts; a channel must outlive the consumer loop.
- **Payload limit.** The packed argument values must fit in 64 bytes (`LogEntryArgBudget`), checked at compile time: a `double` or `int64_t` costs 8, a `lit()` or `static_str()` costs a pointer, an `embed<N>()` costs all `N` bytes (`N` from 2 to 64, default 24). Split a message that does not fit.
- **What counts as an argument.** Arithmetic types and the three string wrappers. An `enum` is neither: pass its underlying value, or its name from a table through `static_str()`. `static_str()` is unchecked and the string must be NUL-terminated (only the pointer is stored), so wrap a whole C string, never a substring view.
- **Cost.** A suppressed message costs one relaxed load. An emitted one costs packing the arguments, one clock read for the timestamp (the channel's clock must be safe to call from the producer; the default is `steady_clock`, a vDSO read), and the ring publish.
- **Memory.** A ring holds `Capacity` entries of a little over 100 bytes each, inside the `LogChannel`.
- **Drops.** A full ring drops the new entry. The collector's warning line is `0 W [<channel>] log ring overflow: <n> message(s) dropped`; its time field is 0, as it belongs to no entry.

## Further reading

- [`itc`](ITC_MODULE.md) — `QueuedPipe`, the ring under each channel.
- [TIME_POLICY.md](TIME_POLICY.md) — why library code is told the time; a log timestamp is the one clock read the producer makes.
- [BUILD_SYSTEM.md](BUILD_SYSTEM.md) — `logging.cmake` and the other build options.
