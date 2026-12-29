[← back to docs index](README.md)

# Platform choices

Some things core does differently on different platforms: how a clock is
read, how a stop request wakes a sleeping thread, what a raw Ethernet socket
is. For each, there is one portable header and one source file per way of
doing it, and a CMake cache option picks the file the build compiles. The
default choice's file has the plain name, `<name>.cpp`; each other choice's
is `<name>_<choice>.cpp`, beside it. None of these choices is made by
testing an operating system's macro. `cmake/platform_choices.cmake` declares
the options; `module.cmake` includes it for every package.

The options cover only the capabilities in the table below. Other sources
still test `__linux__` or `__APPLE__` where a system interface differs (the
netlink clients, AF_XDP and the other raw-socket backends, socket options,
realtime scheduling, file mapping). A new platform-dependent capability that
a non-POSIX platform needs belongs here as an option instead.

| Option | Choices (default first) | Files |
| --- | --- | --- |
| `STATUSBAR_REALTIME_CLOCK` | `posix`, `zephyr` | `realtime/realtime_clock.cpp`, `realtime/realtime_clock_zephyr.cpp` |
| `STATUSBAR_REALTIME_TRACE` | `none`, `ftrace` | `realtime/realtime_trace_choice.cpp`, `realtime/realtime_trace_choice_ftrace.cpp` |
| `STATUSBAR_STOP_TOKEN` | `std`, `zephyr` | `itc/itc_stop_token.cpp`, `itc/itc_stop_token_zephyr.cpp` |
| `STATUSBAR_RAWNET` | `posix`, `zephyr` | `net/net_rawnet.cpp`, `net/net_rawnet_zephyr.cpp` |
| `STATUSBAR_CRITICAL_SECTION` | `std`, `zephyr` | `itc/itc_critical_section.cpp`, `itc/itc_critical_section_zephyr.cpp` |
| `STATUSBAR_ATOMIC64` | `native`, `lock` | none for `native`; `itc/itc_atomic64_lock.cpp` for `lock` |
| `STATUSBAR_COUNTER_BITS` | `64`, `32` | header `itc/itc_counter_bits.hpp`, `itc/itc_counter_bits_32.hpp` |
| `STATUSBAR_ALLOCATION_COUNT` | `replace`, `none` | header `http/http_alloc_gate_counting_new.hpp`, `http/http_alloc_gate_counting_new_none.hpp` |

- `posix` reads `clock_gettime` and sleeps with `clock_nanosleep`
  (`mach_wait_until` on Darwin); a RawnetContext is an AF_PACKET socket on
  Linux and a BPF device on Darwin. `zephyr` uses the kernel's cycle counter,
  `k_sleep()` and cooked packet sockets.
- `std` is a mutex and a condition variable (and POSIX signals for
  `install_stop_signal()`); `zephyr` is a kernel event, because Zephyr's
  standard library has no threads. The critical section is a mutex, or a
  Zephyr spinlock, which masks interrupts.
- `native` leaves 64-bit atomics to the processor. `lock` adds GCC's
  libatomic entry points for 8-byte operands, each inside the critical
  section, for a processor without 64-bit atomics such as ARMv7-M (Cortex-M3,
  M4, M7), whose Zephyr SDK ships no libatomic.
- `STATUSBAR_COUNTER_BITS` sets how wide `itc::Count` is
  (`itc/itc_counter.hpp`), the type of an event counter: packets, frames,
  errors. `64` by default. `32` where a 64-bit atomic takes a lock, so a
  counter bumped per packet is one instruction. A 32-bit count wraps: bumped
  8,000 times a second (a Class A stream's packets), after 6.2 days; 48,000
  times a second (its samples at 48 kHz), after 24.9 hours; 96,000 times a
  second, after 12.4 hours. A reader works with differences
  (`itc::count_since()`), right across one wrap. Octet counts stay 64 bits:
  at line rate 32 bits wrap in minutes.
- `STATUSBAR_REALTIME_TRACE` says what a tripwire captures when it fires.
  Tracing costs time on the CPU it watches and changes kernel settings for
  the whole system, so the default is `none`: the tripwire fires and is
  reported, and no tracing file is touched. A build with `ftrace` can capture
  a kernel trace, and does so only when the program is run with its
  `enable_tracing` option set.
- `STATUSBAR_ALLOCATION_COUNT` says whether the tests and tools that count
  allocations replace the global `operator new` and `operator delete` to do
  it. No library does. With `none` they run all the same, on the standard
  library's or a sanitizer's own pair, and report what needed the count as
  skipped. An AddressSanitizer build (`ENABLE_ASAN`) takes `none` unless
  `-DSTATUSBAR_ALLOCATION_COUNT=replace` is given: it needs its own pair to
  see every allocation.

## Choosing

The defaults are what Linux and Darwin build. A build takes another choice
with `-D`, wherever it can compile it: `-DSTATUSBAR_ATOMIC64=lock` builds on
Linux and Darwin, and `local-build-alternatives.sh` builds and runs the unit
tests that way, so the lock form is tested on a host and not only on a board.

A platform's preset sets the choices it needs as cache defaults before
`platform_choices.cmake` is included. The statusbar zephyr repository's
`examples/statusbar-zephyr-platform.cmake` sets them for Zephyr. A build
that compiles core's sources itself, as a Zephyr application does, gets the
chosen files from `statusbar_platform_sources(<core> <variable>)`, and a
module's CMakeLists names its own with `statusbar_choice_source()`.

Logging is a build option of the same kind, picked for any platform:
`STATUSBAR_LOGGING=OFF` compiles the libraries' logging out (see
`cmake/logging.cmake` and [BUILD_SYSTEM.md](BUILD_SYSTEM.md)). A build
that compiles core's sources itself includes `cmake/logging.cmake` too
and writes the generated `statusbar/logging/logging_config.hpp` with
`statusbar_logging_config_header(<dir>)`; the Zephyr preset sets the
option `OFF`.

## Adding a platform

Write the new `<name>_<choice>.cpp` beside the others, add the choice to the
option's list in `platform_choices.cmake`, and set it in the platform's
preset. The header does not change.

## Known exception

`net/net_zephyr_eth.cpp` (ZephyrEthPort) predates these options: its body
is inside `#if defined(__ZEPHYR__)`, and an application compiles it by
naming it. Nothing in core's own build compiles it.
