# statusbar-core documentation

The `statusbar-core` package is a set of foundational C++23 modules. Each
module is documented in its own overview file; pick a module to get a
two-minute orientation, then dive into its headers under
`statusbar/<module>/`.

## Module overviews

| Module       | Purpose                                                                             | Link                                       |
|--------------|-------------------------------------------------------------------------------------|--------------------------------------------|
| args         | Declarative CLI argument specification with type-safe binding and shell completion. | [ARGS_MODULE.md](ARGS_MODULE.md)           |
| benchmark    | Micro-benchmarks with optimization barriers, two timer backends, and stats.         | [BENCHMARK_MODULE.md](BENCHMARK_MODULE.md) |
| bpf          | Raw Ethernet frame capture with kernel-side EtherType filtering via BpfDevice.      | [BPF_MODULE.md](BPF_MODULE.md)             |
| buffer       | Bounds-checked byte-buffer primitives, fluent (de)serializers, field descriptors.   | [BUFFER_MODULE.md](BUFFER_MODULE.md)       |
| checksum     | Ones-complement 16-bit (Internet) checksum and constexpr reflected CRC-32 (Ethernet, AUTOSAR P4). | [CHECKSUM_MODULE.md](CHECKSUM_MODULE.md)   |
| colbin       | Append-only mmap-backed columnar binary file format for fixed-width row streams.    | [COLBIN_MODULE.md](COLBIN_MODULE.md)       |
| config       | Cascades TOML files with CLI overrides into typed argument bindings.                | [CONFIG_MODULE.md](CONFIG_MODULE.md)       |
| container    | Bounded, zero-heap containers, and `FlatTrie`, a trie that freezes into a pointer-free image. | [CONTAINER_MODULE.md](CONTAINER_MODULE.md) |
| csv          | RFC 4180 CSV output primitives; generic, with no domain knowledge.                  | [CSV_MODULE.md](CSV_MODULE.md)             |
| fmt          | Heap-free, compile-time-checked formatting of integers, hex, binary and bounded strings into a `fixed_str<N>`. | [FMT_MODULE.md](FMT_MODULE.md) |
| http         | Embedded HTTP/1.1 and WebSocket server: `HttpEngine` (the logic) on a `ConnectionTransport`, `HttpServer` (the engine on sockets). | [HTTP_MODULE.md](HTTP_MODULE.md) |
| ieee         | Network byte-order integers (including 48-bit) and IEEE 802 wire-format structs and constants. | [IEEE_MODULE.md](IEEE_MODULE.md)           |
| ip           | Wire-format structs and protocol constants for IPv4, IPv6, UDP, ARP, ICMP, IGMP.    | [IP_MODULE.md](IP_MODULE.md)               |
| itc          | Inter-thread primitives: typed sync, triple buffer, seqlock, MessagePipe, spin lock, critical section, stop signal. | [ITC_MODULE.md](ITC_MODULE.md)             |
| logging      | Wait-free logging for realtime threads: the call copies its arguments, another thread formats; `STATUSBAR_LOGGING=OFF` compiles it out. | [LOGGING_MODULE.md](LOGGING_MODULE.md) |
| mem          | Allocator-aware make_unique, lock-free pools of blocks in size classes, and a file or device mapping with page-range locking. | [MEM_MODULE.md](MEM_MODULE.md)             |
| net          | Sockets, raw Ethernet backends and the `poll()` reactor; launch time; netlink, ethtool, PHC and DPLL clients. | [NET_MODULE.md](NET_MODULE.md)             |
| params       | `Required<T>`: a member of a parameter struct that has to be given, or the struct does not compile. | [PARAMS_MODULE.md](PARAMS_MODULE.md)       |
| pcap         | Read/write support for Wireshark pcap/pcapng files plus synthetic-time replay.      | [PCAP_MODULE.md](PCAP_MODULE.md)           |
| realtime     | Hard-realtime utilities: memlock, SCHED_FIFO, affinity, deadline timers, tripwires. | [REALTIME_MODULE.md](REALTIME_MODULE.md)   |
| replay       | Records what a piece of logic was told and did, and replays it to the first difference. | [REPLAY_MODULE.md](REPLAY_MODULE.md)       |
| safe_arith   | Overflow-detecting integer arithmetic helpers wrapping the compiler builtins.       | [SAFE_ARITH_MODULE.md](SAFE_ARITH_MODULE.md)         |
| secure_random| Cryptographic-quality random byte generation (getrandom / arc4random_buf).          | [SECURE_RANDOM_MODULE.md](SECURE_RANDOM_MODULE.md)   |
| seeded_random| A small generator that repeats exactly from its seed on every system, with its own range draw. | [SEEDED_RANDOM_MODULE.md](SEEDED_RANDOM_MODULE.md)   |
| sm           | C++23 compile-time state machines with entry/exit hooks, a text DSL for tables, and DOT/Markdown output. | [SM_MODULE.md](SM_MODULE.md)               |
| stats        | Descriptive statistics, histograms, and lock-free atomic accumulators.              | [STATS_MODULE.md](STATS_MODULE.md)         |
| status       | `std::expected` error handling, `STATUSBAR_ASSERT`, and the exception boundary (`throw_or_abort`, `catch_or_status`). | [STATUS_MODULE.md](STATUS_MODULE.md)       |
| test         | Lightweight self-registering unit-test framework used by every statusbar module.    | [TEST_MODULE.md](TEST_MODULE.md)           |
| timeline     | The time a program's logic is told, as a clock type of its own.                    | [TIMELINE_MODULE.md](TIMELINE_MODULE.md) |
| toml         | Pure TOML v1.0 parser paired with a typed `Value`/`Array`/`Table` tree.             | [TOML_MODULE.md](TOML_MODULE.md)           |
| tsn          | Time-Sensitive Networking wire-format identifiers (`ClockIdentity`, `StreamId`).    | [TSN_MODULE.md](TSN_MODULE.md)             |
| tui          | Minimal terminal-UI helper: raw mode, ANSI escapes, key reads, SIGWINCH resize.     | [TUI_MODULE.md](TUI_MODULE.md)             |

## Topic guides

In-depth references that go beyond the per-module overviews:

- [DESERIALIZER_GUIDE.md](DESERIALIZER_GUIDE.md) — comprehensive guide to the buffer module's compiled-deserializer API.
- [ERROR_HANDLING_EXAMPLES.md](ERROR_HANDLING_EXAMPLES.md) — patterns for using `Status` and `std::expected` across the codebase.
- [REALTIME_CLOCK.md](REALTIME_CLOCK.md) — the realtime clock API in long form: the theory of operation (one reference clock, every other clock a mapping against it, each mapping known to within a bound that grows while it coasts) and how to use the typed clocks, sources and adapters, bounded times, the accuracy limit and the system clock, with examples.
- [TIME_POLICY.md](TIME_POLICY.md) — how statusbar code reads, carries and compares time: the clock domains (`CLOCK_MONOTONIC_RAW` as the timing reference, `CLOCK_MONOTONIC` for sleeping, `steady_clock` for the control plane), the "told the time" rule for bounded functions, scheduled time and the timing contract, record and replay, how to treat a measurement that cannot be right, and the RX-stamp, wake and bridge contracts.

## Build system

- [BUILD_SYSTEM.md](BUILD_SYSTEM.md) — reference for the shared CMake files in `core/cmake/`: the Clang and GCC toolchains, `statusbar_add_module()`, every build option, sanitizers, coverage, fuzzing, clang-tidy, the block-statement gate and `STATUSBAR_LOGGING`.
- [PLATFORM_CHOICES.md](PLATFORM_CHOICES.md) — the build options that pick a platform's source file for the clock, the stop token, raw Ethernet, the critical section and 64-bit atomics, and how a Zephyr build sets them.
- [GCC_INLINE_ASM_MULTI_ALTERNATIVE_BUG.md](GCC_INLINE_ASM_MULTI_ALTERNATIVE_BUG.md) — GCC 16 wrong-code bug on read-write inline-asm operands with mixed `m`/`r` alternatives, why `do_not_optimize()` is spelled the way it is, and the reproducer.

## Release notes

Release notes are in the statusbar umbrella repository, under
`docs/releases/` (`../docs/releases/` in an umbrella checkout).

## History

Finished plans and dated reports, kept for the record. They describe the
code as it was when they were written; the pages above describe it as it
is.

- [history/REPORT_2_3_0_PI5.md](history/REPORT_2_3_0_PI5.md) — November 2026: what reached 2.3.0 (runtime Ethernet port, AF_XDP ownership and counters, launch time and the qdiscs under it) and how it behaved on a Raspberry Pi 5.
- [history/XDP_TCAM.md](history/XDP_TCAM.md) — June 2026: the design and migration plan that moved the net module's XDP packet classifier to a TCAM interpreter sharing the userspace `CompiledRule` representation. Finished.
