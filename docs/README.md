# statusbar-core documentation

The `statusbar-core` package is a set of foundational C++23 modules. Each
module is documented in its own overview file; pick a module to get a
two-minute orientation, then dive into its headers under
`statusbar/<module>/`.

## Module overviews

| Module       | Purpose                                                                             | Link                                       |
|--------------|-------------------------------------------------------------------------------------|--------------------------------------------|
| args         | Declarative CLI argument specification with type-safe binding and shell completion. | [ARGS_MODULE.md](ARGS_MODULE.md)           |
| benchmark    | Micro-benchmark harness with optimization barriers, two timer backends, and stats.  | [BENCHMARK_MODULE.md](BENCHMARK_MODULE.md) |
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
| mem          | Allocator-aware make_unique, and a read-only file mapping with page-range locking.  | [MEM_MODULE.md](MEM_MODULE.md)             |
| net          | Sockets, raw Ethernet backends and the `poll()` reactor; launch time; netlink, ethtool, PHC and DPLL clients. | [NET_MODULE.md](NET_MODULE.md)             |
| pcap         | Read/write support for Wireshark pcap/pcapng files plus synthetic-time replay.      | [PCAP_MODULE.md](PCAP_MODULE.md)           |
| realtime     | Hard-realtime utilities: memlock, SCHED_FIFO, affinity, deadline timers, tripwires. | [REALTIME_MODULE.md](REALTIME_MODULE.md)   |
| safe_arith   | Overflow-detecting integer arithmetic helpers wrapping the compiler builtins.       | [SAFE_ARITH_MODULE.md](SAFE_ARITH_MODULE.md)         |
| secure_random| Cryptographic-quality random byte generation (getrandom / arc4random_buf).          | [SECURE_RANDOM_MODULE.md](SECURE_RANDOM_MODULE.md)   |
| sm           | C++23 compile-time state machines with entry/exit hooks, a text DSL for tables, and DOT/Markdown output. | [SM_MODULE.md](SM_MODULE.md)               |
| stats        | Descriptive statistics, histograms, and lock-free atomic accumulators.              | [STATS_MODULE.md](STATS_MODULE.md)         |
| status       | `std::expected` error handling, `STATUSBAR_ASSERT`, and the exception boundary (`throw_or_abort`, `catch_or_status`). | [STATUS_MODULE.md](STATUS_MODULE.md)       |
| test         | Lightweight self-registering unit-test framework used by every statusbar module.    | [TEST_MODULE.md](TEST_MODULE.md)           |
| toml         | Pure TOML v1.0 parser paired with a typed `Value`/`Array`/`Table` tree.             | [TOML_MODULE.md](TOML_MODULE.md)           |
| tsn          | Time-Sensitive Networking wire-format identifiers (`ClockIdentity`, `StreamId`).    | [TSN_MODULE.md](TSN_MODULE.md)             |
| tui          | Minimal terminal-UI helper: raw mode, ANSI escapes, key reads, SIGWINCH resize.     | [TUI_MODULE.md](TUI_MODULE.md)             |

## Topic guides

In-depth references that go beyond the per-module overviews:

- [DESERIALIZER_GUIDE.md](DESERIALIZER_GUIDE.md) — comprehensive guide to the buffer module's compiled-deserializer API.
- [ERROR_HANDLING_EXAMPLES.md](ERROR_HANDLING_EXAMPLES.md) — patterns for using `Status` and `std::expected` across the codebase.
- [REALTIME_CLOCK.md](REALTIME_CLOCK.md) — the realtime clock API in long form: the theory of operation (one reference clock, every other clock a mapping against it, each mapping known to within a bound that grows while it coasts) and how to use the typed clocks, sources and adapters, bounded times, the accuracy limit and the system clock, with examples.
- [TIME_POLICY.md](TIME_POLICY.md) — how statusbar code reads, carries and compares time: the clock domains (`CLOCK_MONOTONIC_RAW` as the timing reference, `CLOCK_MONOTONIC` for sleeping, `steady_clock` for the control plane), the "told the time" rule for bounded functions, and the RX-stamp, wake and bridge contracts.
- [RELEASE_3_0_0.md](RELEASE_3_0_0.md) — the 3.0.0 release summary: typed clocks with `CLOCK_MONOTONIC_RAW` as the one reference, clock quality and the figures behind it set at run time, the HTTP engine and its transport seam, unit and functional tests kept apart, mapped-file regions, and every public name a tree built on 2.15.0 has to change.
- [RELEASE_3_1_0.md](RELEASE_3_1_0.md) — the 3.1.0 release summary: the Milan v1.3 work in avb (Milan connection management, dynamic audio mappings, settings kept across a restart, every descriptor's counters), the block-statement gate that proves its check fires, network test seams, and `ptp.device` following the interface's PHC.
- [RELEASE_2_5_0.md](RELEASE_2_5_0.md) — the 2.5.0 release summary: the IEEE 1722 security work (ECC1 corrected to the standard; the HPKE ECC2/ECC3 and Ed25519 ESCF proof of concept of the November 2026 proposal), the IEEE 1722.1-2021 conformance fixes, the `LaunchOrder` failed-clock fix, the downstream API changes, and how the release was built, verified and deployed.
- [RELEASE_2_4_0.md](RELEASE_2_4_0.md) — the 2.4.0 release summary: the "told the time" migration across core and avb, the public API changes a downstream tree meets, and how the release was built, gated and deployed.
- [REPORT_2_3_0_PI5.md](REPORT_2_3_0_PI5.md) — what reached 2.3.0 (runtime Ethernet port, AF_XDP ownership and counters, launch time and the qdiscs under it) and how it behaved on a Raspberry Pi 5.
- [XDP_TCAM.md](XDP_TCAM.md) — design and migration plan for the net module's XDP packet classifier: moving the kernel-side filter to a TCAM interpreter that shares the userspace `CompiledRule` representation.

## Build system

- [BUILD_SYSTEM.md](BUILD_SYSTEM.md) — reference for the shared CMake scripts in `core/cmake/` (toolchain, `statusbar_add_module()`, sanitizers, coverage, fuzzing).
- [GCC_INLINE_ASM_MULTI_ALTERNATIVE_BUG.md](GCC_INLINE_ASM_MULTI_ALTERNATIVE_BUG.md) — GCC 16 wrong-code bug on read-write inline-asm operands with mixed `m`/`r` alternatives, why `do_not_optimize()` is spelled the way it is, and the reproducer.
