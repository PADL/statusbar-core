# statusbar-core

statusbar-core is the C++23 base library of the statusbar AVB/TSN stack. It
depends on no other statusbar package; crypto, audio and avb build on it.
Each module is its own static or header-only library, so you link only what
you use.

It gives you:

- error handling on `std::expected` (`status`);
- bounds-checked buffers and wire structs for IEEE 802, IP and TSN
  (`buffer`, `ieee`, `ip`, `tsn`);
- raw Ethernet over AF_PACKET, PACKET_MMAP, AF_XDP or BPF, with a `poll()`
  reactor, launch-time transmit, and netlink, PHC and DPLL clients (`net`);
- typed clocks and hard-realtime timers (`realtime`);
- lock-free channels between threads (`itc`), wait-free logging for
  realtime threads (`logging`), and compile-time state machines (`sm`);
- an HTTP/WebSocket server (`http`), pcap files, TOML config, a heap-free
  formatter (`fmt`), and smaller tools.

Build on Linux or macOS with Clang and libc++, CMake 3.31+ and Ninja:
`./local-build.sh` builds, then runs the unit tests and the functional
tests.

> Portions of this repository were developed with assistance from Claude,
> an AI model by Anthropic. All reference material used in this process
> came from my own original open source implementations of these
> utilities, with Claude assisting in refactoring and in validating
> conformance against the relevant IEEE 802, IP, and TSN definitions. All
> architectural decisions, final implementations, and engineering
> judgments are my own, and any errors are mine alone.

Read next:

- [docs/README.md](docs/README.md): a page per module, plus the topic
  guides;
- [TIME_POLICY.md](docs/TIME_POLICY.md): how time is read and passed;
- [BUILD_SYSTEM.md](docs/BUILD_SYSTEM.md) and
  [PLATFORM_CHOICES.md](docs/PLATFORM_CHOICES.md): build options,
  toolchains, sanitizers, coverage, fuzzing, clang-tidy and Zephyr.

Release notes are in the statusbar umbrella repository, under
`docs/releases/` (`../docs/releases/` in an umbrella checkout).

## Quick start

```bash
# Build, then the unit tests, then the functional tests
./local-build.sh
# The same without the functional tests, for a host that cannot run them
STATUSBAR_SKIP_FUNCTIONAL_TESTS=1 ./local-build.sh

# Debian packages in ../deb-output/, built in a container
./container-build.sh

# A sanitizer build (one per build directory)
./local-build.sh -DENABLE_ASAN=ON
```

## Modules

| Module | What it is | Page |
|---|---|---|
| `args` | Declarative command-line parsing with shell completion | [ARGS_MODULE.md](docs/ARGS_MODULE.md) |
| `benchmark` | Micro-benchmark timing and statistics | [BENCHMARK_MODULE.md](docs/BENCHMARK_MODULE.md) |
| `bpf` | Raw Ethernet capture through a BPF device | [BPF_MODULE.md](docs/BPF_MODULE.md) |
| `buffer` | Bounds-checked byte buffers and (de)serializers | [BUFFER_MODULE.md](docs/BUFFER_MODULE.md) |
| `checksum` | Internet checksum and CRC-32 | [CHECKSUM_MODULE.md](docs/CHECKSUM_MODULE.md) |
| `colbin` | Append-only columnar binary files | [COLBIN_MODULE.md](docs/COLBIN_MODULE.md) |
| `config` | TOML files and CLI overrides into typed settings | [CONFIG_MODULE.md](docs/CONFIG_MODULE.md) |
| `container` | Bounded, zero-heap containers and a flat trie | [CONTAINER_MODULE.md](docs/CONTAINER_MODULE.md) |
| `csv` | RFC 4180 CSV output | [CSV_MODULE.md](docs/CSV_MODULE.md) |
| `fmt` | Heap-free, compile-time-checked integer and string formatting | [FMT_MODULE.md](docs/FMT_MODULE.md) |
| `http` | Embedded HTTP/1.1 and WebSocket server | [HTTP_MODULE.md](docs/HTTP_MODULE.md) |
| `ieee` | Network byte-order integers and IEEE 802 wire structs | [IEEE_MODULE.md](docs/IEEE_MODULE.md) |
| `ip` | IPv4, IPv6, UDP, ARP, ICMP and IGMP wire structs | [IP_MODULE.md](docs/IP_MODULE.md) |
| `itc` | Lock-free channels and locks between threads | [ITC_MODULE.md](docs/ITC_MODULE.md) |
| `logging` | Wait-free logging with formatting on another thread | [LOGGING_MODULE.md](docs/LOGGING_MODULE.md) |
| `mem` | Allocator-aware `make_unique` and mapped files | [MEM_MODULE.md](docs/MEM_MODULE.md) |
| `net` | Sockets, raw Ethernet, the reactor, launch time, netlink clients | [NET_MODULE.md](docs/NET_MODULE.md) |
| `params` | `Required<T>`: a parameter struct member that has to be given | [PARAMS_MODULE.md](docs/PARAMS_MODULE.md) |
| `pcap` | pcap and pcapng files, and replay | [PCAP_MODULE.md](docs/PCAP_MODULE.md) |
| `realtime` | Typed clocks, realtime timers, memory locking | [REALTIME_MODULE.md](docs/REALTIME_MODULE.md) |
| `replay` | Recording a run of some logic, and replaying it | [REPLAY_MODULE.md](docs/REPLAY_MODULE.md) |
| `safe_arith` | Overflow-checked integer arithmetic | [SAFE_ARITH_MODULE.md](docs/SAFE_ARITH_MODULE.md) |
| `secure_random` | Random bytes from the operating system | [SECURE_RANDOM_MODULE.md](docs/SECURE_RANDOM_MODULE.md) |
| `seeded_random` | Repeatable random values from a seed | [SEEDED_RANDOM_MODULE.md](docs/SEEDED_RANDOM_MODULE.md) |
| `sm` | Compile-time state machines and their text DSL | [SM_MODULE.md](docs/SM_MODULE.md) |
| `stats` | Descriptive statistics and histograms | [STATS_MODULE.md](docs/STATS_MODULE.md) |
| `status` | `Status` / `StatusValue`, asserts, the exception boundary | [STATUS_MODULE.md](docs/STATUS_MODULE.md) |
| `test` | The unit-test framework | [TEST_MODULE.md](docs/TEST_MODULE.md) |
| `timeline` | The time a program's logic is told, as a clock type | [TIMELINE_MODULE.md](docs/TIMELINE_MODULE.md) |
| `toml` | TOML v1.0 parser | [TOML_MODULE.md](docs/TOML_MODULE.md) |
| `tsn` | TSN identifiers (`ClockIdentity`, `StreamId`) | [TSN_MODULE.md](docs/TSN_MODULE.md) |
| `tui` | Terminal raw mode, ANSI escapes, key reads | [TUI_MODULE.md](docs/TUI_MODULE.md) |

`statusbar/sg14/` vendors `inplace_vector` and `inplace_function` from
the ISO C++ SG14 (low latency) study group; see
[statusbar/sg14/README.md](statusbar/sg14/README.md). It is not a CMake
target of its own: consumers get it through the modules that use it.

## Requirements

- Clang with libc++ and C++23, through `cmake/toolchain-clang.cmake`. This
  is the toolchain the project is built and tested with.
  `cmake/toolchain-gcc.cmake` (GCC 15 or newer, libstdc++, C++26 by
  default) and the two aarch64 cross toolchains also exist; see
  [BUILD_SYSTEM.md](docs/BUILD_SYSTEM.md).
- CMake 3.31 or newer, Ninja.
- Linux or macOS. On Linux, AF_XDP needs libbpf and libxdp (optional:
  without them the XDP backend builds as a stub, and
  `-DSTATUSBAR_ENABLE_XDP=OFF` leaves it out).
- Linux UAPI headers: core builds against Linux 6.8 headers and newer
  (Ubuntu 24.04's `linux-libc-dev` works). Some features are compiled in
  only when the headers have them: AF_XDP launch time needs
  `XDP_TXMD_FLAGS_LAUNCH_TIME` from Linux 6.15 headers. Debian trixie's
  own `linux-libc-dev` is 6.12, so the trixie build images install it
  from trixie-backports.

## Building

`./local-build.sh` configures `build/` with the bundled Clang toolchain,
builds, runs the unit tests (`ctest -LE functional`) and then the
functional tests (`ctest -L functional`: real sockets, a real kernel).
A failure in either run fails the script, and
`STATUSBAR_SKIP_FUNCTIONAL_TESTS=1` leaves the second run out. Extra
arguments go to the cmake configure step, and the script echoes its
cmake command so you can copy the flags into an IDE.

By hand, the only required flag is the toolchain file:

```
cmake -S . -B build -G Ninja --toolchain cmake/toolchain-clang.cmake
cmake --build build
ctest --test-dir build                  # every test
ctest --test-dir build -LE functional   # unit tests only
ctest --test-dir build -L functional    # functional tests only
```

`./local-build-alternatives.sh` builds and unit-tests two more trees:
`build-alternatives/` with the non-default platform choices a host can
compile (`STATUSBAR_ATOMIC64=lock`), and `build-nolog/` with
`STATUSBAR_LOGGING=OFF`.

[BUILD_SYSTEM.md](docs/BUILD_SYSTEM.md) covers the rest: every CMake
option, sanitizers (`ENABLE_ASAN`, `ENABLE_UBSAN`, `ENABLE_TSAN`),
coverage (`ENABLE_COVERAGE` and the `coverage-html` target), the
clang-tidy target, and the block-statement gate.

## Tests and fuzzing

Unit tests test logic: no socket, no sleep, no real clock. Functional
tests open real sockets and wait for real time; they build into their
own binary and carry the ctest label `functional`. See
[TEST_MODULE.md](docs/TEST_MODULE.md).

The `net` module has six libFuzzer targets: five for the netlink reply
parsers, `net_netlink_fuzzer`, `net_netdev_features_fuzzer`,
`net_dpll_fuzzer`, `net_tc_qdisc_fuzzer` and `net_vlan_link_fuzzer`,
and `net_rx_flow_fuzzer` for the ethtool RX flow rule decoder.
They build on Linux with Clang, where `ENABLE_FUZZING` is on by default.
`cmake --build build --target fuzz-smoke` runs each once;
`fuzz-all` runs them longer against a corpus.

## Benchmarks

| Binary | CMake target |
|---|---|
| `statusbar-buffer-bench` | `run-buffer-bench` |
| `statusbar-ieee-bench` | `run-ieee-bench` |
| `statusbar-http-bench` | `run-http-bench` |

`cmake --build build --target run-all-benches` runs them all. Each prints
mean, median, standard deviation, min, max, p95 and p99 per case.
`statusbar-http-bench --check` is also a functional test that gates
regressions in optimized builds.

## Installing and packaging

```
cmake --install build --prefix <prefix>
cd build && cpack
```

A standalone build configures CPack: TGZ and ZIP everywhere, plus DEB
and (when `rpmbuild` is present) RPM on Linux. It produces
`statusbar-core` (the tools) and `statusbar-core-dev` / `-devel`
(headers, static libraries, the CMake package, and
`statusbar-core-functional-test`, the functional tests built to run on a
target, with their data files).

`./container-build.sh` builds the `.deb`s in a Debian container, with no
local toolchain needed. Output goes to `../deb-output/` (`DEB_OUTPUT`
overrides). `DEBIAN_VERSION` picks the base image (trixie by default),
`TARGET_PLATFORM` the architecture (`linux/arm64` by default), and
`STATUSBAR_TOOLCHAIN=gcc` builds with GCC on a forky base.
`scripts/container-build-cross.sh` cross-compiles the arm64 package in a
native amd64 container instead of under emulation.

## License

MIT. See [LICENSE](LICENSE).
