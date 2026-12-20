[← back to docs index](README.md)

# Build system

TL;DR: configure with `--toolchain cmake/toolchain-clang.cmake`, and
everything else comes from `cmake/module.cmake`, which every package
includes. This page is the reference for what the files in `cmake/`
provide, every option they declare, and the house checks that run beside
the build.

The `cmake/` directory holds:

| File | What it is |
|---|---|
| `toolchain-clang.cmake` | The toolchain the project is built and tested with: Clang, libc++, C++23. |
| `toolchain-clang-aarch64.cmake` | The same, cross-compiling for aarch64-linux-gnu (multiarch `find_root_path` and `PKG_CONFIG_LIBDIR`). |
| `toolchain-gcc.cmake` | GCC 15 or newer with libstdc++, C++26 by default. |
| `toolchain-gcc-aarch64.cmake` | The GCC toolchain with Debian's aarch64-linux-gnu cross compiler. |
| `module.cmake` | `statusbar_add_module()`, and the `include()` of every script below. |
| `build_switches.cmake` | Whole-build switches: no exceptions, hardened asserts, qdisc bypass. |
| `sanitizers.cmake`, `coverage.cmake`, `fuzzing.cmake`, `clang_tidy.cmake` | Analysis options and their custom targets. |
| `platform_choices.cmake` | Which source file each platform-dependent capability compiles; see [PLATFORM_CHOICES.md](PLATFORM_CHOICES.md). |
| `logging.cmake` | `STATUSBAR_LOGGING`, logging compiled in or out. |
| `libcxx_format_overlay.cmake` | The patched libc++ header for `std::format_to`; see "libc++ 20 to 22" below. |
| `embed_file.cmake` | Script mode: write a file's bytes as a C++ source. |
| `statusbar-coreConfig.cmake.in` | This package's `find_package` template. |
| `coverage-*.sh`, `run-clang-tidy*.sh`, `fuzz-*.sh`, `sm-docs-render.sh` | The scripts behind the custom targets. |
| `tests/` | A test of `statusbar_package_install_export()`'s installed header root. |

`module.cmake` includes `build_switches.cmake`, `sanitizers.cmake`,
`coverage.cmake`, `fuzzing.cmake` and `clang_tidy.cmake` (under a guard,
so an outer aggregate build that already included them does not include
them twice), then `platform_choices.cmake` and `logging.cmake`. The
toolchain files only pick the compiler and its flags, so a package
configures under any toolchain file, or none, as an IDE that opens one
package needs.

The aggregate-build mechanics (`STATUSBAR_AGGREGATE_BUILD`,
`find_package` redirects, the unified `statusbar_test` binary) are
summarised in "Aggregate-build interaction" at the bottom of this page.

## `toolchain-clang.cmake`

The toolchain to use. Pass it as
`--toolchain cmake/toolchain-clang.cmake` (or set
`CMAKE_TOOLCHAIN_FILE`). Guarded against re-processing in one configure
pass by `STATUSBAR_TOOLCHAIN_LOADED`, a directory-scope variable shared
with the GCC toolchain: exactly one of the two is loaded in a build tree.

**Compiler resolution.** The LLVM prefix (`CMAKE_LLVM_PATH`) is, in
order: the `LLVM_PATH` environment variable; else `clang` found by
`find_program`, looking first in the Homebrew LLVM prefixes
(`/opt/homebrew/opt/llvm`, `/usr/local/opt/llvm`) and then on `PATH`,
resolved through its symlinks and walked back two directories (so
`/usr/bin/clang` -> `/usr/lib/llvm-19/bin/clang` gives
`/usr/lib/llvm-19`); else `/usr`. `CMAKE_C_COMPILER` and
`CMAKE_CXX_COMPILER` are then `<prefix>/bin/clang` and
`<prefix>/bin/clang++`. A fresh Mac with only the Command Line Tools
configures with no environment at all.

**ccache.** Auto-detected via `find_program`. If present, set as
`CMAKE_C_COMPILER_LAUNCHER` and `CMAKE_CXX_COMPILER_LAUNCHER`.

**Language standard.** C++23 with extensions off:
`CMAKE_CXX_STANDARD=23`, `CMAKE_CXX_STANDARD_REQUIRED=ON`,
`CMAKE_CXX_EXTENSIONS=OFF`.

**Module scanning disabled.** `CMAKE_CXX_SCAN_FOR_MODULES=OFF`. The
project uses no C++20 modules (no `import`, no `export module`, no
`.cppm`/`.ixx`). With CMake 3.31+ the scanner runs on every C++20+
translation unit by default and emits empty `@<tu>.cpp.o.modmap`
response files into `compile_commands.json`. clangd 22.x mis-parses
these and reports spurious *different definitions in different
modules* errors on libc++ headers like `<format>`. Re-enable per-target
if an actual module is ever introduced.

**Build type.** Defaults to `Debug` if not set. The cache entry's
valid strings are `Debug`, `Release`, `RelWithDebInfo`, `MinSizeRel`.

**Flags.** `-stdlib=libc++ -fstack-protector-strong` are appended to
`CMAKE_CXX_FLAGS`. `-Wno-c23-extensions` is also added so C23 extensions
pass in C++23 mode (the BPF object was once pulled in with `#embed`; it is
now a generated source, see `embed_file.cmake`). On an x86 target
`-mavx2 -mfma` are added unless `ENABLE_AVX` is off; aarch64 needs no
flag, as NEON is part of ARMv8. Per-config:

| Build type       | Flags                  |
|------------------|------------------------|
| `Debug`          | `-g -O0 -DDEBUG`       |
| `Release`        | `-O3 -DNDEBUG`         |
| `RelWithDebInfo` | `-O2 -g -DNDEBUG`      |
| `MinSizeRel`     | `-Os -DNDEBUG`         |

`STATUSBAR_STDLIB` is cached as `"libc++"` for reference; no exported
config file currently consumes it, so downstream builds get no
automatic libc++/libstdc++ ABI-mismatch guard.

**Platform branches.**

- *macOS:* `CMAKE_OSX_DEPLOYMENT_TARGET=14.0`. If `CMAKE_OSX_SYSROOT`
  is unset, the script runs `xcrun --show-sdk-path` and adds the
  result via `-isysroot` to `CMAKE_CXX_FLAGS`.
- *Linux:* `--rtlib=compiler-rt` is appended to the linker flags.
  Debian's default runtime (libgcc) lacks `__muloti4`, needed for
  UBSan-instrumented `__int128` arithmetic on aarch64.

**Options provided by this file.**

| Option                       | Default  | Effect |
|------------------------------|----------|--------|
| `ENABLE_CLANG_TIDY`          | `OFF`    | Sets `CMAKE_CXX_CLANG_TIDY`, so clang-tidy runs in every compile. |
| `ENABLE_WARNINGS_AS_ERRORS`  | `ON`     | Adds `-Werror`. Turn it off on a compiler other than the pinned one. |
| `ENABLE_DEPRECATIONS_AS_ERRORS` | `OFF` | A use of a deprecated declaration, ours or any library's, is an error. `OFF` keeps it a warning under `-Werror` (`-Wno-error=deprecated-declarations`). See Deprecation, below. |
| `ENABLE_AVX`                 | `ON`     | The AVX2/FMA baseline on x86 targets; no effect elsewhere. |
| `ENABLE_STATIC_CXX_RUNTIME`  | `OFF`    | Links the C++ runtime statically into executables (`-static-libstdc++ -static-libgcc`), so a package does not depend on the target's libc++ or libstdc++. About 1.4 MB per executable. Executables only: every statusbar module is a static library. |
| `STATUSBAR_STATIC_UNWINDLIB` | `libgcc` | With a static runtime on Linux, the unwinder passed as `--unwindlib=`: `libgcc` (what Debian's clang takes by itself) or `libunwind`, for a clang built with no libgcc. |

## `toolchain-gcc.cmake` and the cross toolchains

`toolchain-gcc.cmake` is a sibling of the Clang toolchain, picked per
build directory: libstdc++ and libc++ objects cannot be mixed, so a GCC
build needs its own tree. Its compiler is, in order: a
`CMAKE_CXX_COMPILER` already set; the `CXX` / `CC` environment variables
(Debian ships versioned binaries, so `CXX=g++-16` works); `GCC_PATH`, a
prefix holding `bin/gcc` and `bin/g++`; else `g++` on `PATH`. It stops at
configure with a clear message on a GCC older than 15.

It defaults to C++26 (`STATUSBAR_CXX_STANDARD`, `23` or `26`; the
per-module `cxx_std_23` is a floor, not a ceiling). It drops
`-stdlib=libc++` and `--rtlib=compiler-rt`, and has the same
`ENABLE_WARNINGS_AS_ERRORS`, `ENABLE_DEPRECATIONS_AS_ERRORS`,
`ENABLE_AVX` and `ENABLE_STATIC_CXX_RUNTIME` options. GCC has no `-fsanitize=fuzzer` and no LLVM source-based
coverage, so `ENABLE_FUZZING` and `ENABLE_COVERAGE` are refused at
configure time. The XDP filter object is still compiled with
`clang -target bpf`, so a GCC build needs clang installed for that one
file.

`toolchain-clang-aarch64.cmake` and `toolchain-gcc-aarch64.cmake` wrap
the two native files and add only the cross-targeting: aarch64 Linux,
the multiarch `:arm64` library paths, and for GCC the cross compiler
named with `STATUSBAR_CROSS_GCC_SUFFIX` (default `-16`). Clang
cross-compiles with its one multi-target driver; GCC needs Debian's
separate `g++-<version>-aarch64-linux-gnu`.

The container builds pick the toolchain with `STATUSBAR_TOOLCHAIN`
(`clang`, the default, or `gcc`); a GCC image uses a forky base, as
trixie stops at g++-14, and links the C++ runtime statically by default.

## `build_switches.cmake` and the package options

Switches that inject a global compile flag or definition, so each is
declared once at the widest scope of a build. `module.cmake` includes
the file.

| Option | Default | Effect |
|---|---|---|
| `ENABLE_NO_EXCEPTIONS` | `OFF` | Builds the libraries and tools with `-fno-exceptions`. Error paths go through `throw_or_abort()` (see [STATUS_MODULE.md](STATUS_MODULE.md)), which logs and calls `std::terminate()` instead. The unit-test and functional-test binaries are not built, as their assertions need exceptions. |
| `ENABLE_HARDENING` | `OFF` | Defines `STATUSBAR_HARDENED`, so `STATUSBAR_ASSERT()` traps on a violated precondition in every build type instead of becoming `[[assume]]` in release. |
| `ENABLE_DEPRECATED_API` | `ON` | The declarations that the next major release removes are in the build, each marked. `OFF` defines `STATUSBAR_NO_DEPRECATED_API` and compiles them out: the build the next major release gives. See Deprecation, below. |
| `ENABLE_PACKET_QDISC_BYPASS` | `ON` | Opted-in raw TX sockets use `PACKET_QDISC_BYPASS`, which lowers stream TX latency and hides that egress from local capture. `OFF` defines `STATUSBAR_NO_QDISC_BYPASS`: all TX goes through the qdisc layer, and `RawnetContext` sockets open promiscuous, for a node that captures or monitors its own traffic. |

Core's own top-level `CMakeLists.txt` adds two dependency opt-outs:
`STATUSBAR_ENABLE_BPF` (`ON`; the `bpf` module) and
`STATUSBAR_ENABLE_XDP` (`ON`; AF_XDP in `net`, which needs libbpf and
libxdp on Linux).

**libc++ 20 to 22 are patched in the build tree.** From LLVM 20 (21 and 22 too), `std::format_to`
into a `back_insert_iterator` of a string, vector or deque overflows a 256-code-unit stack buffer
when an argument or fill whose length is a multiple of 256 is followed by more output
(llvm-project issue 154670; fixed upstream by PR 226791, not in 20.x).
`toolchain-clang.cmake` calls `libcxx_format_overlay.cmake` for the builds it configures, and
`module.cmake` calls it for a clang build under another toolchain file, or none. It asks the
compiler which `__format/buffer.h` it uses (LLVM_PATH's, the sysroot's when cross, or
on macOS the SDK's, from `CMAKE_OSX_SYSROOT` or `xcrun --show-sdk-path`),
and for a libc++ 20.x to 22.x without the fix copies it to `<build>/libcxx-overlay/include`,
applies `cmake/patches/libcxx-20-format-buffer.patch` there and puts that directory first with
`-isystem`. The system headers are never modified; a header the patch neither applies to nor
reverses gets a warning and no overlay; a libc++ that already has the fix (the patch applies in
reverse) gets no overlay. The patch and the header are configure dependencies, so a libc++
upgrade reconfigures. `fmt_format_to_test` fails under ASan without the overlay.

## `toolchain-clang-aarch64.cmake` — cross builds

Wraps `toolchain-clang.cmake` for an aarch64-linux-gnu target: `--target`
on compile and link, lld, libunwind, and find/pkg-config roots on the
arm64 tree. The target's headers and libraries come from one of two
places:

- **Multiarch** (the default, as `Containerfile.cross` uses): the
  `:arm64` dev packages installed on the build host.
- **A sysroot** (`STATUSBAR_SYSROOT`, cache or environment): a directory
  holding the target's `/usr/include`, `/usr/lib/<triple>` and
  `/usr/lib/llvm-<N>`, for a host without `:arm64` packages. The file
  sets `CMAKE_SYSROOT`, points pkg-config at it
  (`PKG_CONFIG_SYSROOT_DIR`), and links against the sysroot's
  compiler-rt (the host clang ships builtins only for its own arch), so
  the sysroot needs `libclang-rt-<N>-dev` for the host clang's `<N>`.
  libc++ headers are the host clang's; the libraries are the sysroot's.

A sysroot is the target's root filesystem, or the same packages
installed into a container of the target's distribution with
`dpkg --add-architecture arm64` there (not on the host):

```sh
# inside e.g. ubuntu:26.04 (amd64), with an arm64 apt source added
apt-get install libc6-dev:arm64 libc++-20-dev:arm64 libc++abi-20-dev:arm64 \
    libunwind-20-dev:arm64 libclang-rt-20-dev:arm64 libbpf-dev:arm64 \
    libxdp-dev:arm64 libelf-dev:arm64 zlib1g-dev:arm64 libasound2-dev:arm64 \
    libsystemd-dev:arm64
tar cf - usr/include usr/lib/aarch64-linux-gnu usr/lib/llvm-20 usr/lib/gcc \
    | tar xf - -C "$SYSROOT"
ln -s usr/lib "$SYSROOT/lib"
# glibc's libc.so names /lib/ld-linux-aarch64.so.1; a multiarch container
# keeps it only under aarch64-linux-gnu/
ln -s aarch64-linux-gnu/ld-linux-aarch64.so.1 "$SYSROOT/usr/lib/"
```

Then, from the umbrella:

```sh
STATUSBAR_SYSROOT=$SYSROOT LLVM_PATH=/usr/lib/llvm-20 cmake -G Ninja \
    -B build-arm64 --toolchain cmake/toolchain-clang-aarch64.cmake
cmake --build build-arm64
# packages: the same packaging script, cross
STATUSBAR_TARGET_ARCH=arm64 STATUSBAR_SYSROOT=$SYSROOT ./local-build-debs.sh
```

The tests run on the target: copy `statusbar_test` with the sysroot's
`libc++.so.1`, `libc++abi.so.1` and `libunwind.so.1` and run
`LD_LIBRARY_PATH=. ./statusbar_test -A`. Tests that read files from the
source tree need it at the same path there. `qemu-aarch64` with
`QEMU_LD_PREFIX=$SYSROOT` runs most of them on the host, but not those
using netlink or socket options qemu-user lacks. With a sysroot,
dpkg-shlibdeps cannot resolve the target's libraries, so the packaging
script turns it off and a `.deb` carries only the dependencies its
package declares.

## `module.cmake` — `statusbar_add_module()`

The helper every per-module `CMakeLists.txt` calls to declare its
library. Signature:

```cmake
statusbar_add_module(
  NAME    <module-name>             # required; target becomes statusbar-<NAME>
  SOURCES <file>...                 # .cpp files; omit when INTERFACE is set
  DEPS    <target>...               # public deps (PUBLIC link, propagated)
  PRIVATE_DEPS <target>...          # private deps (PRIVATE link, not propagated)
  INTERFACE                         # header-only flag — INTERFACE library
  TESTS   <file>...                 # unit test .cpp files (logic only: no socket, no sleep)
  FUNCTIONAL_TESTS <file>...        # functional test .cpp files (real sockets, a real kernel, real waits)
  FUNCTIONAL_TEST_DATA <file>...    # data files those tests read, relative to the module directory
)
```

Any other keyword is a configure-time `FATAL_ERROR` (install
registration happens unconditionally, so there is no `INSTALL` flag).
The target name is `statusbar-<NAME>`. An alias `statusbar::<NAME>` is
also created so consumers can write either form.

For non-`INTERFACE` modules, a static library is created with C++23 as
a `PUBLIC` compile feature, extensions off, and an include directory
of `PROJECT_SOURCE_DIR` at build time / `CMAKE_INSTALL_INCLUDEDIR` at
install time (so consumers include as `statusbar/<module>/...`).
`DEPS` link PUBLIC; `PRIVATE_DEPS` link PRIVATE. In core, every target
also carries `STATUSBAR_GENERATED_INCLUDE_DIR` (`<build>/generated`),
the include root of generated headers such as
`statusbar/logging/logging_config.hpp`
(`statusbar_generated_includes()`).

For `INTERFACE` modules, an INTERFACE library is created with the same
include layout. `PRIVATE_DEPS` does not apply. The target is still
appended to `STATUSBAR_INSTALL_TARGETS` for export compatibility.

`TESTS` are resolved to absolute paths (relative to
`CMAKE_CURRENT_LIST_DIR`) and appended to the global property
`STATUSBAR_TEST_FILES`. The package-level CMakeLists reads this property
and feeds it to `create_test_sourcelist`, producing the single
`statusbar_test` executable plus one ctest entry per file (named like
`statusbar/<module>/<file>_test`) plus a `statusbar_all_test` entry
that runs them all. Under an aggregate build, an outer project reads
the accumulated property after every package has populated it.

`FUNCTIONAL_TESTS` go the same way into the global property
`STATUSBAR_FUNCTIONAL_TEST_FILES` and a second executable (CMake target
`statusbar_functional_test`, file `<package>-functional-test`), with one
ctest entry per file, each labelled `functional`: `ctest -LE functional`
is the unit tests and `ctest -L functional` the rest. The binary and the
`FUNCTIONAL_TEST_DATA` files install with the development component.
The functional binary is not built under `ENABLE_NO_EXCEPTIONS`. See
[TEST_MODULE.md](TEST_MODULE.md).

`STATUSBAR_INSTALL_TARGETS` is appended to unconditionally; the
package-level CMakeLists reads it for its install set. Under an
aggregate build, an outer project reads the accumulated set instead.

**Worked example.** From `core/statusbar/buffer/CMakeLists.txt`
(test list shortened):

```cmake
statusbar_add_module(
  NAME
  buffer
  SOURCES
  buffer_error.cpp
  DEPS
  statusbar-status
  TESTS
  buffer_basic_test.cpp
  buffer_builder_test.cpp
  span_utils_test.cpp)
```

The result: a static `statusbar-buffer` library aliased as
`statusbar::buffer`, linking publicly against `statusbar-status`, with
each test file registered into `STATUSBAR_TEST_FILES`.

See "Aggregate-build interaction" below for the contract an
aggregate-build consumer uses to read `STATUSBAR_TEST_FILES` and
`STATUSBAR_INSTALL_TARGETS`.

## `sanitizers.cmake`

Options for the sanitizers. Included by `module.cmake`.

| Option         | Default | Adds to `CMAKE_CXX_FLAGS`                                 | Adds to linker          |
|----------------|---------|-----------------------------------------------------------|-------------------------|
| `ENABLE_ASAN`  | `OFF`   | `-fsanitize=address -fno-omit-frame-pointer -g`           | `-fsanitize=address`    |
| `ENABLE_UBSAN` | `OFF`   | `-fsanitize=undefined -fno-sanitize-recover=undefined -g` | `-fsanitize=undefined`  |
| `ENABLE_TSAN`  | `OFF`   | `-fsanitize=thread -fno-omit-frame-pointer -g`            | `-fsanitize=thread`     |

All three sanitizers propagate to `CMAKE_EXE_LINKER_FLAGS`,
`CMAKE_SHARED_LINKER_FLAGS`, and `CMAKE_MODULE_LINKER_FLAGS` so any
linked artifact picks up the instrumented runtime.

Enabling more than one at once is a `FATAL_ERROR`: *"ASAN, UBSAN, and
TSAN are mutually exclusive. Use separate build directories."*
Configure separate build dirs (e.g. `build-asan/`, `build-ubsan/`,
`build-tsan/`) instead.

## `coverage.cmake`

LLVM source-based coverage. Included by `module.cmake`.

| Option            | Default | Effect                                                              |
|-------------------|---------|---------------------------------------------------------------------|
| `ENABLE_COVERAGE` | `OFF`   | Adds `-fprofile-instr-generate -fcoverage-mapping` to compile/link. |

Running an instrumented binary writes `.profraw` files. When
`ENABLE_COVERAGE` is on (and `llvm-profdata` / `llvm-cov` are found),
the script registers three chained custom targets backed by
`cmake/coverage-collect.sh`, `coverage-report.sh`, and
`coverage-html.sh`:

| Target             | What it does                                                            |
|--------------------|-------------------------------------------------------------------------|
| `coverage-collect` | Builds and runs `statusbar_test`, merges `.profraw` into `combined.profdata` |
| `coverage-report`  | Prints a text line-coverage report                                      |
| `coverage-html`    | Generates an HTML report under `<build>/coverage/html/`                 |

Each depends on the previous, so one target runs the whole pipeline.
Use a build directory of its own:

```
cmake -S . -B build-cov -G Ninja --toolchain cmake/toolchain-clang.cmake \
  -DENABLE_COVERAGE=ON
cmake --build build-cov --target coverage-html
open build-cov/coverage/html/index.html     # xdg-open on Linux
```

`*_test.cpp` and `test.hpp` are left out of the report by default;
`-DSTATUSBAR_COVERAGE_IGNORE='<regex>'` sets another filter.

## `fuzzing.cmake`

libFuzzer support via Clang's built-in `-fsanitize=fuzzer`. Included
by `module.cmake`.

| Option           | Default                                        | Effect                                                           |
|------------------|------------------------------------------------|------------------------------------------------------------------|
| `ENABLE_FUZZING` | `ON` with Clang on Linux; `OFF` on Apple or GCC | Defines `HAS_LIBFUZZER=1` and exports the cache variables below. |

The default follows the compiler: a Linux Clang build (the CI host, the
containers) builds every `*_fuzzer` target unless `-DENABLE_FUZZING=OFF`
is passed; Apple builds stay off because the macOS branch of
`add_*_fuzzer()` has no libFuzzer driver, and GCC has no
`-fsanitize=fuzzer`.

When enabled, the script sets the following internal cache variables
for fuzzer-target CMake code to read:

| Variable                          | Value                                              |
|-----------------------------------|----------------------------------------------------|
| `HAS_LIBFUZZER`                   | `TRUE`                                             |
| `TOOLCHAIN_USE_FSANITIZE_FUZZER`  | `TRUE`                                             |
| `FUZZER_EXTRA_LINK_OPTIONS`       | `LINKER:-lstdc++` on Linux, empty on macOS         |

The Linux `LINKER:-lstdc++` workaround exists because Debian and
Ubuntu ship `libclang_rt.fuzzer` built against libstdc++, but the
project uses libc++. Fuzzer targets must link libstdc++ to satisfy the
runtime's internal symbols, and the clang driver strips `-lstdc++`
when `-stdlib=libc++` is active — so the flag must be passed directly
through the linker.

`-fsanitize=fuzzer` itself is always available with Clang and is
compatible with `-stdlib=libc++`, so no separate libFuzzer detection
is needed.

In an ASan build (`-DENABLE_ASAN=ON`) on Linux, every target but a
MODULE library (the clang-tidy plugin) is also compiled with
`-fsanitize=fuzzer-no-link`, and every executable links it, so a
fuzzer's coverage feedback reaches into the libraries it calls rather
than stopping at the harness. Every package that includes
`module.cmake` gets this; the fuzzer targets alone link
`-fsanitize=fuzzer`. Other builds keep the libraries uninstrumented, so
a fuzz campaign uses an ASan build (`-DENABLE_ASAN=ON`).

`statusbar_register_fuzz_targets()` adds two custom targets, both of
which find every `*_fuzzer` executable in the build tree:
`fuzz-smoke` runs each once on a random 256-byte seed, and `fuzz-all`
runs each for longer against a corpus kept under
`<build>/fuzz/corpus/<fuzzer>/` (on macOS, which has no libFuzzer
driver, a batch of random inputs under ASan and UBSan instead). Core's
fuzzers are the five netlink parsers in `net` and its ethtool RX flow
rule decoder, built on Linux only.

## `clang_tidy.cmake`

clang-tidy in two forms. `ENABLE_CLANG_TIDY=ON` (a toolchain option,
above) runs it inside every compile: slow, but the findings sit beside
the compiler's. The aggregate `clang-tidy` target runs it in parallel
over an existing build's `compile_commands.json`:

```
cmake --build build                         # a normal build first
cmake --build build --target clang-tidy
```

`statusbar_register_clang_tidy_target()` adds the target when it finds
`clang-tidy` (the toolchain's own first, from `CMAKE_LLVM_PATH`, since
one from another LLVM generation gives noisy findings) and `python3`.
`run-clang-tidy-all.sh` runs 8 jobs, skips `*_test.cpp`, `*_tool.cpp`,
`*_example.cpp` and `*_fuzzer.cpp`, and writes the findings to
`<build>/clang-tidy-findings.txt`. The `.clang-tidy` file at the package
root picks the checks.

The same file builds the house checks, `statusbar-block-statements`,
`statusbar-discarded-status`, `statusbar-explicit-parentheses`,
`statusbar-condition-terms` and `statusbar-unchecked-calls`, as one
clang-tidy plugin (the
`statusbar-tidy-block-statements` target, not built by default; the
aggregate target depends on it). It is compiled
against the headers of the very clang-tidy that will load it, found from
that binary's prefix, since a plugin built for another LLVM does not
load, and against LLVM's own standard library rather than libc++. Those
headers ship apart from clang-tidy (in `libclang-dev` on Debian and
Ubuntu, `clang-tools-extra-devel` on Fedora; Homebrew's `llvm` has them);
without them the configure prints one line and goes on without the
plugin. The umbrella's `scripts/dev-setup.sh` installs them and says when they are
missing.

## The block-statement gate

`statusbar-block-statements` counts the statements written directly
inside each `{ ... }` block and reports a block with more than
`MaxStatements` (default 4). A nested block counts as one statement of
its parent, so the measure is how much happens at one level;
`readability-function-size` already bounds a function's total size. A
`using` of any kind and a `static_assert` are not counted, since they do
nothing when the block runs. The diagnostic sits on the opening brace.
Three things are exempt: a `switch` body (one block holding every case),
a compiler-written member body (an implicit or defaulted function), and
`*_test.cpp` / `*_fuzzer.cpp`, which are lists of cases.

`check-block-statements.sh`, at core's root, is the gate. It fails only
on a flagged block whose lines the change touches, so the rule can apply
to an existing tree: the tree improves where it is worked on and blocks
nobody anywhere else. It enforces `STATUSBAR_BLOCK_STATEMENTS_MAX`
(default 6), above the check's 4, so the warning shows on the way past
before the gate bites.

```
sh core/check-block-statements.sh                  # the staged C++ (the pre-commit hook)
sh core/check-block-statements.sh --since main     # everything changed since a ref
sh core/check-block-statements.sh a.cpp b.hpp      # these files, every line
```

It checks the repository the caller stands in, so core's copy serves
every package, and it lints what the change holds (the staged blob, not
the working tree) with the flags `compile_commands.json` records. A
header is linted through a one-line file that includes it. The umbrella's
`scripts/install-hooks.sh` writes a pre-commit hook that runs it.

The fix for a flagged block is to split it: move a step into a function
of its own. Do not add a `NOLINT(statusbar-block-statements)` mark,
even for a block that was there before the gate: split every block you
touch. A bare `NOLINT` on a touched line fails the gate, though
clang-tidy itself would honour it.

When the tools are missing (no plugin, no `compile_commands.json`, a
clang-tidy that cannot load the plugin) the gate exits 0 and prints a
line that begins `NOT CHECKED`; `STATUSBAR_BLOCK_STATEMENTS_STRICT=1`
makes that a failure. Before it looks at any file it runs the plugin on
a block over the limit, and fails if nothing is reported: a plugin built
for one LLVM can load into another, list its check and count nothing.
A file of the change that clang-tidy cannot parse fails the gate too,
strict or not, since none of its blocks was counted. A test or a fuzzer
is not parsed: both rules exempt it, so clang-tidy could only fail on
it. `STATUSBAR_BUILD_DIR`, `STATUSBAR_TIDY_PLUGIN` and `CLANG_TIDY_EXE`
override what it finds. `tidy/run-tidy-tests.sh` asserts the exact
lines the plugin reports against fixtures holding one case per
exemption.

## The discarded-status rule

`statusbar-discarded-status`, in the same plugin, reports a `Status` or
a `StatusValue<T>` cast to void with no comment that says why:

```cpp
(void)handler.register_vlan(vlan_id, now);                    // reported

(void)handler.withdraw_vlan(vlan_id, now);  // nothing is declared for it

// Refused: the stream stays Waiting, and this runs again at every tick.
(void)declare_talker(stream, now);
```

The comment counts on any line of the cast, to the end of its last line,
or on the line above when that line is a comment and nothing else. A
comment that trails the statement above does not: it speaks of that
statement. `(void)e`, `static_cast<void>(e)` and `void(e)` are all the
cast. `*_test.cpp` and `*_fuzzer.cpp` are exempt.

Both names are aliases of `std::expected` with `std::error_code` as the
error type (`statusbar/status/status.hpp`), and the check matches that
type with every alias resolved. So another alias of `Status`, or the
`std::expected` written out, is found the same way, and an `expected`
with another error type is not.

The `Nodiscard` option, off by default, adds a cast to void of a call to
any function declared `[[nodiscard]]`, whatever it returns.

The gate is the block gate: `check-block-statements.sh` runs both checks
in one pass of clang-tidy, with no other switch to set, and so does the
pre-commit hook that runs it. It fails only for a cast that starts on a
line the change touches, so the casts already in the tree wait until
somebody works on them. The fix is to handle the result, or to write the
reason beside the cast; a bare `NOLINT(statusbar-discarded-status)` on a
touched line fails as a bare one of the block rule does.
`STATUSBAR_DISCARDED_STATUS=0` leaves the rule out of a run.

A plugin built before the rule existed lists no such check. The gate
then prints a `NOT CHECKED` line for the casts and goes on counting
blocks, or fails when `STATUSBAR_BLOCK_STATEMENTS_STRICT=1`; build the
`statusbar-tidy-block-statements` target again. As for the block rule,
the gate first runs the check on a cast it has to report and fails if
nothing comes back.

## The explicit-parentheses check

`statusbar-explicit-parentheses`, in the same plugin, reports an operand
of `&&`, of `||` or of a comparison (`<`, `>`, `<=`, `>=`, `==`, `!=`,
`<=>`) that is itself an operation and is written without parentheses,
and offers the parentheses as a fix. The precedence table is left out of
the reading, as MISRA C++:2008 5-2-1 and MISRA C:2012 12.1 ask:

```cpp
return accuracy >= zero && accuracy != UNBOUNDED;      // reported
return (accuracy >= zero) && (accuracy != UNBOUNDED);  // as fixed
```

An operand needs parentheses when it is a binary operation of any kind
(`a + b < c` becomes `(a + b) < c`) or a negation (`!a && b` becomes
`(!a) && b`). It needs none when it is a name, a literal, a call, a
member, a subscript, a cast, or a unary operation other than `!`. The
left operand of `&&` that is itself `&&` needs none either, and likewise
for `||`: `a && b && c` is a chain of one operator. Built-in and
overloaded operators count alike. A template is read once, as written.
An operator in a macro's body is left alone; an operation written whole
as a macro's argument is read. Test files are read like any other.
`Negations: false` in a repository's `.clang-tidy` leaves a negation
bare, like the other unary operations.

A house check is on in a repository only where that repository asks for
it: loading the plugin switches nothing on. The aggregate `clang-tidy`
target runs the checks the repository's `.clang-tidy` names, and the
gate runs the checks it names itself.

No gate runs it yet. To see what it finds in a build, and to have the
fixes written, run clang-tidy with the plugin and that one check over the
build's `compile_commands.json`, then `reformat.sh`, since a line the
parentheses lengthen may wrap:

```sh
run-clang-tidy -p <build> -load <build>/statusbar-tidy-block-statements.so \
    -checks='-*,statusbar-explicit-parentheses' -header-filter='.*/statusbar/.*' -fix
sh ./reformat.sh
```

## The condition-terms check

New code keeps a decision to two terms. A decision is the condition of
an `if`, of a loop or of `?:`; a term is an operand of `&&` or `||` that
is neither, seen through parentheses and `!`. A condition that needs
three terms or more goes into a function of its own, which takes the
terms and returns the outcome, and the decision calls it:

```cpp
if (locked && (age <= limit) && (!held)) {  // reported: 3 terms

[[nodiscard]] auto may_follow(bool locked, Nanoseconds age, Nanoseconds limit, bool held) -> bool
{
    return locked && (age <= limit) && (!held);
}

if (may_follow(locked, age, limit, held)) {
```

The reason is MC/DC coverage, which asks that every term of a decision
be shown to change its outcome on its own. A condition written in place
gets its cases only through the code around it. The function gets every
case from a unit test, so write that test with the function: one case
for each term, in which that term alone decides.

`statusbar-condition-terms`, in the same plugin, reports a decision of
more than `MaxTerms` terms (default 2). It has no automatic fix, since
the function needs a name. A `return` is no decision, so the function
itself is not reported. `if constexpr`, a decision that comes whole out
of a macro, and `*_test.cpp` and `*_fuzzer.cpp` are left alone; terms
that a macro in the condition expands to are counted. No gate runs the
check yet, and the conditions already in the tree are not being swept.
To list them for a build:

```sh
run-clang-tidy -p <build> -load <build>/statusbar-tidy-block-statements.so \
    -checks='-*,statusbar-condition-terms' -header-filter='.*/statusbar/.*'
```

## The unchecked-calls check

A function whose name ends in `_unchecked` tests nothing: its caller
promised that the buffer holds the octets the call takes. In a release
build nothing looks at that promise again. `statusbar-unchecked-calls`,
in the same plugin, asks each caller to show the promise kept where the
call stands, and reports the call when nothing there shows it. A call is
shown in one of five ways:

- Its caller is an `_unchecked` function too. That function's own caller
  made the promise and is asked in turn.
- The buffer's size is in its type and is enough: an array of octets, a
  `std::array`, a `std::span` of a fixed extent, a `ProvenSpan`.
- The buffer is a span variable, and a test of its size against a
  constant stands on every way to the call, with the span not written to
  between the test and the call:

  ```cpp
  if (buf.size() < Header::LENGTH) {
      return failure(BufferError::insufficient_data);
  }
  (void)load_unchecked(buf, &header);
  ```

  An enclosing `if`, the right side of `&&`, an arm of `?:` and the
  condition of a `while` or a `for` count the same way. A
  `buf.subspan(4)` or `buf.first(8)` is read with its constants, so the
  test has to cover the octets skipped too.
- The buffer is a span variable, and the library's own test for the call
  passed for the same span and the same item: `can_load(buf, &header)`
  for a `load_unchecked(buf, &header)`, at the call or in a result that
  is not changed after it is made.
- A `NOLINT(statusbar-unchecked-calls)` on the line says how the buffer
  is known to hold the octets.

The check fails closed. A test it cannot read is no test: a bound that
is not a constant, a size kept in another variable, a helper that tests
for the caller, a test in the function that calls this one, a test
outside a lambda. A fixed extent written over a span of any length
(`std::span<uint8_t const, 8>{buf}`, `buf.first<8>()`) shows nothing. A
test made before a loop is good only while nothing in the function
writes to the span after it, and the same holds in a function with a
`goto`. A test before a `case` or a label does not count after it.

How many octets a call takes is read from the type of its value: the
type's `LENGTH` constant, `sizeof` for a number or an enum, `sizeof` and
no less than `LENGTH` for a type the generic `load_unchecked` or
`store_unchecked` is called for, and `sizeof` for the types the
`SizeofTypes` option names. In a template, a test against `sizeof(T)`
for the same `T` is read. A proof is read only for the functions the
`ValueCalls` option names (`load_unchecked` and `store_unchecked` by
default), which take a buffer and a value. What another `_unchecked`
function takes of its arguments the check does not know, so its call is
reported wherever it is not inside an `_unchecked` function. Member
calls are reported the same way. `*_test.cpp` and `*_fuzzer.cpp` are
left alone.

Where the test is not in the same function, the better answer is a span
that carries its proof: make a `ProvenSpan<N>` where the length is
tested and hand it down, so the compiler holds the callee to it and
there is no `_unchecked` call left to show.

No gate runs the check yet. To list what it finds in a build:

```sh
run-clang-tidy -p <build> -load <build>/statusbar-tidy-block-statements.so \
    -checks='-*,statusbar-unchecked-calls' -header-filter='.*/statusbar/.*'
```

With `ReportAccepted: true` it also says how each accepted call is
shown, with a note at the test when a test shows it. That gives two ways
to look for gaps in the check itself. The count of calls it has seen can
be compared with a text search for `_unchecked(`. And each test it
accepted can be changed so that it shows nothing (negated, or joined
with `&& false`), after which the check has to report the call.

## Deprecation

A declaration that a later release removes goes through three states.

1. **Its replacement lands, and our own code still calls it.** It cannot
   be marked yet: every one of our callers would be reported. Its name
   goes on `retiring-names.txt`, and the gate below refuses a change
   that adds a use.
2. **Nothing of ours calls it.** It moves into a region of its header
   and is marked (`statusbar/status/statusbar_deprecated.hpp`):

   ```cpp
   #if STATUSBAR_HAS_DEPRECATED_API()
   STATUSBAR_ALLOW_DEPRECATED_BEGIN
   STATUSBAR_DEPRECATED("use new_function()") auto old_function() -> int;
   struct STATUSBAR_DEPRECATED("use NewType") OldType {};
   STATUSBAR_ALLOW_DEPRECATED_END
   #endif
   ```

   Its tests go in a region too, with their uses between the same pair.
   An old form defined in a `.cpp` has its definition in a region there.
3. **The next major release deletes the regions.**

Two switches say what an old form does to a build, and neither depends
on the other.

| | `ENABLE_DEPRECATED_API=ON` (default) | `ENABLE_DEPRECATED_API=OFF` |
|---|---|---|
| a file that has moved to the new forms | builds, hears nothing | builds, hears nothing |
| a use of an old form of ours | compiles; reported with the text of the mark | does not compile: the name is not declared |
| a use of what another library deprecates | as the second switch says | as the second switch says |

The second switch, `ENABLE_DEPRECATIONS_AS_ERRORS`, is about the
compiler's group `-Wdeprecated-declarations`, which holds our marks, the
standard library's and every other library's alike; no flag tells them
apart. `OFF` (the default) keeps the group a warning where every other
warning is an error. `ON` makes it an error.

So:

- **Both at their defaults** is for a tree written against the release
  before: it builds, and the compiler says where it has to move and to
  what.
- **`ENABLE_DEPRECATED_API=OFF`** is for a tree that has moved and means
  to stay moved. Our old forms cannot be used, and what other libraries
  deprecate is treated as the second switch says: left `OFF`, only ours
  are errors; turned `ON` as well, the build is as strict as plain
  `-Werror`. It is also the build the next major release gives, so a
  tree that builds this way needs no change for the removal.

With the old forms out, the error for a use names the old form and not
its replacement. The build with them in says what to use instead, and so
does the release's table of old and new.

Every package of one build takes the same value: the definition is set
once for the whole build. A library built with the old forms out has no
old form in it, so what links against an installed copy is built the
same way.

Three mistakes stop a build instead of passing quietly:

- a region in a file that has not included the header, or with the name
  of its test misspelt, is an error of the preprocessor
  (`STATUSBAR_HAS_DEPRECATED_API()` is called, with the parentheses);
- a mark outside a region is an error in a build without the old forms:
  its declaration would outlive the removal;
- one old form that uses another, in a region without the allow pair, is
  reported by GCC to every file that includes the header, and under
  `ENABLE_DEPRECATIONS_AS_ERRORS=ON` that is an error.

`cmake/tests/run-deprecation-tests.sh` (the test `cmake_deprecation`)
pins all of it with the build's own compiler, flags and definitions.

## The retiring-names gate

`check-retiring-names.sh`, at core's root, refuses a change that adds a
use of a name listed in `retiring-names.txt` beside it. Each line of the
list is a name and what to use instead:

```
OldName        use NewName (realtime_new.hpp)
Old::member    the caller is told the time
```

```
sh core/check-retiring-names.sh                  # the staged C and C++
sh core/check-retiring-names.sh --since main     # everything changed since a ref
sh core/check-retiring-names.sh a.cpp b.hpp      # these files, every line
```

Only the lines a change adds are looked at, so the uses already in the
tree block nobody: they are the callers still to move. A name is matched
as a whole word, and in code only: what follows `//` on a line is not
looked at. It checks the repository the caller stands in, so core's
copy and core's list serve every package.

`check-block-statements.sh` runs it first, with the same arguments, so
the pre-commit hook and CI run both. It needs no build.

An exception goes on the line and gives its reason:

```cpp
old_form(x);  // retiring-name-ok: the test of old_form itself
```

A mark with no reason fails the gate. The tests of an old form and the
header that declares it are where an exception belongs.

A name goes on the list when what replaces it is on main, and comes off
when the name is removed. `cmake/tests/run-retiring-names-tests.sh` (the
test `retiring_names_gate`) tries the gate in a scratch repository.

## `embed_file.cmake`

Run in script mode, it writes a C++ source holding the bytes of a file:

```
cmake -DINPUT=<file> -DOUTPUT=<file.cpp> -DSYMBOL=<name> -P embed_file.cmake
```

The source defines `extern unsigned char const <SYMBOL>[]` and
`extern unsigned int const <SYMBOL>_len`. `net` embeds the compiled XDP
filter object this way. The bytes are spelled out rather than pulled in
with C23 `#embed` because a compiler cache keys on the preprocessed
source and the files it names, and `#embed` names its file nowhere the
cache looks: a changed object behind an unchanged `.cpp` came back from
the cache with the old bytes. A generated source changes with its input.

## `logging.cmake`

Whether the libraries compile their logging in. Included by
`module.cmake` for every package, and by a build that compiles core's
sources itself (a Zephyr application).

| Option              | Default | Effect                                                                                  |
|---------------------|---------|-----------------------------------------------------------------------------------------|
| `STATUSBAR_LOGGING` | `ON`    | `OFF` compiles every log call away; no formatting code links for logging (no `std::format` or `std::vformat`, locale, Unicode tables or iostreams). |

No source tests a macro for it. `statusbar_logging_config_header(<dir>)`
writes `<dir>/statusbar/logging/logging_config.hpp` from
`statusbar/logging/logging_config.hpp.in`, with the choice as
`inline constexpr bool compiled_in`. Core writes it under
`<build>/generated`, an include root every core target carries beside
the source root, and installs it with the other headers. The logging
library reads `compiled_in` with `if constexpr`: with `OFF`,
`Logger::post()` discards the branch that takes the address of the
formatting trampoline, so `std::vformat` is never instantiated, and
`LogCollector::poll()` and `render_line()` render nothing. Call sites
do not change, and an `OFF` build still checks their argument types and
format strings.

Library code that used to print a diagnostic with `std::print` logs it
through the console logger, `logging::console()` (a `Logger` with no
channel, rendered at once to stderr; see `logging/logging.hpp`), so with
`ON` the lines reach a terminal or the journal as before. Output that is
the product of a call — help and usage text, CLI errors, multi-line
reports from formatting helpers, generated documents, dumps to a
caller's `FILE*`, the test and benchmark harnesses — still prints.

The tests follow the option. With `ON` the logging module runs
`logging_test` and `logging_console_test`, which check what is rendered;
with `OFF`, `logging_off_test` (nothing is published, rendered or
written) and `statusbar/logging/no_formatting_symbols`, which reads the
symbols of `logging_off_link_check`, a program that logs through every
path, with `nm` (`CMAKE_NM`). Only code and undefined symbols count, read
mangled, so libstdc++ and libc++ both match.

One setting per build: `statusbar-coreConfig.cmake` passes the setting
core was built with to a dependent as `STATUSBAR_LOGGING_CORE`, which
becomes the dependent's default, and asking for the other one is a
`FATAL_ERROR`. To build and unit-test everything with it off, from the
umbrella:

```sh
BUILD_DIR=build-nolog STATUSBAR_SKIP_FUNCTIONAL_TESTS=1 ./scripts/local-build.sh -DSTATUSBAR_LOGGING=OFF
```

and core alone with `local-build-alternatives.sh`.

## `statusbar-coreConfig.cmake.in`

This package's `find_package` template.

CMake's package-export machinery substitutes `@PACKAGE_INIT@` and
other `@var@` placeholders to produce the installed
`statusbar-coreConfig.cmake`, which is what downstream
`find_package(statusbar-core)` consumes in standalone builds. It also
sets `STATUSBAR_LOGGING_CORE`, the `STATUSBAR_LOGGING` this core was
built with (see `logging.cmake`).

Aggregate builds bypass this file: the outer project writes empty
redirect configs into `CMAKE_FIND_PACKAGE_REDIRECTS_DIR` so each
package's in-tree `find_package(statusbar-<dep> REQUIRED)` call
resolves without searching the system.

## Aggregate-build interaction

The cmake scripts above are the *producer* side. An outer CMake project
that consumes this package via `add_subdirectory()` can opt into an
aggregate build by setting `STATUSBAR_AGGREGATE_BUILD=ON` before adding
any package. In that mode this package skips its own package INTERFACE
target, install rules, CPack config, and aggregate test executable —
the outer project owns those and stitches together a single combined
build covering every aggregated package.

The contract is small:

- **`STATUSBAR_AGGREGATE_BUILD`** — when `ON`, per-package CMake skips
  the code blocks guarded by `if(NOT STATUSBAR_AGGREGATE_BUILD)`.
- **`STATUSBAR_TEST_FILES`** (GLOBAL property, populated by
  `statusbar_add_module(... TESTS ...)`) — the outer project reads it,
  feeds it to `create_test_sourcelist`, and builds one `statusbar_test`
  executable with one `ctest` entry per file.
- **`STATUSBAR_FUNCTIONAL_TEST_FILES`** (GLOBAL property, populated by
  `statusbar_add_module(... FUNCTIONAL_TESTS ...)`) — the outer project
  builds its own functional test executable from it and labels the
  entries `functional`; the per-package binary and its data install are
  skipped.
- **`STATUSBAR_INSTALL_TARGETS`** (GLOBAL property, populated by every
  `statusbar_add_module()` call) — the outer project reads it to
  construct the unified install set for `cmake --install`.
