[← back to docs index](README.md)

# Build system

The `cmake/` directory holds seven reusable `.cmake` scripts plus one
package-specific template. The scripts — `toolchain-clang.cmake`,
`toolchain-clang-aarch64.cmake` (cross-compile variant: same Clang +
libc++ setup targeting aarch64-linux-gnu with multiarch
`find_root_path` / `PKG_CONFIG_LIBDIR` handling), `module.cmake`,
`sanitizers.cmake`, `coverage.cmake`, `fuzzing.cmake`, and
`clang_tidy.cmake` — are reusable build scripts, as are
`build_switches.cmake`, `platform_choices.cmake` (see
[PLATFORM_CHOICES.md](PLATFORM_CHOICES.md)) and `logging.cmake`
(`STATUSBAR_LOGGING`, below).
`statusbar-coreConfig.cmake.in` is this package's `find_package`
template. Several helper shell scripts (`coverage-*.sh`,
`run-clang-tidy*.sh`, `fuzz-*.sh`) back the custom targets those
scripts register.

`toolchain-clang.cmake` is mandatory: it pins Clang + libc++ and C++23.
A build with the default compiler or stdlib will not work. The
toolchain file itself transitively `include()`s the sanitizer,
coverage, and fuzzing scripts, so passing
`--toolchain cmake/toolchain-clang.cmake` is all that is needed to wire
them up.

The aggregate-build mechanics (`STATUSBAR_AGGREGATE_BUILD`,
`find_package` redirects, the unified `statusbar_test` binary) are
summarised in the "Aggregate-build interaction" section at the bottom
of this file. The rest of this document is the reference for what the
cmake scripts themselves provide.

## `toolchain-clang.cmake`

The mandatory toolchain file. Pass it as
`--toolchain cmake/toolchain-clang.cmake` (or set
`CMAKE_TOOLCHAIN_FILE`). Guarded against re-processing via
`_STATUSBAR_TOOLCHAIN_LOADED`.

**Compiler resolution.** On macOS, the LLVM prefix comes from the
`LLVM_PATH` environment variable. On Linux, the script runs
`readlink -f /usr/bin/clang` and walks two directories up to find the
LLVM prefix (e.g. `/usr/bin/clang` → `/usr/lib/llvm-19/bin/clang` →
prefix `/usr/lib/llvm-19`). `CMAKE_C_COMPILER` and `CMAKE_CXX_COMPILER`
are then set to `<prefix>/bin/clang` and `<prefix>/bin/clang++`.

**ccache.** Auto-detected via `find_program`. If present, set as
`CMAKE_C_COMPILER_LAUNCHER` and `CMAKE_CXX_COMPILER_LAUNCHER` — speeds
up rebuilds across build variants.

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
now a generated source, see `cmake/embed_file.cmake`). Per-config:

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
- *Linux:* `--rtlib=compiler-rt` is appended to
  `CMAKE_EXE_LINKER_FLAGS`. Debian's default runtime (libgcc) lacks
  `__muloti4`, needed for UBSan-instrumented `__int128` arithmetic on
  aarch64.

Architecture-specific SIMD flags are *not* set here. They live in each
package's root `CMakeLists.txt` after `project()`, where
`CMAKE_SYSTEM_PROCESSOR` is available.

**Options provided by this file.**

| Option                       | Default | Effect                                       |
|------------------------------|---------|----------------------------------------------|
| `ENABLE_CLANG_TIDY`          | `OFF`   | Sets `CMAKE_CXX_CLANG_TIDY` to clang-tidy.   |
| `ENABLE_WARNINGS_AS_ERRORS`  | `ON`    | Adds `-Werror` to `CMAKE_CXX_FLAGS`.         |

**Transitive includes.** At the bottom, `toolchain-clang.cmake`
includes `sanitizers.cmake`, `coverage.cmake`, `fuzzing.cmake`, and
`clang_tidy.cmake`. Their options become available without any extra
`include()` from the project.

**libc++ 20 to 22 are patched in the build tree.** From LLVM 20 (21 and 22 too), `std::format_to`
into a `back_insert_iterator` of a string, vector or deque overflows a 256-code-unit stack buffer
when an argument or fill whose length is a multiple of 256 is followed by more output
(llvm-project issue 154670; fixed upstream by PR 226791, not in 20.x). `toolchain-clang.cmake`
asks the compiler which `__format/buffer.h` it uses (LLVM_PATH's, or the sysroot's when cross),
and for a libc++ 20.x to 22.x without the fix copies it to `<build>/libcxx-overlay/include`,
applies `cmake/patches/libcxx-20-format-buffer.patch` there and puts that directory first with
`-isystem`. The system headers are never modified; a header the patch neither applies to nor
reverses gets a warning and no overlay (`fmt_format_to_test` then fails under ASan if that
libc++ still overflows); a libc++ that already has the fix (the patch applies in reverse) gets
no overlay.
The patch and the header are configure dependencies, so a libc++ upgrade reconfigures.
`fmt_format_to_test` fails under ASan without the overlay.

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
`DEPS` link PUBLIC; `PRIVATE_DEPS` link PRIVATE.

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

**Worked example.** From `core/statusbar/buffer/CMakeLists.txt`:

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
  buffer_compiled_test.cpp
  buffer_deserializer_test.cpp
  buffer_protocol_test.cpp
  buffer_traits_test.cpp)
```

The result: a static `statusbar-buffer` library aliased as
`statusbar::buffer`, linking publicly against `statusbar-status`, with
six test files registered into `STATUSBAR_TEST_FILES`.

See "Aggregate-build interaction" below for the contract an
aggregate-build consumer uses to read `STATUSBAR_TEST_FILES` and
`STATUSBAR_INSTALL_TARGETS`.

## `sanitizers.cmake`

Options for Clang sanitizers. Pulled in by the toolchain file.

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

LLVM source-based coverage. Pulled in by the toolchain file.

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

Each depends on the previous, so `cmake --build build-cov --target
coverage-html` runs the whole pipeline (see the README's Coverage
section for the full walkthrough).

## `fuzzing.cmake`

libFuzzer support via Clang's built-in `-fsanitize=fuzzer`. Pulled in
by the toolchain file.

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
a fuzz campaign uses the ASan build:
`BUILD_DIR=build-asan ./local-build.sh -DENABLE_ASAN=ON`.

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
BUILD_DIR=build-nolog STATUSBAR_SKIP_FUNCTIONAL_TESTS=1 ./local-build.sh -DSTATUSBAR_LOGGING=OFF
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
