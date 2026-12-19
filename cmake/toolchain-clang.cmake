# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT
#
# Core toolchain: compiler selection, C++23, platform settings (Clang)

# Guard against CMake processing this toolchain file multiple times within a
# single configure pass (e.g. if a CMakeLists also include()s it after CMake
# itself already loaded it via --toolchain). Directory-scope, not CACHE — using
# a cache variable would suppress the toolchain (compiler/flags) on every
# *reconfigure*.
if(STATUSBAR_TOOLCHAIN_LOADED)
  return()
endif()
set(STATUSBAR_TOOLCHAIN_LOADED TRUE)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Compiler selection. CMAKE_LLVM_PATH is the prefix holding bin/clang and
# bin/clang++. Precedence: 1. LLVM_PATH (environment) — the single override knob
# on every platform. 2. `clang` located by find_program, looking first in the
# Homebrew LLVM prefixes (/opt/homebrew/opt/llvm, /usr/local/opt/llvm — the
# newer toolchain this project prefers on macOS) and then on PATH, which on a
# Mac with only the Xcode Command Line Tools installed is Apple's
# /usr/bin/clang. A fresh machine therefore configures with no environment at
# all. The binary is resolved through symlinks (REALPATH) and walked back to its
# prefix, which also handles Homebrew on Linux, custom prefixes and ccache shim
# directories. 3. /usr as a last resort.
if(DEFINED ENV{LLVM_PATH})
  set(CMAKE_LLVM_PATH "$ENV{LLVM_PATH}")
else()
  find_program(
    _clang_exe clang
    HINTS /opt/homebrew/opt/llvm/bin /usr/local/opt/llvm/bin
    DOC "Clang C compiler")
  if(_clang_exe)
    get_filename_component(_clang_real "${_clang_exe}" REALPATH)
    get_filename_component(_clang_bin "${_clang_real}" DIRECTORY)
    get_filename_component(CMAKE_LLVM_PATH "${_clang_bin}" DIRECTORY)
  else()
    set(CMAKE_LLVM_PATH "/usr") # last resort
  endif()
endif()
message(STATUS "Clang toolchain prefix: ${CMAKE_LLVM_PATH}")

set(CMAKE_C_COMPILER "${CMAKE_LLVM_PATH}/bin/clang")
set(CMAKE_CXX_COMPILER "${CMAKE_LLVM_PATH}/bin/clang++")

# Compiler cache (ccache) — speeds up rebuilds across build variants
find_program(CCACHE_PROGRAM ccache)
if(CCACHE_PROGRAM)
  set(CMAKE_C_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
  set(CMAKE_CXX_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
endif()

# C++23 Standard
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# No C++ modules anywhere in this tree, and no `import std`. Saying so keeps
# CMake from scanning every source for module dependencies, and keeps its
# try_compile() checks (CheckCXXSourceCompiles) from building an `import std`
# target first - which CMake 4.5 does on a libc++ whose modules.json it can
# read, and which fails the configure where that libc++'s std.compat module does
# not build.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

# Default build type
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE
      "Debug"
      CACHE STRING "Choose build type")
  set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS "Debug" "Release"
                                               "RelWithDebInfo" "MinSizeRel")
endif()

# LLVM Tools
option(ENABLE_CLANG_TIDY "Enable clang-tidy" OFF)

if(ENABLE_CLANG_TIDY)
  message(STATUS "clang-tidy enabled")
  set(CMAKE_CXX_CLANG_TIDY "${CMAKE_LLVM_PATH}/bin/clang-tidy")
endif()

# Compiler flags. Collected into a list so the per-flag separator is enforced by
# list(JOIN) at the bottom of this section instead of by the brittle
# leading-space convention you get when repeatedly using `string(APPEND
# CMAKE_CXX_FLAGS " -foo")`.
set(_STATUSBAR_CXX_FLAGS
    -stdlib=libc++ -fstack-protector-strong
    # Allow C23 #embed in C++23 mode (used to embed BPF object files).
    -Wno-c23-extensions)
set(_STATUSBAR_LINKER_FLAGS "") # appended to EXE / SHARED / MODULE link kinds

# libc++ 20 to 22: format_to into a back_insert_iterator overflows a stack
# buffer (llvm-project issue 154670); a patched copy of __format/buffer.h goes
# first on the include path. The system headers are never touched.
function(_statusbar_libcxx_format_overlay)
  if(CMAKE_IN_TRY_COMPILE)
    return() # the parent's flags already name the overlay
  endif()
  set(_overlay "${CMAKE_BINARY_DIR}/libcxx-overlay")
  # Through any symlink to this file (the umbrella's cmake/), to core's cmake/.
  get_filename_component(_here "${CMAKE_CURRENT_FUNCTION_LIST_FILE}" REALPATH)
  get_filename_component(_here "${_here}" DIRECTORY)
  set(_patch "${_here}/patches/libcxx-20-format-buffer.patch")
  # The header the compiler resolves: LLVM_PATH's, the sysroot's when cross, or
  # on macOS the SDK's, which a compiler finds only when given -isysroot.
  set(_probe "${CMAKE_BINARY_DIR}/CMakeFiles/libcxx-overlay-probe.cpp")
  file(WRITE "${_probe}" "#include <__format/buffer.h>\n")
  set(_probe_flags -stdlib=libc++ -std=c++23)
  if(CMAKE_CXX_COMPILER_TARGET)
    list(APPEND _probe_flags --target=${CMAKE_CXX_COMPILER_TARGET})
  endif()
  if(CMAKE_SYSROOT)
    list(APPEND _probe_flags --sysroot=${CMAKE_SYSROOT})
  endif()
  if(APPLE)
    set(_sdk "${CMAKE_OSX_SYSROOT}")
    if(NOT _sdk)
      execute_process(
        COMMAND xcrun --show-sdk-path
        OUTPUT_VARIABLE _sdk
        OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    endif()
    if(_sdk)
      list(APPEND _probe_flags -isysroot "${_sdk}")
    endif()
  endif()
  execute_process(
    COMMAND "${CMAKE_CXX_COMPILER}" ${_probe_flags} -M "${_probe}"
    OUTPUT_VARIABLE _deps
    ERROR_QUIET)
  string(REGEX MATCH "[^ \t\r\n]*/__format/buffer\\.h" _header "${_deps}")
  if(NOT _header)
    message(STATUS "libc++ format_to overlay: no libc++ __format/buffer.h")
    return()
  endif()
  get_filename_component(_header "${_header}" REALPATH)
  get_filename_component(_v1 "${_header}" DIRECTORY)
  get_filename_component(_v1 "${_v1}" DIRECTORY)
  file(STRINGS "${_v1}/__config" _version
       REGEX "^#[ \t]*define[ \t]+_LIBCPP_VERSION[ \t]+[0-9]+")
  string(REGEX MATCH "[0-9]+$" _version "${_version}")
  if(NOT _version
     OR _version LESS 200000
     OR _version GREATER_EQUAL 230000)
    return() # before 20.x or past 22.x: not affected
  endif()
  set_property(
    DIRECTORY
    APPEND
    PROPERTY CMAKE_CONFIGURE_DEPENDS "${_patch}" "${_header}")
  find_program(STATUSBAR_PATCH_EXECUTABLE patch)
  if(NOT EXISTS "${_patch}" OR NOT STATUSBAR_PATCH_EXECUTABLE)
    message(FATAL_ERROR "libc++ ${_version} needs ${_patch} and patch(1)")
  endif()
  # -f: never prompt, and never read the patch as reversed. Applies in reverse:
  # this libc++ has the fix already.
  execute_process(
    COMMAND "${STATUSBAR_PATCH_EXECUTABLE}" -R -f -s --dry-run -p1 -d "${_v1}"
            -i "${_patch}"
    RESULT_VARIABLE _fixed
    OUTPUT_QUIET ERROR_QUIET)
  if(_fixed EQUAL 0)
    return()
  endif()
  # Patched to a scratch file and copied only when it differs, so a reconfigure
  # does not touch the overlay's timestamp and rebuild every TU.
  file(MAKE_DIRECTORY "${_overlay}/include/__format")
  execute_process(
    COMMAND "${STATUSBAR_PATCH_EXECUTABLE}" -f -s -p1 -d "${_v1}" -i "${_patch}"
            -o "${_overlay}/buffer.h.patched" -r -
    RESULT_VARIABLE _patched
    OUTPUT_QUIET ERROR_QUIET)
  if(NOT _patched EQUAL 0)
    message(WARNING "${_patch} does not apply to ${_header}: no overlay")
    return() # fmt_format_to_test catches a libc++ that still overflows
  endif()
  file(COPY_FILE "${_overlay}/buffer.h.patched"
       "${_overlay}/include/__format/buffer.h" ONLY_IF_DIFFERENT)
  message(STATUS "libc++ format_to overlay: ${_overlay}/include (${_header})")
  list(APPEND _STATUSBAR_CXX_FLAGS -isystem "${_overlay}/include")
  set(_STATUSBAR_CXX_FLAGS
      "${_STATUSBAR_CXX_FLAGS}"
      PARENT_SCOPE)
endfunction()
_statusbar_libcxx_format_overlay()

# Record stdlib for statusbarConfig.cmake consumer ABI check. The `if(NOT ...)`
# guard treats an explicitly-empty cache value as "use the default" too (a bare
# `set(... CACHE STRING ...)` would skip the assignment only when the cache key
# already exists, even if the value is empty).
if(NOT STATUSBAR_STDLIB)
  set(STATUSBAR_STDLIB
      "libc++"
      CACHE STRING "C++ standard library")
endif()

# Per-configuration flags
set(CMAKE_CXX_FLAGS_DEBUG "-g -O0 -DDEBUG")
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG")
set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "-O2 -g -DNDEBUG")
set(CMAKE_CXX_FLAGS_MINSIZEREL "-Os -DNDEBUG")

# Platform-specific settings
if(APPLE)
  set(CMAKE_OSX_DEPLOYMENT_TARGET "14.0")
  if(NOT CMAKE_OSX_SYSROOT)
    # Cache the xcrun result so re-configures don't re-shell out. The cache is
    # invalidated by the user (e.g. on Xcode upgrade) via `-UCMAKE_OSX_SYSROOT`
    # or by editing the CMakeCache.txt entry.
    execute_process(
      COMMAND xcrun --show-sdk-path
      OUTPUT_VARIABLE _xcrun_sdk_path
      OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    if(_xcrun_sdk_path)
      set(CMAKE_OSX_SYSROOT
          "${_xcrun_sdk_path}"
          CACHE PATH "macOS SDK path")
    endif()
  endif()
  if(CMAKE_OSX_SYSROOT)
    list(APPEND _STATUSBAR_CXX_FLAGS -isysroot ${CMAKE_OSX_SYSROOT})
  endif()
else()
  # Use compiler-rt builtins on Linux. Debian's default runtime (libgcc) lacks
  # __muloti4 needed for UBSan-instrumented __int128 arithmetic on aarch64.
  list(APPEND _STATUSBAR_LINKER_FLAGS --rtlib=compiler-rt)
endif()

# Architecture-specific SIMD baseline. The dsp SIMDVec AVX backends are gated on
# __AVX__/__FMA__, so without these flags they preprocess to nothing on x86_64
# and every SIMD op silently falls back to scalar. Applied globally (every TU,
# not just the dsp target): two TUs that both include the SIMD headers but
# disagree on -mavx2 pick different inline definitions — an ODR hazard. NEON is
# baseline on ARMv8, so aarch64 needs no flag.
#
# ENABLE_AVX (default ON) lets a build opt out of the AVX/FMA baseline — e.g. to
# target an older x86 CPU without AVX2, or to produce a portable binary. It only
# has an effect on x86 targets; on non-x86 the flags are never added regardless.
option(ENABLE_AVX "Enable the AVX2/FMA SIMD baseline on x86 targets" ON)

# Resolve the *target* processor. On a cross build the cross toolchain sets
# CMAKE_SYSTEM_PROCESSOR before including this file; on a native build it is
# still empty during the toolchain pass (CMake probes the system only at
# project() time), so fall back to CMAKE_HOST_SYSTEM_PROCESSOR, which CMake
# populates before the first toolchain inclusion. Add AVX only when the target
# is *positively* identified as x86 — treating "anything not ARM" as x86 wrongly
# enabled -mavx2/-mfma on a native aarch64 host (clang rejects them), and would
# also misfire on other non-x86 arches.
if(CMAKE_SYSTEM_PROCESSOR)
  set(_STATUSBAR_TARGET_PROC "${CMAKE_SYSTEM_PROCESSOR}")
else()
  set(_STATUSBAR_TARGET_PROC "${CMAKE_HOST_SYSTEM_PROCESSOR}")
endif()
if(ENABLE_AVX AND _STATUSBAR_TARGET_PROC MATCHES "x86_64|AMD64|amd64|i[3-6]86")
  list(APPEND _STATUSBAR_CXX_FLAGS -mavx2 -mfma)
endif()

# Warnings. Default ON everywhere (standalone packages and the aggregate alike)
# so a new diagnostic fails the build where it is introduced instead of
# surfacing later in a stricter context. Consumers or IDE builds on a compiler
# other than the pinned one opt out with -DENABLE_WARNINGS_AS_ERRORS=OFF.
# Statically link the C++ runtime into executables. One flag pair covers both
# toolchains: GCC links libstdc++ and libgcc; clang links libc++, libc++abi and
# an unwinder. Either way the C++ runtime leaves the binary's dynamic
# dependencies entirely.
#
# The unwinder is named, because under --rtlib=compiler-rt a clang takes the one
# its own build defaults to. Debian's takes libgcc (it links libgcc_eh.a), so
# the flag pair alone worked there. A clang built with the upstream default
# takes none: -static-libgcc is then an unused argument, an error under -Werror,
# and libc++abi.a is left with no _Unwind_* to link against.
# STATUSBAR_STATIC_UNWINDLIB picks it: libgcc (the default, what Debian's clang
# did by itself) or libunwind, LLVM's, for a toolchain with no libgcc.
#
# This decouples the build compiler from the runtime present on the target. A
# C++26 GCC 16 binary needs GLIBCXX_3.4.36, which Debian trixie (libstdc++
# 14.2.0) does not provide, so a dynamically linked package will not even
# install there; the same applies to a newer clang's libc++ without shipping a
# matching libc++1. With this ON the generated .deb drops its libstdc++6 and
# libgcc-s1 dependencies and installs on an older target unchanged. Costs
# roughly 1.4 MB per executable.
#
# Executables only, deliberately. Giving each shared object a private copy of
# the C++ runtime breaks exception propagation and type identity across .so
# boundaries. Every statusbar module is a STATIC library, so executables are the
# only place this belongs.
option(ENABLE_STATIC_CXX_RUNTIME
       "Statically link the C++ runtime into executables" OFF)
set(STATUSBAR_STATIC_UNWINDLIB
    "libgcc"
    CACHE STRING
          "Unwinder of a static C++ runtime on Linux: libgcc or libunwind")
set_property(CACHE STATUSBAR_STATIC_UNWINDLIB PROPERTY STRINGS libgcc libunwind)
set(_STATUSBAR_EXE_LINKER_FLAGS "")
if(ENABLE_STATIC_CXX_RUNTIME)
  message(STATUS "Static C++ runtime enabled (executables)")
  list(APPEND _STATUSBAR_EXE_LINKER_FLAGS -static-libstdc++ -static-libgcc)
  if(NOT APPLE)
    message(STATUS "Static C++ runtime unwinder: ${STATUSBAR_STATIC_UNWINDLIB}")
    list(APPEND _STATUSBAR_EXE_LINKER_FLAGS
         --unwindlib=${STATUSBAR_STATIC_UNWINDLIB})
  endif()
endif()

option(ENABLE_WARNINGS_AS_ERRORS "Warning is an error" ON)
if(ENABLE_WARNINGS_AS_ERRORS)
  list(APPEND _STATUSBAR_CXX_FLAGS -Werror)
endif()

# A use of a deprecated declaration is a warning of the compiler's group
# -Wdeprecated-declarations, whoever deprecated it: us (STATUSBAR_DEPRECATED),
# the standard library or another library. The release that marks a declaration
# of ours still has to build what was written against the release before it, so
# the group stays a warning where every other warning is an error. ON makes it
# an error, whatever ENABLE_WARNINGS_AS_ERRORS says. Whether our old forms are
# in the build at all is another switch, ENABLE_DEPRECATED_API
# (build_switches.cmake).
option(ENABLE_DEPRECATIONS_AS_ERRORS
       "A use of a deprecated declaration is an error" OFF)
if(ENABLE_DEPRECATIONS_AS_ERRORS)
  list(APPEND _STATUSBAR_CXX_FLAGS -Werror=deprecated-declarations)
elseif(ENABLE_WARNINGS_AS_ERRORS)
  list(APPEND _STATUSBAR_CXX_FLAGS -Wno-error=deprecated-declarations)
endif()

# Join collected lists and append to CMake's flag variables exactly once.
list(JOIN _STATUSBAR_CXX_FLAGS " " _STATUSBAR_CXX_FLAGS_STR)
if(_STATUSBAR_CXX_FLAGS_STR)
  string(APPEND CMAKE_CXX_FLAGS " ${_STATUSBAR_CXX_FLAGS_STR}")
endif()
if(_STATUSBAR_LINKER_FLAGS)
  list(JOIN _STATUSBAR_LINKER_FLAGS " " _STATUSBAR_LINKER_FLAGS_STR)
  # --rtlib=compiler-rt is a clang *driver* option — it tells clang which
  # runtime to link against; clang then expands it into the right -lclang_rt.*
  # at the linker step. The driver consumes it on the link command line, so
  # CMAKE_*_LINKER_FLAGS (which CMake appends to the clang link command) is the
  # correct home. Propagate to every link kind so future shared libraries and
  # loadable modules inherit the same runtime.
  string(APPEND CMAKE_EXE_LINKER_FLAGS " ${_STATUSBAR_LINKER_FLAGS_STR}")
  string(APPEND CMAKE_SHARED_LINKER_FLAGS " ${_STATUSBAR_LINKER_FLAGS_STR}")
  string(APPEND CMAKE_MODULE_LINKER_FLAGS " ${_STATUSBAR_LINKER_FLAGS_STR}")
endif()

# NOTE: the sanitizer / coverage / fuzzing / clang-tidy helper modules are NOT
# included here. They are project build logic (options + statusbar_register_*
# target helpers), not compiler selection: the umbrella includes them at its top
# scope, and cmake/module.cmake includes them (guarded) for standalone package
# builds — so every build configures under any CMAKE_TOOLCHAIN_FILE (or none),
# as a single-project IDE build requires.

if(_STATUSBAR_EXE_LINKER_FLAGS)
  list(JOIN _STATUSBAR_EXE_LINKER_FLAGS " " _STATUSBAR_EXE_LINKER_FLAGS_STR)
  string(APPEND CMAKE_EXE_LINKER_FLAGS " ${_STATUSBAR_EXE_LINKER_FLAGS_STR}")
endif()

message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "CXX flags: ${CMAKE_CXX_FLAGS}")
