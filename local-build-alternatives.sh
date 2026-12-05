#!/bin/sh
# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# Build and unit-test core with the choices a host build can take beside its
# defaults, so the forms embedded targets use are tested on Linux and Darwin
# too:
#
#   build-alternatives/  STATUSBAR_ATOMIC64=lock, the 64-bit atomics' lock
#                        form and its test (cmake/platform_choices.cmake)
#   build-nolog/         STATUSBAR_LOGGING=OFF, logging compiled out: the
#                        tests that nothing is published, rendered or
#                        written, and that a program logging through every
#                        path has no formatting symbols (cmake/logging.cmake)
#
# The other platform choices with another value (realtime clock, StopToken,
# RawnetContext and critical section "zephyr") need Zephyr's headers, so only
# a Zephyr build compiles them. Extra arguments go to CMake for both builds, as
# with local-build.sh.

set -e
set -x
cmake -S . -B build-alternatives -G Ninja --toolchain cmake/toolchain-clang.cmake \
    -DSTATUSBAR_ATOMIC64=lock "$@"
cmake --build build-alternatives
ctest --test-dir build-alternatives -LE functional

cmake -S . -B build-nolog -G Ninja --toolchain cmake/toolchain-clang.cmake \
    -DSTATUSBAR_LOGGING=OFF "$@"
cmake --build build-nolog
ctest --test-dir build-nolog -LE functional
