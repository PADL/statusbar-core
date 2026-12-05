#!/bin/sh
# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# Build and unit-test core with the platform choices a host build can take
# beside its defaults (cmake/platform_choices.cmake), in build-alternatives/,
# so the forms embedded targets use are tested on Linux and Darwin too:
#
#   STATUSBAR_ATOMIC64=lock   the 64-bit atomics' lock form and its test
#
# The other choices with another value (realtime clock, StopToken,
# RawnetContext and critical section "zephyr") need Zephyr's headers, so only
# a Zephyr build compiles them. Extra arguments go to CMake, as with
# local-build.sh.

set -e
set -x
cmake -S . -B build-alternatives -G Ninja --toolchain cmake/toolchain-clang.cmake \
    -DSTATUSBAR_ATOMIC64=lock "$@"
cmake --build build-alternatives
ctest --test-dir build-alternatives -LE functional
