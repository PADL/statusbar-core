# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

statusbar_add_module(
  NAME
  replay
  SOURCES
  replay_error.cpp
  replay_outside.cpp
  replay_recording.cpp
  replay_replay.cpp
  DEPS
  statusbar-buffer
  statusbar-ieee
  statusbar-status
  TESTS
  replay_test.cpp)

# A recording is a file from outside: the fuzzer feeds its parser arbitrary
# bytes.
add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/replay_recording_fuzzer.cpp)
