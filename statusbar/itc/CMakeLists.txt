# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# The platform's critical section and StopToken waker, and the 64-bit atomics'
# lock form with its test only when it is chosen (cmake/platform_choices.cmake).
statusbar_choice_source(itc_critical_section_source itc_critical_section
                        STATUSBAR_CRITICAL_SECTION)
statusbar_choice_source(itc_stop_token_source itc_stop_token
                        STATUSBAR_STOP_TOKEN)
set(itc_atomic64_sources)
set(itc_atomic64_tests)
if(STATUSBAR_ATOMIC64 STREQUAL "lock")
  set(itc_atomic64_sources itc_atomic64_lock.cpp)
  set(itc_atomic64_tests itc_atomic64_lock_test.cpp)
endif()

statusbar_add_module(
  NAME
  itc
  SOURCES
  itc_atomic_triple_buffer_base.cpp
  ${itc_critical_section_source}
  ${itc_stop_token_source}
  ${itc_atomic64_sources}
  TESTS
  ${itc_atomic64_tests}
  itc_atomic_triple_buffer_base_test.cpp
  itc_atomic_triple_buffer_test.cpp
  itc_counter_test.cpp
  itc_critical_section_test.cpp
  itc_message_pipe_test.cpp
  itc_published_test.cpp
  itc_rt_callback_slot_test.cpp
  itc_seqlock_value_test.cpp
  itc_spin_lock_test.cpp
  itc_stop_token_test.cpp
  itc_telemetry_counter_test.cpp)
