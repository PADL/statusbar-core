# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# The platform's clock code (cmake/platform_choices.cmake).
statusbar_choice_source(realtime_clock_source realtime_clock
                        STATUSBAR_REALTIME_CLOCK)
statusbar_choice_source(realtime_trace_source realtime_trace_choice
                        STATUSBAR_REALTIME_TRACE)

statusbar_add_module(
  NAME
  realtime
  SOURCES
  realtime_base.cpp
  realtime_base_impl.cpp
  ${realtime_clock_source}
  realtime_cpu_idle.cpp
  realtime_monotonic_line.cpp
  realtime_monotonic_raw_line.cpp
  realtime_rate_reference.cpp
  realtime_timer_base.cpp
  realtime_timer_impl.cpp
  realtime_tripwire.cpp
  realtime_tripwire_impl.cpp
  ${realtime_trace_source}
  realtime_ftrace.cpp
  DEPS
  statusbar-args
  statusbar-container
  statusbar-stats
  statusbar-itc
  statusbar-logging
  statusbar-params
  statusbar-safe_arith
  statusbar-status
  TESTS
  realtime_accuracy_limit_test.cpp
  realtime_base_test.cpp
  realtime_bounded_delta_test.cpp
  realtime_clock_line_test.cpp
  realtime_clock_sample_test.cpp
  realtime_clock_test.cpp
  realtime_cpu_idle_test.cpp
  realtime_monotonic_line_test.cpp
  realtime_monotonic_raw_line_test.cpp
  realtime_rate_reference_test.cpp
  realtime_retiring_forms_test.cpp
  realtime_scaled_rate_test.cpp
  realtime_scatter_test.cpp
  realtime_stats_test.cpp
  realtime_call_history_test.cpp
  realtime_contract_options_test.cpp
  realtime_contract_report_test.cpp
  realtime_contract_schedule_test.cpp
  realtime_timer_test.cpp
  realtime_timing_contract_test.cpp
  realtime_tripwire_test.cpp
  realtime_clock_quality_tracker_test.cpp
  FUNCTIONAL_TESTS
  realtime_functional_test.cpp)

add_executable(realtime_timer_example realtime_timer_example.cpp)
target_link_libraries(realtime_timer_example PRIVATE statusbar)
set_target_properties(realtime_timer_example
                      PROPERTIES OUTPUT_NAME statusbar-realtime-timer)
set_property(GLOBAL APPEND PROPERTY STATUSBAR_INSTALL_TARGETS
                                    realtime_timer_example)

add_executable(realtime_contract_tool realtime_contract_tool.cpp)
target_link_libraries(realtime_contract_tool PRIVATE statusbar)
set_target_properties(realtime_contract_tool
                      PROPERTIES OUTPUT_NAME statusbar-realtime-contract)
set_property(GLOBAL APPEND PROPERTY STATUSBAR_INSTALL_TARGETS
                                    realtime_contract_tool)

add_executable(realtime_scatter_tool realtime_scatter_tool.cpp)
target_link_libraries(realtime_scatter_tool PRIVATE statusbar)
set_target_properties(realtime_scatter_tool
                      PROPERTIES OUTPUT_NAME statusbar-realtime-scatter)
set_property(GLOBAL APPEND PROPERTY STATUSBAR_INSTALL_TARGETS
                                    realtime_scatter_tool)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # -static-libstdc++ was historically passed here but the toolchain forces
  # -stdlib=libc++, so libstdc++ is never linked in the first place — the flag
  # is a no-op. -static-libgcc still does useful work (pins the libgcc runtime
  # statically so the example can be dropped on a host without matching
  # libgcc_s).
  target_link_options(realtime_timer_example PRIVATE -static-libgcc)
  target_link_options(realtime_contract_tool PRIVATE -static-libgcc)
  target_link_options(realtime_scatter_tool PRIVATE -static-libgcc)
endif()

add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/realtime_cpu_list_fuzzer.cpp)
