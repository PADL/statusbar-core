# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# The tests follow STATUSBAR_LOGGING (cmake/logging.cmake). Compiled in, they
# check what is rendered and where it goes; compiled out, that nothing is
# published, rendered or written.
if(STATUSBAR_LOGGING)
  set(_logging_tests logging_test.cpp logging_console_test.cpp)
else()
  set(_logging_tests logging_off_test.cpp)
endif()

statusbar_add_module(
  NAME
  logging
  INTERFACE
  DEPS
  statusbar-itc
  TESTS
  ${_logging_tests})

# Worked example: two RT-ish producer threads, one collector thread, stderr
# sink, runtime verbosity, and the drop-counting overflow policy.
add_executable(logging_example logging_example.cpp)
target_link_libraries(logging_example PRIVATE statusbar)
set_target_properties(logging_example PROPERTIES OUTPUT_NAME
                                                 statusbar-logging-example)
set_property(GLOBAL APPEND PROPERTY STATUSBAR_INSTALL_TARGETS logging_example)

# Compiled out: a program that logs through every path, and a test that reads
# its symbols — it may define or refer to no formatting code. Not installed.
if(NOT STATUSBAR_LOGGING)
  add_executable(logging_off_link_check logging_off_link_check.cpp)
  target_link_libraries(logging_off_link_check PRIVATE statusbar-logging)
  if(CMAKE_NM)
    add_test(
      NAME statusbar/logging/no_formatting_symbols
      COMMAND
        ${CMAKE_COMMAND} -DNM=${CMAKE_NM}
        -DFILE=$<TARGET_FILE:logging_off_link_check> -P
        ${CMAKE_CURRENT_SOURCE_DIR}/check_no_formatting_symbols.cmake)
  else()
    message(STATUS "logging: no nm (CMAKE_NM), so the no-formatting-symbols "
                   "test is not added")
  endif()
endif()
