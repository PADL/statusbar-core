# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# How the allocation gate's tests count (cmake/platform_choices.cmake).
statusbar_choice_header(${STATUSBAR_GENERATED_INCLUDE_DIR} http
                        http_alloc_gate_counting_new STATUSBAR_ALLOCATION_COUNT)

statusbar_add_module(
  NAME
  http
  SOURCES
  http_engine.cpp
  http_parser.cpp
  http_server.cpp
  http_sha1.cpp
  http_static.cpp
  http_ws.cpp
  DEPS
  statusbar-net
  statusbar-toml
  TESTS
  http_alloc_gate_test.cpp
  http_handler_test.cpp
  http_parser_fuzz_test.cpp
  http_parser_test.cpp
  http_server_test.cpp
  http_static_test.cpp
  http_ws_test.cpp
  FUNCTIONAL_TESTS
  http_alloc_gate_functional_test.cpp
  http_handler_functional_test.cpp
  http_server_functional_test.cpp
  http_static_functional_test.cpp
  http_ws_functional_test.cpp)

add_executable(http_server_example http_server_example.cpp)
target_link_libraries(http_server_example PRIVATE statusbar)
set_target_properties(http_server_example
                      PROPERTIES OUTPUT_NAME statusbar-http-server-example)

add_executable(http_bench_tool ${CMAKE_CURRENT_LIST_DIR}/http_bench_tool.cpp)
target_link_libraries(http_bench_tool PRIVATE statusbar)
set_target_properties(http_bench_tool PROPERTIES OUTPUT_NAME
                                                 statusbar-http-bench)

# Regression gate: enforced in optimized builds, reports SKIP otherwise. It
# measures the server over real loopback sockets, so it is a functional test.
add_test(NAME statusbar_http_bench_check COMMAND http_bench_tool --check)
set_tests_properties(statusbar_http_bench_check PROPERTIES LABELS functional)

# Runnable target for invoking the benchmark from the Makefile.
add_custom_target(
  run-http-bench
  COMMAND $<TARGET_FILE:http_bench_tool>
  DEPENDS http_bench_tool
  USES_TERMINAL)
add_dependencies(run-all-benches run-http-bench)
