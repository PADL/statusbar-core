include(${PROJECT_SOURCE_DIR}/cmake/module.cmake)

# Core's generated headers: statusbar/logging/logging_config.hpp, the
# STATUSBAR_LOGGING choice (cmake/logging.cmake), and the headers the platform
# choices pick (cmake/platform_choices.cmake). Their include root joins every
# core target beside the source root (statusbar_generated_includes), and they
# install beside the other headers.
set(STATUSBAR_GENERATED_INCLUDE_DIR ${PROJECT_BINARY_DIR}/generated)
statusbar_logging_config_header(${STATUSBAR_GENERATED_INCLUDE_DIR})
install(
  FILES ${STATUSBAR_GENERATED_INCLUDE_DIR}/statusbar/logging/logging_config.hpp
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/statusbar/logging
  COMPONENT devel)
statusbar_platform_headers(${STATUSBAR_GENERATED_INCLUDE_DIR})
install(
  FILES
    ${STATUSBAR_GENERATED_INCLUDE_DIR}/statusbar/net/net_ethernet_backends_chosen.hpp
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/statusbar/net
  COMPONENT devel)
install(
  FILES
    ${STATUSBAR_GENERATED_INCLUDE_DIR}/statusbar/itc/itc_counter_bits_chosen.hpp
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/statusbar/itc
  COMPONENT devel)

# Package INTERFACE library, include path and the global accumulation properties
# (statusbar_package_module_init in cmake/module.cmake).
statusbar_package_module_init()

# Helper: build a libFuzzer harness (Linux) or standalone driver (macOS) for a
# core parser. The same shape as crypto's and avb's add_*_fuzzer, so the
# package-level fuzz-smoke / fuzz-all targets find core's fuzzers as they find
# theirs (every *_fuzzer executable under the build tree).
function(add_core_fuzzer source_file)
  if(NOT ENABLE_FUZZING)
    return()
  endif()
  get_filename_component(FUZZ_NAME ${source_file} NAME_WE)
  if(APPLE)
    add_executable(${FUZZ_NAME} ${source_file})
    target_link_libraries(${FUZZ_NAME} PRIVATE statusbar)
    target_compile_options(${FUZZ_NAME} PRIVATE -fsanitize=address,undefined
                                                -fno-omit-frame-pointer)
    target_link_options(${FUZZ_NAME} PRIVATE -fsanitize=address,undefined)
  else()
    add_executable(${FUZZ_NAME} ${source_file})
    target_link_libraries(${FUZZ_NAME} PRIVATE statusbar)
    target_compile_options(
      ${FUZZ_NAME} PRIVATE -fsanitize=fuzzer,address,undefined
                           -fno-omit-frame-pointer)
    target_link_options(
      ${FUZZ_NAME} PRIVATE -fsanitize=fuzzer,address,undefined
      ${FUZZER_EXTRA_LINK_OPTIONS})
  endif()
endfunction()

# Module subdirectories — dependency order.
add_subdirectory(status)
add_subdirectory(safe_arith)
add_subdirectory(timeline)
add_subdirectory(text)
add_subdirectory(params)
add_subdirectory(checksum)
add_subdirectory(secure_random)
add_subdirectory(seeded_random)
add_subdirectory(fmt)
add_subdirectory(buffer)
add_subdirectory(ieee)
add_subdirectory(test)
add_subdirectory(stats)
add_subdirectory(benchmark)
add_subdirectory(tsn)
add_subdirectory(args)
add_subdirectory(config)
add_subdirectory(toml)
add_subdirectory(container)
add_subdirectory(pcap)
add_subdirectory(ip)
if(STATUSBAR_ENABLE_BPF)
  add_subdirectory(bpf)
endif()
add_subdirectory(colbin)
add_subdirectory(csv)
add_subdirectory(itc)
add_subdirectory(logging)
add_subdirectory(mem)
add_subdirectory(net)
add_subdirectory(http)
add_subdirectory(realtime)
add_subdirectory(replay)
add_subdirectory(sm)
add_subdirectory(tui)

# Populate the package INTERFACE library — skipped under an outer aggregate
# build, where the outer project populates a single shared `statusbar` covering
# every aggregated package.
if(NOT STATUSBAR_AGGREGATE_BUILD)
  target_link_libraries(
    statusbar
    INTERFACE statusbar-status
              statusbar-safe_arith
              statusbar-text
              statusbar-params
              statusbar-secure_random
              statusbar-seeded_random
              statusbar-fmt
              statusbar-buffer
              statusbar-ieee
              statusbar-test
              statusbar-stats
              statusbar-benchmark
              statusbar-tsn
              statusbar-args
              statusbar-config
              statusbar-toml
              statusbar-container
              statusbar-pcap
              statusbar-ip
              statusbar-colbin
              statusbar-csv
              statusbar-itc
              statusbar-mem
              statusbar-net
              statusbar-http
              statusbar-realtime
              statusbar-replay
              statusbar-sm
              statusbar-tui)
  if(STATUSBAR_ENABLE_BPF)
    target_link_libraries(statusbar INTERFACE statusbar-bpf)
  endif()
endif()

# Standalone per-package test binary (statusbar_package_test_binary in
# cmake/module.cmake); the outer aggregate build builds one combined
# statusbar_test from every aggregated package instead.
statusbar_package_test_binary()
