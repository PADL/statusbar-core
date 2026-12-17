# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# What a RawnetContext is, which back ends a port carries and how an interface's
# address is read (cmake/platform_choices.cmake).
statusbar_choice_source(net_rawnet_source net_rawnet STATUSBAR_RAWNET)
statusbar_choice_source(net_ethernet_backends_source net_ethernet_backends
                        STATUSBAR_ETHERNET_PORTS)
statusbar_choice_source(net_interface_address_source net_interface_address
                        STATUSBAR_INTERFACE_ADDRESS)

# How a NotificationPipe is made close-on-exec and non-blocking: pipe2 sets both
# as the pipe is made (net_notify_pipe2.cpp), so a program another thread starts
# cannot inherit it; fcntl sets them just after (net_notify.cpp). A build takes
# pipe2 where the C library has it, unless it is told otherwise.
if(NOT DEFINED STATUSBAR_NOTIFICATION_PIPE)
  include(CheckCXXSymbolExists)
  check_cxx_symbol_exists(pipe2 unistd.h HAVE_PIPE2)
  if(HAVE_PIPE2)
    set(STATUSBAR_NOTIFICATION_PIPE
        pipe2
        CACHE STRING "How a NotificationPipe gets its flags (fcntl;pipe2)")
  endif()
endif()
statusbar_platform_choice(STATUSBAR_NOTIFICATION_PIPE fcntl "fcntl;pipe2"
                          "How a NotificationPipe gets its flags")
statusbar_choice_source(net_notify_source net_notify
                        STATUSBAR_NOTIFICATION_PIPE)

statusbar_add_module(
  NAME
  net
  SOURCES
  net_address.cpp
  net_any_ethernet_port.cpp
  net_bpf_port.cpp
  net_dpll.cpp
  net_carrier_watch.cpp
  net_error.cpp
  ${net_ethernet_backends_source}
  net_ethernet_driver_port.cpp
  net_ethtool_stats.cpp
  ${net_interface_address_source}
  net_interface_info.cpp
  net_linux_mmap.cpp
  net_linux_xdp.cpp
  net_message_reactor.cpp
  net_monotonic_timer.cpp
  net_netdev_features.cpp
  net_netdev_napi.cpp
  net_netlink.cpp
  ${net_notify_source}
  net_owned_interface.cpp
  net_phc.cpp
  ${net_rawnet_source}
  net_rawnet_port.cpp
  net_ring_buffer_base.cpp
  net_rss.cpp
  net_rx_flow.cpp
  net_tap_bridge.cpp
  net_tc_launch_time.cpp
  net_tc_qdisc.cpp
  net_tcp_server.cpp
  net_util.cpp
  net_vlan_link.cpp
  net_test_port.cpp
  net_traffic_classifier.cpp
  DEPS
  statusbar-buffer
  statusbar-config
  statusbar-ieee
  statusbar-ip
  statusbar-logging
  statusbar-pcap
  statusbar-params
  statusbar-realtime
  statusbar-safe_arith
  statusbar-status
  statusbar-itc
  statusbar-mem
  TESTS
  net_any_ethernet_port_test.cpp
  net_carrier_watch_test.cpp
  net_cbpf_emit_test.cpp
  net_rawnet_filter_test.cpp
  net_rawnet_test.cpp
  net_zephyr_eth_concept_test.cpp
  net_compiled_rule_test.cpp
  net_dpll_test.cpp
  net_ethernet_driver_port_test.cpp
  net_ethernet_port_test.cpp
  net_ethtool_stats_test.cpp
  net_group_membership_test.cpp
  net_link_monitor_test.cpp
  net_linux_xdp_test.cpp
  net_linux_mmap_test.cpp
  net_interface_info_test.cpp
  net_launch_order_test.cpp
  net_monotonic_timer_test.cpp
  net_netdev_features_test.cpp
  net_netdev_napi_test.cpp
  net_netlink_test.cpp
  net_owned_interface_test.cpp
  net_phc_test.cpp
  net_tc_launch_time_test.cpp
  net_tc_qdisc_test.cpp
  net_rss_test.cpp
  net_launch_stamper_test.cpp
  net_rx_flow_test.cpp
  net_tcam_classifier_test.cpp
  net_tcp_server_test.cpp
  net_test.cpp
  net_told_connection_transport_test.cpp
  net_vlan_link_test.cpp
  net_vlan_link_veth_test.cpp
  net_xdp_abi_test.cpp
  net_xdp_launch_time_test.cpp
  net_xdp_avtp_rules_test.cpp
  net_xdp_equiv_test.cpp
  net_xdp_object_test.cpp
  FUNCTIONAL_TESTS
  net_any_ethernet_port_functional_test.cpp
  net_dpll_functional_test.cpp
  net_functional_test.cpp
  net_group_membership_functional_test.cpp
  net_interface_info_functional_test.cpp
  net_linux_mmap_functional_test.cpp
  net_linux_xdp_functional_test.cpp
  net_netdev_features_functional_test.cpp
  net_netlink_functional_test.cpp
  net_phc_functional_test.cpp
  net_rawnet_functional_test.cpp
  net_rss_functional_test.cpp
  net_rx_flow_functional_test.cpp
  net_tc_qdisc_functional_test.cpp
  net_tcp_server_functional_test.cpp
  net_vlan_link_functional_test.cpp
  net_xdp_launch_time_functional_test.cpp)

# The netlink reply parsers read kernel replies at offsets the replies
# themselves state, and the RX flow rule decoder reads whatever a driver put in
# an ethtool_rx_flow_spec; the fuzzers feed them arbitrary bytes. The tc and
# VLAN parsers and the RX flow decoder are Linux only; the netlink framing
# builds everywhere, but fuzzing runs where the kernel it frames for is.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/net_netdev_features_fuzzer.cpp)
  add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/net_dpll_fuzzer.cpp)
  add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/net_netdev_napi_fuzzer.cpp)
  add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/net_ethtool_stats_fuzzer.cpp)
  add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/net_netlink_fuzzer.cpp)
  add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/net_tc_qdisc_fuzzer.cpp)
  add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/net_vlan_link_fuzzer.cpp)
  add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/net_rx_flow_fuzzer.cpp)
  add_core_fuzzer(${CMAKE_CURRENT_LIST_DIR}/net_carrier_watch_fuzzer.cpp)

  # linux/netdev.h spells its attributes and flags as enumerators, which the
  # preprocessor cannot test, so the two that arrived after the header - the
  # xsk-features attribute and its flags (Linux 6.8), the launch-time flag
  # (6.15) - are probed here and the mirrors in net_netdev_features.cpp are
  # checked against them where they exist. Debian trixie's linux-libc-dev (6.12)
  # has the first and not the second.
  include(CheckCXXSourceCompiles)
  check_cxx_source_compiles(
    "
    #include <linux/netdev.h>
    int main() {
      return NETDEV_A_DEV_XSK_FEATURES + NETDEV_A_DEV_XDP_RX_METADATA_FEATURES +
             NETDEV_XSK_FLAGS_TX_TIMESTAMP + NETDEV_XSK_FLAGS_TX_CHECKSUM;
    }
    "
    HAVE_NETDEV_XSK_FEATURES)
  check_cxx_source_compiles(
    "
    #include <linux/netdev.h>
    int main() { return NETDEV_XSK_FLAGS_TX_LAUNCH_TIME_FIFO; }
    "
    HAVE_NETDEV_XSK_LAUNCH_TIME)
  if(HAVE_NETDEV_XSK_FEATURES)
    target_compile_definitions(statusbar-net PUBLIC HAVE_NETDEV_XSK_FEATURES=1)
  endif()
  if(HAVE_NETDEV_XSK_LAUNCH_TIME)
    target_compile_definitions(statusbar-net
                               PUBLIC HAVE_NETDEV_XSK_LAUNCH_TIME=1)
  endif()
  # The queue and NAPI commands (Linux 6.9) and threaded busy poll (6.19), the
  # enumerators net_netdev_napi.cpp asserts its mirrors against.
  check_cxx_source_compiles(
    "
    #include <linux/netdev.h>
    int main() { return int{NETDEV_A_QUEUE_NAPI_ID} + int{NETDEV_A_NAPI_PID}; }
    "
    HAVE_NETDEV_QUEUE_NAPI)
  check_cxx_source_compiles(
    "
    #include <linux/netdev.h>
    int main() { return NETDEV_NAPI_THREADED_BUSY_POLL; }
    "
    HAVE_NETDEV_NAPI_BUSY_POLL)
  if(HAVE_NETDEV_QUEUE_NAPI)
    target_compile_definitions(statusbar-net PRIVATE HAVE_NETDEV_QUEUE_NAPI=1)
  endif()
  if(HAVE_NETDEV_NAPI_BUSY_POLL)
    target_compile_definitions(statusbar-net PRIVATE HAVE_NETDEV_NAPI_BUSY_POLL=1)
  endif()
endif()

add_executable(net_tcp_echo_example net_tcp_echo_example.cpp)
target_link_libraries(net_tcp_echo_example PRIVATE statusbar)
set_target_properties(net_tcp_echo_example
                      PROPERTIES OUTPUT_NAME statusbar-net-tcp-echo-example)

add_executable(net_udp_echo_example net_udp_echo_example.cpp)
target_link_libraries(net_udp_echo_example PRIVATE statusbar)
set_target_properties(net_udp_echo_example
                      PROPERTIES OUTPUT_NAME statusbar-net-udp-echo-example)

add_executable(net_raw_example net_raw_example.cpp)
target_link_libraries(net_raw_example PRIVATE statusbar)
set_target_properties(net_raw_example PROPERTIES OUTPUT_NAME
                                                 statusbar-net-raw-example)

add_executable(net_classifier_example net_classifier_example.cpp)
target_link_libraries(net_classifier_example PRIVATE statusbar)
set_target_properties(net_classifier_example
                      PROPERTIES OUTPUT_NAME statusbar-net-classifier-example)

set_property(
  GLOBAL APPEND
  PROPERTY STATUSBAR_INSTALL_TARGETS net_tcp_echo_example net_udp_echo_example
           net_raw_example net_classifier_example)

# Optional: libbpf/libxdp for AF_XDP support (Linux only)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  find_package(PkgConfig)
  if(PkgConfig_FOUND)
    pkg_check_modules(LIBBPF libbpf)
    pkg_check_modules(LIBXDP libxdp)
  endif()
  if(LIBBPF_FOUND AND LIBXDP_FOUND)
    # The BPF object needs the target's multiarch <asm/types.h>: a cross
    # toolchain names it in CMAKE_LIBRARY_ARCHITECTURE (and maybe a sysroot).
    if(CMAKE_CROSSCOMPILING AND CMAKE_LIBRARY_ARCHITECTURE)
      set(MULTIARCH_INCLUDE
          "-I${CMAKE_SYSROOT}/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}")
    else()
      execute_process(
        COMMAND dpkg-architecture -qDEB_HOST_MULTIARCH
        OUTPUT_VARIABLE DEB_HOST_MULTIARCH
        OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET
        RESULT_VARIABLE DPKG_RESULT)
      if(DPKG_RESULT EQUAL 0)
        set(MULTIARCH_INCLUDE "-I/usr/include/${DEB_HOST_MULTIARCH}")
      else()
        execute_process(
          COMMAND ${CMAKE_C_COMPILER} -dumpmachine
          OUTPUT_VARIABLE _GCC_MACHINE
          OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET
          RESULT_VARIABLE _GCC_RESULT)
        if(_GCC_RESULT EQUAL 0 AND EXISTS "/usr/include/${_GCC_MACHINE}")
          set(MULTIARCH_INCLUDE "-I/usr/include/${_GCC_MACHINE}")
        else()
          set(MULTIARCH_INCLUDE "")
        endif()
      endif()
    endif()

    find_program(BPF_CLANG clang HINTS ${LLVM_PATH}/bin)
    if(NOT BPF_CLANG)
      message(WARNING "clang not found - cannot compile XDP BPF program")
    endif()

    set(XDP_BPF_SRC "${CMAKE_CURRENT_SOURCE_DIR}/xdp_filter.bpf.c")
    set(XDP_BPF_OBJ "${CMAKE_CURRENT_BINARY_DIR}/xdp_filter.bpf.o")

    # The object is hashed into XdpProgram::identity(), which decides whether a
    # pinned program on the interface is this build's to adopt. Its debug info
    # (-g, which BTF needs) would otherwise name the source and build
    # directories, so the same source built in two trees would be two
    # identities, and every package built in a fresh tree would detach and
    # re-attach the running program: an adapter reset on igb, a VSI down and up
    # on ice. The directories are mapped to fixed names and the compilation
    # directory recorded as ".", so the identity depends on the source, the ABI
    # header and the compiler alone; net_xdp_object_test checks it. A cross
    # build's sysroot is mapped to "/" for the same reason: its headers are then
    # named as the target names them, wherever the sysroot was unpacked. This
    # file is a dependency so a changed rule rebuilds the object under a
    # generator that does not track the command line (Makefiles).
    set(XDP_BPF_PREFIX_MAPS
        -fdebug-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=statusbar/net
        -fdebug-prefix-map=${CMAKE_CURRENT_BINARY_DIR}=statusbar/net)
    if(CMAKE_SYSROOT)
      list(APPEND XDP_BPF_PREFIX_MAPS -fdebug-prefix-map=${CMAKE_SYSROOT}=/)
    endif()
    add_custom_command(
      OUTPUT ${XDP_BPF_OBJ}
      COMMAND
        ${BPF_CLANG} -target bpf -O2 -g -fdebug-compilation-dir=.
        ${XDP_BPF_PREFIX_MAPS} -I${LIBBPF_INCLUDE_DIRS} ${MULTIARCH_INCLUDE} -c
        ${XDP_BPF_SRC} -o ${XDP_BPF_OBJ}
      DEPENDS ${XDP_BPF_SRC} ${CMAKE_CURRENT_SOURCE_DIR}/net_tcam_bpf_abi.h
              ${CMAKE_CURRENT_LIST_FILE}
      COMMENT "Compiling XDP BPF program"
      VERBATIM)

    # The object's bytes as a generated source, xdp_filter_bpf_o[] and its
    # length, written by cmake/embed_file.cmake whenever the object changes. A
    # generated source rather than C23 #embed: ccache keys a compilation on the
    # preprocessed source and never sees the file #embed names, so a rebuilt
    # object behind an unchanged .cpp came back from the cache with the old
    # bytes, and the identity hashed from them was the old identity.
    set(XDP_BPF_EMBED "${CMAKE_CURRENT_BINARY_DIR}/xdp_filter_bpf_embed.cpp")
    add_custom_command(
      OUTPUT ${XDP_BPF_EMBED}
      COMMAND
        ${CMAKE_COMMAND} -DINPUT=${XDP_BPF_OBJ} -DOUTPUT=${XDP_BPF_EMBED}
        -DSYMBOL=xdp_filter_bpf_o -P
        ${CMAKE_CURRENT_SOURCE_DIR}/../../cmake/embed_file.cmake
      DEPENDS ${XDP_BPF_OBJ}
              ${CMAKE_CURRENT_SOURCE_DIR}/../../cmake/embed_file.cmake
      COMMENT "Embedding the XDP BPF program"
      VERBATIM)

    add_custom_target(xdp_bpf_obj DEPENDS ${XDP_BPF_OBJ} ${XDP_BPF_EMBED})
    add_dependencies(statusbar-net xdp_bpf_obj)

    target_sources(statusbar-net PRIVATE ${XDP_BPF_EMBED})

    # HAVE_XDP must be visible to consumers so the gated parts of
    # net_linux_xdp.hpp compile in their TUs too.
    target_compile_definitions(statusbar-net PUBLIC HAVE_XDP=1)

    # AF_XDP TX metadata - the UMEM option that carries a per-frame launch time
    # - needs a kernel UAPI with struct xsk_tx_metadata and its launch-time flag
    # (Linux 6.15) and a libxdp with the opts-style umem create that can set
    # tx_metadata_len (1.5). Probed rather than assumed: Debian trixie's
    # linux-libc-dev is 6.12 and lacks the flag, so the native deb builds
    # compile the feature out, and the gated code must not be compiled where it
    # would not link.
    include(CheckCXXSourceCompiles)
    set(CMAKE_REQUIRED_INCLUDES ${LIBXDP_INCLUDE_DIRS} ${LIBBPF_INCLUDE_DIRS})
    set(CMAKE_REQUIRED_LIBRARIES ${LIBXDP_LIBRARIES})
    check_cxx_source_compiles(
      "
      #include <linux/if_xdp.h>
      #include <xdp/xsk.h>
      int main() {
        struct xsk_tx_metadata meta{};
        meta.flags = XDP_TXMD_FLAGS_LAUNCH_TIME;
        meta.request.launch_time = 1;
        struct xsk_umem_opts opts{};
        opts.flags = XDP_UMEM_TX_METADATA_LEN;
        opts.tx_metadata_len = sizeof(meta);
        (void)xsk_umem__create_opts(nullptr, nullptr, nullptr, &opts);
        return XDP_TX_METADATA;
      }
      "
      HAVE_XDP_TX_METADATA_SUPPORT)
    if(HAVE_XDP_TX_METADATA_SUPPORT)
      target_compile_definitions(statusbar-net PUBLIC HAVE_XDP_TX_METADATA=1)
    else()
      # Say which half is missing, so a build without launch time is no surprise
      # at run time.
      check_cxx_source_compiles(
        "
        #include <linux/if_xdp.h>
        int main() { return XDP_TXMD_FLAGS_LAUNCH_TIME; }
        "
        HAVE_XDP_TXMD_FLAGS_LAUNCH_TIME)
      check_cxx_source_compiles(
        "
        #include <xdp/xsk.h>
        int main() {
          struct xsk_umem_opts opts{};
          opts.tx_metadata_len = 0;
          (void)xsk_umem__create_opts(nullptr, nullptr, nullptr, &opts);
          return 0;
        }
        "
        HAVE_XSK_UMEM_CREATE_OPTS)
      set(_why_no_tx_metadata)
      if(NOT HAVE_XDP_TXMD_FLAGS_LAUNCH_TIME)
        list(
          APPEND _why_no_tx_metadata
          "the kernel UAPI headers lack XDP_TXMD_FLAGS_LAUNCH_TIME (Linux 6.15)"
        )
      endif()
      if(NOT HAVE_XSK_UMEM_CREATE_OPTS)
        list(
          APPEND
          _why_no_tx_metadata
          "libxdp is older than 1.5 (no xsk_umem__create_opts with tx_metadata_len)"
        )
      endif()
      if(NOT _why_no_tx_metadata)
        set(_why_no_tx_metadata
            "the probe did not compile (see CMakeFiles/CMakeConfigureLog.yaml)")
      endif()
      list(JOIN _why_no_tx_metadata ", and " _why_no_tx_metadata)
      message(
        WARNING
          "AF_XDP TX metadata is unavailable, so launch time is compiled out "
          "of statusbar-net: ${_why_no_tx_metadata}.")
    endif()
    unset(CMAKE_REQUIRED_INCLUDES)
    unset(CMAKE_REQUIRED_LIBRARIES)
    # libbpf/libxdp leak through net_linux_xdp.hpp (a public header), so
    # consumers of statusbar::net must also see the headers and link the
    # libraries. PUBLIC propagates both for usage and for the exported target.
    # The $<BUILD_INTERFACE:…> binary-dir entry is build-only (the generated
    # sources) and stays out of the install interface.
    target_link_libraries(statusbar-net PUBLIC ${LIBBPF_LIBRARIES}
                                               ${LIBXDP_LIBRARIES})
    target_include_directories(statusbar-net PUBLIC ${LIBBPF_INCLUDE_DIRS}
                                                    ${LIBXDP_INCLUDE_DIRS})
    target_include_directories(
      statusbar-net PRIVATE $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>)

    add_executable(net_xdp_example net_xdp_example.cpp)
    target_link_libraries(net_xdp_example PRIVATE statusbar)
    set_target_properties(net_xdp_example PROPERTIES OUTPUT_NAME
                                                     statusbar-net-xdp-example)
    set_property(GLOBAL APPEND PROPERTY STATUSBAR_INSTALL_TARGETS
                                        net_xdp_example)
  endif()
endif()
