# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT
#
# Platform choices. Where the way something is done differs between platforms,
# the build compiles one source file behind a portable header, and a cache
# option picks which. The default choice's file has the plain name, <name>.cpp;
# each other choice's is <name>_<choice>.cpp, beside it. No source tests an
# operating system's macro to make the choice. Each option is named for the
# capability, not for an operating system, and any build may pick any choice it
# can compile: a Linux build can take atomic64 "lock", so Linux tests it too.
# The defaults are what Linux and Darwin have always built. A platform that
# needs other choices has a preset that sets them, as the statusbar zephyr
# repository's examples/statusbar-zephyr-platform.cmake does for Zephyr.
#
# Included by module.cmake for every package; setting a cache option that is
# already set changes nothing, so including it again is harmless.

# Declare choice NAME with DEFAULT among CHOICES, and refuse any other value.
function(statusbar_platform_choice name default choices help)
  set(${name}
      "${default}"
      CACHE STRING "${help} (${choices})")
  set_property(CACHE ${name} PROPERTY STRINGS ${choices})
  set_property(GLOBAL PROPERTY ${name}_DEFAULT "${default}")
  if(NOT "${${name}}" IN_LIST choices)
    message(FATAL_ERROR "${name}=${${name}}: the choices are ${choices}")
  endif()
endfunction()

# The sources of the choices a build did not take, one absolute path a line, in
# statusbar-other-platform-sources.txt at the top of the build. The block gate
# (check-block-statements.sh) reads it: a file listed there is compiled only for
# another platform, so a build cannot parse it, and the gate says so instead of
# counting it as a file it failed to check. The list starts empty once per
# configure.
set(STATUSBAR_OTHER_PLATFORM_SOURCES
    "${CMAKE_BINARY_DIR}/statusbar-other-platform-sources.txt")
get_property(statusbar_other_platform_started GLOBAL
             PROPERTY STATUSBAR_OTHER_PLATFORM_STARTED)
if(NOT statusbar_other_platform_started)
  file(WRITE "${STATUSBAR_OTHER_PLATFORM_SOURCES}" "")
  set_property(GLOBAL PROPERTY STATUSBAR_OTHER_PLATFORM_STARTED TRUE)
endif()

# The source file of CHOICE of OPTION for BASE: BASE.cpp for the default,
# BASE_<choice>.cpp for any other.
function(statusbar_choice_file out_var base option choice)
  get_property(default GLOBAL PROPERTY ${option}_DEFAULT)
  if("${choice}" STREQUAL "${default}")
    set(${out_var}
        "${base}.cpp"
        PARENT_SCOPE)
  else()
    set(${out_var}
        "${base}_${choice}.cpp"
        PARENT_SCOPE)
  endif()
endfunction()

# The source file OPTION's choice compiles for BASE. The files of the choices
# not taken that sit beside it in the calling directory are added to the list of
# other platforms' sources.
function(statusbar_choice_source out_var base option)
  statusbar_choice_file(chosen ${base} ${option} "${${option}}")
  get_property(
    choices
    CACHE ${option}
    PROPERTY STRINGS)
  foreach(choice IN LISTS choices)
    statusbar_choice_file(other ${base} ${option} "${choice}")
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/${other}")
    if(NOT other STREQUAL chosen AND EXISTS "${path}")
      file(REAL_PATH "${path}" path)
      file(APPEND "${STATUSBAR_OTHER_PLATFORM_SOURCES}" "${path}\n")
    endif()
  endforeach()
  set(${out_var}
      "${chosen}"
      PARENT_SCOPE)
endfunction()

# A choice may pick a header too, where what differs between platforms is a type
# a portable header must name (the back ends a port holds, say). The portable
# header includes <base>_chosen.hpp from the build's generated include root,
# which statusbar_choice_header() writes to include <base>.hpp for the default
# choice and <base>_<choice>.hpp for any other, so the header of a choice not
# taken is never read. The file is rewritten only when it changes.
function(statusbar_choice_header dir subdir base option)
  get_property(default GLOBAL PROPERTY ${option}_DEFAULT)
  if("${${option}}" STREQUAL "${default}")
    set(chosen "${base}.hpp")
  else()
    set(chosen "${base}_${${option}}.hpp")
  endif()
  set(out "${dir}/statusbar/${subdir}/${base}_chosen.hpp")
  set(text
      "// Written by statusbar_choice_header() for ${option}=${${option}}.\n#pragma once\n#include \"statusbar/${subdir}/${chosen}\"\n"
  )
  set(old "")
  if(EXISTS "${out}")
    file(READ "${out}" old)
  endif()
  if(NOT old STREQUAL text)
    file(WRITE "${out}" "${text}")
  endif()
endfunction()

# How the monotonic, monotonic raw and UTC clocks are read and how a thread
# sleeps to a deadline (realtime_clock.cpp): posix is clock_gettime and
# clock_nanosleep (mach_wait_until on Darwin); zephyr is the kernel's cycle
# counter or uptime and k_sleep() (realtime_clock_zephyr.cpp).
statusbar_platform_choice(STATUSBAR_REALTIME_CLOCK posix "posix;zephyr"
                          "How the realtime clocks are read")

# What captures a trace of the system when a realtime tripwire fires
# (realtime_trace_choice.cpp): none, for a system that ships; ftrace is the
# Linux kernel's, for a build made to look into late wakes
# (realtime_trace_choice_ftrace.cpp). With ftrace a program still traces only
# when its enable_tracing option says so.
statusbar_platform_choice(STATUSBAR_REALTIME_TRACE none "none;ftrace"
                          "What a realtime tripwire traces with")

# How StopToken wakes its waiters (itc_stop_token.cpp): std is a mutex and a
# condition variable, and POSIX signals for install_stop_signal(); zephyr is a
# kernel event, for a standard library built without threads
# (itc_stop_token_zephyr.cpp).
statusbar_platform_choice(STATUSBAR_STOP_TOKEN std "std;zephyr"
                          "How StopToken wakes its waiters")

# What a RawnetContext is (net_rawnet.cpp): posix is an AF_PACKET socket on
# Linux and a BPF device on Darwin; zephyr is a cooked packet socket
# (net_rawnet_zephyr.cpp); owner takes the frames the application that drives
# the MAC delivers to net::owned_interface() and sends through it, with no
# network stack (net_rawnet_owner.cpp, net_owned_interface.hpp).
statusbar_platform_choice(STATUSBAR_RAWNET posix "posix;zephyr;owner"
                          "What a RawnetContext is")

# The short critical section itc::CriticalSectionGuard takes
# (itc_critical_section.cpp): std is a mutex; zephyr is a kernel spinlock, which
# also masks interrupts, so an interrupt may enter it
# (itc_critical_section_zephyr.cpp).
statusbar_platform_choice(STATUSBAR_CRITICAL_SECTION std "std;zephyr"
                          "The short critical section itc takes")

# 64-bit atomics: native leaves them to the processor; lock adds the libatomic
# entry points GCC calls where the processor has none (ARMv7-M), each one under
# the critical section above (itc_atomic64_lock.cpp).
statusbar_platform_choice(STATUSBAR_ATOMIC64 native "native;lock"
                          "How 64-bit atomics are done")

# How wide an event counter is (itc_counter.hpp): 64 bits by default; 32 where
# 64-bit atomics cost a lock each (ARMv7-M with STATUSBAR_ATOMIC64=lock), so a
# counter bumped per packet stays one instruction. A header choice: itc::Count
# is uint64_t (itc_counter_64.hpp) or uint32_t (itc_counter_32.hpp). A 32-bit
# count wraps: at 8,000 a second after 6.2 days, at 48,000 a second after 24.9
# hours. A reader takes differences (itc::count_since), which are right across
# one wrap.
statusbar_platform_choice(STATUSBAR_COUNTER_BITS 64 "64;32"
                          "How wide an event counter is")

# Which back ends net::AnyEthernetPort carries (net_any_ethernet_port.hpp), a
# header choice and a source choice: sockets is the operating system's packet
# sockets, rawnet, PACKET_MMAP and AF_XDP (net_ethernet_backends.hpp and .cpp);
# driver hands each frame to the application that drives the MAC, through the
# functions it registers (net_ethernet_backends_driver.hpp and .cpp, the port in
# net_ethernet_driver_port.hpp). Every build carries the test port.
statusbar_platform_choice(STATUSBAR_ETHERNET_PORTS sockets "sockets;driver"
                          "The Ethernet back ends a port carries")
# How an interface's hardware address is read (net_interface_address.cpp): posix
# asks the kernel through a socket; zephyr reads the stack's interface
# (net_interface_address_zephyr.cpp); owner is the address the application that
# drives the MAC gave net::owned_interface() (net_interface_address_owner.cpp).
statusbar_platform_choice(
  STATUSBAR_INTERFACE_ADDRESS posix "posix;zephyr;owner"
  "How an interface's hardware address is read")

# Whether the tests and tools that count allocations replace the global operator
# new and delete to do it (http_alloc_gate_counting_new.hpp): replace puts ours
# in their programs; none leaves the standard library's, or a sanitizer's, so
# they run without a count and report what needed one as skipped
# (http_alloc_gate_counting_new_none.hpp). AddressSanitizer brings its own pair,
# which it needs to see every allocation, so its build takes none unless it is
# told otherwise.
if(ENABLE_ASAN AND NOT DEFINED STATUSBAR_ALLOCATION_COUNT)
  set(STATUSBAR_ALLOCATION_COUNT
      none
      CACHE STRING "How the tests and tools count allocations (replace;none)")
endif()
statusbar_platform_choice(STATUSBAR_ALLOCATION_COUNT replace "replace;none"
                          "How the tests and tools count allocations")

# The headers the choices pick, written under DIR, the build's generated include
# root.
function(statusbar_platform_headers dir)
  statusbar_choice_header(${dir} net net_ethernet_backends
                          STATUSBAR_ETHERNET_PORTS)
  statusbar_choice_header(${dir} itc itc_counter_bits STATUSBAR_COUNTER_BITS)
endfunction()

# The chosen platform files, as absolute paths under CORE_ROOT/statusbar, for a
# build that compiles core's sources itself instead of through core's own
# CMakeLists (a Zephyr application does). Core's modules list the same files by
# the same choices.
function(statusbar_platform_sources core_root out_var)
  set(dir "${core_root}/statusbar")
  statusbar_choice_source(critical_section itc_critical_section
                          STATUSBAR_CRITICAL_SECTION)
  statusbar_choice_source(stop_token itc_stop_token STATUSBAR_STOP_TOKEN)
  statusbar_choice_source(rawnet net_rawnet STATUSBAR_RAWNET)
  statusbar_choice_source(realtime_clock realtime_clock
                          STATUSBAR_REALTIME_CLOCK)
  statusbar_choice_source(ethernet_backends net_ethernet_backends
                          STATUSBAR_ETHERNET_PORTS)
  statusbar_choice_source(interface_address net_interface_address
                          STATUSBAR_INTERFACE_ADDRESS)
  set(sources
      "${dir}/itc/${critical_section}" "${dir}/itc/${stop_token}"
      "${dir}/net/${rawnet}" "${dir}/realtime/${realtime_clock}"
      "${dir}/net/${ethernet_backends}" "${dir}/net/${interface_address}")
  if(STATUSBAR_ETHERNET_PORTS STREQUAL "driver")
    list(APPEND sources "${dir}/net/net_ethernet_driver_port.cpp")
  endif()
  if(STATUSBAR_RAWNET STREQUAL "owner")
    list(APPEND sources "${dir}/net/net_owned_interface.cpp")
  endif()
  if(STATUSBAR_ATOMIC64 STREQUAL "lock")
    list(APPEND sources "${dir}/itc/itc_atomic64_lock.cpp")
  endif()
  set(${out_var}
      ${sources}
      PARENT_SCOPE)
endfunction()
