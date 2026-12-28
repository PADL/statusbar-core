# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT
#
# Helper function to create a per-module static (or INTERFACE) library.
#
# Usage: statusbar_add_module( NAME            <module-name>            # e.g.
# "buffer" → target statusbar-buffer [SOURCES        <file>...]               #
# .cpp files; omit for INTERFACE [DEPS           <target>...]             #
# public statusbar-* deps [PRIVATE_DEPS   <target>...]             #
# private-only deps [INTERFACE]                              # header-only
# module [TESTS          <file>...]               # unit test .cpp files
# [FUNCTIONAL_TESTS <file>...]                     # functional test .cpp files
# [FUNCTIONAL_TEST_DATA <file>...])                # data files those tests read
#
# TESTS are unit tests: they test logic, told its inputs and its time. They open
# no socket, sleep for nothing and assert nothing about how long anything took.
# FUNCTIONAL_TESTS exercise the real thing end to end (real sockets, a real
# kernel, real waits); they build into their own binary and carry the ctest
# label "functional", so `ctest -LE functional` runs the unit tests alone and
# `ctest -L functional` the rest.
#
# The functional test binary is installed with the development files, as
# <package>-functional-test, so the tests can be run on a target, where real
# sockets and a real kernel are the point. FUNCTIONAL_TEST_DATA names the files
# those tests read from beside their sources (paths relative to the module's
# directory): they are installed too, and a test finds them on either machine
# with statusbar::test::functional_test_data() (statusbar/test/test_data.hpp).
#
# Always registers the created target into the global STATUSBAR_INSTALL_TARGETS
# property and sets its EXPORT_NAME to the module-name (so the exported alias
# becomes statusbar::<module-name>).

# Where the shared statusbar cmake files live — the core source tree for in-tree
# builds, or core-dev's installed lib/cmake/statusbar-core/ (this file travels
# with statusbar-coreConfig.cmake) for standalone dependents. Consumers use it
# to reach the bundled scripts (sm-docs-render.sh, ...). Resolved through this
# file's REAL path: the umbrella reaches it via a cmake/module.cmake symlink
# into core/cmake, and the sibling includes below must follow the symlink to
# core's directory rather than expect a symlink per sibling in the umbrella —
# otherwise a new core module can never land (core's CI configures the umbrella,
# whose symlink for the new file can only follow core's merge).
get_filename_component(_statusbar_module_file "${CMAKE_CURRENT_LIST_FILE}"
                       REALPATH)
get_filename_component(STATUSBAR_CMAKE_DIR "${_statusbar_module_file}"
                       DIRECTORY)
unset(_statusbar_module_file)

# Build-helper modules (the whole-build switches, the sanitizer/coverage/
# fuzzing options and the statusbar_register_* target helpers). Included here —
# the one file every package already includes — so a package configures under
# ANY toolchain (or none), instead of relying on a toolchain file to pull them
# in. The COMMAND guard makes this a no-op when an outer aggregate build (or a
# toolchain) already included them at a wider directory scope, which also keeps
# their flag appends from running twice.
if(NOT COMMAND statusbar_register_fuzz_targets)
  include(${STATUSBAR_CMAKE_DIR}/build_switches.cmake)
  include(${STATUSBAR_CMAKE_DIR}/sanitizers.cmake)
  include(${STATUSBAR_CMAKE_DIR}/coverage.cmake)
  include(${STATUSBAR_CMAKE_DIR}/fuzzing.cmake)
  include(${STATUSBAR_CMAKE_DIR}/clang_tidy.cmake)

  # The patched libc++ header toolchain-clang.cmake puts on the include path,
  # for a clang build that toolchain did not configure: the overflow it mends is
  # in the library, whoever picked the compiler.
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT STATUSBAR_TOOLCHAIN_LOADED)
    include(${STATUSBAR_CMAKE_DIR}/libcxx_format_overlay.cmake)
    separate_arguments(_statusbar_cxx_flags NATIVE_COMMAND "${CMAKE_CXX_FLAGS}")
    statusbar_libcxx_format_overlay(_statusbar_format_overlay
                                    ${_statusbar_cxx_flags})
    if(_statusbar_format_overlay)
      add_compile_options("SHELL:-isystem \"${_statusbar_format_overlay}\"")
    endif()
  endif()
endif()

# The platform choices: which source file each platform-dependent capability
# compiles (see the file). Outside the guard, so every package sees them;
# declaring a choice that is already set changes nothing.
include(${STATUSBAR_CMAKE_DIR}/platform_choices.cmake)

# STATUSBAR_LOGGING, compiled in or out, and the generated header that carries
# it (see the file). Outside the guard for the same reason.
include(${STATUSBAR_CMAKE_DIR}/logging.cmake)

# Core's generated headers (cmake/logging.cmake) sit under their own include
# root, STATUSBAR_GENERATED_INCLUDE_DIR, set by core's statusbar/CMakeLists.txt.
# Every core target carries it beside the source root, so whatever can include a
# core header can include them, a dependent package's module included. Unset in
# any other package, where this adds nothing.
function(statusbar_generated_includes target scope)
  if(STATUSBAR_GENERATED_INCLUDE_DIR)
    target_include_directories(
      ${target} ${scope} $<BUILD_INTERFACE:${STATUSBAR_GENERATED_INCLUDE_DIR}>)
  endif()
endfunction()

function(statusbar_add_module)
  cmake_parse_arguments(
    ARG "INTERFACE" "NAME"
    "SOURCES;DEPS;PRIVATE_DEPS;TESTS;FUNCTIONAL_TESTS;FUNCTIONAL_TEST_DATA"
    ${ARGN})

  if(NOT ARG_NAME)
    message(FATAL_ERROR "statusbar_add_module: NAME is required")
  endif()
  if(ARG_UNPARSED_ARGUMENTS)
    message(
      FATAL_ERROR
        "statusbar_add_module(${ARG_NAME}): unknown keyword(s): "
        "${ARG_UNPARSED_ARGUMENTS}. "
        "Valid keywords are NAME, SOURCES, DEPS, PRIVATE_DEPS, INTERFACE, TESTS, FUNCTIONAL_TESTS, FUNCTIONAL_TEST_DATA."
    )
  endif()

  set(_target "statusbar-${ARG_NAME}")

  if(ARG_INTERFACE)
    add_library(${_target} INTERFACE)
    target_compile_features(${_target} INTERFACE cxx_std_23)
    set_target_properties(${_target} PROPERTIES CXX_EXTENSIONS OFF)
    target_include_directories(
      ${_target} INTERFACE $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>
                           $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    statusbar_generated_includes(${_target} INTERFACE)
    if(ARG_DEPS)
      target_link_libraries(${_target} INTERFACE ${ARG_DEPS})
    endif()
  else()
    add_library(${_target} STATIC ${ARG_SOURCES})
    target_compile_features(${_target} PUBLIC cxx_std_23)
    set_target_properties(${_target} PROPERTIES CXX_EXTENSIONS OFF)
    target_include_directories(
      ${_target} PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>
                        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    statusbar_generated_includes(${_target} PUBLIC)
    if(ARG_DEPS)
      target_link_libraries(${_target} PUBLIC ${ARG_DEPS})
    endif()
    if(ARG_PRIVATE_DEPS)
      target_link_libraries(${_target} PRIVATE ${ARG_PRIVATE_DEPS})
    endif()
  endif()

  # Register the target for install + set the export-side alias.
  set_target_properties(${_target} PROPERTIES EXPORT_NAME ${ARG_NAME})
  set_property(GLOBAL APPEND PROPERTY STATUSBAR_INSTALL_TARGETS ${_target})

  # Local-build alias for namespaced usage
  add_library(statusbar::${ARG_NAME} ALIAS ${_target})

  # Register test files
  if(ARG_TESTS)
    set(_abs_tests "")
    foreach(_t ${ARG_TESTS})
      if(IS_ABSOLUTE "${_t}")
        list(APPEND _abs_tests "${_t}")
      else()
        list(APPEND _abs_tests "${CMAKE_CURRENT_LIST_DIR}/${_t}")
      endif()
    endforeach()
    set_property(GLOBAL APPEND PROPERTY STATUSBAR_TEST_FILES ${_abs_tests})
  endif()
  if(ARG_FUNCTIONAL_TESTS)
    set(_abs_tests "")
    foreach(_t ${ARG_FUNCTIONAL_TESTS})
      if(IS_ABSOLUTE "${_t}")
        list(APPEND _abs_tests "${_t}")
      else()
        list(APPEND _abs_tests "${CMAKE_CURRENT_LIST_DIR}/${_t}")
      endif()
    endforeach()
    set_property(GLOBAL APPEND PROPERTY STATUSBAR_FUNCTIONAL_TEST_FILES
                                        ${_abs_tests})
  endif()
  # The data files the functional tests read, installed where the installed test
  # binary looks for them: <datadir>/<package>/functional-test-data/, then the
  # module's directory name and the file's own relative path, which is how the
  # file lies beside the test's source.
  if(ARG_FUNCTIONAL_TEST_DATA AND NOT STATUSBAR_AGGREGATE_BUILD)
    get_filename_component(_module_dir "${CMAKE_CURRENT_LIST_DIR}" NAME)
    foreach(_f ${ARG_FUNCTIONAL_TEST_DATA})
      get_filename_component(_f_dir "${_f}" DIRECTORY)
      install(
        FILES "${CMAKE_CURRENT_LIST_DIR}/${_f}"
        DESTINATION
          "${CMAKE_INSTALL_DATADIR}/${PROJECT_NAME}/functional-test-data/${_module_dir}/${_f_dir}"
        COMPONENT devel)
    endforeach()
  endif()
endfunction()

#
# SM documentation registry — decouples the workspace `docs-sm` target from the
# packages that own state-machine tools. A tool's own CMakeLists calls
# statusbar_register_sm_doc() with a package-relative docs directory; the
# top-level (aggregate) or standalone-package CMakeLists then calls
# statusbar_register_sm_docs_target() to build one `docs-sm` target from every
# registered pair, without naming any tool itself.
#

# Register one SM tool and the docs/sm/ directory its output is committed to.
# Entries are stored as "<tool>|<docs_dir>" ('|' because ';' is the CMake list
# separator and paths never contain '|').
function(statusbar_register_sm_doc tool docs_dir)
  set_property(GLOBAL APPEND PROPERTY STATUSBAR_SM_DOCS "${tool}|${docs_dir}")
endfunction()

# Create the `docs-sm` custom target from every registered pair. Call once,
# after all add_subdirectory() calls, passing the sm-docs-render.sh to use.
# No-op when a docs-sm target already exists (an outer aggregate build owns it)
# or when no tool registered.
function(statusbar_register_sm_docs_target)
  # Optional argument: the sm-docs-render.sh to use; defaults to the shared copy
  # beside this file.
  if(ARGC GREATER 0)
    set(render_script "${ARGV0}")
  else()
    set(render_script "${STATUSBAR_CMAKE_DIR}/sm-docs-render.sh")
  endif()
  if(TARGET docs-sm)
    return()
  endif()
  get_property(_sm_entries GLOBAL PROPERTY STATUSBAR_SM_DOCS)
  if(NOT _sm_entries)
    return()
  endif()
  set(_commands "")
  set(_tools "")
  foreach(_entry IN LISTS _sm_entries)
    string(REPLACE "|" ";" _pair "${_entry}")
    list(GET _pair 0 _tool)
    list(GET _pair 1 _docs_dir)
    list(APPEND _commands COMMAND ${render_script} $<TARGET_FILE:${_tool}>
         ${_docs_dir})
    list(APPEND _tools ${_tool})
  endforeach()
  add_custom_target(
    docs-sm
    ${_commands}
    DEPENDS ${_tools}
    COMMENT
      "Regenerating per-SM Markdown + SVG for every registered SM tool (needs graphviz)"
    VERBATIM USES_TERMINAL)
endfunction()

#
# Package boilerplate — the blocks below were previously duplicated verbatim in
# every package's CMakeLists. Each function runs in the CALLER's directory
# scope, so install()/add_test()/add_executable() attach to the package, not to
# this file.
#

# The head of every <pkg>/statusbar/CMakeLists.txt: the package INTERFACE
# library (standalone builds only — the aggregate provides a shared one), its
# include path, and the global accumulation properties.
function(statusbar_package_module_init)
  if(NOT STATUSBAR_AGGREGATE_BUILD)
    add_library(statusbar INTERFACE)
  endif()
  # This package's source root joins the package INTERFACE library's include
  # path so tools and examples can #include "statusbar/<dir>/..." headers from
  # this package. Under an aggregate the shared target accumulates the path from
  # every package.
  target_include_directories(statusbar
                             INTERFACE $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>)
  statusbar_generated_includes(statusbar INTERFACE)
  define_property(
    GLOBAL
    PROPERTY STATUSBAR_TEST_FILES
    BRIEF_DOCS "test sources"
    FULL_DOCS "accumulated test sources")
  define_property(
    GLOBAL
    PROPERTY STATUSBAR_FUNCTIONAL_TEST_FILES
    BRIEF_DOCS "functional test sources"
    FULL_DOCS "accumulated functional test sources")
  define_property(
    GLOBAL
    PROPERTY STATUSBAR_INSTALL_TARGETS
    BRIEF_DOCS "install targets"
    FULL_DOCS "accumulated install targets")
  define_property(
    TARGET
    PROPERTY STATUSBAR_UNPREFIXED
    BRIEF_DOCS "install this executable without the statusbar- prefix"
    FULL_DOCS
      "Set TRUE on one executable target to keep its on-disk name exactly as \
      given, instead of the uniform statusbar-<name>. For something that is a \
      system service rather than part of this project's tool surface: a daemon \
      with a conventional name, a man page and a unit file. A target property, \
      not a variable, so one opt-out cannot leak to its neighbours. Set it \
      before statusbar_prefix_tool_names() runs (the package's top-level \
      CMakeLists, after add_subdirectory).")
  # A standalone build resets these per package. Under an outer aggregate build
  # the outer project initialises them once and lets them accumulate across
  # every aggregated package.
  if(NOT STATUSBAR_AGGREGATE_BUILD)
    set_property(GLOBAL PROPERTY STATUSBAR_TEST_FILES "")
    set_property(GLOBAL PROPERTY STATUSBAR_FUNCTIONAL_TEST_FILES "")
    set_property(GLOBAL PROPERTY STATUSBAR_INSTALL_TARGETS "")
  endif()
endfunction()

# The tail of every <pkg>/statusbar/CMakeLists.txt: the standalone per-package
# statusbar_test binary built from every registered module test. Skipped under
# an outer aggregate build, where the outer project builds one combined
# statusbar_test from every aggregated package.
function(statusbar_package_test_binary)
  if(STATUSBAR_AGGREGATE_BUILD)
    return()
  endif()
  statusbar_package_functional_test_binary()
  get_property(STATUSBAR_TEST_FILES_ABS GLOBAL PROPERTY STATUSBAR_TEST_FILES)
  set(STATUSBAR_TEST_FILES "")
  foreach(TEST_FILE_ABS ${STATUSBAR_TEST_FILES_ABS})
    file(RELATIVE_PATH TEST_FILE_REL "${PROJECT_SOURCE_DIR}" "${TEST_FILE_ABS}")
    list(APPEND STATUSBAR_TEST_FILES "${TEST_FILE_REL}")
  endforeach()
  list(SORT STATUSBAR_TEST_FILES)
  if(NOT STATUSBAR_TEST_FILES)
    return()
  endif()
  # The test harness requires exceptions (build_switches.cmake), exactly as the
  # umbrella skips its aggregate binary.
  if(ENABLE_NO_EXCEPTIONS)
    message(STATUS "ENABLE_NO_EXCEPTIONS: skipping the statusbar_test binary "
                   "(the test harness requires exceptions)")
    return()
  endif()
  create_test_sourcelist(STATUSBAR_TEST_SOURCES statusbar_test.cpp
                         ${STATUSBAR_TEST_FILES})
  add_executable(statusbar_test ${CMAKE_CURRENT_BINARY_DIR}/statusbar_test.cpp
                                ${STATUSBAR_TEST_FILES_ABS})
  target_include_directories(statusbar_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(statusbar_test PRIVATE statusbar)
  foreach(TEST_FILE ${STATUSBAR_TEST_FILES})
    string(REPLACE ".cpp" "" TEST_NAME "${TEST_FILE}")
    add_test(NAME ${TEST_NAME} COMMAND statusbar_test ${TEST_NAME})
  endforeach()
  add_test(NAME statusbar_all_test COMMAND statusbar_test -A)
  # The -A run-all branch of CMake's create_test_sourcelist driver cannot fail:
  # it `return 0`s unconditionally, and it only prints "not ok" when a test
  # function returns -1 -- but TestRegister::run_section() returns 1. Judge the
  # run by the harness's own output instead of the driver's exit code: no FAIL:
  # line, and the run must reach the end (so a crash part-way through cannot
  # pass either).
  set_tests_properties(
    statusbar_all_test
    PROPERTIES FAIL_REGULAR_EXPRESSION "FAIL: " PASS_REGULAR_EXPRESSION
               "All tests finished\\.")
  statusbar_register_coverage_targets(statusbar_test)
endfunction()

# The package's functional tests, in a binary of their own: every file given to
# a module as FUNCTIONAL_TESTS. Each is one ctest entry labelled "functional".
# Called by statusbar_package_test_binary().
function(statusbar_package_functional_test_binary)
  get_property(_abs GLOBAL PROPERTY STATUSBAR_FUNCTIONAL_TEST_FILES)
  if(NOT _abs OR ENABLE_NO_EXCEPTIONS)
    return()
  endif()
  set(_rel "")
  foreach(_file ${_abs})
    file(RELATIVE_PATH _file_rel "${PROJECT_SOURCE_DIR}" "${_file}")
    list(APPEND _rel "${_file_rel}")
  endforeach()
  list(SORT _rel)
  create_test_sourcelist(_sources statusbar_functional_test.cpp ${_rel})
  add_executable(
    statusbar_functional_test
    ${CMAKE_CURRENT_BINARY_DIR}/statusbar_functional_test.cpp ${_abs})
  target_include_directories(statusbar_functional_test
                             PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(statusbar_functional_test PRIVATE statusbar)
  foreach(_file ${_rel})
    string(REPLACE ".cpp" "" _name "${_file}")
    add_test(NAME ${_name} COMMAND statusbar_functional_test ${_name})
    set_tests_properties(${_name} PROPERTIES LABELS functional)
  endforeach()
  # Packaged with the development files, to be run on a target:
  # `<package>-functional-test -A` for all of them, or one test's ctest name
  # (statusbar/<module>/<file without .cpp>) for one file. The binary knows
  # where its data files are installed; the environment variable of the same
  # name points it somewhere else.
  set_target_properties(
    statusbar_functional_test PROPERTIES OUTPUT_NAME
                                         "${PROJECT_NAME}-functional-test")
  target_compile_definitions(
    statusbar_functional_test
    PRIVATE
      STATUSBAR_FUNCTIONAL_TEST_DATA_DIR="${CMAKE_INSTALL_FULL_DATADIR}/${PROJECT_NAME}/functional-test-data"
  )
  install(TARGETS statusbar_functional_test
          RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT devel)
endfunction()

# Give every installed executable a statusbar- prefixed on-disk name, so the
# bin/ directory is uniform (tools that set no OUTPUT_NAME, and examples, would
# otherwise install unprefixed).
#
# One target can opt out:
#
# set_target_properties(mydaemon PROPERTIES STATUSBAR_UNPREFIXED TRUE)
#
# which leaves its name exactly as given — including any underscores, since
# opting out means the name is the author's to choose. The prefix remains the
# default; this is the escape hatch for a daemon that has to answer to a
# conventional name, not a way to turn the convention off.
function(statusbar_prefix_tool_names)
  get_property(_exe_targets GLOBAL PROPERTY STATUSBAR_INSTALL_TARGETS)
  foreach(_t ${_exe_targets})
    if(NOT TARGET ${_t})
      continue()
    endif()
    get_target_property(_t_type ${_t} TYPE)
    if(NOT _t_type STREQUAL "EXECUTABLE")
      continue()
    endif()
    # Opted out by its own target property: leave the name alone. An unset
    # property reads as <PROP>-NOTFOUND here, which is false.
    get_target_property(_t_unprefixed ${_t} STATUSBAR_UNPREFIXED)
    if(_t_unprefixed)
      continue()
    endif()
    get_target_property(_t_name ${_t} OUTPUT_NAME)
    if(NOT _t_name)
      set(_t_name "${_t}")
    endif()
    if(NOT _t_name MATCHES "^statusbar-")
      string(REPLACE "_" "-" _t_name "${_t_name}")
      set_target_properties(${_t} PROPERTIES OUTPUT_NAME "statusbar-${_t_name}")
    endif()
  endforeach()
endfunction()

# The standalone install + export block every package carried verbatim: targets
# (runtime/devel components), the export set (installed AND exported into the
# build tree so a sibling package can use -Dstatusbar-<name>_DIR=<build-dir>
# without an install step), headers, the find_package() config + version files,
# and docs when present. Skipped under an outer aggregate build, which builds
# but does not install — the outer project owns the install set.
#
# INCLUDE_DIR names the header root, the directory the package's public headers
# live under and the directory they are installed under in <prefix>/include, so
# a consumer's #include <root/...> is the same against the source tree and the
# install. It defaults to statusbar; a package that keeps its headers under
# another root passes that root and nothing else changes.
function(statusbar_package_install_export)
  cmake_parse_arguments(ARG "" "NAME;INCLUDE_DIR" "" ${ARGN})
  if(NOT ARG_NAME)
    message(FATAL_ERROR "statusbar_package_install_export: NAME is required")
  endif()
  if(ARG_UNPARSED_ARGUMENTS)
    message(
      FATAL_ERROR
        "statusbar_package_install_export(${ARG_NAME}): unknown keyword(s): "
        "${ARG_UNPARSED_ARGUMENTS}. Valid keywords are NAME, INCLUDE_DIR.")
  endif()
  if(NOT ARG_INCLUDE_DIR)
    set(ARG_INCLUDE_DIR statusbar)
  endif()
  if(STATUSBAR_AGGREGATE_BUILD)
    return()
  endif()
  set(_pkg "statusbar-${ARG_NAME}")
  get_property(_install_targets GLOBAL PROPERTY STATUSBAR_INSTALL_TARGETS)
  install(
    TARGETS ${_install_targets}
    EXPORT ${_pkg}Targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT devel
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT runtime
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT runtime)
  install(
    EXPORT ${_pkg}Targets
    FILE ${_pkg}Targets.cmake
    NAMESPACE statusbar::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${_pkg}
    COMPONENT devel)
  export(
    EXPORT ${_pkg}Targets
    FILE ${_pkg}Targets.cmake
    NAMESPACE statusbar::)
  install(
    DIRECTORY ${ARG_INCLUDE_DIR}/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/${ARG_INCLUDE_DIR}
    COMPONENT devel
    FILES_MATCHING
    PATTERN "*.hpp"
    PATTERN "*.h")
  configure_package_config_file(
    cmake/${_pkg}Config.cmake.in ${CMAKE_CURRENT_BINARY_DIR}/${_pkg}Config.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${_pkg})
  write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/${_pkg}ConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY AnyNewerVersion)
  install(
    FILES ${CMAKE_CURRENT_BINARY_DIR}/${_pkg}Config.cmake
          ${CMAKE_CURRENT_BINARY_DIR}/${_pkg}ConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${_pkg}
    COMPONENT devel)
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/docs)
    install(
      DIRECTORY docs/
      DESTINATION ${CMAKE_INSTALL_DOCDIR}
      COMPONENT devel
      FILES_MATCHING
      PATTERN "*.md"
      PATTERN "*.svg"
      PATTERN "*.png")
  endif()
endfunction()

# Where a package's Python helper modules install. Debian's python3 scans only
# /usr/lib/python3/dist-packages, which lies outside CMAKE_INSTALL_PREFIX
# (typically /usr/local), so the default is that absolute path and the deb and
# rpm packages drop their modules straight into it. A relative value is taken
# under CMAKE_INSTALL_PREFIX: CPack's archive generators (TGZ, ZIP) cannot
# package an absolute install destination (they write it to the live filesystem,
# or in DESTDIR mode mis-prefix it and fail), so archive builds set e.g.
# lib/python3/dist-packages here. STRING, not PATH: a PATH cache entry given a
# relative value on the command line is silently made absolute against the
# working directory.
set(STATUSBAR_PYTHON_DIST_PACKAGES
    "/usr/lib/python3/dist-packages"
    CACHE
      STRING
      "Install directory for the statusbar Python modules (absolute, or relative to CMAKE_INSTALL_PREFIX)"
)

# The CPack variables every package sets identically. A MACRO, not a function:
# CPack reads plain variables from the scope that runs include(CPack), so they
# must land in the caller. The caller sets its package-specific variables
# (dependency floors, sections, control extras, ...) after this and then
# includes CPack itself. NO_RPM leaves every RPM variable unset and never
# appends the RPM generator (private DEB-only packages). Skipped under an outer
# aggregate build.
macro(statusbar_package_cpack_defaults)
  cmake_parse_arguments(_CPACK "NO_RPM" "NAME;DESCRIPTION" "" ${ARGN})
  if(NOT _CPACK_NAME)
    message(FATAL_ERROR "statusbar_package_cpack_defaults: NAME is required")
  endif()
  if(NOT STATUSBAR_AGGREGATE_BUILD)
    set(CPACK_PACKAGE_NAME "statusbar-${_CPACK_NAME}")
    set(CPACK_PACKAGE_VENDOR "Jeff Koftinoff")
    set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "${_CPACK_DESCRIPTION}")
    set(CPACK_PACKAGING_INSTALL_PREFIX "${CMAKE_INSTALL_PREFIX}")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER
        "Jeff Koftinoff <jeff.koftinoff@statusbar.com>")
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
      set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
    endif()
    set(CPACK_DEB_COMPONENT_INSTALL ON)
    set(CPACK_ARCHIVE_COMPONENT_INSTALL ON)
    # Name DEB/RPM files the package-manager-conventional way
    # (<name>_<version>_<arch>.deb), so dependent builds and the orchestrator
    # locate them by package name.
    set(CPACK_DEBIAN_FILE_NAME "DEB-DEFAULT")
    set(CPACK_DEBIAN_RUNTIME_PACKAGE_NAME "statusbar-${_CPACK_NAME}")
    set(CPACK_COMPONENT_RUNTIME_DESCRIPTION
        "Command-line tools and executables")
    set(CPACK_COMPONENTS_ALL runtime devel)
    set(CPACK_DEBIAN_DEVEL_PACKAGE_NAME "statusbar-${_CPACK_NAME}-dev")
    set(CPACK_COMPONENT_DEVEL_DESCRIPTION
        "C++ headers, static libraries and CMake package config")
    set(CPACK_GENERATOR "TGZ;ZIP")
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
      list(APPEND CPACK_GENERATOR "DEB")
    endif()
    if(NOT _CPACK_NO_RPM)
      set(CPACK_RPM_PACKAGE_LICENSE "MIT")
      set(CPACK_RPM_PACKAGE_GROUP "Development/Libraries")
      set(CPACK_RPM_PACKAGE_AUTOREQ ON)
      set(CPACK_RPM_COMPONENT_INSTALL ON)
      set(CPACK_RPM_FILE_NAME "RPM-DEFAULT")
      set(CPACK_RPM_RUNTIME_PACKAGE_NAME "statusbar-${_CPACK_NAME}")
      set(CPACK_RPM_DEVEL_PACKAGE_NAME "statusbar-${_CPACK_NAME}-devel")
      if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_program(_rpmbuild rpmbuild)
        if(_rpmbuild)
          list(APPEND CPACK_GENERATOR "RPM")
        endif()
      endif()
    endif()
  endif()
endmacro()
