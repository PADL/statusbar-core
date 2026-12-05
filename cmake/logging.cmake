# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT
#
# STATUSBAR_LOGGING: whether the libraries compile their logging in. ON, the
# default, is the logging every build has always had. OFF compiles every log
# call away, and the build links no formatting code for it (no std::format or
# std::vformat, no locale, no Unicode tables), for a build that cannot spend the
# flash, such as a microcontroller entity. Any build may take OFF, so Linux and
# Darwin build and test it too.
#
# No source tests a macro for it. statusbar_logging_config_header() writes
# statusbar/logging/logging_config.hpp from logging_config.hpp.in, with the
# choice as `inline constexpr bool compiled_in`, and the logging library reads
# that with `if constexpr`: with OFF the discarded branch of Logger::post()
# never takes the address of the formatting trampoline, so std::vformat is never
# instantiated. Call sites do not change, and they are still checked: an OFF
# build rejects any argument or format string an ON build would.
#
# One setting per build. A package built against an exported or installed core
# takes the setting core was built with (statusbar-coreConfig.cmake passes it in
# as STATUSBAR_LOGGING_CORE), and asking for the other one is an error: core's
# headers and compiled code already carry it.
#
# Included by module.cmake for every package, and by a build that compiles
# statusbar sources itself, as the statusbar zephyr repository's examples do;
# including it again changes nothing.

if(DEFINED STATUSBAR_LOGGING_CORE AND NOT DEFINED CACHE{STATUSBAR_LOGGING})
  set(_statusbar_logging_default ${STATUSBAR_LOGGING_CORE})
else()
  set(_statusbar_logging_default ON)
endif()
option(
  STATUSBAR_LOGGING
  "Compile the libraries' logging in (OFF: log calls compile away and no formatting code links)"
  ${_statusbar_logging_default})
unset(_statusbar_logging_default)

if(DEFINED STATUSBAR_LOGGING_CORE)
  if((STATUSBAR_LOGGING AND NOT STATUSBAR_LOGGING_CORE)
     OR (STATUSBAR_LOGGING_CORE AND NOT STATUSBAR_LOGGING))
    message(
      FATAL_ERROR
        "STATUSBAR_LOGGING=${STATUSBAR_LOGGING}, but statusbar-core was built "
        "with STATUSBAR_LOGGING=${STATUSBAR_LOGGING_CORE}: build against a core "
        "with the same setting")
  endif()
endif()

# The template, in a core source tree. An exported or installed core ships the
# generated header instead, so only a build of core's sources calls the function
# below.
get_filename_component(
  _statusbar_logging_template
  "${CMAKE_CURRENT_LIST_DIR}/../statusbar/logging/logging_config.hpp.in"
  ABSOLUTE)
if(EXISTS "${_statusbar_logging_template}")
  set_property(GLOBAL PROPERTY STATUSBAR_LOGGING_TEMPLATE
                               "${_statusbar_logging_template}")
endif()
unset(_statusbar_logging_template)

# Write DIR/statusbar/logging/logging_config.hpp for this build's
# STATUSBAR_LOGGING; the caller puts DIR on the include path.
function(statusbar_logging_config_header dir)
  get_property(template GLOBAL PROPERTY STATUSBAR_LOGGING_TEMPLATE)
  if(NOT template)
    message(
      FATAL_ERROR
        "statusbar_logging_config_header: logging_config.hpp.in not found "
        "beside ${CMAKE_CURRENT_FUNCTION_LIST_DIR}; include logging.cmake from "
        "a statusbar-core source tree")
  endif()
  if(STATUSBAR_LOGGING)
    set(STATUSBAR_LOGGING_COMPILED_IN true)
  else()
    set(STATUSBAR_LOGGING_COMPILED_IN false)
  endif()
  configure_file("${template}" "${dir}/statusbar/logging/logging_config.hpp"
                 @ONLY)
endfunction()
