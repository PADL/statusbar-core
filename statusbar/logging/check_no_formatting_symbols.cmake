# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT
#
# cmake -DNM=<nm> -DFILE=<program> -P check_no_formatting_symbols.cmake
#
# Fails when FILE defines or refers to formatting code: std::format and
# std::vformat and their internals, to_chars, locale, the Unicode tables or the
# iostreams. Run by the statusbar/logging/no_formatting_symbols test on
# logging_off_link_check, built only with STATUSBAR_LOGGING=OFF. The names are
# read mangled, so libstdc++'s and libc++'s both match. Only code and undefined
# symbols count: at -O0 a compiler may keep the one-byte trait constants a
# format string's compile-time check instantiates, which are not code.

execute_process(
  COMMAND "${NM}" "${FILE}"
  OUTPUT_VARIABLE out
  ERROR_VARIABLE err
  RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "${NM} ${FILE} failed (${rc}): ${err}")
endif()

string(REPLACE "\n" ";" lines "${out}")
set(found "")
foreach(line IN LISTS lines)
  if(line MATCHES "^.* ([TtWwUuVvi]) ([^ ]+)$")
    set(name "${CMAKE_MATCH_2}")
    if(name MATCHES "vformat|__format|to_chars|locale|__unicode|basic_ostream|ios_base")
      list(APPEND found "${name}")
    endif()
  endif()
endforeach()

if(found)
  list(LENGTH found count)
  list(JOIN found "\n  " listing)
  message(FATAL_ERROR "${count} formatting symbol(s) in ${FILE}:\n  ${listing}")
endif()
message(STATUS "no formatting symbols in ${FILE}")
