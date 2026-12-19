#!/bin/sh
# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT
#
# Pins what an old form does to a build (statusbar_deprecated.hpp), with the
# two switches each way.
#
# In a build that has the old forms:
#   - a use is reported, with the text of the mark;
#   - a use between STATUSBAR_ALLOW_DEPRECATED_BEGIN and _END is not;
#   - a file that only includes the header of the old forms hears nothing,
#     though one old form uses another there.
# In a build that does not (STATUSBAR_NO_DEPRECATED_API):
#   - a use does not compile, and the tests of the old forms are not compiled;
#   - a mark outside a region stops the build.
# Either way:
#   - a region in a file without the header, or with its test misspelt, stops
#     the preprocessor;
#   - what another library deprecates follows the compiler's deprecation
#     group, and nothing else.
# Then this build's own flags and definitions, against what its options
# (ENABLE_DEPRECATED_API, ENABLE_DEPRECATIONS_AS_ERRORS,
# ENABLE_WARNINGS_AS_ERRORS) promise.
#
# The fixtures include nothing but the mark's header and are only parsed, so
# the test needs no standard library and runs in a cross build too. They are
# named .cc and .hh, as the tidy plugin's fixtures are: some of them must not
# compile, and the gates that lint the sources of a change take .cpp and .hpp
# and leave these alone.
#
# Usage: run-deprecation-tests.sh <c++ compiler> <core source dir>
#            <old forms: present|removed> <deprecations: error|warning>
#            <warnings: error|warning> [build flags and definitions...]
set -eu
usage="usage: run-deprecation-tests.sh <c++> <source dir> <present|removed> <error|warning> <error|warning> [flags...]"
cxx=${1:?$usage}
src=${2:?the core source directory}
old_forms=${3:?present or removed: whether this build has the old forms}
deprecations=${4:?error or warning: what this build does for a deprecation}
warnings=${5:?error or warning: what this build does for any other warning}
shift 5
here=$(cd "$(dirname "$0")" && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/sb-deprecation.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
fail=0
say_fail() { echo "FAIL: $*" >&2; fail=1; }
REMOVED=-DSTATUSBAR_NO_DEPRECATED_API
# The compiler's own sentence, and not only the mark's text: the text alone is
# also in the source line the compiler quotes.
MARK_TEXT="is deprecated: use new_function()"
OTHER_TEXT="is deprecated: the other library's advice"
OUTSIDE_TEXT="STATUSBAR_DEPRECATED outside an #if STATUSBAR_HAS_DEPRECATED_API() region"

# parse <name> <fixture> [flags...]: the compiler's status in $rc, its output in $scratch/<name>.log.
parse() {
  name=$1; fixture=$2; shift 2
  rc=0
  "$cxx" -std=c++23 -fsyntax-only -I"$src" "$@" "$here/deprecation/$fixture" >"$scratch/$name.log" 2>&1 || rc=$?
}
expect_rc() {  # expect_rc <name> <0|nonzero>
  case "$2" in
    0) [ "$rc" = 0 ] || { say_fail "$1: the compiler stopped (status $rc), and must not"; cat "$scratch/$1.log" >&2; } ;;
    *) [ "$rc" != 0 ] || { say_fail "$1: the compiler went on, and must stop"; cat "$scratch/$1.log" >&2; } ;;
  esac
}
expect_text() {  # expect_text <name> <text the output must hold>
  grep -q -F -- "$2" "$scratch/$1.log" || { say_fail "$1: the output does not hold \"$2\""; cat "$scratch/$1.log" >&2; }
}
expect_no_text() {  # expect_no_text <name> <text the output must not hold>
  ! grep -q -F -- "$2" "$scratch/$1.log" || { say_fail "$1: the output holds \"$2\", and must not"; cat "$scratch/$1.log" >&2; }
}
expect_silent() {  # expect_silent <name>
  [ ! -s "$scratch/$1.log" ] || { say_fail "$1: the compiler said something, and must not"; cat "$scratch/$1.log" >&2; }
}
expect_follows() {  # expect_follows <name> <error|warning> <what the argument is>
  case "$2" in
    error) expect_rc "$1" nonzero ;;
    warning) expect_rc "$1" 0 ;;
    *) say_fail "$3 is \"$2\", and must be error or warning" ;;
  esac
}

# ---- a build that has the old forms, with no flags of this build ----------
parse reported use_outside.cc
expect_rc reported 0
expect_text reported "$MARK_TEXT"

parse stops use_outside.cc -Werror=deprecated-declarations
expect_rc stops nonzero
expect_text stops "$MARK_TEXT"

parse excused use_outside.cc -Werror -Wno-error=deprecated-declarations
expect_rc excused 0
expect_text excused "$MARK_TEXT"

parse allowed use_allowed.cc -Wall -Wextra -Werror
expect_rc allowed 0
expect_silent allowed

parse moved moved.cc -Wall -Wextra -Werror
expect_rc moved 0
expect_silent moved

parse loose_mark mark_outside_region.cc -Wall -Wextra -Werror
expect_rc loose_mark 0

# ---- a build that does not -------------------------------------------------
parse gone use_outside.cc $REMOVED
expect_rc gone nonzero
expect_text gone "old_helper"
expect_no_text gone "$MARK_TEXT"

parse gone_tests use_allowed.cc $REMOVED -Wall -Wextra -Werror
expect_rc gone_tests 0
expect_silent gone_tests

parse gone_moved moved.cc $REMOVED -Wall -Wextra -Werror
expect_rc gone_moved 0
expect_silent gone_moved

parse gone_loose_mark mark_outside_region.cc $REMOVED
expect_rc gone_loose_mark nonzero
expect_text gone_loose_mark "$OUTSIDE_TEXT"

# ---- either way ------------------------------------------------------------
for way in "" "$REMOVED"; do
  parse no_header region_without_header.cc $way
  expect_rc no_header nonzero
  parse misspelt region_misspelt.cc $way
  expect_rc misspelt nonzero

  parse other_reported other_library.cc $way -Werror -Wno-error=deprecated-declarations
  expect_rc other_reported 0
  expect_text other_reported "$OTHER_TEXT"
  parse other_stops other_library.cc $way -Werror
  expect_rc other_stops nonzero
done

# ---- this build's own flags and definitions --------------------------------
case "$old_forms" in
  present)
    parse build_use use_outside.cc "$@"
    expect_text build_use "$MARK_TEXT"
    expect_follows build_use "$deprecations" "the fourth argument"
    ;;
  removed)
    parse build_use use_outside.cc "$@"
    expect_rc build_use nonzero
    expect_no_text build_use "$MARK_TEXT"
    parse build_loose_mark mark_outside_region.cc "$@"
    expect_rc build_loose_mark nonzero
    expect_text build_loose_mark "$OUTSIDE_TEXT"
    ;;
  *) say_fail "the third argument is \"$old_forms\", and must be present or removed" ;;
esac

parse build_allowed use_allowed.cc "$@"
expect_rc build_allowed 0
expect_no_text build_allowed "$MARK_TEXT"

parse build_moved moved.cc "$@"
expect_rc build_moved 0
expect_no_text build_moved "deprecated"

parse build_other_library other_library.cc "$@"
expect_text build_other_library "$OTHER_TEXT"
expect_follows build_other_library "$deprecations" "the fourth argument"

parse build_other other_warning.cc -Wunused-parameter "$@"
expect_follows build_other "$warnings" "the fifth argument"

[ "$fail" = 0 ] || exit 1
echo "PASS: run-deprecation-tests (old forms $old_forms, $deprecations for a deprecation, $warnings for another warning)"
