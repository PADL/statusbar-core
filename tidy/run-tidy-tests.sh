#! /bin/sh
# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# Behaviour tests for the clang-tidy plugin's house checks,
# statusbar-block-statements and statusbar-discarded-status, and for the gate
# that runs them (check-block-statements.sh).
#
# Asserts the EXACT set of reported lines against the fixtures, rather than
# just "it ran": every exemption in the check exists because its absence was
# a false positive, so each one is a line that must stay silent.
#
# Usage: run-tidy-tests.sh <plugin.so> [clang-tidy]

set -e

PLUGIN="${1:?usage: run-tidy-tests.sh <plugin.so> [clang-tidy]}"
CLANG_TIDY="${2:-clang-tidy}"
DIR="$(cd "$(dirname "$0")" && pwd)"
FIXTURE="$DIR/tests/block_statements_fixture.cpp"
FIXTURE_TEST="$DIR/tests/block_statements_fixture_test.cpp"
FIXTURE_HEADER="$DIR/tests/block_statements_header_fixture.hpp"
GATE="$DIR/../check-block-statements.sh"

if [ ! -f "$PLUGIN" ]; then
    echo "run-tidy-tests: no plugin at $PLUGIN" >&2
    exit 1
fi
# Absolute, because the gate case below runs from another directory.
case "$PLUGIN" in
    /*) ;;
    *) PLUGIN="$(pwd)/$PLUGIN" ;;
esac

# Report only the line numbers the check fires on, in order.
findings() {
    "$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-block-statements' \
        --quiet "$1" -- -std=c++23 2>/dev/null |
        grep "statusbar-block-statements" |
        sed 's|^.*fixture[^:]*:\([0-9]*\):.*|\1|' |
        tr '\n' ' ' | sed 's/ $//'
}

fail=0
expect() {
    name="$1"
    want="$2"
    got="$3"
    if [ "$want" = "$got" ]; then
        echo "PASS: $name"
    else
        echo "FAIL: $name — expected lines [$want], got [$got]" >&2
        fail=1
    fi
}

# five()'s opening brace, line 17, is the only thing in the fixture that may
# be reported. Every other block in that file is a case that must stay
# silent: four() at 8, nested() at 27 (its inner block counted as one
# statement), the switch body at 41 (six cases), the implicit copy assignment
# located at struct SixMembers on 75, and the NOLINT-ed block at 95.
expect "only the five-statement block is reported" "17" "$(findings "$FIXTURE")"

# Same file under a _test.cpp name: nothing at all.
expect "a _test.cpp file is exempt entirely" "" "$(findings "$FIXTURE_TEST")"

# Tightening the bound must move the boundary, which proves the option is
# read rather than the 4 being baked in: four()'s block and the nested
# block's 4-statement interior join the list, making three.
findings_max3() {
    "$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-block-statements' \
        --config='{CheckOptions: {statusbar-block-statements.MaxStatements: 3}}' \
        --quiet "$FIXTURE" -- -std=c++23 2>/dev/null |
        grep -c "statusbar-block-statements" || true
}
expect "MaxStatements is honoured" "3" "$(findings_max3)"

# The gate itself, in files mode, over a compile database of one entry: the
# header fixture reaches clang-tidy through the gate's one-line translation
# unit, and its block at line 15 must come back -- which it only does
# because the gate names the header filter rather than trusting clang-tidy's
# default (empty before 22, everything from 22 on). The .cpp fixture through
# the same path pins that the main file is still reported the same way.
# MAX=4 matches the plugin's own default so the expectations line up.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/compile_commands.json" <<EOF
[{"directory": "$DIR/tests", "file": "$DIR/tests/block_statements_fixture.cpp",
  "arguments": ["clang++", "-std=c++23", "-c", "block_statements_fixture.cpp"]}]
EOF
gate_findings() {
    (cd "$DIR/.." && STATUSBAR_BUILD_DIR="$TMP" STATUSBAR_TIDY_PLUGIN="$PLUGIN" CLANG_TIDY_EXE="$CLANG_TIDY" \
        STATUSBAR_BLOCK_STATEMENTS_MAX=4 STATUSBAR_BLOCK_STATEMENTS_STRICT=1 "$GATE" "$1" 2>&1 || true) |
        grep "statusbar-block-statements\]" |
        sed 's|^.*fixture[^:]*:\([0-9]*\):.*|\1|' |
        tr '\n' ' ' | sed 's/ $//'
}
expect "the gate reports a block in a header" "15" "$(gate_findings "$FIXTURE_HEADER")"
expect "the gate reports the main file as before" "17" "$(gate_findings "$FIXTURE")"

# A gate that cannot run says NOT CHECKED and passes, unless told to be
# strict; a gate that runs and cannot count fails whatever it is told.
# @p 1 the name, @p 2 the exit status wanted, @p 3 a text its output must hold,
# the rest the environment the gate is run in.
expect_gate() {
    name="$1"
    want_rc="$2"
    want_text="$3"
    shift 3
    rc=0
    out=$(cd "$DIR/.." && env STATUSBAR_BUILD_DIR="$TMP" STATUSBAR_BLOCK_STATEMENTS_MAX=4 "$@" "$GATE" "$FIXTURE" 2>&1) || rc=$?
    if [ "$rc" = "$want_rc" ] && printf '%s\n' "$out" | grep -q "$want_text"; then
        echo "PASS: $name"
    else
        echo "FAIL: $name — expected exit $want_rc and '$want_text', got exit $rc and: $out" >&2
        fail=1
    fi
}
expect_gate "a missing plugin is said and passes" 0 "NOT CHECKED: no statusbar-tidy-block-statements.so" \
    STATUSBAR_TIDY_PLUGIN="$TMP/no-such-plugin.so" CLANG_TIDY_EXE="$CLANG_TIDY" STATUSBAR_BLOCK_STATEMENTS_STRICT=0
expect_gate "a missing plugin fails a strict gate" 1 "no statusbar-tidy-block-statements.so" \
    STATUSBAR_TIDY_PLUGIN="$TMP/no-such-plugin.so" CLANG_TIDY_EXE="$CLANG_TIDY" STATUSBAR_BLOCK_STATEMENTS_STRICT=1

# A clang-tidy that loads the plugin, lists its check and reports nothing: what
# a plugin built against another LLVM major does. The gate has to fail, strict
# or not, since it would otherwise pass every block.
cat > "$TMP/silent-tidy" <<'SILENT'
#! /bin/sh
case " $* " in
    *" --list-checks "*)
        echo "Enabled checks:"
        echo "    statusbar-block-statements"
        ;;
    *" --version "*) echo "silent-tidy version 0.0" ;;
esac
exit 0
SILENT
chmod +x "$TMP/silent-tidy"
expect_gate "a check that lists and does not fire fails the gate" 1 "does not report a block of 6 statements" \
    STATUSBAR_TIDY_PLUGIN="$PLUGIN" CLANG_TIDY_EXE="$TMP/silent-tidy" STATUSBAR_BLOCK_STATEMENTS_STRICT=0
expect_gate "and names the clang-tidy it was run with" 1 "silent-tidy version 0.0" \
    STATUSBAR_TIDY_PLUGIN="$PLUGIN" CLANG_TIDY_EXE="$TMP/silent-tidy" STATUSBAR_BLOCK_STATEMENTS_STRICT=1

# ---- statusbar-discarded-status ---------------------------------------------
# The fixtures that hold findings are .cc and .hh: the gate reads *.cpp, *.hpp
# and *.h of a change, and would refuse every cast these files exist to hold.
CAST_FIXTURE="$DIR/tests/discarded_status_fixture.cc"
CAST_FIXTURE_STD="$DIR/tests/discarded_status_std_fixture.cc"

# The lines the check fires on in @p 1, in order; @p 2 is a --config, or empty.
cast_findings() {
    "$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-discarded-status' ${2:+--config="$2"} \
        --quiet "$1" -- -std=c++23 2>/dev/null |
        grep "statusbar-discarded-status" |
        sed 's|^.*fixture[^:]*:\([0-9]*\):.*|\1|' |
        tr '\n' ' ' | sed 's/ $//'
}

# spellings() in the fixture is one cast a line, each a spelling that must be
# reported: (void) at 37, static_cast<void> at 38, an alias of the alias at
# 39, StatusValue at 40, std::expected written out at 41 and a held Status at
# 42. not_its_comment() holds what is near a cast and does not excuse it: a
# cast under a statement whose trailing comment is not its own at 50, a "//"
# inside a string literal at 51, a cast of three lines with no comment on any
# at 52 and a cast under a statement that a block comment trails at 56.
# void(...) is at 61. Every cast of commented() and silent() has its comment
# (on its line, on its last line, alone above it, a block comment above it of
# one line or of several, whichever way its last line is written), is no
# Status at all, or carries a NOLINT with its reason.
expect "every uncommented cast of a Status is reported, and no other" "37 38 39 40 41 42 50 51 52 56 61" \
    "$(cast_findings "$CAST_FIXTURE")"
# The same text under a _test.cpp name: nothing at all.
cp "$CAST_FIXTURE" "$TMP/discarded_status_fixture_test.cpp"
expect "a _test.cpp file is exempt from it entirely" "" "$(cast_findings "$TMP/discarded_status_fixture_test.cpp")"

# Nodiscard is off unless asked for: asked for, the cast of a [[nodiscard]]
# bool at 89 joins the list, and nothing else does.
expect "Nodiscard adds the cast of a [[nodiscard]] call" "37 38 39 40 41 42 50 51 52 56 61 89" \
    "$(cast_findings "$CAST_FIXTURE" '{CheckOptions: {statusbar-discarded-status.Nodiscard: true}}')"

# The real <expected>, with the aliases as status.hpp writes them: Status at
# 19 and StatusValue at 20, and not the expected of another error type at 21.
# A clang-tidy that cannot find the header (no -isysroot here) skips it.
if "$CLANG_TIDY" --checks='-*,misc-unused-using-decls' --quiet "$CAST_FIXTURE_STD" -- -std=c++23 2>&1 | grep -q 'error: '; then
    echo "SKIP: the standard library's own std::expected ($CLANG_TIDY does not find <expected>)"
else
    expect "the standard library's own std::expected is seen through the aliases" "19 20" "$(cast_findings "$CAST_FIXTURE_STD")"
fi

if [ "$fail" -ne 0 ]; then
    echo "" >&2
    echo "run-tidy-tests: FAILED" >&2
    exit 1
fi
echo "run-tidy-tests: all checks passed"
