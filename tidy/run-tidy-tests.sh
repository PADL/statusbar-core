#! /bin/sh
# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# Behaviour tests for the clang-tidy plugin's house checks,
# statusbar-block-statements, statusbar-discarded-status,
# statusbar-explicit-parentheses and statusbar-condition-terms, and for the
# gate that runs the first two (check-block-statements.sh).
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
# located at struct SixMembers on 76, and the NOLINT-ed block at 96.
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

# A using of any kind and a static_assert are not counted: every_kind() at 13
# holds four statements beside five of them and stays silent. still_long() at
# 27 is over without its using, and other_declarations() at 38 holds only
# declarations and statements that count.
expect "a using and a static_assert are not counted" "27 38" \
    "$(findings "$DIR/tests/block_statements_declarations_fixture.cc")"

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

# A test that does not parse (one built only in another configuration, say):
# both rules exempt it, so the gate does not parse it and passes, strict too.
# A bare NOLINT in it still fails.
EXEMPT_REPO="$TMP/exempt-repo"
mkdir -p "$EXEMPT_REPO" "$TMP/exempt-build"
printf 'int broken(\n{\n    return 0;\n}\n' > "$EXEMPT_REPO/broken_test.cpp"
printf 'int fine()\n{  // NOLINT(statusbar-block-statements)\n    return 0;\n}\n' > "$EXEMPT_REPO/bare_test.cpp"
cat > "$TMP/exempt-build/compile_commands.json" <<EOF
[{"directory": "$EXEMPT_REPO", "file": "$EXEMPT_REPO/broken_test.cpp",
  "arguments": ["clang++", "-std=c++23", "-c", "broken_test.cpp"]}]
EOF
git -C "$EXEMPT_REPO" init -q
# @p 1 the name, @p 2 the file, @p 3 the exit status wanted, @p 4 a text its output must hold ("" for none).
expect_exempt_gate() {
    rc=0
    out=$(cd "$EXEMPT_REPO" && env STATUSBAR_BUILD_DIR="$TMP/exempt-build" STATUSBAR_TIDY_PLUGIN="$PLUGIN" \
        CLANG_TIDY_EXE="$CLANG_TIDY" STATUSBAR_BLOCK_STATEMENTS_STRICT=1 "$GATE" "$2" 2>&1) || rc=$?
    if [ -z "$4" ]; then
        said=$([ -z "$out" ] && echo yes || true)
    else
        said=$(printf '%s\n' "$out" | grep -q "$4" && echo yes || true)
    fi
    if [ "$rc" = "$3" ] && [ "$said" = yes ]; then
        echo "PASS: $1"
    else
        echo "FAIL: $1 — expected exit $3 and '$4', got exit $rc and: $out" >&2
        fail=1
    fi
}
expect_exempt_gate "a test that does not parse is not parsed, and passes a strict gate" broken_test.cpp 0 ""
expect_exempt_gate "a bare NOLINT in a test still fails" bare_test.cpp 1 "NOLINT(statusbar-block-statements) with no reason"

# A file of the change that does not parse: clang-tidy reports an error and no
# block, which is nothing counted, not a clean file. The gate fails, strict or not.
PARSE_REPO="$TMP/parse-repo"
mkdir -p "$PARSE_REPO" "$TMP/parse-build"
printf 'int broken(\n{\n    return 0;\n}\n' > "$PARSE_REPO/broken.cpp"
cat > "$TMP/parse-build/compile_commands.json" <<EOF
[{"directory": "$PARSE_REPO", "file": "$PARSE_REPO/broken.cpp",
  "arguments": ["clang++", "-std=c++23", "-c", "broken.cpp"]}]
EOF
git -C "$PARSE_REPO" init -q
# @p 1 the name, @p 2 STATUSBAR_BLOCK_STATEMENTS_STRICT: the gate must exit 1 and name the file.
expect_parse_gate() {
    rc=0
    out=$(cd "$PARSE_REPO" && env STATUSBAR_BUILD_DIR="$TMP/parse-build" STATUSBAR_TIDY_PLUGIN="$PLUGIN" \
        CLANG_TIDY_EXE="$CLANG_TIDY" STATUSBAR_BLOCK_STATEMENTS_STRICT="$2" "$GATE" broken.cpp 2>&1) || rc=$?
    if [ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q "broken.cpp did not parse" &&
        printf '%s\n' "$out" | grep -q "no block of it was counted"; then
        echo "PASS: $1"
    else
        echo "FAIL: $1 — expected exit 1 and 'broken.cpp did not parse', got exit $rc and: $out" >&2
        fail=1
    fi
}
expect_parse_gate "a file that does not parse fails the gate" 0
expect_parse_gate "and fails a strict gate the same way" 1

# ---- statusbar-discarded-status ---------------------------------------------
# The fixtures that hold findings are .cc and .hh: the gate reads *.cpp, *.hpp
# and *.h of a change, and would refuse every cast these files exist to hold.
CAST_FIXTURE="$DIR/tests/discarded_status_fixture.cc"
CAST_FIXTURE_STD="$DIR/tests/discarded_status_std_fixture.cc"
CAST_FIXTURE_HEADER="$DIR/tests/discarded_status_header_fixture.hh"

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

# The gate in files mode, where every line counts as touched: the same lines,
# the header's cast at 21 through the one-line translation unit, and nothing
# at all with the rule switched off. MAX is set past the fixture's longest
# block so the block rule stays out of these.
gate_cast_findings() {
    file="$1"
    shift
    (cd "$DIR/.." && env STATUSBAR_BUILD_DIR="$TMP" STATUSBAR_TIDY_PLUGIN="$PLUGIN" CLANG_TIDY_EXE="$CLANG_TIDY" \
        STATUSBAR_BLOCK_STATEMENTS_MAX=20 STATUSBAR_BLOCK_STATEMENTS_STRICT=1 "$@" "$GATE" "$file" 2>&1 || true) |
        grep "statusbar-discarded-status\]" |
        sed 's|^.*fixture[^:]*:\([0-9]*\):.*|\1|' |
        tr '\n' ' ' | sed 's/ $//'
}
expect "the gate reports the casts of a file" "37 38 39 40 41 42 50 51 52 56 61" "$(gate_cast_findings "$CAST_FIXTURE")"
expect "the gate reports a cast in a header" "21" "$(gate_cast_findings "$CAST_FIXTURE_HEADER")"
expect "and not under the name of a file that includes the header" "" \
    "$(gate_cast_findings "$DIR/tests/discarded_status_includer_fixture.cpp")"
expect "STATUSBAR_DISCARDED_STATUS=0 leaves the rule out" "" "$(gate_cast_findings "$CAST_FIXTURE" STATUSBAR_DISCARDED_STATUS=0)"

# A change, which is what the gate is for: a repository whose one file holds
# an uncommented cast, committed, and a change that adds a second cast and a
# bare NOLINT. Only what the change touches fails: the new cast at 7 and the
# NOLINT at 8, not the cast at 6 that was there before. Once since a ref, once
# staged.
REPO_UNDER_TEST="$TMP/repo"
mkdir -p "$REPO_UNDER_TEST" "$TMP/repo-build"
cat > "$REPO_UNDER_TEST/casts.cpp" <<'CASTS'
namespace std { class error_code {}; template <class T, class E> class expected {}; }
auto do_it() -> std::expected<void, std::error_code>;

void caller()
{
    (void)do_it();
}
CASTS
cat > "$TMP/repo-build/compile_commands.json" <<EOF
[{"directory": "$REPO_UNDER_TEST", "file": "$REPO_UNDER_TEST/casts.cpp",
  "arguments": ["clang++", "-std=c++23", "-c", "casts.cpp"]}]
EOF
git_under_test() {
    git -C "$REPO_UNDER_TEST" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false "$@"
}
git_under_test init -q
git_under_test add casts.cpp
git_under_test commit -q --no-verify -m "one cast"
sed -i.bak 's|^}$|    (void)do_it();\
    (void)do_it();  // NOLINT(statusbar-discarded-status)\
}|' "$REPO_UNDER_TEST/casts.cpp"
rm -f "$REPO_UNDER_TEST/casts.cpp.bak"
change_findings() {
    (cd "$REPO_UNDER_TEST" && env STATUSBAR_BUILD_DIR="$TMP/repo-build" STATUSBAR_TIDY_PLUGIN="$PLUGIN" \
        CLANG_TIDY_EXE="$CLANG_TIDY" STATUSBAR_BLOCK_STATEMENTS_STRICT=1 "$GATE" "$@" 2>&1 || true) |
        grep '^casts.cpp:' | sed 's|^casts.cpp:\([0-9]*\):.*|\1|' | tr '\n' ' ' | sed 's/ $//'
}
expect "since a ref, only the cast and the bare NOLINT the change adds fail" "8 7" "$(change_findings --since HEAD)"
git_under_test add casts.cpp
expect "staged, the same two" "8 7" "$(change_findings)"
git_under_test commit -q --no-verify -m "two more"
echo 'void another() {}' >> "$REPO_UNDER_TEST/casts.cpp"
expect "a change that touches no cast passes, whatever the file holds" "" "$(change_findings --since HEAD)"

# The gate with a plugin built before the rule existed: stood in for by a
# clang-tidy that lists no such check and is the real one otherwise. The
# blocks are still counted; the casts are NOT CHECKED, which passes, or fails
# a strict gate.
cat > "$TMP/no-cast-rule-tidy" <<NOCAST
#! /bin/sh
case " \$* " in
    *"statusbar-discarded-status --list-checks "*)
        echo "Enabled checks:"
        exit 0
        ;;
esac
exec "$CLANG_TIDY" "\$@"
NOCAST
chmod +x "$TMP/no-cast-rule-tidy"
# As expect_gate, on the casts fixture and with the block limit out of the way.
expect_cast_gate() {
    name="$1"
    want_rc="$2"
    want_text="$3"
    shift 3
    rc=0
    out=$(cd "$DIR/.." && env STATUSBAR_BUILD_DIR="$TMP" STATUSBAR_BLOCK_STATEMENTS_MAX=20 STATUSBAR_TIDY_PLUGIN="$PLUGIN" \
        "$@" "$GATE" "$CAST_FIXTURE" 2>&1) || rc=$?
    if [ "$rc" = "$want_rc" ] && printf '%s\n' "$out" | grep -q "$want_text"; then
        echo "PASS: $name"
    else
        echo "FAIL: $name — expected exit $want_rc and '$want_text', got exit $rc and: $out" >&2
        fail=1
    fi
}
expect_cast_gate "a plugin without the rule is said and passes" 0 "NOT CHECKED: .* has no statusbar-discarded-status" \
    CLANG_TIDY_EXE="$TMP/no-cast-rule-tidy" STATUSBAR_BLOCK_STATEMENTS_STRICT=0
expect_cast_gate "a plugin without the rule fails a strict gate" 1 "has no statusbar-discarded-status" \
    CLANG_TIDY_EXE="$TMP/no-cast-rule-tidy" STATUSBAR_BLOCK_STATEMENTS_STRICT=1
expect_cast_gate "the gate says what to do about a cast" 1 "casts a Status to void and no comment says why" \
    CLANG_TIDY_EXE="$CLANG_TIDY" STATUSBAR_BLOCK_STATEMENTS_STRICT=1

# A clang-tidy that counts blocks, lists the second rule and reports no cast:
# the gate fails whatever it is told, as it does for a block rule that does
# not fire.
cat > "$TMP/no-cast-found-tidy" <<NOFIND
#! /bin/sh
case " \$* " in
    *"--checks=-*,statusbar-discarded-status --quiet "*) exit 0 ;;
esac
exec "$CLANG_TIDY" "\$@"
NOFIND
chmod +x "$TMP/no-cast-found-tidy"
expect_cast_gate "a rule that lists and does not fire fails the gate" 1 "does not report a Status cast to void" \
    CLANG_TIDY_EXE="$TMP/no-cast-found-tidy" STATUSBAR_BLOCK_STATEMENTS_STRICT=0

# A change to a header that an unchanged header includes by a relative path,
# and to a source that includes both. The gate has to lint one copy of the
# changed header, not its copy and its original side by side, which the
# compiler refuses as the same definitions twice.
TWICE="$TMP/repo-twice"
mkdir -p "$TWICE/lib" "$TMP/twice-build"
printf '#pragma once\nstruct A\n{\n    int v;\n};\n' > "$TWICE/lib/a.hpp"
printf '#pragma once\n#include "a.hpp"\nstruct B\n{\n    A a;\n};\n' > "$TWICE/lib/b.hpp"
printf '#include "lib/a.hpp"\n#include "lib/b.hpp"\nint f()\n{\n    return 0;\n}\n' > "$TWICE/main.cpp"
cat > "$TMP/twice-build/compile_commands.json" <<EOF
[{"directory": "$TWICE", "file": "$TWICE/main.cpp",
  "arguments": ["clang++", "-std=c++23", "-c", "main.cpp"]}]
EOF
git_twice() {
    git -C "$TWICE" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false "$@"
}
git_twice init -q
git_twice add lib/a.hpp lib/b.hpp main.cpp
git_twice commit -q --no-verify -m "three files"
printf 'inline int g()\n{\n    return 1;\n}\n' >> "$TWICE/lib/a.hpp"
printf 'int h()\n{\n    return g();\n}\n' >> "$TWICE/main.cpp"
# The gate's exit status and whole output, strict, for the arguments given.
twice_gate() {
    rc=0
    out=$(cd "$TWICE" && env STATUSBAR_BUILD_DIR="$TMP/twice-build" STATUSBAR_TIDY_PLUGIN="$PLUGIN" \
        CLANG_TIDY_EXE="$CLANG_TIDY" STATUSBAR_BLOCK_STATEMENTS_STRICT=1 "$GATE" "$@" 2>&1) || rc=$?
    printf 'exit %s %s' "$rc" "$out"
}
expect "since a ref, a header included by two paths is linted once" "exit 0 " "$(twice_gate --since HEAD)"
git_twice add lib/a.hpp main.cpp
expect "staged, the same" "exit 0 " "$(twice_gate)"

# ---- statusbar-explicit-parentheses ------------------------------------------
# The fixture is a .cc for the reason the cast fixtures are: the gate reads
# *.cpp, *.hpp and *.h of a change.
PARENS_FIXTURE="$DIR/tests/explicit_parentheses_fixture.cc"
PARENS_FIXED="$DIR/tests/explicit_parentheses_fixed.cc"

# The line:column pairs the check fires on in @p 1, in order; @p 2 is a
# --config, or empty.
parens_findings() {
    "$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-explicit-parentheses' ${2:+--config="$2"} \
        --quiet "$1" -- -std=c++23 2>/dev/null |
        grep "statusbar-explicit-parentheses" |
        sed 's|^[^:]*:\([0-9]*\):\([0-9]*\):.*|\1:\2|' |
        tr '\n' ' ' | sed 's/ $//'
}

# reported() in the fixture, a line at a time from 38: either side of && and
# of ||, a negation on either side, && under || and || over &&, arithmetic
# on either side of a comparison, a comparison under a comparison, the same
# for overloaded operators and for a != the compiler rewrites from ==, an
# overloaded negation, three at once at 52 (two of them at one place: the &&
# under the ||, and the comparison under that &&), a macro's argument at 53,
# a shift at 54 and an operation of two lines at 55 and 56. The template at
# 88 is reported once for both operands, though it is instantiated twice.
# silent() between them holds what needs no parentheses, one case a line: a
# chain of one operator, names, calls, casts, other unary operators, an
# operator that is a macro's own, and a line with its NOLINT.
expect "every operand that needs parentheses is reported, and no other" \
    "38:14 39:14 40:9 40:18 41:9 42:14 43:14 44:9 45:9 46:13 47:9 48:9 49:9 50:9 50:18 51:9 52:9 52:9 52:18 53:17 54:9 55:9 56:9 88:12 88:21" \
    "$(parens_findings "$PARENS_FIXTURE")"
expect "the fixed file is reported nowhere" "" "$(parens_findings "$PARENS_FIXED")"

# Negations is on unless a repository says otherwise: set to false, the four
# negations (41:9, 42:14, 51:9 and 52:18) leave the list and nothing else does.
expect "Negations: false leaves a negation bare" \
    "38:14 39:14 40:9 40:18 43:14 44:9 45:9 46:13 47:9 48:9 49:9 50:9 50:18 52:9 52:9 53:17 54:9 55:9 56:9 88:12 88:21" \
    "$(parens_findings "$PARENS_FIXTURE" '{CheckOptions: {statusbar-explicit-parentheses.Negations: false}}')"

# The fixes, applied to a copy: what comes out is the fixed file but for its
# opening comment and the tense of one more, and it still compiles (clang-tidy
# writes no fix into a file it cannot compile).
cp "$PARENS_FIXTURE" "$TMP/explicit_parentheses_copy.cc"
"$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-explicit-parentheses' --quiet --fix \
    "$TMP/explicit_parentheses_copy.cc" -- -std=c++23 > /dev/null 2>&1 || true
code_of() {
    grep -v '^//' "$1"
}
if [ "$(code_of "$TMP/explicit_parentheses_copy.cc")" = "$(code_of "$PARENS_FIXED")" ]; then
    echo "PASS: the fixes write the parentheses, and nothing else"
else
    echo "FAIL: the fixes do not turn the fixture into explicit_parentheses_fixed.cc:" >&2
    diff "$TMP/explicit_parentheses_copy.cc" "$PARENS_FIXED" >&2 || true
    fail=1
fi
expect "a second pass over the fixed copy finds nothing" "" "$(parens_findings "$TMP/explicit_parentheses_copy.cc")"

# ---- statusbar-condition-terms -----------------------------------------------
TERMS_FIXTURE="$DIR/tests/condition_terms_fixture.cc"

# The lines the check fires on in @p 1, in order; @p 2 is a --config, or empty.
terms_findings() {
    "$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-condition-terms' ${2:+--config="$2"} \
        --quiet "$1" -- -std=c++23 2>/dev/null |
        grep "statusbar-condition-terms" |
        sed 's|^[^:]*:\([0-9]*\):.*|\1|' |
        tr '\n' ' ' | sed 's/ $//'
}

# reported() in the fixture: an if of three terms at 15, one seen through
# parentheses and a ! at 18, one of five at 21, a while at 24, a do at 27
# (reported where it starts, its condition is at 29), a for at 30, an if with
# an initializer at 33, an if with three of its four terms in a macro at 36
# and a ?: at 39. The template at 71 is reported once, though it is
# instantiated twice. silent() between them holds what is no finding: two
# terms, a negated pair, a call, an if constexpr, an if that is a macro's
# own, a line with its NOLINT, and three terms in a declaration and in a
# return, which are no decisions.
expect "every decision of three terms or more is reported, and no other" "15 18 21 24 27 30 33 36 39 71" \
    "$(terms_findings "$TERMS_FIXTURE")"
cp "$TERMS_FIXTURE" "$TMP/condition_terms_fixture_test.cpp"
expect "a _test.cpp file is exempt from it entirely" "" "$(terms_findings "$TMP/condition_terms_fixture_test.cpp")"
# The bound is read, not baked in: at three, only the decisions of five terms
# and of four are left.
expect "MaxTerms is honoured" "21 36" \
    "$(terms_findings "$TERMS_FIXTURE" '{CheckOptions: {statusbar-condition-terms.MaxTerms: 3}}')"

# statusbar-unchecked-calls: a call of an _unchecked function is reported
# unless something the check can read shows its buffer holds what it takes.
UNCHECKED_FIXTURE="$DIR/tests/unchecked_calls_fixture.cc"

# What the check says of @p 1, one line a call; @p 2 is a --config, or empty.
unchecked_output() {
    "$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-unchecked-calls' ${2:+--config="$2"} \
        --quiet "$1" -- -std=c++23 2>/dev/null |
        grep "statusbar-unchecked-calls"
}

# The lines the check reports in @p 1 as not shown, in order.
unchecked_findings() {
    unchecked_output "$1" "${2:-}" |
        grep "nothing here shows" |
        sed 's|^[^:]*:\([0-9]*\):.*|\1|' |
        tr '\n' ' ' | sed 's/ $//'
}

# The fixture is in two parts. Every call above its "Reported:" line is
# shown: by a test that leaves, with the size on either side, joined with ||,
# by a call that does not return, by an else that leaves; by an enclosing if,
# an else, the right of && and of ||, an arm of ?:; a part of the span with
# constants the test covers; a bound in a named constant; an array, a
# std::array, a fixed extent, a proven span and a part of one; an _unchecked
# caller; sizeof for a number and for the T of a template; a loop that tests
# each time round; reads of the span between its test and the call; the
# library's own can_load in an if, in a const result, in a condition and in a
# template; a guard after its own case label; sizeof for a type the generic
# load takes whole; a NOLINT.
# Every call below it is reported: no test at 284, a bound one short at 292,
# another span's test at 301, a test that does not leave at 310, the wrong
# way round at 318, a bound that is a variable at 326, an offset the test
# does not cover at 334, a part shorter than the value at 342, last() at 350,
# a fixed extent written over a span of any length at 355 and 360, a span
# assigned to after its test at 369 and handed out by reference at 378, a
# test outside a loop that moves the span at 388, a do that tests after the
# call at 398, an array too small at 406, a type of no known length at 414,
# a test outside a lambda at 422, a member call at 428, a template with no
# test at 435 and with a test for another type at 446; can_load for another
# item at 455, for another span at 464, for the whole when a part is loaded
# at 472, with its result changed at 482, with the span changed after it at
# 492, and failed at 500; a guard before another case at 512, before a label
# at 525, and in a function with a goto round the call at 542; a generic
# load tested for the LENGTH of a type whose sizeof is more at 556; and a
# call of an _unchecked function the ValueCalls option does not name at 564.
UNCHECKED_LINES="284 292 301 310 318 326 334 342 350 355 360 369 378 388 398 406 414 422 428 435 446"
UNCHECKED_LINES="$UNCHECKED_LINES 455 464 472 482 492 500 512 525 542 556 564"
expect "every unchecked call nothing shows is reported, and no other" "$UNCHECKED_LINES" \
    "$(unchecked_findings "$UNCHECKED_FIXTURE")"
cp "$UNCHECKED_FIXTURE" "$TMP/unchecked_calls_fixture_test.cpp"
expect "a _test.cpp file is exempt from it entirely" "" "$(unchecked_findings "$TMP/unchecked_calls_fixture_test.cpp")"
# A type the option names takes sizeof octets: the call at 414 is then shown
# by its test against 4.
expect "SizeofTypes is honoured" "$(echo "$UNCHECKED_LINES" | sed 's/ 414//')" \
    "$(unchecked_findings "$UNCHECKED_FIXTURE" '{CheckOptions: {statusbar-unchecked-calls.SizeofTypes: Unsized}}')"
# With ReportAccepted every call is accounted for: the 32 above and the 31
# shown, each with the way it is shown.
unchecked_ways() {
    unchecked_output "$UNCHECKED_FIXTURE" '{CheckOptions: {statusbar-unchecked-calls.ReportAccepted: true}}' |
        sed -n "s|^.*is shown: \([a-z' ]*[a-z]\).*$|\1|p" | sort | uniq -c |
        sed 's/^ *//' | tr '\n' ';' | sed 's/;$//'
}
# A function the option names has its proof read: the call at 564 is then
# shown by its test, which is why the option names only functions that take
# a buffer and a value.
expect "ValueCalls is honoured" "$(echo "$UNCHECKED_LINES" | sed 's/ 564//')" \
    "$(unchecked_findings "$UNCHECKED_FIXTURE" \
        '{CheckOptions: {statusbar-unchecked-calls.ValueCalls: "load_unchecked;store_unchecked;peek_unchecked"}}')"
expect "ReportAccepted says how each accepted call is shown" \
    "1 its caller is asked;24 its size is tested;6 the buffer's type holds enough" "$(unchecked_ways)"

if [ "$fail" -ne 0 ]; then
    echo "" >&2
    echo "run-tidy-tests: FAILED" >&2
    exit 1
fi
echo "run-tidy-tests: all checks passed"
