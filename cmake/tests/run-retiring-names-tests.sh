#!/bin/sh
# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT
#
# Behaviour tests for check-retiring-names.sh, in a scratch repository with a
# list of its own. Each case names what the gate must do and why the case
# exists: a gate that passes everything and one that fails everything both
# look fine until somebody counts.
#
# Usage: run-retiring-names-tests.sh [check-retiring-names.sh]
# Exits 77 when there is no git to make the scratch repository with.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
gate=${1:-$here/../../check-retiring-names.sh}
command -v git >/dev/null 2>&1 || { echo "SKIP: no git"; exit 77; }
scratch=$(mktemp -d "${TMPDIR:-/tmp}/sb-retiring-names.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
fail=0
cases=0
say_fail() { echo "FAIL: $*" >&2; fail=1; }

repo=$scratch/repo
list=$scratch/names.txt
mkdir -p "$repo"
git -C "$repo" init -q
git -C "$repo" config user.name tester
git -C "$repo" config user.email tester@example.invalid
git -C "$repo" config commit.gpgsign false

cat >"$list" <<'LIST'
# a comment, and a blank line after it

OldClock        use NewClock
Bridge::now     the caller is told the time   # a comment after an entry
LIST

# The tree before the change: uses that were always there.
cat >"$repo/old.cpp" <<'CPP'
int before() { OldClock c; return c.value; }
int untouched_line = 1;
CPP
echo "OldClock is described here" >"$repo/notes.md"
git -C "$repo" add -A
git -C "$repo" commit -q -m "before"
base=$(git -C "$repo" rev-parse HEAD)

# run <name> <expected status> [gate arguments...]: the output is in $scratch/<name>.log
run() {
  name=$1; want=$2; shift 2
  cases=$((cases + 1))
  rc=0
  (cd "$repo" && STATUSBAR_RETIRING_NAMES="$list" sh "$gate" "$@") >"$scratch/$name.log" 2>&1 || rc=$?
  [ "$rc" = "$want" ] || { say_fail "$name: status $rc, expected $want"; cat "$scratch/$name.log" >&2; }
}
holds() { grep -q -- "$2" "$scratch/$1.log" || { say_fail "$1: the output does not hold \"$2\""; cat "$scratch/$1.log" >&2; }; }
lacks() { ! grep -q -- "$2" "$scratch/$1.log" || { say_fail "$1: the output holds \"$2\""; cat "$scratch/$1.log" >&2; }; }
restage() { git -C "$repo" reset -q --hard "$base"; }

# Nothing staged: nothing to say.
run nothing_staged 0
[ ! -s "$scratch/nothing_staged.log" ] || say_fail "nothing_staged: the gate said something"

# A line that was there before is not this change, even in a file it edits.
restage
echo "int added = 2;" >>"$repo/old.cpp"
git -C "$repo" add old.cpp
run old_use_in_an_edited_file 0

# A use the change adds fails, with the file, the line and what to use.
restage
echo "int after() { OldClock c; return c.value; }" >>"$repo/old.cpp"
git -C "$repo" add old.cpp
run added_use 1
holds added_use "old.cpp:3: OldClock is on its way out: use NewClock"

# A new file, a qualified name, and a header.
restage
printf 'inline auto f() { return Bridge::now(); }\n' >"$repo/new.hpp"
git -C "$repo" add new.hpp
run qualified_name_in_a_new_header 1
holds qualified_name_in_a_new_header "new.hpp:1: Bridge::now is on its way out: the caller is told the time"
lacks qualified_name_in_a_new_header "a comment after an entry"

# A whole word: a longer name that holds the old one is another name.
restage
printf 'struct MyOldClock {};\nstruct OldClocks {};\nint OldClock_count = 0;\nint now = 1;\n' >"$repo/words.cpp"
git -C "$repo" add words.cpp
run longer_names 0

# Code and not comments: what follows // is not looked at.
restage
printf '// OldClock went away in this file\nint x = 0;  // was an OldClock\n' >"$repo/comment.cpp"
git -C "$repo" add comment.cpp
run in_a_comment 0

# An exception with a reason passes; one without fails and says why.
restage
printf 'OldClock kept;  // retiring-name-ok: the test of OldClock itself\n' >"$repo/reasoned.cpp"
git -C "$repo" add reasoned.cpp
run reasoned_exception 0
restage
printf 'OldClock kept;  // retiring-name-ok\nOldClock other;  // retiring-name-ok:\n' >"$repo/bare.cpp"
git -C "$repo" add bare.cpp
run bare_exception 1
holds bare_exception "bare.cpp:1: retiring-name-ok for OldClock gives no reason"
holds bare_exception "bare.cpp:2: retiring-name-ok for OldClock gives no reason"

# Only C and C++ sources: prose may name what it likes.
restage
echo "OldClock is gone" >>"$repo/notes.md"
git -C "$repo" add notes.md
run prose 0

# --since sees a committed change; staged mode no longer does.
restage
echo "OldClock committed;" >"$repo/committed.cpp"
git -C "$repo" add committed.cpp
git -C "$repo" commit -q -m "adds a use"
run since_the_base 1 --since "$base"
holds since_the_base "committed.cpp:1: OldClock is on its way out"
run staged_after_the_commit 0
git -C "$repo" reset -q --hard "$base"

# Named files: every line, the old ones too.
run named_file 1 old.cpp
holds named_file "old.cpp:1: OldClock is on its way out"

# A list entry that does not say what to use instead makes the gate unusable.
printf 'Lonely\n' >"$scratch/bad.txt"
cases=$((cases + 1))
rc=0
(cd "$repo" && STATUSBAR_RETIRING_NAMES="$scratch/bad.txt" sh "$gate") >"$scratch/bad_list.log" 2>&1 || rc=$?
[ "$rc" = 2 ] || say_fail "bad_list: status $rc, expected 2"
holds bad_list "Lonely does not say what to use instead"

# No list at all is not a pass.
cases=$((cases + 1))
rc=0
(cd "$repo" && STATUSBAR_RETIRING_NAMES="$scratch/absent.txt" sh "$gate") >"$scratch/no_list.log" 2>&1 || rc=$?
[ "$rc" = 2 ] || say_fail "no_list: status $rc, expected 2"

# An empty list passes a change that the full list fails.
restage
echo "OldClock again;" >"$repo/again.cpp"
git -C "$repo" add again.cpp
printf '# nothing listed\n' >"$scratch/empty.txt"
cases=$((cases + 1))
rc=0
(cd "$repo" && STATUSBAR_RETIRING_NAMES="$scratch/empty.txt" sh "$gate") >"$scratch/empty_list.log" 2>&1 || rc=$?
[ "$rc" = 0 ] || say_fail "empty_list: status $rc, expected 0"
run full_list_same_change 1

# The gate of the tidy plugin runs this one first, so the hook and CI, which
# run that gate, refuse the same change. No build is needed to be refused.
block_gate=$(dirname "$gate")/check-block-statements.sh
cases=$((cases + 1))
rc=0
(cd "$repo" && STATUSBAR_RETIRING_NAMES="$list" sh "$block_gate") >"$scratch/through_block_gate.log" 2>&1 || rc=$?
[ "$rc" = 1 ] || say_fail "through_block_gate: status $rc, expected 1"
holds through_block_gate "again.cpp:1: OldClock is on its way out: use NewClock"

# Left out by name, that gate goes on to its own work and says nothing of names.
cases=$((cases + 1))
rc=0
(cd "$repo" && STATUSBAR_RETIRING_NAMES="$list" STATUSBAR_RETIRING_NAMES_GATE=0 STATUSBAR_BLOCK_STATEMENTS_STRICT=0 sh "$block_gate") \
  >"$scratch/left_out.log" 2>&1 || rc=$?
[ "$rc" = 0 ] || say_fail "left_out: status $rc, expected 0"
lacks left_out "on its way out"

[ "$fail" = 0 ] || exit 1
echo "PASS: run-retiring-names-tests ($cases cases)"
