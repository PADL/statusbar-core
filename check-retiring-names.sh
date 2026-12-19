#! /bin/sh
# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# Gate: a change may not add a use of a name that is on its way out.
#
#   default:        check the staged C and C++ (what the pre-commit hook runs)
#   --since <ref>:  check everything changed since <ref>
#   <files...>:     check these files, every line of them
#
# The names are in retiring-names.txt beside this script, each with what to
# use instead. An old form cannot be marked deprecated while our own code
# still calls it, so between the day its replacement lands and the day the
# last caller has moved nothing but this stops a new caller from appearing.
# Only the lines a change adds are looked at: the uses already in the tree
# are the work still to do, and block nobody.
#
# A name is matched as a whole word (ClockAdapter does not match
# MyClockAdapter or ClockAdapters) and only in code: what follows // on a
# line is not looked at.
#
# An exception goes on the line and must carry a reason:
#
#     old_form(x);  // retiring-name-ok: the test of old_form itself
#
# A mark with no reason fails the gate. The tests of an old form and the
# header that declares it are where an exception belongs.
#
# The repository checked is the one the caller stands in, so core's copy
# serves every sibling package. STATUSBAR_RETIRING_NAMES names another list.
#
# Exit status: 0 nothing added, 1 a use was added, 2 the gate could not run
# (no git work tree, no list, a list entry that does not say what to use).

set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
LIST="${STATUSBAR_RETIRING_NAMES:-$DIR/retiring-names.txt}"

usage() {
    echo "usage: $0 [--staged | --since <ref> | <files...>]" >&2
    exit 2
}

mode=staged
since_ref=""
case "${1:-}" in
    --since)
        [ $# -ge 2 ] || usage
        mode=since
        since_ref=$2
        ;;
    --staged | "") mode=staged ;;
    -*) usage ;;
    *) mode=files ;;
esac

REPO=$(git rev-parse --show-toplevel 2>/dev/null || true)
if [ -z "$REPO" ]; then
    echo "check-retiring-names: not in a git work tree" >&2
    exit 2
fi
if [ ! -f "$LIST" ]; then
    echo "check-retiring-names: no list at $LIST" >&2
    exit 2
fi

# ---- the lines to look at, as  file <tab> line number <tab> text -----------
# -U0 so every + line is one this change adds, and the hunk header gives its
# number. The output is pinned against the user's configuration, as in
# check-block-statements.sh.
added_lines() {
    git -C "$REPO" diff "$@" --no-color --no-ext-diff --src-prefix=a/ --dst-prefix=b/ -M -U0 --diff-filter=ACMR -- \
        '*.cpp' '*.hpp' '*.h' '*.cc' '*.hh' '*.c' |
        awk '
            /^\+\+\+ / { file = ($0 == "+++ /dev/null") ? "" : substr($0, 7); next }
            /^@@ / { split($3, at, ","); number = substr(at[1], 2) + 0; next }
            /^\+/ && (file != "") { print file "\t" number "\t" substr($0, 2); number++ }
        '
}
every_line() {
    for f in "$@"; do
        [ -f "$f" ] || { echo "check-retiring-names: no file $f" >&2; exit 2; }
        awk -v name="$f" '{ print name "\t" FNR "\t" $0 }' "$f"
    done
}

case "$mode" in
    staged) lines=$(added_lines --cached) ;;
    since) lines=$(added_lines "$since_ref") ;;
    files) lines=$(every_line "$@") ;;
esac

# ---- the check ------------------------------------------------------------
printf '%s\n' "$lines" | awk -F '\t' -v list="$LIST" '
    function trimmed(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
    function is_word_char(c) { return c ~ /[A-Za-z0-9_]/ }
    # Whether w stands in s as a whole word.
    # The character before position 1 is asked for by name: substr(s, 0, 1) is
    # the first character in one awk and nothing in another.
    function has_word(s, w,    at, from, before, after) {
        from = 1
        while ((at = index(substr(s, from), w)) > 0) {
            at += from - 1
            before = (at > 1) ? substr(s, at - 1, 1) : ""
            after = substr(s, at + length(w), 1)
            if (!is_word_char(before) && !is_word_char(after)) return 1
            from = at + 1
        }
        return 0
    }
    function read_list(    entry, row, name, advice) {
        while ((getline entry < list) > 0) {
            row++
            sub(/#.*/, "", entry)
            entry = trimmed(entry)
            if (entry == "") continue
            name = entry; sub(/[ \t].*/, "", name)
            advice = trimmed(substr(entry, length(name) + 1))
            if (advice == "") {
                print "check-retiring-names: " list ":" row ": " name " does not say what to use instead" > "/dev/stderr"
                unusable = 1
                continue
            }
            names[++count] = name; instead[count] = advice
        }
        close(list)
    }
    BEGIN { read_list() }
    NF >= 3 {
        text = substr($0, length($1) + length($2) + 3)
        reasoned = (text ~ /retiring-name-ok:[ \t]*[^ \t]/)
        marked = (text ~ /retiring-name-ok/)
        code = text
        at = index(code, "//")
        if (at > 0) code = substr(code, 1, at - 1)
        for (k = 1; k <= count; k++) {
            if (!has_word(code, names[k]) || reasoned) continue
            found = 1
            if (marked) print $1 ":" $2 ": retiring-name-ok for " names[k] " gives no reason" > "/dev/stderr"
            else print $1 ":" $2 ": " names[k] " is on its way out: " instead[k] > "/dev/stderr"
        }
    }
    END {
        if (unusable) exit 2
        if (found) {
            print "check-retiring-names: this change adds a use of a name that is on its way out (" list ")" > "/dev/stderr"
            exit 1
        }
    }
'
