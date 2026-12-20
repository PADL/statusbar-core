#! /bin/sh
# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

# Gate for the house rules the clang-tidy plugin carries:
# statusbar-block-statements, and with it statusbar-discarded-status.
#
#   default:        check the staged C++ (what the pre-commit hook runs)
#   --since <ref>:  check everything changed since <ref>
#   <files...>:     check these files, every line of them
#
# Only a flagged block whose lines THIS change touches fails the gate. That
# is the whole design: a new rule applied to an existing tree whole is
# thousands of findings and gets switched off within the day, while a rule
# applied to the lines being edited makes the tree improve where it is worked
# on and blocks nobody anywhere else.
#
# The gate enforces STATUSBAR_BLOCK_STATEMENTS_MAX (default 6); the clang-tidy
# target reports at the check's own default of 4. The slack is deliberate --
# the warning teaches on the way past before the gate bites.
#
# An exception goes on the opening brace's line and must carry a reason:
#
#     {  // NOLINT(statusbar-block-statements) one table, read top to bottom
#
# A bare NOLINT on a touched line fails the gate even though clang-tidy itself
# would honour it: an unexplained suppression is the thing this rule is for.
#
# The repository checked is the one the caller stands in (a pre-commit hook
# runs at its repo's root), not the one this script lives in: core's copy
# serves every sibling package. Each checked file is linted as the content the
# change actually holds -- the staged blob, not the working tree, so `git add
# -p` and the gate agree -- with the compile flags compile_commands.json
# records for it, or for a header or a file the build has not configured yet,
# those of a neighbouring .cpp. A header is linted through a one-line
# translation unit that includes it, so a header-only change is checked like
# any other; the header filter is passed explicitly, since what clang-tidy
# reports in headers by default has differed between its releases (nothing
# before 22, everything from 22 on) and this gate must not.
#
# Exits 0 without checking anything when the tools are not available (no
# plugin, no compile_commands.json, a clang-tidy that cannot load the plugin):
# a gate that cannot run must not block a commit, but it always says so, in a
# line that begins NOT CHECKED. Say STATUSBAR_BLOCK_STATEMENTS_STRICT=1 to make
# that a failure instead.
#
# A test or a fuzzer (*_test.cpp, *_fuzzer.cpp) is not parsed: both rules
# exempt it, so clang-tidy could only fail on it, never report. A bare NOLINT
# on a line the change touches fails the gate there as anywhere.
#
# A source of a platform choice the build did not take (a Zephyr file in a
# Linux build, say) is compiled only for that platform, so this build cannot
# parse it. The build lists such files in statusbar-other-platform-sources.txt
# (cmake/platform_choices.cmake); the gate says OTHER PLATFORM for each one
# and goes on, strict or not. Run the gate in a build that takes the choice
# to count its blocks.
#
# A gate that runs and cannot count is another matter, and always fails. The
# plugin is tried on a block that is over the limit before any file is
# looked at: a plugin built against one LLVM and loaded into the clang-tidy
# of another can list its check and then report nothing, which would pass
# every block there is. A file of the change that clang-tidy cannot parse is
# the same: its report is empty because nothing in it was counted, and the
# gate names the file and fails, strict or not.
#
# The second rule, statusbar-discarded-status, rides the same run of
# clang-tidy: a Status or StatusValue cast to void with no comment on the
# cast's own lines or alone on the line above. It fails the gate only for a
# cast that starts on a line this change touches, so the casts already in the
# tree wait until somebody works on them. The fix is to handle the result, or
# to say beside the cast why it may be discarded; a bare
# NOLINT(statusbar-discarded-status) on a touched line fails as a bare one of
# the block rule does. STATUSBAR_DISCARDED_STATUS=0 leaves the rule out. A
# plugin built before the rule existed has no such check: the gate says NOT
# CHECKED for it and goes on with the blocks, or fails when strict. Like the
# block rule it is tried, on a cast it has to report, before any file is
# looked at.

set -e

MAX="${STATUSBAR_BLOCK_STATEMENTS_MAX:-6}"
STRICT="${STATUSBAR_BLOCK_STATEMENTS_STRICT:-0}"
DISCARDED="${STATUSBAR_DISCARDED_STATUS:-1}"

mode=staged
since_ref=""
case "${1:-}" in
    --since)
        mode=since
        since_ref="${2:?--since needs a ref}"
        ;;
    --staged | "") mode=staged ;;
    -*)
        echo "usage: $0 [--staged | --since <ref> | <files...>]" >&2
        exit 2
        ;;
    *) mode=files ;;
esac

# The repository being checked: the caller's, falling back to this script's.
REPO=$(git rev-parse --show-toplevel 2>/dev/null || true)
[ -n "$REPO" ] || REPO="$(cd "$(dirname "$0")" && pwd)"

# ---- the names on their way out -------------------------------------------
# The gate beside this one asks the same change another question: does it
# add a use of a name on retiring-names.txt? Everything that runs this gate
# (the pre-commit hook, CI) so runs that one as well. It goes first because
# it needs no build and no clang-tidy, so what it refuses is known at once.
# STATUSBAR_RETIRING_NAMES_GATE=0 leaves it out.
NAMES_GATE="$(cd "$(dirname "$0")" && pwd)/check-retiring-names.sh"
if [ "${STATUSBAR_RETIRING_NAMES_GATE:-1}" = "1" ] && [ -f "$NAMES_GATE" ]; then
    sh "$NAMES_GATE" "$@" || exit 1
fi

unavailable() {
    if [ "$STRICT" = "1" ]; then
        echo "check-block-statements: $1" >&2
        exit 1
    fi
    echo "check-block-statements: NOT CHECKED: $1" >&2
    echo "check-block-statements: no block of this change was counted (STATUSBAR_BLOCK_STATEMENTS_STRICT=1 makes that a failure)" >&2
    exit 0
}

# ---- what changed --------------------------------------------------------
# -U0 so each hunk header names exactly the lines this change introduces.
# Paths from git are relative to the repo root whatever the cwd. The output is
# pinned against the user's configuration: diff.mnemonicPrefix or
# diff.noprefix would rename the b/ prefix, color.diff=always would colour the
# hunk headers, and an external diff would replace the patch altogether.
diff_opts="--no-color --no-ext-diff --src-prefix=a/ --dst-prefix=b/ -U0 --diff-filter=ACMR"
case "$mode" in
    staged) diff_cmd="git -C $REPO diff --cached $diff_opts" ;;
    since) diff_cmd="git -C $REPO diff $diff_opts $since_ref" ;;
    files) diff_cmd="" ;;
esac

if [ "$mode" = "files" ]; then
    files=""
    for f in "$@"; do
        case "$f" in
            /*) abs="$f" ;;
            *) abs="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")" ;;
        esac
        rel="${abs#"$REPO"/}"
        if [ "$rel" = "$abs" ]; then
            echo "check-block-statements: $f is outside $REPO — ignored" >&2
            continue
        fi
        files="$files $rel"
    done
else
    # The names alone: no patch to parse, so a rename, a new empty file or a mode change lists too.
    files=$($diff_cmd --name-only -- '*.cpp' '*.hpp' '*.h')
fi
# Nothing to check: say nothing, need nothing.
[ -n "$(echo "$files" | tr -d ' \n')" ] || exit 0

# ---- the build directory, for compile flags -------------------------------
# The plugin lands in the build directory of whichever CMakeLists registered
# the clang-tidy target: the top of a standalone build, core/ of the umbrella's.
plugin_in() {
    find "$1" -maxdepth 2 -name statusbar-tidy-block-statements.so 2>/dev/null | head -n 1
}

# The first candidate holding both compile_commands.json and the plugin; one
# holding only the compile database is kept to name in the message.
BUILD_DIR="${STATUSBAR_BUILD_DIR:-}"
PLUGIN="${STATUSBAR_TIDY_PLUGIN:-}"
if [ -z "$BUILD_DIR" ]; then
    db_only=""
    for candidate in "$REPO/build" "$REPO/build-fix" "$REPO/../build"; do
        [ -f "$candidate/compile_commands.json" ] || continue
        if [ -n "$PLUGIN" ] || [ -n "$(plugin_in "$candidate")" ]; then
            BUILD_DIR="$candidate"
            break
        fi
        [ -n "$db_only" ] || db_only="$candidate"
    done
    [ -n "$BUILD_DIR" ] || BUILD_DIR="$db_only"
fi
[ -n "$BUILD_DIR" ] || unavailable "no build directory with compile_commands.json under $REPO"
[ -f "$BUILD_DIR/compile_commands.json" ] || unavailable "no compile_commands.json in $BUILD_DIR"

# ---- the plugin, and the clang-tidy it was built for -----------------------
[ -n "$PLUGIN" ] || PLUGIN=$(plugin_in "$BUILD_DIR")
if [ -z "$PLUGIN" ] || [ ! -f "$PLUGIN" ]; then
    unavailable "no statusbar-tidy-block-statements.so under $BUILD_DIR (build the statusbar-tidy-block-statements target)"
fi

# The plugin only loads into the clang-tidy whose headers it was built
# against, which is the one the build recorded -- not whatever is on PATH.
CLANG_TIDY="${CLANG_TIDY_EXE:-}"
if [ -z "$CLANG_TIDY" ] && [ -f "$BUILD_DIR/CMakeCache.txt" ]; then
    CLANG_TIDY=$(sed -n 's/^CLANG_TIDY_EXE:[A-Z]*=//p' "$BUILD_DIR/CMakeCache.txt" | head -n 1)
    case "$CLANG_TIDY" in *-NOTFOUND) CLANG_TIDY="" ;; esac
fi
[ -n "$CLANG_TIDY" ] || CLANG_TIDY=clang-tidy
command -v "$CLANG_TIDY" >/dev/null 2>&1 || unavailable "no clang-tidy: $CLANG_TIDY"
command -v python3 >/dev/null 2>&1 || unavailable "no python3 to read compile_commands.json"

# Prove the check is registered before trusting an empty report: a plugin
# that fails to load is one line on stderr and a clean exit.
listed=$("$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-block-statements' --list-checks 2>&1 || true)
if ! printf '%s\n' "$listed" | grep -q '^[[:space:]]*statusbar-block-statements$'; then
    unavailable "$CLANG_TIDY does not load $PLUGIN: $(printf '%s' "$listed" | tr '\n' ' ')"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Prove the check fires before trusting an empty report: a block of two
# statements more than the limit has to be reported. Listing the check, above,
# shows the plugin loaded; it does not show that it sees anything.
probe="$TMP/statusbar-block-statements-probe.cpp"
{
    echo 'int statusbar_block_statements_probe()'
    echo '{'
    echo '    int n = 0;'
    i=0
    while [ "$i" -lt "$MAX" ]; do
        echo '    ++n;'
        i=$((i + 1))
    done
    echo '    return n;'
    echo '}'
} > "$probe"
fired=$("$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-block-statements' \
    --config="{CheckOptions: {statusbar-block-statements.MaxStatements: $MAX}}" \
    --quiet "$probe" -- -std=c++17 2>&1 || true)
if ! printf '%s\n' "$fired" | grep -q '\[statusbar-block-statements\]'; then
    echo "check-block-statements: $CLANG_TIDY lists the check of $PLUGIN and does not report a block of $((MAX + 2)) statements" >&2
    echo "check-block-statements: it would pass every block. The plugin was most likely built against another LLVM than this clang-tidy:" >&2
    echo "check-block-statements:   $("$CLANG_TIDY" --version 2>&1 | grep -i 'version' | head -n 1 | sed 's/^[[:space:]]*//')" >&2
    echo "check-block-statements: build the statusbar-tidy-block-statements target again, or name the clang-tidy it was built for in CLANG_TIDY_EXE" >&2
    exit 1
fi

# ---- the second rule, when it is asked for and the plugin has it ----------
# After the block rule's own proofs, so a plugin that cannot count blocks is
# reported as that whatever else is wrong with it.
checks='-*,statusbar-block-statements'
discarded_unavailable() {
    if [ "$STRICT" = "1" ]; then
        echo "check-block-statements: $1" >&2
        exit 1
    fi
    echo "check-block-statements: NOT CHECKED: $1" >&2
    echo "check-block-statements: no cast to void of this change was looked at; the blocks are still counted" >&2
    DISCARDED=0
}
if [ "$DISCARDED" = "1" ]; then
    listed=$("$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-discarded-status' --list-checks 2>&1 || true)
    if ! printf '%s\n' "$listed" | grep -q '^[[:space:]]*statusbar-discarded-status$'; then
        discarded_unavailable "$PLUGIN has no statusbar-discarded-status (build the statusbar-tidy-block-statements target again, or say STATUSBAR_DISCARDED_STATUS=0)"
    fi
fi
if [ "$DISCARDED" = "1" ]; then
    # Its own std::expected, so the probe needs no header and no -isysroot.
    probe="$TMP/statusbar-discarded-status-probe.cpp"
    {
        echo 'namespace std { class error_code {}; template <class T, class E> class expected {}; }'
        echo 'auto statusbar_discarded_status_probe() -> std::expected<void, std::error_code>;'
        echo 'void statusbar_discarded_status_caller()'
        echo '{'
        echo '    (void)statusbar_discarded_status_probe();'
        echo '}'
    } > "$probe"
    fired=$("$CLANG_TIDY" -load="$PLUGIN" --checks='-*,statusbar-discarded-status' --quiet "$probe" -- -std=c++17 2>&1 || true)
    if ! printf '%s\n' "$fired" | grep -q '\[statusbar-discarded-status\]'; then
        echo "check-block-statements: $CLANG_TIDY lists statusbar-discarded-status of $PLUGIN and does not report a Status cast to void" >&2
        echo "check-block-statements: it would pass every cast. Build the statusbar-tidy-block-statements target again, or name the clang-tidy it was built for in CLANG_TIDY_EXE" >&2
        exit 1
    fi
    checks="$checks,statusbar-discarded-status"
fi

# The compile command for a source file, from compile_commands.json: prints the
# directory to run in, then the flags shell-quoted on one line -- without the
# compiler, the source, the output and the dependency-file flags. For a
# header, or a .cpp the build has not configured yet, the flags of a .cpp from
# the same directory, else the same top-level directory, else any: only the
# flags are borrowed, the content under test is always our own copy.
compile_flags() {
    python3 - "$BUILD_DIR/compile_commands.json" "$REPO" "$1" <<'PY'
import json, os, shlex, sys

db, repo, rel = sys.argv[1], sys.argv[2], sys.argv[3]
want = os.path.realpath(os.path.join(repo, rel))

def source_of(entry):
    f = entry["file"]
    if not os.path.isabs(f):
        f = os.path.join(entry["directory"], f)
    return os.path.realpath(f)

def rank(entry):
    src = source_of(entry)
    if src == want:
        return 0
    if not src.endswith(".cpp"):
        return 8
    if src.endswith(("_test.cpp", "_fuzzer.cpp")):
        return 9
    if os.path.dirname(src) == os.path.dirname(want):
        return 1
    top = rel.split("/", 1)[0]
    if src.startswith(os.path.realpath(os.path.join(repo, top)) + os.sep):
        return 2
    return 3

with open(db) as fh:
    entries = json.load(fh)
entries.sort(key=rank)
if not entries:
    sys.exit(1)
entry = entries[0]

args = entry.get("arguments") or shlex.split(entry["command"])
src = source_of(entry)
out, skip = [], 0
for a in args[1:]:
    if skip:
        skip -= 1
        continue
    if a in ("-o", "-MF", "-MT", "-MQ"):
        skip = 1
        continue
    if a in ("-c", "-MD", "-MMD", "-M", "-MM", "-MP") or a.startswith(("-MF", "-MT", "-MQ")):
        continue
    p = a if os.path.isabs(a) else os.path.join(entry["directory"], a)
    if os.path.realpath(p) == src:
        continue
    out.append(a)
print(entry["directory"])
print(shlex.join(out))
PY
}

# Lines the change touches in one file, as "start end" pairs separated by
# ";" (awk -v takes no newlines on macOS). For an explicit file list every
# line counts.
touched_ranges() {
    if [ "$mode" = "files" ]; then
        echo "1 999999"
        return
    fi
    $diff_cmd -- "$1" | awk '
        /^@@/ {
            # @@ -old,n +new,m @@  — m may be absent (means 1)
            match($0, /\+[0-9]+(,[0-9]+)?/)
            spec = substr($0, RSTART + 1, RLENGTH - 1)
            n = split(spec, a, ",")
            start = a[1] + 0
            count = (n > 1) ? a[2] + 0 : 1
            if (count > 0) print start, start + count - 1
        }' | paste -s -d ';' -
}

# The content this change holds for one file: the staged blob, or the file.
content_of() {
    if [ "$mode" = "staged" ]; then
        git -C "$REPO" show ":$1"
    else
        cat "$REPO/$1"
    fi
}

# Whether $1 is a source of a platform choice the build did not take.
other_platform() {
    list="$BUILD_DIR/statusbar-other-platform-sources.txt"
    [ -f "$list" ] || return 1
    path=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$REPO/$1")
    grep -Fxq "$path" "$list"
}

# Fill $TMP with the whole tree as the change holds it: the index for a staged
# change, the tracked files of the working tree otherwise. Every include of a
# file of this repository then resolves in the copy. A copy of the changed
# files alone lets an unchanged header pull in the original of a changed one
# by a relative include, beside the copy the translation unit pulled in
# itself; the compiler then meets the same definitions twice and the file does
# not parse. Outside a git repository nothing is copied here, and each checked
# file is still copied on its own.
copy_tree() {
    if [ "$mode" = "staged" ]; then
        git -C "$REPO" checkout-index --all --prefix="$TMP/"
    else
        (cd "$REPO" && git ls-files -z 2>/dev/null | tar --null -T - -cf - 2>/dev/null || true) |
            tar -xf - -C "$TMP" 2>/dev/null || true
    fi
}

# A file the gate could not check: says so, and fails only when strict.
skipped() {
    echo "check-block-statements: NOT CHECKED: $1" >&2
    if [ "$STRICT" = "1" ]; then
        unchecked=1
    fi
}

fail=0
fail_parse=0
fail_blocks=0
fail_casts=0
unchecked=0
copy_tree
for f in $files; do
    ranges=$(touched_ranges "$f")
    [ -n "$ranges" ] || continue

    # The content under test lives in the copy of the tree, so a staged .cpp
    # that includes a staged header sees the staged header. Written again
    # here for a file the copy does not hold: one git does not track yet.
    copy="$TMP/$f"
    mkdir -p "$(dirname "$copy")"
    content_of "$f" > "$copy"

    # A suppression without a reason, on a line this change touches.
    bare=$(awk -v ranges="$ranges" -v name="$f" -v discarded="$DISCARDED" '
        BEGIN { n = split(ranges, r, ";") }
        {
            for (i = 1; i <= n; i++) {
                split(r[i], b, " ")
                if (NR >= b[1] && NR <= b[2]) {
                    if ($0 ~ /NOLINT(NEXTLINE)?\(statusbar-block-statements\)[[:space:]]*$/) {
                        printf "%s:%d: NOLINT(statusbar-block-statements) with no reason\n", name, NR
                    }
                    if (discarded == 1 && $0 ~ /NOLINT(NEXTLINE)?\(statusbar-discarded-status\)[[:space:]]*$/) {
                        printf "%s:%d: NOLINT(statusbar-discarded-status) with no reason\n", name, NR
                    }
                    break
                }
            }
        }' "$copy")
    if [ -n "$bare" ]; then
        echo "$bare" >&2
        fail=1
    fi

    if other_platform "$f"; then
        echo "check-block-statements: OTHER PLATFORM: $f is compiled only for a platform choice this build did not take" >&2
        continue
    fi

    # Both rules exempt a test and a fuzzer, and only findings in the file
    # under test are kept, so linting one finds nothing: it is not parsed.
    case "$f" in
        *_test.cpp | *_fuzzer.cpp) continue ;;
    esac

    if ! flags=$(compile_flags "$f"); then
        skipped "$f: $BUILD_DIR/compile_commands.json is empty"
        continue
    fi
    run_dir=$(printf '%s\n' "$flags" | sed -n 1p)
    eval "set -- $(printf '%s\n' "$flags" | sed -n 2p)"

    # The translation unit: the .cpp itself, or one line that includes the
    # header. Includes resolve in the copy first (-I, and the copy's own
    # directory), then beside the original (-iquote), then as the build says.
    case "$f" in
        *.cpp) tu="$copy" ;;
        *)
            tu="$copy.tu.cpp"
            printf '#include "%s"\n' "$f" > "$tu"
            ;;
    esac
    report="$TMP/report.txt"
    (cd "$run_dir" && "$CLANG_TIDY" -load="$PLUGIN" \
        --checks="$checks" \
        --config="{CheckOptions: {statusbar-block-statements.MaxStatements: $MAX}}" \
        --header-filter='.*' \
        --quiet "$tu" -- -I"$TMP" -iquote "$REPO/$(dirname "$f")" "$@") > "$report" 2>&1 || true

    # A file clang-tidy could not parse was not counted: its empty report is
    # no clean one, so it fails the gate.
    errors=$(grep -E '(^|[[:space:]])error: |^Error |^Error while processing' "$report" || true)
    if [ -n "$errors" ]; then
        echo "check-block-statements: $f did not parse: $(printf '%s\n' "$errors" | head -n 3 | sed "s|$TMP/||g" | tr '\n' ' ')" >&2
        fail_parse=1
        continue
    fi

    # Keep only findings in THIS file whose block this change touches. A
    # finding sits on the opening brace and the check follows it with a note
    # on the closing brace; the change touches the block if any touched
    # range meets that extent, so editing a body without its braces counts.
    # clang-tidy lints a whole translation unit and, told --header-filter='.*'
    # above, reports a block in any header it includes too (a header under
    # test only ever appears that way); the file under test is always reported
    # at its path in the copy, which is what the name is matched on.
    #
    # A cast to void the second rule reports has no extent to match: it is
    # kept when the line it starts on is one this change touches.
    kept=$(grep -E ':[0-9]+:[0-9]+: (warning|note): ' "$report" | awk -v ranges="$ranges" -v want="$copy" -v name="$f" '
        BEGIN { n = split(ranges, r, ";"); start = 0 }
        function touched(lo, hi,    i, b) {
            for (i = 1; i <= n; i++) {
                split(r[i], b, " ")
                if (b[2] + 0 >= lo && b[1] + 0 <= hi) { return 1 }
            }
            return 0
        }
        # The pending finding, matched against its block: to the closing
        # brace when the note arrived, to the opening brace alone otherwise.
        function flush(end) {
            if (start && touched(start, end)) {
                sub(/^[^:]*:/, name ":", text)
                print text
            }
            start = 0
        }
        {
            match($0, /:[0-9]+:[0-9]+: /)
            file = substr($0, 1, RSTART - 1)
            line = substr($0, RSTART + 1)
            sub(/:.*/, "", line)
            if (index($0, "[statusbar-discarded-status]")) {
                if (file == want && touched(line + 0, line + 0)) {
                    kept_cast = $0
                    sub(/^[^:]*:/, name ":", kept_cast)
                    print kept_cast
                }
                next
            }
            if (index($0, "[statusbar-block-statements]")) {
                flush(start)
                if (file == want) { start = line + 0; text = $0 }
                next
            }
            if (index($0, "note: the block ends here")) { flush(line + 0) }
        }
        END { flush(start) }' || true)
    if [ -n "$kept" ]; then
        echo "$kept" >&2
        fail=1
        if printf '%s\n' "$kept" | grep -q '\[statusbar-block-statements\]'; then
            fail_blocks=1
        fi
        if printf '%s\n' "$kept" | grep -q '\[statusbar-discarded-status\]'; then
            fail_casts=1
        fi
    fi
done

if [ "$fail_blocks" -ne 0 ]; then
    echo "" >&2
    echo "check-block-statements: a block you touched holds more than $MAX statements." >&2
    echo "Split it, or mark the brace: { // NOLINT(statusbar-block-statements) <reason>" >&2
fi
if [ "$fail_casts" -ne 0 ]; then
    echo "" >&2
    echo "check-block-statements: a line you touched casts a Status to void and no comment says why." >&2
    echo "Handle the result, or say on the cast's line or the line above why it may be discarded." >&2
fi
if [ "$fail_parse" -ne 0 ]; then
    echo "" >&2
    echo "check-block-statements: a file of this change did not parse, so no block of it was counted." >&2
    echo "Fix what clang-tidy reports, or name a build whose compile_commands.json compiles it in STATUSBAR_BUILD_DIR." >&2
fi
if [ "$fail" -ne 0 ] || [ "$fail_parse" -ne 0 ]; then
    exit 1
fi
if [ "$unchecked" -ne 0 ]; then
    echo "check-block-statements: not every file could be checked, and STATUSBAR_BLOCK_STATEMENTS_STRICT=1" >&2
    exit 1
fi
exit 0
