#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// STATUSBAR_ASSERT(expr): a precondition that a debug build tests.
// STATUSBAR_ASSUME(expr): the same, and a fact the optimizer may also use.
//
// STATUSBAR_ASSERT, three modes, selected at compile time:
//
// - Hardened (STATUSBAR_HARDENED defined): emits a REAL runtime check that
//   traps (__builtin_trap) on violation, in every build including release.
//   Opt-in defense in depth for production deployments where a violated
//   precondition should fail closed (deterministic abort) instead of going
//   on. Costs a branch per assertion. Wired to the CMake `ENABLE_HARDENING`
//   option (OFF by default; this macro is undefined unless that option
//   turns it on).
//
// - Release (NDEBUG defined, not hardened): nothing is emitted and nothing
//   is promised. `expr` is compiled, so it has to stay valid, and is never
//   evaluated. The compiler learns nothing from it: a test that follows the
//   assert is still made, and code that the assert would have stopped in a
//   debug build does in release what its own statements say.
//
// - Debug (neither defined): runs the runtime check via assert(expr), then
//   issues [[assume(expr)]] so the compiler verifies that `expr` is
//   side-effect-free. The expression evaluates twice in debug, which is
//   intentional: the predicate is required to be pure.
//
// The assert finds a caller that broke a contract while the code is tested.
// It is no guard: a value from outside the program is tested by real code
// before it gets near one.
//
// STATUSBAR_ASSUME is for the few places where a fact about the values lets
// the compiler make better code and no type can carry the fact, such as a
// count that is a multiple of eight ahead of a loop. Hardened and debug
// builds treat it as STATUSBAR_ASSERT. A release build hands the fact to
// the optimizer as [[assume(expr)]], and breaking it there is undefined
// behaviour: later tests of the same fact are deleted. So every use needs
// the fact shown true at the call, by a test in the same function or by the
// type of what is passed.
//
// [[assume(expr)]] in the debug branch is deliberate: every call site goes
// through the same side-effect / pure-function analysis, so a predicate
// that accidentally calls a non-pure function is diagnosed (clang's
// -Wassume), a hard build error under -DENABLE_WARNINGS_AS_ERRORS (the
// standalone package default) and a warning otherwise.
//
// Variadic so a predicate containing a bare comma (template argument lists:
// STATUSBAR_ASSERT(check<A, B>(x))) survives the preprocessor; the expansion
// re-joins the pieces, and a genuine top-level comma expression still fails
// to compile inside [[assume]].

#include <cassert>

#if defined(STATUSBAR_HARDENED)
#    define STATUSBAR_ASSERT(...)                                                                                                  \
        do {                                                                                                                       \
            if (!(__VA_ARGS__)) {                                                                                                  \
                __builtin_trap();                                                                                                  \
            }                                                                                                                      \
        } while (false)
#    define STATUSBAR_ASSUME(...) STATUSBAR_ASSERT(__VA_ARGS__)
#elif defined(NDEBUG)
#    define STATUSBAR_ASSERT(...) static_cast<void>(sizeof(static_cast<bool>(__VA_ARGS__)))
#    define STATUSBAR_ASSUME(...) [[assume((__VA_ARGS__))]]
#else
#    define STATUSBAR_ASSERT(...)                                                                                                  \
        do {                                                                                                                       \
            assert((__VA_ARGS__));                                                                                                 \
            [[assume((__VA_ARGS__))]];                                                                                             \
        } while (false)
#    define STATUSBAR_ASSUME(...) STATUSBAR_ASSERT(__VA_ARGS__)
#endif
