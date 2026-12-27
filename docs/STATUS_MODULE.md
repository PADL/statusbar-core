[← back to module index](README.md)

# status

The foundational error-handling primitive used by every other module:
type aliases over `std::expected<T, std::error_code>` plus a small set of
helpers for constructing, querying, and forwarding error results.

## Overview

The `status` module sits at the bottom of the dependency graph. Every
other statusbar module reports failure with one of two type aliases:

- `Status` — operation that returns no value.
- `StatusValue<T>` — operation that returns a value of type `T` on success.

Both are spellings of `std::expected<…, std::error_code>`, so all of the
C++23 monadic operations (`and_then`, `or_else`, `transform`, `value_or`,
etc.) are available as ordinary methods on a `Status` / `StatusValue<T>`.

The module adds three things on top of `std::expected`:

1. `success()` / `success(value)` for constructing the happy path.
2. `failure(...)` overloads that return `std::unexpected<std::error_code>`,
   implicitly convertible to *any* `Status` / `StatusValue<T>` at the call
   site — so a single `return failure(std::errc::invalid_argument);`
   works regardless of the function's success type.
3. `forward_failure(expected)` for propagating an error code from a
   `StatusValue<A>` into a `StatusValue<B>` (or `Status`) without naming
   either type.

The `failure` overloads accept `std::error_code` directly, an
`std::errc`, or any user-defined enum that satisfies
`std::is_error_code_enum_v`. That last overload is how modules like
`buffer` expose typed error categories (e.g. `BufferError`) without this
module ever knowing about them.

## Key types

- `Status` — alias for `std::expected<void, std::error_code>`. The return type for operations that report success or failure but carry no value.
- `StatusValue<T>` — alias for `std::expected<T, std::error_code>`. The return type for operations that produce a value of type `T` on success.
- `success()` — produces an empty (successful) `Status`.
- `success(value)` — produces a `StatusValue<std::decay_t<T>>` holding `value`.
- `failure(std::error_code)` / `failure(std::errc)` / `failure(E)` (for `std::is_error_code_enum_v<E>` enums) — each returns `std::unexpected<std::error_code>`, which implicitly converts to any `Status` / `StatusValue<T>`.
- `is_success(s)` / `is_failure(s)` — `constexpr` predicates over any expected-shaped type; thin sugar over `.has_value()` for readability.
- `forward_failure(expected)` — extracts the `error_code` from any `std::expected<T, std::error_code>` in error state and re-wraps it as `std::unexpected`, ready to return into a differently-typed result. Asserts the source is in the failure state.

## Quick example

```cpp
#include "statusbar/status/status.hpp"

#include <string_view>

using namespace statusbar;

StatusValue<int> parse_port(std::string_view str)
{
    if (str.empty()) {
        return failure(std::errc::invalid_argument);
    }
    int value = 0;  // (real code would parse str here)
    return success(value);
}

Status configure(std::string_view port_str)
{
    auto port = parse_port(port_str);
    if (!port) {
        return forward_failure(port);  // StatusValue<int> -> Status
    }
    return success();
}
```

## Headers

- `statusbar/status/status.hpp` — `Status`, `StatusValue<T>`, `success`, `failure`, `forward_failure`. What most code includes.
- `statusbar/status/throw_or_abort.hpp` — `throw_or_abort()`, the one place an error value becomes a fatal failure.
- `statusbar/status/catch_or_status.hpp` — `catch_or_status()` and `run_guarded()`, the way back from an exception to an error value.
- `statusbar/status/statusbar_assert.hpp` — `STATUSBAR_ASSERT(expr)`, a checked precondition that is also an optimizer hint.
- `statusbar/status/statusbar_deprecated.hpp` — what a declaration needs once a later release removes it: `STATUSBAR_HAS_DEPRECATED_API()` for the region it stands in, `STATUSBAR_DEPRECATED("use X")` for the mark, and the pair that allows a use in the tests of an old form. `BUILD_SYSTEM.md` (Deprecation) has the procedure and the two build switches.

## Exceptions and asserts

The library compiles and runs with or without C++ exceptions
(`ENABLE_NO_EXCEPTIONS`, see [BUILD_SYSTEM.md](BUILD_SYSTEM.md)). Two
headers hold every `__cpp_exceptions` switch, so no other code writes
`throw` or `try`:

- **`throw_or_abort(ec, context)`** turns an error into a fatal failure.
  With exceptions it throws `std::system_error(ec, context)`, which a
  caller may catch. Without them it prints `fatal: <context>: <message>`
  to stderr and calls `std::terminate()`, so an integrator can install a
  `std::set_terminate()` handler (a watchdog reset, a crash capture).
  Overloads take a `std::error_code`, a `std::errc`, or the
  `std::unexpected` that `failure(...)` returns. It is `[[noreturn]]`.
- **`catch_or_status(fn, ec_on_exception)`** calls `fn`, which returns a
  `Status` or `StatusValue<T>`, and is `noexcept`: a
  `std::system_error` that escapes `fn` comes back as `failure(e.code())`,
  so an error that `throw_or_abort` threw round-trips to the same code,
  and any other exception comes back as `ec_on_exception` (a
  `std::error_code` or a `std::errc`). Without exceptions it just calls
  `fn`.
- **`run_guarded(thread_name, fn)`** is for every thread entry point. An
  exception that escapes a thread's function calls `std::terminate()`,
  and there is no caller to catch it; `run_guarded` catches it, prints
  `<thread_name> exited via exception: <what>` with `fprintf` (which
  cannot throw), and lets the thread end.

```cpp
#include "statusbar/status/catch_or_status.hpp"
#include "statusbar/status/throw_or_abort.hpp"

#include <thread>

auto load_config() -> statusbar::Status;  // may throw from a third-party parser

void run_worker()
{
    std::thread worker{[] {
        statusbar::run_guarded("worker", [] {
            auto const loaded = statusbar::catch_or_status(load_config, std::errc::io_error);
            if (!loaded) {
                statusbar::throw_or_abort(loaded.error(), "load_config");
            }
        });
    }};
    worker.join();
}
```

**`STATUSBAR_ASSERT(expr)`** states a precondition. It has three modes:

| Build | What it does |
|---|---|
| Debug (no `NDEBUG`) | `assert(expr)`, then `[[assume(expr)]]`. |
| Release (`NDEBUG`) | Nothing: `expr` is compiled and never evaluated, and the compiler is promised nothing. Code after the assert does what its own statements say. |
| Hardened (`ENABLE_HARDENING`, which defines `STATUSBAR_HARDENED`) | A real check that calls `__builtin_trap()` on a violation, in every build type. |

The assert finds a caller that broke a contract while the code is
tested. It is no guard: a value from outside the program is tested by
real code before it gets near one. The `[[assume]]` in the debug mode
makes clang check that `expr` has no side effects (`-Wassume`, an error
under `ENABLE_WARNINGS_AS_ERRORS`), so a predicate cannot change state in
debug and vanish in release. The macro is variadic, so a predicate with a
comma inside template arguments (`STATUSBAR_ASSERT(check<A, B>(x))`)
works. The "unchecked" helpers across the library use it: their callers
check first, and `statusbar-unchecked-calls` (see BUILD_SYSTEM.md) asks
each caller to show it.

**`STATUSBAR_ASSUME(expr)`** is the same in debug and hardened builds. In
a release build it is `[[assume(expr)]]`: the optimizer may rely on
`expr`, and a violation is undefined behaviour that deletes later tests
of the same fact. It is for the few places where a fact about the values
buys better code and no type can carry it, such as a count that is a
multiple of eight ahead of a loop. Each use needs the fact shown true at
the call, by a test in the same function or by the type of what is
passed. Nothing in the library uses it yet.

## Dependencies

- **Statusbar modules:** none. `status` is the leaf of the dependency graph; every other module depends on it.
- **System / external:** `<expected>`, `<system_error>`, `<type_traits>`, `<utility>`, `<cassert>`, and for the helper headers `<exception>`, `<functional>` and `<cstdio>`, from the C++23 standard library.

## Notes & caveats

- `Status` and `StatusValue<T>` are *aliases*, not new types. `Status` **is** `std::expected<void, std::error_code>`, so anything that works on `std::expected` works here — including the C++23 monadic methods (`and_then`, `or_else`, `transform`, `value_or`). The module deliberately does not re-export these; use the `std::expected` member functions directly.
- `failure(...)` returns `std::unexpected<std::error_code>` rather than a `Status` / `StatusValue<T>`. This is what lets the same `return failure(...);` expression work in functions with different success types — the implicit conversion happens at the return statement.
- The `failure(E)` enum overload is constrained on `std::is_error_code_enum_v<E>`. To plug a new error enum in, specialise `std::is_error_code_enum` and provide an ADL `make_error_code(E)` (see `BufferError` in the `buffer` module for the canonical pattern, and `ERROR_HANDLING_EXAMPLES.md` for full examples).
- `forward_failure` asserts that the source is in the failure state. Always guard the call with `if (!result) return forward_failure(result);` — never call it on a value you have not yet checked.
- `success(value)` decays its argument, so `success("literal")` yields `StatusValue<char const*>`. Construct the target type explicitly (`success(std::string{"literal"})`) when you need something other than the decayed type.
- `is_success` / `is_failure` are templated on anything with `.has_value()`, not just `Status` / `StatusValue<T>`. They work on any `std::expected` or `std::optional`.

## Further reading

- [ERROR_HANDLING_EXAMPLES.md](ERROR_HANDLING_EXAMPLES.md) — worked examples of defining custom `std::error_code` enums (the pattern used throughout statusbar) and consuming them via `Status` / `StatusValue<T>`.
