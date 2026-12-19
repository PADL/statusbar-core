[← back to module index](README.md)

# safe_arith

Overflow-detecting integer arithmetic predicates — `can_multiply`,
`can_add` and `can_subtract` — that wrap the compiler's overflow builtins
so untrusted size/count math, and signed math on times and deltas, can be
guarded before it is performed.

## Overview

The `safe_arith` module is a single header in namespace `statusbar` with
three `constexpr` predicates, each for unsigned and for signed integers.
They answer "would this operation overflow `T`?" **without** performing it
or returning a result — you check first, then do the arithmetic knowing it
is safe:

```cpp
if (can_multiply(count, stride)) { total = count * stride; }
```

The intended use is hardening: `count`, `stride`, length, and offset
fields read from wire-format packets, file headers, or any other
attacker-influenced source must be validated before they feed an
allocation size or a bounds check. A silent wrap there is a classic
heap-overflow primitive; these predicates turn it into an explicit reject.

The signed forms are for values that have math applied to them: a time, a
delta, a rate offset. Signed overflow is undefined behaviour, so no later
range check can catch a sum that overflowed. Ask first:

```cpp
if (can_subtract(later_ns, earlier_ns)) { elapsed_ns = later_ns - earlier_ns; }
```

When the compiler exposes `__builtin_mul_overflow` /
`__builtin_add_overflow` / `__builtin_sub_overflow` (detected via
`__has_builtin` into the `STATUSBAR_SAFE_ARITH_HAS_BUILTINS` macro) the
predicates use them directly; otherwise they fall back to comparisons
against `numeric_limits`, so the header is portable to compilers without
the builtins. The signed fallbacks are in `safe_arith_detail` and are
compiled on every compiler, so the tests drive them everywhere: every pair
of 8-bit values is checked against exact arithmetic, for both forms.

## Key types

- `can_multiply<T>(T a, T b) -> bool` — true iff `a * b` is representable
  in `T`. One overload for `std::unsigned_integral` and one for
  `std::signed_integral`. `constexpr`, `noexcept`, `[[nodiscard]]`.
- `can_add<T>(T a, T b) -> bool` — true iff `a + b` is representable in
  `T`. Same overloads and qualifiers.
- `can_subtract<T>(T a, T b) -> bool` — true iff `a - b` is representable
  in `T`: for an unsigned type, iff `a >= b`. Same overloads and
  qualifiers.
- `STATUSBAR_SAFE_ARITH_HAS_BUILTINS` — preprocessor macro, `1` when the
  overflow builtins are available, `0` when the portable fallback is in
  use. Rarely needed by callers; exposed for diagnostics.

## Quick example

```cpp
#include "statusbar/safe_arith/safe_arith.hpp"

#include <cstdint>

using namespace statusbar;

// A wire header claims `count` records of `stride` bytes each — both are
// attacker-controlled. Guard the multiply before trusting the total.
[[nodiscard]] bool record_region_fits(uint32_t count, uint32_t stride, uint32_t available)
{
    if (!can_multiply(count, stride)) {
        return false;  // count * stride would wrap uint32_t — reject outright
    }
    uint32_t const total = count * stride;  // now provably safe
    return total <= available;
}
```

## Headers

- `statusbar/safe_arith/safe_arith.hpp` — the whole module: `can_multiply`,
  `can_add`, `can_subtract`, and the `STATUSBAR_SAFE_ARITH_HAS_BUILTINS`
  macro.

## Dependencies

- **Statusbar modules:** none. `safe_arith` is an `INTERFACE`
  (header-only) module with no statusbar dependencies, so any module may
  use it freely.
- **System / external:** `<concepts>` (for `std::unsigned_integral` and
  `std::signed_integral`) and `<limits>` (for the portable fallback) from
  the standard library; optionally the compiler's `__builtin_mul_overflow`
  / `__builtin_add_overflow` / `__builtin_sub_overflow`.

## Notes & caveats

- **Signed and unsigned, never mixed.** Each predicate has an unsigned and
  a signed overload, and both operands are the one deduced type. `bool` and
  the character types are accepted by the concepts; do not use them here.
- **The most negative value.** `can_subtract(T{0}, min)` and
  `can_multiply(min, T{-1})` are false: the most negative value of a signed
  type has no negation.
- **Predicates, not operations.** They return a `bool`; they never compute
  `a * b` / `a + b` / `a - b` or hand back the result. Perform the
  arithmetic yourself once the predicate is true. For `Nanoseconds`,
  `realtime`'s `checked_add()` and `checked_subtract()` do both and return
  an optional.
- **Mixed widths don't deduce.** `T` is a single deduced type, so
  `can_multiply(a, b)` with differing integer types fails to compile.
  Cast both operands to the target width first — that width is also the
  one the predicate checks against.
- **`constexpr`-usable.** All are `constexpr`, so they can guard
  compile-time computations as well as runtime input validation.

## Further reading

- [`buffer`](BUFFER_MODULE.md) — the (de)serialization layer where
  wire-format length/count fields originate and where these guards are
  most often needed.
- [`status`](STATUS_MODULE.md) — for turning a failed overflow check into
  a typed error to propagate to the caller.
