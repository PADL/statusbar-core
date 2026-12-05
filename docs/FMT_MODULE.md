[← back to module index](README.md)

# fmt

A small formatter for integers, hex, binary and bounded strings that
needs no heap, no `<format>`, no locale and no exceptions. The format
string is a template argument, checked at compile time, and the result
is a `fixed_str<N>` sized exactly for the worst case.

TL;DR:

```cpp
#include "statusbar/fmt/fmt.hpp"

auto const text = statusbar::fmt::format<"0x{:04x}">(uint16_t{0x88f7});  // fixed_str<6>, "0x88f7"
```

## Overview

`fmt` exists for code that has to turn a number into text where
`std::format` is too heavy or not allowed: a realtime or interrupt path
that must not allocate, a build with logging compiled out that must
link no formatting code, a microcontroller with little flash. `ieee`
uses it for `to_string(Eui48)` and `ethertype_name()`.

`format<Fmt>(args...)` is `constexpr`. A `consteval` pass over `Fmt`
checks every field against its argument's type and adds up the longest
text each field can produce; that sum is the `N` of the returned
`fixed_str<N>`. So the result never truncates, and any mistake (a field
with no argument, an argument with no field, a numeric spec on a
string, a float) is a compile error, never a runtime fault. With
exceptions off the check still fails the build.

## Format syntax

A field is `{}` or `{:spec}`, where spec is an optional `0`, an optional
decimal width, and an optional type:

| Type | Arguments | Output |
|---|---|---|
| none or `d` | integers | decimal, `-` for a negative value |
| `x` / `X` | integers | lower- or upper-case hex |
| `b` / `B` | integers | binary |
| none or `s` | `char`, string literal, `fixed_str<M>` | the characters |

The width pads an integer on the left with spaces, or with zeros after
the `0` flag (a minus sign goes before the zeros). `{{` and `}}` are
literal braces. There are no positional indices (`{0}`), no alignment or
fill characters, no `#` prefix and no precision.

Arguments may be any integer type except `bool`, a `char`, a string
literal (`char const (&)[K]`), or a `fixed_str<M>`. `bool`, floating
point, pointers, `std::string_view` and `std::string` are refused at
compile time: a string must have a size known at compile time for the
result to be sized from it.

The worst case of a field is the longest text its type can give: 3, 5,
10 or 20 decimal digits for 1-, 2-, 4- or 8-byte integers (one more for a
signed type), two hex digits or eight binary digits per byte, a string's
capacity, or the width if that is larger.

## Key types

- `format<Fmt>(args...)` — the formatter. `Fmt` is a string literal used as a template argument.
- `fixed_str<N>` — an inline string of capacity `N` plus a NUL: `std::array<char, N + 1>` and a length, trivially copyable. `view()`, `c_str()`, `size()`, `empty()`, an implicit conversion to `std::string_view`, `==` against a `std::string_view`, construction from a `std::string_view` (copies at most `N` bytes), and widening from `fixed_str<M>` with `M <= N`. `push_back(c)` appends and does nothing past capacity.

## Quick example

```cpp
#include "statusbar/fmt/fmt.hpp"

#include <cstdint>

using statusbar::fmt::fixed_str;
using statusbar::fmt::format;

constexpr auto vid = format<"VID {} PCP {}">(uint16_t{2}, uint8_t{3});
static_assert(vid == "VID 2 PCP 3");

constexpr auto mac = format<"{:02x}:{:02x}">(uint8_t{0x91}, uint8_t{0xe0});
static_assert(mac == "91:e0");

constexpr auto padded = format<"[{:6}]">(-42);  // "[   -42]"

// The result is a type, so it can be passed on and widened.
constexpr fixed_str<32> label = format<"stream {}">(uint32_t{7});
```

## Headers

- `statusbar/fmt/fmt.hpp` — `format<>()`; includes the other two.
- `statusbar/fmt/fmt_fixed_str.hpp` — `fixed_str<N>`. Includes neither `<format>` nor `<string>`.
- `statusbar/fmt/fmt_spec.hpp` — the compile-time parser and size bound (`detail::worst_case<>()`).

The module is header-only (`statusbar-fmt`, an INTERFACE target).

## Dependencies

- **Statusbar modules:** none.
- **System / external:** `<array>`, `<concepts>`, `<cstddef>`, `<cstdint>`, `<string_view>`, `<type_traits>`.

## Notes & caveats

- The width pads integers only. A string or `char` field with a width is sized for the width but written without padding.
- A string literal argument is written up to its first NUL.
- `fmt` and `logging` do different jobs: `logging` defers a full `std::format` to another thread; `fmt` formats now, in place, with a much smaller syntax.

## Further reading

- [`logging`](LOGGING_MODULE.md) — deferred `std::format` logging, and `STATUSBAR_LOGGING=OFF`.
- [`ieee`](IEEE_MODULE.md) — `to_string(Eui48)` and `ethertype_name()`, built on `fmt`.
