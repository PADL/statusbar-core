[← back to module index](README.md)

# params

`Required<T>`, a member of a parameter struct that has to be given.

## Overview

A function or constructor with many parameters, or with neighbours of one
type, is easy to call wrong. A struct of named parameters, made with
designated initializers, says which value is which at the call. It has one
weakness: a member left out takes its default without a word.

`Required<T>` closes that. It has no default constructor, so a struct made
without one of its `Required` members does not compile.

## Key types

- `statusbar::params::Required<T>` holds one value of type `T`. It is given
  as the bare value, as a function parameter of type `T` is, and read as
  `.value`. A class `T` is also given as whatever it is made from without
  a cast: nanoseconds from `std::chrono::microseconds{125}`, an optional
  from its value or from `std::nullopt`.

## Quick example

```cpp
#include "statusbar/params/params_required.hpp"

#include <chrono>

using statusbar::params::Required;

struct TimerParams
{
    Required<std::chrono::nanoseconds> period;
    std::chrono::nanoseconds compensation{0};
    int cpu{-1};
};

void start_timer(TimerParams const& params);

start_timer({.period = std::chrono::microseconds{125}, .cpu = 3});
// start_timer({.cpu = 3});   does not compile: period was not given
```

## Headers

- `statusbar/params/params_required.hpp` — `Required<T>`.

## Dependencies

- **Statusbar modules:** none. `params` is an `INTERFACE` (header-only)
  module.

## Notes & caveats

- A `Required<T*>` given `nullptr` and a `Required<std::optional<T>>` given
  an empty optional both compile: the member was given, by name. What a
  null or empty value means is the function's to say.
- A value that takes a cast to become a `T` is not taken: a count is not a
  duration.
- Designated initializers must be in the order the members are declared.
