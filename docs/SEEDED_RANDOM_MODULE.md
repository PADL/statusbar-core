[← back to module index](README.md)

# seeded_random

A small generator of values that look random and repeat exactly: the same
seed gives the same sequence on every compiler, standard library and
processor.

## Overview

The `seeded_random` module is one header in namespace `statusbar`. It has
a generator, `SeededRandom`, its range draw `below()`, and `mixed_seed()`,
which makes one seed out of several values.

It is for spreading things out: a timer drawn from a range, a jitter, an
order to try things in. Anything an attacker must not guess (a key, a
nonce, a challenge) comes from `secure_random` instead.

The generator is told its seed. It has no default seed and reads no random
source, for the same reason library code here reads no clock: a test names
its seed and gets the same run every time, and the program decides where
unpredictable values enter. A program that wants a run nobody can predict
draws its seed from `secure_random_bytes()` where it starts and passes it
down.

The standard library's engines also give the same sequence everywhere, but
its distributions do not. `std::uniform_int_distribution` answers
differently from one standard library to the next, so a test that pinned a
drawn value would pass on one system and fail on another. `below()` is this
module's own range draw for that reason.

## Key types

- `SeededRandom{seed}` is SplitMix64 (Steele, Lea and Flood, 2014) in
  eight bytes of state. Every seed is a good one, zero included.
- `next()` returns the next 64 bits.
- `below(count)` returns a value from 0 to `count - 1`, and 0 when `count`
  is 0. It takes one draw and no loop, so its time is fixed.
- `mixed_seed({a, b, ...})` makes one seed of several values. Each value
  and its place change the result.

All of it is `constexpr` and `noexcept`.

## Quick example

```cpp
#include "statusbar/seeded_random/seeded_random.hpp"

using namespace statusbar;

// A port's own seed: no two ports of any two devices share one.
uint64_t const seed = mixed_seed({device_id, port_number});

SeededRandom random{seed};
uint32_t const delay_ms = 10000 + random.below(5000);  // 10 000 to 14 999
```

## In a unit test

`statusbar/test/test_seed.hpp` has `test::seed()`: the seed a test passes
when it does not care which values are drawn, only that the code is right
for any of them. It is a fixed number, so a run repeats exactly. Setting
`STATUSBAR_TEST_SEED` to a decimal number runs the same tests under
another seed:

```
STATUSBAR_TEST_SEED=7 ctest
```

A test that expects one particular drawn value names its own seed as a
literal, because another seed would rightly give another value.

## Headers

- `statusbar/seeded_random/seeded_random.hpp` is the whole module. It is
  header-only.

## Dependencies

- **Statusbar modules:** none.
- **System / external:** `<cstdint>` and `<initializer_list>`.

## Notes & caveats

- **Not for secrets.** The sequence follows from the seed, and the seed
  can be worked out from a few outputs.
- **`below()` is slightly uneven.** Some values come up more often than
  others, by less than one part in 2^32 / count: about one in 860 000 for
  a count of 5000. That is the price of a draw with no loop.
- **Shared seeds share sequences.** Two things that must not act together
  need different seeds. `mixed_seed()` with something that identifies each
  is the usual way.
- **The sequence is part of the interface.** Tests pin drawn values, so a
  change to `next()` or `below()` changes what they expect.

## Further reading

- Guy L. Steele Jr., Doug Lea and Christine H. Flood, "Fast splittable
  pseudorandom number generators", OOPSLA 2014.
- [SECURE_RANDOM_MODULE.md](SECURE_RANDOM_MODULE.md) for unpredictable
  bytes from the operating system.
