[← back to module index](README.md)

# seeded_random

A small generator of values that look random and repeat exactly: the same
seed gives the same sequence on every compiler, standard library and
processor.

## Overview

The `seeded_random` module is two headers in namespace `statusbar`. The
first has a generator, `SeededRandom`, its range draw `below()`, and
`mixed_seed()`, which makes one seed out of several values. The second has
the program's global seed, for code that should not make everything above
it carry a seed down.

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

## The global seed

Some code draws random values deep inside a program: a protocol timer
several constructors below the thing that owns it. Carrying a seed down to
it would add an argument to every constructor on the way, for values that
only have to be spread out. Such code takes its seed from the program's
one global seed instead (`seeded_random_global.hpp`):

- `seed_from_global()` returns a seed of the caller's own, made of the
  global seed and of how many were taken before it. A user calls it in its
  constructor and keeps a `SeededRandom` made of it. No two users get the
  same seed, so no two share a sequence.
- `ensure_global_seed()` gives the global seed a value when it has none
  and does nothing when it has one. `seed_from_global()` calls it.
- `initialize_global_seed({a, b, ...})` gives the global seed a value
  nobody chose: 64 bits from `std::random_device`, mixed with the values
  given and with the value the seed had. A program may call it where it
  starts, with something of its own such as a MAC address or a serial
  number. On a system whose `std::random_device` returns the same values
  after every start, that addition is what makes two devices differ.
- `set_global_seed(seed)` gives it a known value and starts
  `seed_from_global()` again from its first seed.
- `global_seed_is_set()` says whether it has a value.

This is the one place where library code may read a random source, and it
does so only when the program has not given the seed a value. The quality
of that source does not matter: these values spread timers out and guard
nothing.

```cpp
#include "statusbar/seeded_random/seeded_random_global.hpp"

class Announcer
{
  public:
    Announcer()
        : random_{seed_from_global()}
    {}

  private:
    SeededRandom random_;
};
```

All of it may be called from any thread. The seed is kept in two 32 bit
halves so that it needs no lock on a 32 bit processor.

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
for any of them. It is a fixed number, so a run repeats exactly.

The test framework also calls `set_global_seed(test::seed())` before every
test. Code that takes its seed from the global seed therefore reads no
random source in a test, and draws the same values in every run of that
test, whichever tests ran before it.

Setting `STATUSBAR_TEST_SEED` to a decimal number runs the same tests
under another seed, both those that pass `test::seed()` and those whose
code takes its seed from the global seed:

```
STATUSBAR_TEST_SEED=7 ctest
```

A test that expects one particular drawn value names its own seed as a
literal, because another seed would rightly give another value.

## Headers

- `statusbar/seeded_random/seeded_random.hpp` has the generator and
  `mixed_seed()`.
- `statusbar/seeded_random/seeded_random_global.hpp` has the global seed.

Both are header-only.

## Dependencies

- **Statusbar modules:** none.
- **System / external:** `<cstdint>` and `<initializer_list>`, and for the
  global seed `<atomic>` and `<random>`.

## Notes & caveats

- **Not for secrets.** The sequence follows from the seed, and the seed
  can be worked out from a few outputs.
- **`below()` is slightly uneven.** Some values come up more often than
  others, by less than one part in 2^32 / count: about one in 860 000 for
  a count of 5000. That is the price of a draw with no loop.
- **A program with no known seed is not repeatable.** A run whose global
  seed came from `initialize_global_seed()` cannot be run again with the
  same draws. Code whose draws must be reproduced outside a test is given
  its seed and does not use the global one.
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
