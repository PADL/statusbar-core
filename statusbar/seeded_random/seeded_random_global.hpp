#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/seeded_random/seeded_random.hpp"

#include <atomic>
#include <cstdint>
#include <initializer_list>
#include <random>

namespace statusbar {

/// The program's one seed, for code that draws random values to spread
/// things out and should not make everything above it carry a seed down
/// through its constructors.
///
/// It gets its value in one of three ways:
///
/// - set_global_seed(seed) gives it a known value. The test framework does
///   this before every test, with test::seed(), so a test draws the same
///   values on every run and STATUSBAR_TEST_SEED moves every test to
///   another seed.
/// - initialize_global_seed({...}) gives it a value nobody chose: what
///   std::random_device returns, mixed with whatever the program adds (a
///   MAC address, a serial number). A program may call it where it starts.
/// - ensure_global_seed() is for the code that uses the seed: it calls
///   initialize_global_seed() when the seed has no value yet and does
///   nothing when it has one. seed_from_global() calls it.
///
/// A user takes a seed of its own with seed_from_global(), in its
/// constructor, and draws from a SeededRandom made of it. Each call gives
/// another seed, so two users never share a sequence.
///
/// It is not for secrets, as SeededRandom is not: a key or a nonce comes
/// from secure_random_bytes(). How good std::random_device is does not
/// matter here. On a system where it gives the same values after every
/// start, the program's own addition is what makes two devices differ.
///
/// All of it may be called from any thread. Two threads that both find the
/// seed without a value both give it one, and it ends as a mix of the two.

namespace detail {

/// The seed in two halves, so that every part is a lock-free atomic on a
/// 32 bit processor too.
struct GlobalSeed
{
    std::atomic<uint32_t> high{0};
    std::atomic<uint32_t> low{0};
    std::atomic<uint32_t> taken{0};
    std::atomic<bool> has_value{false};
};

inline GlobalSeed global_seed;

/// The global seed after @p random and @p additional are mixed into
/// @p current. Each of the three changes the result.
[[nodiscard]] constexpr auto stirred_seed(
    uint64_t const current, uint64_t const random, std::initializer_list<uint64_t> const additional) noexcept -> uint64_t
{
    return mixed_seed({current, random, mixed_seed(additional)});
}

[[nodiscard]] inline auto global_seed_value() noexcept -> uint64_t
{
    return (uint64_t{global_seed.high.load()} << 32U) | uint64_t{global_seed.low.load()};
}

inline auto store_global_seed(uint64_t const seed) noexcept -> void
{
    global_seed.high.store(static_cast<uint32_t>(seed >> 32U));
    global_seed.low.store(static_cast<uint32_t>(seed));
    global_seed.has_value.store(true);
}

}  // namespace detail

/// True when the global seed has been given a value.
[[nodiscard]] inline auto global_seed_is_set() noexcept -> bool
{
    return detail::global_seed.has_value.load();
}

/// Give the global seed a known value, and start seed_from_global() again
/// from its first seed. The same @p seed then gives the same seeds, in the
/// same order, on every run and every system.
inline auto set_global_seed(uint64_t const seed) noexcept -> void
{
    detail::store_global_seed(seed);
    detail::global_seed.taken.store(0);
}

/// Give the global seed a value nobody chose: 64 bits from
/// std::random_device, mixed with @p additional and with the value the seed
/// had. A program may call it more than once: each call mixes more in, and
/// the seeds already taken are not given out again.
inline auto initialize_global_seed(std::initializer_list<uint64_t> const additional = {}) -> void
{
    std::random_device device;
    uint64_t const random = (uint64_t{device()} << 32U) | uint64_t{device()};
    detail::store_global_seed(detail::stirred_seed(detail::global_seed_value(), random, additional));
}

/// Make sure the global seed has a value: initialize_global_seed() when it
/// has none, nothing when it has one. Code that uses the global seed calls
/// this, or seed_from_global(), in its constructor.
inline auto ensure_global_seed() -> void
{
    if (!global_seed_is_set()) {
        initialize_global_seed();
    }
}

/// A seed of the caller's own, made of the global seed and of how many were
/// taken before it. It gives the global seed a value first when it has none.
[[nodiscard]] inline auto seed_from_global() -> uint64_t
{
    ensure_global_seed();
    return mixed_seed({detail::global_seed_value(), uint64_t{detail::global_seed.taken.fetch_add(1)}});
}

}  // namespace statusbar
