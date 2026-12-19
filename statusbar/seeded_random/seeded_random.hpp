#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include <cstdint>
#include <initializer_list>

namespace statusbar {

/// A small generator of values that look random and repeat exactly: the same
/// seed gives the same sequence on every compiler, standard library and
/// processor. It is SplitMix64 (Steele, Lea and Flood, 2014), in eight bytes
/// of state.
///
/// It is for spreading things out: a timer drawn from a range, a jitter, an
/// order to try things in. It is not for secrets. A key, a nonce or anything
/// an attacker must not guess comes from secure_random_bytes().
///
/// There is no default seed and the generator reads no random source. The
/// caller says which sequence it wants, so a test names its seed and gets the
/// same run every time, and a program that wants a run nobody can predict
/// draws its seed from secure_random_bytes() where it starts.
///
/// Code deep in a program, which should not make everything above it carry
/// a seed down, takes its seed from the program's global seed instead: see
/// seeded_random_global.hpp.
///
/// The standard library's engines give the same sequence everywhere too, but
/// its distributions do not: std::uniform_int_distribution answers differently
/// from one standard library to the next. below() is this module's own range
/// draw for that reason.
class SeededRandom
{
  public:
    explicit constexpr SeededRandom(uint64_t const seed) noexcept
        : state_{seed}
    {}

    /// The next 64 bits of the sequence. Every seed is a good one, zero too.
    [[nodiscard]] constexpr auto next() noexcept -> uint64_t
    {
        state_ += 0x9E37'79B9'7F4A'7C15ULL;
        uint64_t z = state_;
        z = (z ^ (z >> 30U)) * 0xBF58'476D'1CE4'E5B9ULL;
        z = (z ^ (z >> 27U)) * 0x94D0'49BB'1331'11EBULL;
        return z ^ (z >> 31U);
    }

    /// A value from 0 to @p count - 1, and 0 when @p count is 0.
    ///
    /// It takes one draw and no loop, so its time is fixed. The price is that
    /// some values come up more often than others, by less than one part in
    /// 2^32 / count: about one in 860 000 for a count of 5000.
    [[nodiscard]] constexpr auto below(uint32_t const count) noexcept -> uint32_t
    {
        uint64_t const top = next() >> 32U;
        return static_cast<uint32_t>((top * count) >> 32U);
    }

  private:
    uint64_t state_;
};

/// One seed from several values, for a seed that depends on more than one
/// thing: an identity, a port number, a seed the program was given. Each value
/// and its place change the result, so (1, 2) and (2, 1) differ.
[[nodiscard]] constexpr auto mixed_seed(std::initializer_list<uint64_t> const parts) noexcept -> uint64_t
{
    uint64_t mixed = 0;
    for (uint64_t const part : parts) {
        mixed = SeededRandom{mixed ^ part}.next();
    }
    return mixed;
}

}  // namespace statusbar
