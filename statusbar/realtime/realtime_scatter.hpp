#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

namespace statusbar::realtime {

/// Interference on purpose: writes to random places of a memory, then reads from other random
/// places of it, as fast as they go. Over a memory much larger than the caches nearly every access
/// misses them and the TLB, and what other code had there is pushed out. The writes cost more: a
/// line is read in before it is changed, and written back when it is pushed out.
///
/// Every place holds a value that follows from where it is, so the reads test the memory too.
class Scatter
{
  public:
    /// The distance between two places. A cache line, or a part of one where lines are longer.
    static constexpr size_t PLACE_BYTES = 64;

    /// Scatter over @p memory, which it fills and whose places the caller leaves alone. The same
    /// @p seed gives the same accesses.
    /// @return nothing for a memory of no place, or of more than 2^32 - 1
    [[nodiscard]] static auto create(std::span<uint64_t> const memory, uint64_t const seed) noexcept -> std::optional<Scatter>
    {
        size_t const places = memory.size() / WORDS_PER_PLACE;
        if ((places == 0) || (places > std::numeric_limits<uint32_t>::max())) {
            return std::nullopt;
        }
        Scatter scatter{memory, places, seed};
        scatter.fill();
        return scatter;
    }

    /// Write to @p count places chosen at random.
    void write(size_t const count) noexcept
    {
        ++round_;
        for (size_t i = 0; i < count; ++i) {
            put(next_place());
        }
    }

    /// Read from @p count places chosen at random, others than those just written, and count those
    /// that do not hold what they should.
    void read(size_t const count) noexcept
    {
        for (size_t i = 0; i < count; ++i) {
            uint64_t const place = next_place();
            bool const wrong = ((memory_[place * WORDS_PER_PLACE] ^ mix(place)) & ~ROUND_MASK) != 0;
            wrong_ += wrong ? 1 : 0;
        }
    }

    /// The reads that found something else than was written.
    [[nodiscard]] auto wrong() const noexcept -> uint64_t { return wrong_; }

  private:
    static constexpr size_t WORDS_PER_PLACE = PLACE_BYTES / sizeof(uint64_t);
    /// The bits of a value that say in which round it was written. They change so that no write
    /// stores what is there already.
    static constexpr uint64_t ROUND_MASK = 0xFF;

    Scatter(std::span<uint64_t> const memory, uint64_t const places, uint64_t const seed) noexcept
        : memory_{memory}
        , places_{places}
        , random_{seed}
    {}

    /// The output function of SplitMix64: every bit of @p x reaches every bit of the result.
    [[nodiscard]] static constexpr auto mix(uint64_t x) noexcept -> uint64_t
    {
        x = (x ^ (x >> 30U)) * 0xBF58476D1CE4E5B9U;
        x = (x ^ (x >> 27U)) * 0x94D049BB133111EBU;
        return x ^ (x >> 31U);
    }

    [[nodiscard]] auto next_place() noexcept -> uint64_t
    {
        random_ += 0x9E3779B97F4A7C15U;
        // The upper half of a random number, as a fraction of the places. Both factors are below 2^32.
        return ((mix(random_) >> 32U) * places_) >> 32U;
    }

    void put(uint64_t const place) noexcept
    {
        memory_[place * WORDS_PER_PLACE] = (mix(place) & ~ROUND_MASK) | (round_ & ROUND_MASK);
    }

    void fill() noexcept
    {
        for (uint64_t place = 0; place < places_; ++place) {
            put(place);
        }
    }

    std::span<uint64_t> memory_;
    uint64_t places_;
    uint64_t random_;
    uint64_t round_{0};
    uint64_t wrong_{0};
};

}  // namespace statusbar::realtime
