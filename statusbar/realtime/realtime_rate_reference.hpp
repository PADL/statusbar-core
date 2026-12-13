#pragma once
// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file realtime_rate_reference.hpp
/// @brief The rate of a fast counter measured against a slow reference
/// crystal: how a board whose main clock is poor (an RC oscillator, say)
/// learns its own rate from a 32.768 kHz watch crystal, and corrects for it.
///
/// The board's hardware captures the free-running counter (a timer on the
/// main clock) at every Nth edge of the reference. The application reads
/// each capture and tells it here; nothing here reads a clock or a
/// register. Over any window the ratio of counter ticks to reference
/// cycles, against what the nominal frequencies make it, is the counter's
/// rate as the reference sees it: 1.0 exactly when the main clock runs at
/// its nominal frequency by the crystal.
///
/// A capture can be lost (the application read too late and the hardware
/// overwrote it): lost() says so, and the next capture starts afresh, the
/// interval across the loss not counted. A capture whose interval is far
/// from what the nominal frequencies allow (more than max_deviation either
/// way) is taken as a glitch and counted the same way. The counter may wrap
/// at counter_bits: an interval must be shorter than its wrap, which is what
/// cycles_per_capture is chosen for.
///
/// Integer counts throughout: totals are 64-bit and the ratio is formed
/// once, from two integer differences.

#include <cstdint>
#include <optional>

namespace statusbar::realtime {

struct RateReferenceConfig
{
    /// The reference crystal's nominal frequency.
    uint32_t reference_hz{32'768};
    /// The counter's nominal frequency.
    uint32_t counter_hz{0};
    /// Reference cycles between two captures (the capture's prescaler).
    uint32_t cycles_per_capture{1};
    /// The counter's width: it wraps at 2^counter_bits.
    uint32_t counter_bits{16};
    /// The farthest an interval may be from nominal and still be counted.
    double max_deviation{0.05};
};

/// Counter ticks and reference cycles counted, over a window or in all.
struct RateCounts
{
    uint64_t counter_ticks{0};
    uint64_t reference_cycles{0};
};

/// The counter's rate over a window: its ticks over what the reference's
/// cycles make nominal. 1.0 is nominal; (ratio - 1) * 1e6 is in ppm.
struct RateWindow
{
    RateCounts counts{};
    double ratio{1.0};
};

class RateReference
{
  public:
    explicit RateReference(RateReferenceConfig const& config) noexcept;

    /// The counter, captured at a reference edge.
    void capture(uint32_t counter) noexcept;
    /// A capture or more was lost: the next capture starts afresh.
    void lost() noexcept;

    /// The window since the last take, and a new one begun; none when it
    /// holds no counted interval.
    [[nodiscard]] auto take() noexcept -> std::optional<RateWindow>;
    /// Everything counted since construction.
    [[nodiscard]] auto totals() const noexcept -> RateCounts const& { return totals_; }

    /// The ratio @p counts make, with this reference's nominal frequencies.
    [[nodiscard]] auto ratio_of(RateCounts const& counts) const noexcept -> std::optional<double>;

    [[nodiscard]] auto captures() const noexcept -> uint64_t { return captures_; }
    [[nodiscard]] auto losses() const noexcept -> uint64_t { return losses_; }
    [[nodiscard]] auto glitches() const noexcept -> uint64_t { return glitches_; }

  private:
    [[nodiscard]] auto plausible(uint64_t ticks) const noexcept -> bool;
    void count(uint64_t ticks) noexcept;

    RateReferenceConfig config_;
    uint64_t counter_mask_;
    double nominal_ticks_per_capture_;
    std::optional<uint32_t> last_;
    RateCounts window_{};
    RateCounts totals_{};
    uint64_t captures_{0};
    uint64_t losses_{0};
    uint64_t glitches_{0};
};

}  // namespace statusbar::realtime
