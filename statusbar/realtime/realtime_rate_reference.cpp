// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The rate of a fast counter against a reference crystal: see
/// realtime_rate_reference.hpp.

#include "statusbar/realtime/realtime_rate_reference.hpp"

#include <cmath>
#include <cstdint>

namespace statusbar::realtime {

RateReference::RateReference(RateReferenceConfig const& config) noexcept
    : config_{config}
    , counter_mask_{config.counter_bits >= 64 ? ~uint64_t{0} : (uint64_t{1} << config.counter_bits) - 1}
    , nominal_ticks_per_capture_{
          config.reference_hz == 0 ? 0.0 : static_cast<double>(config.counter_hz) * config.cycles_per_capture / config.reference_hz}
{}

void RateReference::capture(uint32_t const counter) noexcept
{
    ++captures_;
    if (last_) {
        count((uint64_t{counter} - *last_) & counter_mask_);
    }
    last_ = counter;
}

void RateReference::lost() noexcept
{
    ++losses_;
    last_.reset();
}

auto RateReference::plausible(uint64_t const ticks) const noexcept -> bool
{
    if (nominal_ticks_per_capture_ <= 0.0) {
        return false;
    }
    return std::abs((static_cast<double>(ticks) / nominal_ticks_per_capture_) - 1.0) <= config_.max_deviation;
}

void RateReference::count(uint64_t const ticks) noexcept
{
    if (!plausible(ticks)) {
        ++glitches_;
        return;
    }
    window_.counter_ticks += ticks;
    window_.reference_cycles += config_.cycles_per_capture;
    totals_.counter_ticks += ticks;
    totals_.reference_cycles += config_.cycles_per_capture;
}

auto RateReference::ratio_of(RateCounts const& counts) const noexcept -> std::optional<double>
{
    if (counts.reference_cycles == 0 || config_.counter_hz == 0) {
        return std::nullopt;
    }
    // Ticks per reference cycle, over what the nominal frequencies make it:
    // both counts are whole numbers, divided once.
    double const ticks_per_cycle = static_cast<double>(counts.counter_ticks) / static_cast<double>(counts.reference_cycles);
    return ticks_per_cycle * config_.reference_hz / config_.counter_hz;
}

auto RateReference::take() noexcept -> std::optional<RateWindow>
{
    RateCounts const window = window_;
    window_ = RateCounts{};
    auto const ratio = ratio_of(window);
    if (!ratio) {
        return std::nullopt;
    }
    return RateWindow{.counts = window, .ratio = *ratio};
}

}  // namespace statusbar::realtime
