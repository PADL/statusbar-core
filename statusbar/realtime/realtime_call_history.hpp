#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file realtime_call_history.hpp
/// @brief A timer's last calls, kept so that a violation can be looked into afterwards.

#include "statusbar/itc/itc_telemetry_counter.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_late_decider.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace statusbar::realtime {

/// One call a timer made.
struct CallRecord
{
    int64_t cycle{0};
    Nanoseconds lateness{0};  ///< how far past its scheduled time it began
    Nanoseconds duration{0};
    int64_t missed{0};  ///< cycles dropped since the call before it

    auto operator==(CallRecord const&) const noexcept -> bool = default;
};

/// Why calls were set aside.
enum class EvidenceReason : uint8_t
{
    almost_blown,
    blown,
};

/// Whether the calls up to a wake are worth setting aside, and why: told how serving it ended and
/// the timer's counts from before and after.
[[nodiscard]] constexpr auto worth_keeping(LateDecision const& ended, LateRecord const& before, LateRecord const& after) noexcept
    -> std::optional<EvidenceReason>
{
    if (ended.action == LateAction::blown) {
        return EvidenceReason::blown;
    }
    return after.almost_blown != before.almost_blown ? std::optional{EvidenceReason::almost_blown} : std::nullopt;
}

/// The calls that led up to a violation.
struct Evidence
{
    static constexpr size_t MAX_CALLS = 64;

    EvidenceReason reason{EvidenceReason::blown};
    LateRecord record{};  ///< the timer's counts when it happened
    /// The first call of the wake that ended in the violation. It ran too long, or its lateness
    /// says the thread was woken too late. The calls made to catch up may have pushed it out of
    /// `calls`.
    CallRecord began{};
    size_t count{0};  ///< how many of `calls` are filled, the oldest first
    std::array<CallRecord, MAX_CALLS> calls{};
};

/// Keeps the last Evidence::MAX_CALLS calls in storage of its own. The timer's thread notes each
/// call and, on a violation, sets the calls so far aside: that changes over to a second buffer and
/// copies nothing. One other thread takes the evidence when it gets to it.
///
/// Evidence not yet taken is kept and later violations are only counted as lost, because the first
/// one is the nearest to the cause.
class CallHistory
{
  public:
    CallHistory() noexcept = default;

    /// The timer's thread: the next call noted is the first of a wake.
    void begin_wake() noexcept { at_wake_ = true; }

    /// The timer's thread: note a call.
    void note(CallRecord const& call) noexcept
    {
        Buffer& buffer = buffers_[noting_];
        buffer.calls[buffer.noted % Evidence::MAX_CALLS] = call;
        ++buffer.noted;
        if (at_wake_) {
            buffer.began = call;
            at_wake_ = false;
        }
    }

    /// The timer's thread: set aside the calls noted since the last time, for @p reason.
    /// @return false when the evidence before it has not been taken, and this is lost
    auto set_aside(EvidenceReason const reason, LateRecord const& record) noexcept -> bool
    {
        if (waiting_.load(std::memory_order_acquire)) {
            lost_.add();
            return false;
        }
        buffers_[noting_].reason = reason;
        buffers_[noting_].record = record;
        change_over();
        return true;
    }

    /// One other thread: take the evidence set aside, if there is any.
    [[nodiscard]] auto take() noexcept -> std::optional<Evidence>
    {
        if (!waiting_.load(std::memory_order_acquire)) {
            return std::nullopt;
        }
        Evidence const evidence = in_order(buffers_[taking_]);
        taking_ = 1 - taking_;
        waiting_.store(false, std::memory_order_release);
        return evidence;
    }

    /// Any thread: the violations whose calls were not kept.
    [[nodiscard]] auto lost() const noexcept -> uint64_t { return lost_.load(); }

  private:
    struct Buffer
    {
        std::array<CallRecord, Evidence::MAX_CALLS> calls{};
        uint64_t noted{0};
        EvidenceReason reason{EvidenceReason::blown};
        LateRecord record{};
        CallRecord began{};
    };

    /// Hand the buffer noted in to the other thread and note on in the one it gave back.
    void change_over() noexcept
    {
        noting_ = 1 - noting_;
        buffers_[noting_].noted = 0;
        waiting_.store(true, std::memory_order_release);
    }

    [[nodiscard]] static auto in_order(Buffer const& buffer) noexcept -> Evidence
    {
        auto const count = static_cast<size_t>(std::min<uint64_t>(buffer.noted, Evidence::MAX_CALLS));
        Evidence evidence{.reason = buffer.reason, .record = buffer.record, .began = buffer.began, .count = count};
        uint64_t const first = buffer.noted - count;
        for (size_t i = 0; i < count; ++i) {
            evidence.calls[i] = buffer.calls[(first + i) % Evidence::MAX_CALLS];
        }
        return evidence;
    }

    std::array<Buffer, 2> buffers_{};
    bool at_wake_{false};  ///< the timer's thread's
    size_t noting_{0};     ///< the timer's thread's
    size_t taking_{0};     ///< the other thread's: the two change over in turn, so it is always the buffer set aside
    std::atomic<bool> waiting_{false};
    itc::TelemetryCounter<> lost_{};
};

}  // namespace statusbar::realtime
