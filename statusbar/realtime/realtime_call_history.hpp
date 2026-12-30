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
    /// How that wake ended. Where it dropped cycles, how many and how late the first of them was.
    LateDecision ended{};
    /// The first call of the wake that ended in the violation. It ran too long, or its lateness
    /// says the thread was woken too late. The calls made to catch up may have pushed it out of
    /// `calls`. Empty where the wake made no call: it came so late that its cycles were dropped,
    /// and `ended` says how late.
    std::optional<CallRecord> began{};
    size_t count{0};  ///< how many of `calls` are filled, the oldest first
    std::array<CallRecord, MAX_CALLS> calls{};
};

/// Keeps the last Evidence::MAX_CALLS calls in storage of its own. The timer's thread notes each
/// call and, on a violation, sets the calls so far aside: that changes over to a second buffer and
/// copies nothing. One other thread takes the evidence when it gets to it.
///
/// Evidence not yet taken is kept and later violations are only counted as lost, because the first
/// one is the nearest to the cause. A blown contract is the exception: its calls take the place of
/// those of one that was only almost blown.
class CallHistory
{
  public:
    CallHistory() noexcept = default;

    /// The timer's thread: a wake begins, and has made no call yet.
    void begin_wake() noexcept { buffers_[noting_].began.reset(); }

    /// The timer's thread: note a call.
    void note(CallRecord const& call) noexcept
    {
        Buffer& buffer = buffers_[noting_];
        buffer.calls[buffer.noted % Evidence::MAX_CALLS] = call;
        ++buffer.noted;
        if (!buffer.began) {
            buffer.began = call;
        }
    }

    /// The timer's thread: set aside the calls noted since the last time, for @p reason.
    /// @param record The timer's counts, this violation included
    /// @param ended How the wake of the violation ended
    /// @return false when the evidence before it has not been taken and keeps its place: this is lost
    auto set_aside(EvidenceReason const reason, LateRecord const& record, LateDecision const& ended) noexcept -> bool
    {
        if (!make_room(reason)) {
            lost_.add();
            return false;
        }
        buffers_[noting_].reason = reason;
        buffers_[noting_].record = record;
        buffers_[noting_].ended = ended;
        change_over();
        return true;
    }

    /// One other thread: take the evidence set aside, if there is any.
    [[nodiscard]] auto take() noexcept -> std::optional<Evidence>
    {
        Place expected = Place::waiting;
        if (!place_.compare_exchange_strong(expected, Place::being_taken, std::memory_order_acquire, std::memory_order_relaxed)) {
            return std::nullopt;
        }
        Evidence const evidence = in_order(buffers_[set_aside_]);
        place_.store(Place::empty, std::memory_order_release);
        return evidence;
    }

    /// Any thread: the violations whose calls were not kept, or gave way to those of a blown contract.
    [[nodiscard]] auto lost() const noexcept -> uint64_t { return lost_.load(); }

  private:
    struct Buffer
    {
        std::array<CallRecord, Evidence::MAX_CALLS> calls{};
        uint64_t noted{0};
        EvidenceReason reason{EvidenceReason::blown};
        LateRecord record{};
        LateDecision ended{};
        std::optional<CallRecord> began{};
    };

    /// Where the evidence set aside is. The timer's thread fills an empty place, and empties one
    /// where evidence waits to put other evidence there. The other thread takes from one where it
    /// waits. Neither ever waits for the other.
    enum class Place : uint8_t
    {
        empty,
        waiting,
        being_taken,
    };

    /// The timer's thread: whether evidence for @p reason can be set aside, which may cost what is
    /// there.
    [[nodiscard]] auto make_room(EvidenceReason const reason) noexcept -> bool
    {
        if (place_.load(std::memory_order_acquire) == Place::empty) {
            return true;
        }
        bool const outranks = (reason == EvidenceReason::blown) && (buffers_[set_aside_].reason == EvidenceReason::almost_blown);
        return outranks && give_up();
    }

    /// The timer's thread: give up the evidence that waits.
    /// @return false when the other thread is busy taking it
    [[nodiscard]] auto give_up() noexcept -> bool
    {
        Place found = Place::waiting;
        if (place_.compare_exchange_strong(found, Place::empty, std::memory_order_acquire, std::memory_order_acquire)) {
            lost_.add();
            return true;
        }
        return found == Place::empty;
    }

    /// Hand the buffer noted in to the other thread and note on in the other one.
    void change_over() noexcept
    {
        set_aside_ = noting_;
        noting_ = 1 - noting_;
        buffers_[noting_].noted = 0;
        place_.store(Place::waiting, std::memory_order_release);
    }

    [[nodiscard]] static auto in_order(Buffer const& buffer) noexcept -> Evidence
    {
        auto const count = static_cast<size_t>(std::min<uint64_t>(buffer.noted, Evidence::MAX_CALLS));
        Evidence evidence{
            .reason = buffer.reason, .record = buffer.record, .ended = buffer.ended, .began = buffer.began, .count = count};
        uint64_t const first = buffer.noted - count;
        for (size_t i = 0; i < count; ++i) {
            evidence.calls[i] = buffer.calls[(first + i) % Evidence::MAX_CALLS];
        }
        return evidence;
    }

    std::array<Buffer, 2> buffers_{};
    size_t noting_{0};     ///< the timer's thread's
    size_t set_aside_{1};  ///< written by the timer's thread, and only while the place is empty
    std::atomic<Place> place_{Place::empty};
    itc::TelemetryCounter<> lost_{};
};

}  // namespace statusbar::realtime
