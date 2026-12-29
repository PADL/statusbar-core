#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file replay_outside.hpp
/// @brief How a piece of logic reaches outside itself: live, live and recorded, or in a replay.

#include "statusbar/replay/replay_recording.hpp"
#include "statusbar/replay/replay_replay.hpp"

#include <chrono>
#include <cstdint>
#include <span>
#include <system_error>

namespace statusbar::replay {

/// All that a piece of logic does besides changing its own state. It is told the time and handed
/// its packets; anything else it takes from the world or does to it goes through here.
class Outside
{
  public:
    Outside() = default;
    virtual ~Outside() = default;
    Outside(Outside const&) = delete;
    auto operator=(Outside const&) -> Outside& = delete;
    Outside(Outside&&) = delete;
    auto operator=(Outside&&) -> Outside& = delete;

    /// Fill @p out from a cryptographic source.
    virtual void random(std::span<uint8_t> out) = 0;

    /// Send a packet.
    [[nodiscard]] virtual auto send(std::span<uint8_t const> packet) -> std::error_code = 0;

    /// A state machine took a transition. Only a recording or a replay takes note.
    virtual void changed(uint8_t /*from*/, uint8_t /*event*/, uint8_t /*to*/) {}

    /// The application is being told something. Only a recording or a replay takes note.
    virtual void concluded(std::span<uint8_t const> /*octets*/) {}
};

/// Another Outside, with all that passes through it recorded. Both it and the recording must
/// outlive this.
class RecordedOutside final : public Outside
{
  public:
    RecordedOutside(Outside& live, Recording& recording) noexcept
        : live_{live}
        , recording_{recording}
    {}

    /// The logic is set up as @p octets say. Before anything else, once.
    void configured(std::span<uint8_t const> octets) noexcept;

    /// The logic is about to be told the time.
    void ticked(std::chrono::nanoseconds now) noexcept;

    /// The logic is about to be handed a packet.
    void arrived(std::chrono::nanoseconds now, std::span<uint8_t const> packet) noexcept;

    void random(std::span<uint8_t> out) override;
    [[nodiscard]] auto send(std::span<uint8_t const> packet) -> std::error_code override;
    void changed(uint8_t from, uint8_t event, uint8_t to) override;
    void concluded(std::span<uint8_t const> octets) override;

  private:
    /// Add an entry; one that no longer fits is left out, which the recording says itself.
    void note(EntryKind kind, std::span<uint8_t const> octets) noexcept;

    Outside& live_;
    Recording& recording_;
    std::chrono::nanoseconds now_{0};
};

/// The world as a recording has it.
class ReplayedOutside final : public Outside
{
  public:
    explicit ReplayedOutside(Replay& replay) noexcept
        : replay_{replay}
    {}

    void random(std::span<uint8_t> out) override { replay_.random(out); }
    [[nodiscard]] auto send(std::span<uint8_t const> packet) -> std::error_code override;
    void changed(uint8_t from, uint8_t event, uint8_t to) override;
    void concluded(std::span<uint8_t const> octets) override { replay_.did(EntryKind::concluded, octets); }

  private:
    Replay& replay_;
};

/// Logic that a replay can drive.
template <typename T>
concept Replayable = requires(T& logic, std::chrono::nanoseconds now, std::span<uint8_t const> packet) {
    logic.tick(now);
    logic.arrived(packet, now);
};

/// Tell @p logic, made with a ReplayedOutside of @p replay, all it was told, up to the first
/// difference.
template <Replayable LogicT>
void run(Replay& replay, LogicT& logic)
{
    while (auto const prompt = replay.prompt()) {
        if (prompt->kind == EntryKind::tick) {
            logic.tick(prompt->time);
        } else {
            logic.arrived(prompt->octets, prompt->time);
        }
    }
}

}  // namespace statusbar::replay
