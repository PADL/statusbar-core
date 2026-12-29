// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/replay/replay_outside.hpp"

#include "statusbar/buffer/buffer.hpp"
#include "statusbar/ieee/ieee.hpp"

#include <array>

namespace statusbar::replay {

void RecordedOutside::note(EntryKind const kind, std::span<uint8_t const> const octets) noexcept
{
    (void)recording_.add(kind, now_, octets);  // Recording::full() says when this was refused
}

void RecordedOutside::configured(std::span<uint8_t const> const octets) noexcept
{
    note(EntryKind::configuration, octets);
}

void RecordedOutside::ticked(std::chrono::nanoseconds const now) noexcept
{
    now_ = now;
    note(EntryKind::tick, {});
}

void RecordedOutside::arrived(std::chrono::nanoseconds const now, std::span<uint8_t const> const packet) noexcept
{
    now_ = now;
    note(EntryKind::arrived, packet);
}

void RecordedOutside::random(std::span<uint8_t> const out)
{
    live_.random(out);
    note(EntryKind::random, out);
}

auto RecordedOutside::send(std::span<uint8_t const> const packet) -> std::error_code
{
    auto const error = live_.send(packet);
    note(EntryKind::sent, packet);
    std::array<uint8_t, sizeof(uint32_t)> value{};
    BufferSerializerBuilderWithBuffer{std::span<uint8_t>{value}}.append_unchecked(
        ieee::quadlet_t{static_cast<uint32_t>(error.value())});
    note(EntryKind::result, value);
    return error;
}

void RecordedOutside::changed(uint8_t const from, uint8_t const event, uint8_t const to)
{
    live_.changed(from, event, to);
    note(EntryKind::changed, std::array{from, event, to});
}

void RecordedOutside::concluded(std::span<uint8_t const> const octets)
{
    live_.concluded(octets);
    note(EntryKind::concluded, octets);
}

auto ReplayedOutside::send(std::span<uint8_t const> const packet) -> std::error_code
{
    replay_.did(EntryKind::sent, packet);
    return replay_.result();
}

void ReplayedOutside::changed(uint8_t const from, uint8_t const event, uint8_t const to)
{
    replay_.did(EntryKind::changed, std::array{from, event, to});
}

}  // namespace statusbar::replay
