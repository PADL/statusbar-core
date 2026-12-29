// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// libFuzzer harness for Recording::parse and what reads a parsed recording. Whatever parses must
/// give back its own octets when its entries are added to a new recording, and must replay to its
/// end when the logic does just what the entries say. A broken invariant aborts, as ASan and UBSan do.

#include "statusbar/replay/replay.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

namespace {

using namespace statusbar::replay;

[[nodiscard]] auto comes_back_the_same(Recording const& recording) -> bool
{
    auto again = Recording::create(recording.octets().size()).value();
    size_t offset = Recording::first_offset();
    while (auto const entry = recording.entry_at(offset)) {
        if (!again.add(entry->kind, entry->time, entry->octets)) {
            return false;
        }
        offset = Recording::offset_after(offset, *entry);
    }
    return std::ranges::equal(again.octets(), recording.octets());
}

/// Do in @p replay what @p entry says was done.
void follow(Replay& replay, Entry const& entry)
{
    if (is_prompt(entry.kind)) {
        (void)replay.prompt();
    } else if (entry.kind == EntryKind::random) {
        std::vector<uint8_t> octets(entry.octets.size());
        replay.random(octets);
    } else if (entry.kind == EntryKind::result) {
        (void)replay.result();
    } else if (entry.kind != EntryKind::configuration) {
        replay.did(entry.kind, entry.octets);
    }
}

[[nodiscard]] auto replays_to_its_end(Recording const& recording) -> bool
{
    Replay replay{recording};
    size_t offset = Recording::first_offset();
    while (auto const entry = recording.entry_at(offset)) {
        follow(replay, *entry);
        offset = Recording::offset_after(offset, *entry);
    }
    return replay.is_complete();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    auto const recording = Recording::parse(std::span<std::uint8_t const>(data, size));
    if (recording && ((!comes_back_the_same(*recording)) || (!replays_to_its_end(*recording)))) {
        std::abort();
    }
    return 0;
}
