// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// Recording a small piece of logic and replaying it. The logic, its times and
// its packets are made up here, and nothing reaches outside the test.

#include "statusbar/replay/replay.hpp"

#include "statusbar/test/test.hpp"
#include "statusbar/test/test_temp_dir.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

using namespace statusbar::replay;
using namespace std::chrono_literals;
using Octets = std::vector<uint8_t>;

namespace {

/// Asks with a random number every @p interval until the number comes back, then says so.
class Asker
{
  public:
    Asker(Outside& outside, std::chrono::nanoseconds const interval)
        : outside_{outside}
        , interval_{interval}
    {}

    void tick(std::chrono::nanoseconds const now)
    {
        if (answered_ || (now < next_)) {
            return;
        }
        next_ = now + interval_;
        outside_.random(number_);
        failures_ += outside_.send(number_) ? 1 : 0;
    }

    void arrived(std::span<uint8_t const> const packet, std::chrono::nanoseconds /*now*/)
    {
        if (answered_ || (!std::ranges::equal(packet, number_))) {
            return;
        }
        answered_ = true;
        outside_.changed(0, 1, 2);
        outside_.concluded(packet);
    }

    int failures_{0};
    bool answered_{false};

  private:
    Outside& outside_;
    std::chrono::nanoseconds interval_;
    std::chrono::nanoseconds next_{0};
    std::array<uint8_t, 4> number_{};
};

/// A world with numbers that count up, where the first send fails.
class Live final : public Outside
{
  public:
    void random(std::span<uint8_t> const out) override { std::ranges::fill(out, ++numbers); }
    auto send(std::span<uint8_t const> const packet) -> std::error_code override
    {
        sent.emplace_back(packet.begin(), packet.end());
        return sent.size() == 1 ? std::error_code{ENETUNREACH, std::generic_category()} : std::error_code{};
    }

    void changed(uint8_t const from, uint8_t const event, uint8_t const to) override { transition = {from, event, to}; }
    void concluded(std::span<uint8_t const> const octets) override { told.assign(octets.begin(), octets.end()); }

    Octets transition{};
    Octets told{};
    uint8_t numbers{0};
    std::vector<Octets> sent{};
};

/// What an Asker did in a run that asks twice and is answered the second time.
auto recorded_run(size_t const capacity = 4096) -> Recording
{
    Recording recording = Recording::create(capacity).value();
    Live live;
    RecordedOutside outside{live, recording};
    outside.configured(Octets{7});
    Asker asker{outside, 10ms};
    for (auto now = 1ms; now < 16ms; now += 5ms) {
        outside.ticked(now);
        asker.tick(now);
    }
    outside.arrived(17ms, Octets{9, 9, 9, 9});
    asker.arrived(Octets{9, 9, 9, 9}, 17ms);
    outside.arrived(18ms, Octets{2, 2, 2, 2});
    asker.arrived(Octets{2, 2, 2, 2}, 18ms);
    EXPECT_TRUE(asker.answered_);
    EXPECT_EQ(asker.failures_, 1);
    EXPECT_TRUE((live.transition == Octets{0, 1, 2}));
    EXPECT_TRUE((live.told == Octets{2, 2, 2, 2}));
    return recording;
}

auto kinds_of(Recording const& recording) -> std::vector<EntryKind>
{
    std::vector<EntryKind> kinds;
    size_t offset = Recording::first_offset();
    while (auto const entry = recording.entry_at(offset)) {
        kinds.push_back(entry->kind);
        offset = Recording::offset_after(offset, *entry);
    }
    return kinds;
}

auto error_of(Octets const& octets) -> std::error_code
{
    auto const parsed = Recording::parse(octets);
    return parsed ? std::error_code{} : parsed.error();
}

/// The octets of a recording of one configuration without octets, and one entry.
auto with_entry(uint8_t const kind, uint32_t const length, uint8_t const first_of_time, size_t const following) -> Octets
{
    Octets octets{'S', 'B', 'R', 'P', 0, 1};
    octets.insert(octets.end(), {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    octets.insert(octets.end(), {kind, uint8_t(length >> 24U), uint8_t(length >> 16U), uint8_t(length >> 8U), uint8_t(length)});
    octets.insert(octets.end(), {first_of_time, 0, 0, 0, 0, 0, 0, 5});
    octets.resize(octets.size() + following);
    return octets;
}

}  // namespace

TEST(replay_recording, entries_come_back_in_order_with_their_times)
{
    using enum EntryKind;
    auto const recording = recorded_run();
    std::vector<EntryKind> const expected{
        configuration, tick, random, sent, result, tick, tick, random, sent, result, arrived, arrived, changed, concluded};
    EXPECT_TRUE(kinds_of(recording) == expected);
    auto const first = recording.entry_at(Recording::first_offset()).value();
    auto const second = recording.entry_at(Recording::offset_after(Recording::first_offset(), first)).value();
    EXPECT_TRUE(std::ranges::equal(first.octets, Octets{7}));
    EXPECT_TRUE(second.time == 1ms);
    EXPECT_FALSE(recording.full());
}

TEST(replay_recording, a_recording_has_a_capacity_that_holds_its_header)
{
    EXPECT_TRUE(Recording::create(5).error() == ReplayError::invalid_capacity);
    EXPECT_TRUE(Recording::create(Recording::MAX_OCTETS + 1).error() == ReplayError::invalid_capacity);
    EXPECT_TRUE(Recording::create(6).has_value());
}

TEST(replay_recording, a_full_recording_keeps_the_start_and_takes_nothing_more)
{
    auto recording = Recording::create(6 + 13 + 13 + 1).value();
    EXPECT_TRUE(recording.add(EntryKind::configuration, 0ns));
    EXPECT_FALSE(recording.full());
    EXPECT_FALSE(recording.add(EntryKind::arrived, 1ns, Octets{1, 2}));
    EXPECT_TRUE(recording.full());
    // This one would fit. It came after one that is missing.
    EXPECT_FALSE(recording.add(EntryKind::tick, 2ns));
    EXPECT_EQ(kinds_of(recording).size(), 1U);
}

TEST(replay_recording, an_entry_whose_header_does_not_fit_is_refused)
{
    auto recording = Recording::create(6 + 12).value();
    EXPECT_FALSE(recording.add(EntryKind::configuration, 0ns));
    EXPECT_EQ(recording.octets().size(), 6U);
}

TEST(replay_recording, an_entry_fits_to_the_last_octet)
{
    auto recording = Recording::create(6 + 13 + 2).value();
    EXPECT_TRUE(recording.add(EntryKind::configuration, 0ns, Octets{1, 2}));
    EXPECT_EQ(recording.octets().size(), 21U);
}

TEST(replay_recording, what_could_not_be_read_back_is_not_recorded)
{
    auto recording = Recording::create(100'000).value();
    EXPECT_FALSE(recording.add(EntryKind::tick, -1ns));
    EXPECT_TRUE(recording.full());
    auto other = Recording::create(100'000).value();
    EXPECT_FALSE(other.add(EntryKind::arrived, 1ns, Octets(65'536)));
    auto third = Recording::create(100'000).value();
    EXPECT_TRUE(third.add(EntryKind::arrived, 1ns, Octets(65'535)));
}

TEST(replay_recording, the_octets_of_a_recording_are_that_recording)
{
    auto const recording = recorded_run();
    auto const parsed = Recording::parse(recording.octets()).value();
    EXPECT_TRUE(std::ranges::equal(parsed.octets(), recording.octets()));
    EXPECT_TRUE(parsed.full());
}

TEST(replay_recording, what_is_no_recording_is_refused)
{
    EXPECT_TRUE(error_of({}) == ReplayError::not_a_recording);
    EXPECT_TRUE(error_of({'S', 'B', 'R', 'P', 0}) == ReplayError::not_a_recording);
    EXPECT_TRUE(error_of({'S', 'B', 'R', 'Q', 0, 1}) == ReplayError::not_a_recording);
    EXPECT_TRUE(error_of({'S', 'B', 'R', 'P', 0, 2}) == ReplayError::unknown_version);
    EXPECT_FALSE(error_of({'S', 'B', 'R', 'P', 0, 1}));
}

TEST(replay_recording, an_entry_that_is_not_what_it_says_is_refused)
{
    EXPECT_FALSE(error_of(with_entry(3, 2, 0, 2)));
    // Longer than what is left, cut off in its header, and longer than an entry may be.
    EXPECT_TRUE(error_of(with_entry(3, 3, 0, 2)) == ReplayError::entry_too_long);
    EXPECT_TRUE(error_of(with_entry(3, 2, 0, 3)) == ReplayError::entry_too_long);
    EXPECT_TRUE(error_of(with_entry(3, 0xFFFF'FFFF, 0, 2)) == ReplayError::entry_too_long);
    EXPECT_TRUE(error_of(with_entry(3, 65'536, 0, 65'536)) == ReplayError::entry_too_long);
    // No such kind; a tick with octets; a result and a transition of a wrong length.
    EXPECT_TRUE(error_of(with_entry(0, 0, 0, 0)) == ReplayError::invalid_entry);
    EXPECT_TRUE(error_of(with_entry(2, 1, 0, 1)) == ReplayError::invalid_entry);
    EXPECT_TRUE(error_of(with_entry(5, 3, 0, 3)) == ReplayError::invalid_entry);
    EXPECT_TRUE(error_of(with_entry(129, 4, 0, 4)) == ReplayError::invalid_entry);
    EXPECT_TRUE(error_of(with_entry(2, 0, 0x80, 0)) == ReplayError::invalid_time);
    EXPECT_TRUE(error_of(with_entry(1, 0, 0, 0)) == ReplayError::misplaced_configuration);
    EXPECT_TRUE(
        error_of({'S', 'B', 'R', 'P', 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) == ReplayError::misplaced_configuration);
}

TEST(replay_recording, a_file_is_read_back_and_is_its_owners_alone)
{
    statusbar::test::TempDir const dir{"replay-test"};
    std::string const path = (dir.path() / "run.replay").string();
    auto const recording = recorded_run();
    EXPECT_TRUE(recording.save(path).has_value());
    auto const loaded = Recording::load(path).value();
    EXPECT_TRUE(std::ranges::equal(loaded.octets(), recording.octets()));
    using std::filesystem::perms;
    EXPECT_TRUE((std::filesystem::status(path).permissions() & (perms::group_all | perms::others_all)) == perms::none);
    EXPECT_FALSE(Recording::load((dir.path() / "none").string()).has_value());
}

TEST(replay_replay, the_same_logic_does_the_same)
{
    auto const recording = recorded_run();
    Replay replay{recording};
    EXPECT_TRUE(std::ranges::equal(replay.configuration(), Octets{7}));
    ReplayedOutside outside{replay};
    Asker asker{outside, 10ms};
    run(replay, asker);
    EXPECT_FALSE(replay.difference().has_value());
    EXPECT_TRUE(replay.is_complete());
    EXPECT_TRUE(asker.answered_);
    // The send that failed on the day fails in the replay.
    EXPECT_EQ(asker.failures_, 1);
}

TEST(replay_replay, logic_that_does_something_too_soon_is_found_where_it_did)
{
    auto const recording = recorded_run();
    Replay replay{recording};
    ReplayedOutside outside{replay};
    Asker asker{outside, 5ms};
    run(replay, asker);
    EXPECT_FALSE(replay.is_complete());
    auto const& difference = replay.difference().value();
    EXPECT_EQ(difference.index, 6U);
    EXPECT_EQ(difference.to_string(), "entry 6 at 11000000 ns: recorded a tick, and the logic came with random octets");
}

TEST(replay_replay, logic_that_does_nothing_where_it_did_something_is_found)
{
    auto const recording = recorded_run();
    Replay replay{recording};
    ReplayedOutside outside{replay};
    Asker asker{outside, 11ms};
    run(replay, asker);
    EXPECT_EQ(replay.difference().value().to_string(), "entry 7 at 11000000 ns: recorded random octets, and the logic did nothing");
}

TEST(replay_replay, a_packet_that_is_not_the_same_is_found_with_the_octet)
{
    auto const recording = recorded_run();
    Replay replay{recording};
    (void)replay.prompt();
    std::array<uint8_t, 4> number{};
    replay.random(number);
    EXPECT_TRUE((number == std::array<uint8_t, 4>{1, 1, 1, 1}));
    replay.did(EntryKind::sent, Octets{1, 1, 3, 1, 5});
    EXPECT_EQ(
        replay.difference().value().to_string(),
        "entry 3 at 1000000 ns: recorded a packet sent of 4 octets, and the logic's has 5 and differs at octet 2");
    // The first difference stays, and nothing more is given out.
    replay.did(EntryKind::changed, Octets{1, 2, 3});
    EXPECT_EQ(replay.difference().value().index, 3U);
    EXPECT_FALSE(replay.prompt().has_value());
    EXPECT_FALSE(replay.result());
    replay.random(number);
    EXPECT_TRUE((number == std::array<uint8_t, 4>{}));
}

TEST(replay_replay, the_same_octets_of_another_kind_are_a_difference)
{
    auto recording = Recording::create(100).value();
    EXPECT_TRUE(recording.add(EntryKind::configuration, 0ns));
    EXPECT_TRUE(recording.add(EntryKind::sent, 1ns, Octets{1, 2, 3}));
    Replay replay{recording};
    replay.did(EntryKind::changed, Octets{1, 2, 3});
    EXPECT_EQ(
        replay.difference().value().to_string(), "entry 1 at 1 ns: recorded a packet sent, and the logic came with a transition");
}

TEST(replay_replay, random_octets_of_another_length_are_a_difference)
{
    auto const recording = recorded_run();
    Replay replay{recording};
    (void)replay.prompt();
    std::array<uint8_t, 3> number{1, 1, 1};
    replay.random(number);
    EXPECT_EQ(replay.difference().value().index, 2U);
    EXPECT_FALSE(replay.is_complete());
    EXPECT_TRUE((number == std::array<uint8_t, 3>{}));
}

TEST(replay_replay, a_recording_cut_off_after_any_entry_replays_without_a_difference)
{
    auto const whole = recorded_run();
    size_t offset = Recording::first_offset();
    size_t cuts = 0;
    while (auto const entry = whole.entry_at(offset)) {
        offset = Recording::offset_after(offset, *entry);
        auto const part = Recording::parse(whole.octets().first(offset)).value();
        Replay replay{part};
        ReplayedOutside outside{replay};
        Asker asker{outside, 10ms};
        run(replay, asker);
        EXPECT_TRUE(replay.is_complete());
        ++cuts;
    }
    EXPECT_EQ(cuts, 14U);
}

TEST(replay_error, every_reason_has_words)
{
    for (int value = 1; value <= static_cast<int>(ReplayError::misplaced_configuration); ++value) {
        EXPECT_NE(replay_error_category().message(value), "unknown replay error");
    }
    EXPECT_EQ(replay_error_category().message(99), "unknown replay error");
}

TEST_MAIN(statusbar_replay, replay_test)
