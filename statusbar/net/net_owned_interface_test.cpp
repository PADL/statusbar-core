// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Tests for OwnedInterface: frames an owner delivers reach each receiving
/// context of their ethertype, signals rise and fall with what a context
/// holds, frames are held in the owner's pool blocks, and the slots,
/// blocks and queues count what they cannot hold. No socket, descriptor or
/// clock: the owner's functions and pools are the test's.

#include "statusbar/net/net_owned_interface.hpp"

#include "statusbar/net/net_error.hpp"
#include "statusbar/test/test.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <vector>

using namespace statusbar;
using namespace statusbar::net;

namespace {

constexpr uint16_t AVTP = 0x22F0;
constexpr uint16_t MSRP = 0x22EA;

/// The owner, as a test sees it: descriptors numbered from 10, each one's
/// readiness, the frames sent and the blocks they came in, and its pools:
/// enough small blocks for every slot, and a few large ones.
struct Owner
{
    int next_fd{10};
    std::map<int, bool> raised;
    std::vector<std::vector<uint8_t>> sent;
    std::vector<uint8_t const*> sent_blocks;
    bool refuse{false};
    mem::PoolClassStorage<128, OwnedInterface::POOL_FRAMES> small_storage;
    mem::PoolClassStorage<OwnedInterface::FRAME_OCTETS, 2> large_storage;
    mem::PoolClass small = small_storage.pool_class();
    mem::PoolClass large = large_storage.pool_class();
    std::array<mem::PoolClass*, 2> classes{&small, &large};
    mem::Pools pools{classes};

    [[nodiscard]] auto blocks_in_use() const -> size_t { return small.in_use() + large.in_use(); }
};

[[nodiscard]] auto config_for(Owner& owner) -> OwnedInterfaceConfig
{
    return OwnedInterfaceConfig{
        .address = ieee::Eui48{0x02, 0x80, 0xE1, 0x00, 0x00, 0x01},
        .interface_index = 1,
        .frames = &owner.pools,
        .send = [&owner](mem::PoolBlock&& block, size_t const length) -> Status {
            auto const f = block.bytes().first(length);
            owner.sent.emplace_back(f.begin(), f.end());
            owner.sent_blocks.push_back(block.bytes().data());
            return owner.refuse ? failure(NetError::send_failed) : success();
        },
        .open_signal = [&owner]() -> StatusValue<int> { return owner.next_fd++; },
        .raise = [&owner](int const fd) { owner.raised[fd] = true; },
        .lower = [&owner](int const fd) { owner.raised[fd] = false; },
        .close_signal = [&owner](int const fd) { owner.raised.erase(fd); },
    };
}

[[nodiscard]] auto frame(uint16_t const ethertype, uint8_t const first_payload, uint8_t const mark) -> std::vector<uint8_t>
{
    std::vector<uint8_t> f(64, mark);
    f[12] = static_cast<uint8_t>(ethertype >> 8);
    f[13] = static_cast<uint8_t>(ethertype & 0xFF);
    f[14] = first_payload;
    return f;
}

[[nodiscard]] auto tagged(uint16_t const ethertype, uint8_t const first_payload) -> std::vector<uint8_t>
{
    std::vector<uint8_t> f(64, 0);
    f[12] = 0x81;
    f[14] = 0x60;
    f[15] = 0x02;
    f[16] = static_cast<uint8_t>(ethertype >> 8);
    f[17] = static_cast<uint8_t>(ethertype & 0xFF);
    f[18] = first_payload;
    return f;
}

[[nodiscard]] auto taken(OwnedInterface& owned, int const fd) -> std::optional<size_t>
{
    std::array<uint8_t, OwnedInterface::FRAME_OCTETS> into{};
    auto const got = owned.take(fd, into);
    return got ? *got : std::nullopt;
}

}  // namespace

TEST(owned_interface, nothing_opens_before_the_owner_configures_it)
{
    OwnedInterface owned;
    auto const fd = owned.open(AVTP, false);
    EXPECT_FALSE(fd.has_value());
    EXPECT_EQ(fd.error(), make_error_code(NetError::not_connected));
}

TEST(owned_interface, before_configure_the_address_and_index_are_zero)
{
    OwnedInterface const owned;
    EXPECT_FALSE(owned.configured());
    EXPECT_EQ(owned.address(), ieee::Eui48{});
    EXPECT_EQ(owned.interface_index(), 0);
}

TEST(owned_interface, descriptor_zero_is_a_context_and_a_closed_one_is_not)
{
    Owner owner;
    owner.next_fd = 0;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    // No context is open yet: descriptor 0 names none of them.
    EXPECT_EQ(owned.take(0, std::span<uint8_t>{}).error(), make_error_code(NetError::not_connected));
    int const a = *owned.open(AVTP, false);
    EXPECT_EQ(a, 0);
    int const b = *owned.open(AVTP, false);  // another slot: descriptor 0's is taken
    EXPECT_EQ(owned.deliver(frame(AVTP, 0xFA, 1)), 2u);
    EXPECT_TRUE(owner.raised[a] && owner.raised[b]);
    owned.close(b);
    owned.close(a);
    EXPECT_EQ(owned.take(a, std::span<uint8_t>{}).error(), make_error_code(NetError::not_connected));
    EXPECT_EQ(owned.deliver(frame(AVTP, 0xFA, 2)), 0u);
}

TEST(owned_interface, each_receiving_context_of_the_ethertype_gets_a_copy)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    int const a = *owned.open(AVTP, false);
    int const b = *owned.open(AVTP, false);
    int const m = *owned.open(MSRP, false);
    EXPECT_EQ(owned.deliver(frame(AVTP, 0xFA, 1)), 2u);
    EXPECT_TRUE(owner.raised[a] && owner.raised[b]);
    EXPECT_FALSE(owner.raised[m]);
    EXPECT_EQ(owned.frames_held(), 1u);
}

TEST(owned_interface, a_send_only_context_gets_nothing)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    int const t = *owned.open(AVTP, true);
    EXPECT_EQ(owned.deliver(frame(AVTP, 0xFA, 1)), 0u);
    EXPECT_FALSE(owner.raised[t]);
    EXPECT_EQ(owned.counters().unwanted, 1u);
}

TEST(owned_interface, a_tagged_frame_is_matched_by_the_ethertype_after_its_tag)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    int const a = *owned.open(AVTP, false);
    EXPECT_EQ(owned.deliver(tagged(AVTP, 0x02)), 1u);
    EXPECT_TRUE(owner.raised[a]);
}

TEST(owned_interface, frames_come_out_oldest_first_and_the_signal_falls_when_empty)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    int const a = *owned.open(AVTP, false);
    (void)owned.deliver(frame(AVTP, 0xFA, 1));  // the count is tested elsewhere
    (void)owned.deliver(frame(AVTP, 0xFA, 2));  // and here
    std::array<uint8_t, OwnedInterface::FRAME_OCTETS> into{};
    EXPECT_EQ(**owned.take(a, into), 64u);
    EXPECT_EQ(into[20], 1u);
    EXPECT_TRUE(owner.raised[a]);
    EXPECT_EQ(**owned.take(a, into), 64u);
    EXPECT_EQ(into[20], 2u);
    EXPECT_FALSE(owner.raised[a]);
    EXPECT_FALSE(taken(owned, a).has_value());
}

TEST(owned_interface, a_frame_is_held_until_every_context_given_it_has_taken_it)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    int const a = *owned.open(AVTP, false);
    int const b = *owned.open(AVTP, false);
    (void)owned.deliver(frame(AVTP, 0xFA, 1));  // two copies, tested elsewhere
    EXPECT_TRUE(taken(owned, a).has_value());
    EXPECT_EQ(owned.frames_held(), 1u);
    EXPECT_TRUE(taken(owned, b).has_value());
    EXPECT_EQ(owned.frames_held(), 0u);
}

TEST(owned_interface, a_subtype_filter_narrows_what_a_context_takes)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    int const adp = *owned.open(AVTP, false);
    std::array<uint8_t, 1> const only_adp{0xFA};
    EXPECT_TRUE(owned.set_subtypes(adp, only_adp).has_value());
    EXPECT_EQ(owned.deliver(frame(AVTP, 0xFB, 1)), 0u);
    EXPECT_EQ(owned.deliver(frame(AVTP, 0xFA, 1)), 1u);
    EXPECT_FALSE(owned.set_subtypes(adp, std::span<uint8_t const>{}).has_value());
}

TEST(owned_interface, a_full_queue_and_a_full_pool_are_counted)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    (void)*owned.open(AVTP, false);  // the context is reached by delivery only
    for (size_t i = 0; i < OwnedInterface::QUEUE + 2; ++i) {
        (void)owned.deliver(frame(AVTP, 0xFA, static_cast<uint8_t>(i)));  // the counts are checked below
    }
    EXPECT_EQ(owned.counters().delivered, static_cast<uint32_t>(OwnedInterface::QUEUE));
    EXPECT_EQ(owned.counters().queue_full, 2u);
    EXPECT_EQ(owned.frames_held(), OwnedInterface::QUEUE);
}

TEST(owned_interface, the_pool_runs_out_before_the_queues_when_contexts_are_many)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    (void)*owned.open(AVTP, false);  // two contexts of different ethertypes,
    (void)*owned.open(MSRP, false);  // each with a queue of its own
    for (size_t i = 0; i < OwnedInterface::QUEUE; ++i) {
        (void)owned.deliver(frame(AVTP, 0xFA, 1));  // the counts are checked below
        (void)owned.deliver(frame(MSRP, 0x00, 1));  // and here
    }
    EXPECT_EQ(owned.frames_held(), OwnedInterface::POOL_FRAMES);
    EXPECT_EQ(owned.deliver(frame(AVTP, 0xFA, 1)), 0u);
    EXPECT_EQ(owned.counters().queue_full, 1u);
    EXPECT_EQ(owned.frames_peak(), OwnedInterface::POOL_FRAMES);
    EXPECT_EQ(owner.blocks_in_use(), OwnedInterface::POOL_FRAMES);
}

TEST(owned_interface, a_frame_is_held_in_the_smallest_block_that_fits_and_given_back_when_taken)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    int const a = *owned.open(AVTP, false);
    std::vector<uint8_t> large = frame(AVTP, 0xFB, 3);
    large.resize(600, 3);
    (void)owned.deliver(frame(AVTP, 0xFA, 1));  // the counts are tested elsewhere
    (void)owned.deliver(large);                 // and here
    EXPECT_EQ(owner.small.in_use(), 1u);
    EXPECT_EQ(owner.large.in_use(), 1u);
    EXPECT_TRUE(taken(owned, a).has_value());
    EXPECT_EQ(owner.small.in_use(), 0u);
    EXPECT_EQ(taken(owned, a), std::optional<size_t>{600});
    EXPECT_EQ(owner.blocks_in_use(), 0u);
}

TEST(owned_interface, a_block_handed_over_is_read_where_it_is)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    int const a = *owned.open(AVTP, false);
    int const b = *owned.open(AVTP, false);
    mem::PoolBlock block = mem::PoolBlock::allocate(owner.pools, 64);
    auto const f = frame(AVTP, 0xFA, 7);
    std::ranges::copy(f, block.bytes().begin());
    uint8_t const* const where = block.bytes().data();
    size_t const took = owned.deliver(std::move(block), f.size());
    EXPECT_EQ(took, 2u);
    auto const seen = owned.oldest(a);
    auto const held = seen.value_or(std::nullopt).value_or(std::span<uint8_t const>{});
    EXPECT_EQ(held.data(), where);
    EXPECT_EQ(held.size(), f.size());
    owned.pop(a);
    EXPECT_EQ(owner.blocks_in_use(), 1u);  // b still holds it
    owned.pop(b);
    EXPECT_EQ(owner.blocks_in_use(), 0u);
    EXPECT_FALSE(*owned.oldest(b));
}

TEST(owned_interface, a_block_no_context_wants_is_given_back)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    (void)*owned.open(MSRP, false);  // wants no AVTP
    mem::PoolBlock block = mem::PoolBlock::allocate(owner.pools, 64);
    std::ranges::copy(frame(AVTP, 0xFA, 1), block.bytes().begin());
    size_t const took = owned.deliver(std::move(block), 64);
    EXPECT_EQ(took, 0u);
    EXPECT_EQ(owner.blocks_in_use(), 0u);
    EXPECT_EQ(owned.counters().unwanted, 1u);
}

TEST(owned_interface, a_frame_that_finds_no_block_is_counted)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    (void)*owned.open(AVTP, false);  // the context is reached by delivery only
    std::vector<uint8_t> large = frame(AVTP, 0xFB, 3);
    large.resize(1000, 3);
    (void)owned.deliver(large);  // the two large blocks
    (void)owned.deliver(large);
    EXPECT_EQ(owned.deliver(large), 0u);
    EXPECT_EQ(owned.counters().pool_full, 1u);
    EXPECT_EQ(owner.pools.counters().failures.load(), 1u);
}

TEST(owned_interface, a_frame_with_no_pools_configured_is_counted)
{
    Owner owner;
    OwnedInterface owned;
    auto config = config_for(owner);
    config.frames = nullptr;
    owned.configure(std::move(config));
    (void)*owned.open(AVTP, false);  // the context is reached by delivery only
    EXPECT_EQ(owned.deliver(frame(AVTP, 0xFA, 1)), 0u);
    EXPECT_EQ(owned.counters().pool_full, 1u);
    EXPECT_FALSE(owned.send(frame(AVTP, 0xFA, 1)).has_value());
    EXPECT_EQ(owned.counters().send_refused, 1u);
}

TEST(owned_interface, a_block_sent_goes_to_the_owner_as_it_is)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    mem::PoolBlock block = owned.block_for(64);
    EXPECT_TRUE(static_cast<bool>(block));
    std::ranges::copy(frame(AVTP, 0xFA, 9), block.bytes().begin());
    uint8_t const* const where = block.bytes().data();
    EXPECT_TRUE(owned.send(std::move(block), 64).has_value());
    EXPECT_EQ(owner.sent_blocks.size(), 1u);
    EXPECT_EQ(owner.sent_blocks[0], where);
    EXPECT_EQ(owner.sent[0][20], 9u);
    EXPECT_EQ(owner.blocks_in_use(), 0u);                            // the owner's send let it go
    EXPECT_FALSE(owned.send(owned.block_for(64), 200).has_value());  // longer than its block
}

TEST(owned_interface, closing_a_context_gives_back_the_frames_it_held)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    int const a = *owned.open(AVTP, false);
    (void)owned.deliver(frame(AVTP, 0xFA, 1));  // held by the context
    owned.close(a);
    EXPECT_EQ(owned.frames_held(), 0u);
    EXPECT_FALSE(owner.raised.contains(a));
    EXPECT_EQ(owned.take(a, std::span<uint8_t>{}).error(), make_error_code(NetError::not_connected));
}

TEST(owned_interface, a_send_goes_to_the_owner_and_a_refusal_is_counted)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    EXPECT_TRUE(owned.send(frame(AVTP, 0xFA, 1)).has_value());
    owner.refuse = true;
    EXPECT_FALSE(owned.send(frame(AVTP, 0xFA, 1)).has_value());
    EXPECT_EQ(owner.sent.size(), 2u);
    EXPECT_EQ(owned.counters().sent, 1u);
    EXPECT_EQ(owned.counters().send_refused, 1u);
    EXPECT_EQ(owner.blocks_in_use(), 0u);
}

TEST(owned_interface, a_frame_too_short_or_too_long_is_not_delivered)
{
    Owner owner;
    OwnedInterface owned;
    owned.configure(config_for(owner));
    (void)*owned.open(AVTP, false);  // a context that would take either
    EXPECT_EQ(owned.deliver(std::vector<uint8_t>(10, 0)), 0u);
    EXPECT_EQ(owned.deliver(std::vector<uint8_t>(OwnedInterface::FRAME_OCTETS + 1, 0)), 0u);
}

TEST_MAIN(statusbar_net, net_owned_interface_test)
