// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Tests for OwnedInterface: frames an owner delivers reach each receiving
/// context of their ethertype, signals rise and fall with what a context
/// holds, and the fixed pool and queues count what they cannot hold. No
/// socket, descriptor or clock: the owner's functions are the test's.

#include "statusbar/net/net_owned_interface.hpp"

#include "statusbar/net/net_error.hpp"
#include "statusbar/test/test.hpp"

#include <array>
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
/// readiness, and the frames sent.
struct Owner
{
    int next_fd{10};
    std::map<int, bool> raised;
    std::vector<std::vector<uint8_t>> sent;
    bool refuse{false};
};

[[nodiscard]] auto config_for(Owner& owner) -> OwnedInterfaceConfig
{
    return OwnedInterfaceConfig{
        .address = ieee::Eui48{0x02, 0x80, 0xE1, 0x00, 0x00, 0x01},
        .interface_index = 1,
        .send = [&owner](std::span<uint8_t const> const f) -> Status {
            owner.sent.emplace_back(f.begin(), f.end());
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
