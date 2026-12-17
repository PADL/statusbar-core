// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// AnyEthernetPort and RawnetPort.
//
// The loopback tests need CAP_NET_RAW (AF_PACKET on Linux, /dev/bpf on
// macOS). Unprivileged they SKIP(), which the runner counts apart from the
// passes: a silent skip would read as one.

#include "statusbar/net/net_any_ethernet_port.hpp"

#include "statusbar/buffer/span_utils.hpp"
#include "statusbar/ieee/ieee.hpp"
#include "statusbar/net/net_error.hpp"
#include "statusbar/test/test.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <thread>
#include <vector>

using namespace statusbar;
using namespace statusbar::net;

namespace {

constexpr uint16_t AVTP = 0x22F0;

#if defined(__APPLE__)
constexpr char const* LOOPBACK = "lo0";
#else
constexpr char const* LOOPBACK = "lo";
#endif

}  // namespace

TEST(any_ethernet_port, backend_names_round_trip)
{
    for (size_t i = 0; i < ETHERNET_BACKEND_NAMES.size(); ++i) {
        auto const parsed = parse_ethernet_backend(ETHERNET_BACKEND_NAMES[i]);
        EXPECT_TRUE(parsed.has_value());
        EXPECT_EQ(static_cast<size_t>(*parsed), i);
        EXPECT_EQ(ethernet_backend_name(*parsed), ETHERNET_BACKEND_NAMES[i]);
    }
    EXPECT_EQ(ethernet_backend_name(EthernetBackend::rawnet), std::string_view{"rawnet"});
    EXPECT_EQ(ethernet_backend_name(EthernetBackend::xdp), std::string_view{"xdp"});
}

TEST(any_ethernet_port, a_name_that_is_not_a_backend_is_refused)
{
    EXPECT_FALSE(parse_ethernet_backend("").has_value());
    EXPECT_FALSE(parse_ethernet_backend("XDP").has_value());
    EXPECT_FALSE(parse_ethernet_backend("packet").has_value());
    EXPECT_FALSE(parse_ethernet_backend("rawnet ").has_value());
}

TEST(any_ethernet_port, a_closed_port_is_closed_in_every_answer)
{
    AnyEthernetPort port;
    EXPECT_FALSE(port.valid());
    EXPECT_EQ(port.fd(), -1);
    EXPECT_FALSE(port.backend().has_value());
    EXPECT_FALSE(port.tx_rx_independent());
    EXPECT_FALSE(port.honours_launch_time());
    auto const reached = port.untimed_frames_reach({.bound_queue = 9});
    EXPECT_TRUE(reached.has_value() && (!reached->has_value()));  // nothing asked of interface 0
    EXPECT_EQ(port.describe(), std::string{"closed"});
    EXPECT_EQ(port.interface_index(), 0U);
    EXPECT_FALSE(port.hardware_address().is_set());

    auto const tx = port.tx_start();
    EXPECT_FALSE(tx.has_value());
    EXPECT_EQ(tx.error(), make_error_code(NetError::not_connected));
    auto const rx = port.rx_start();
    EXPECT_FALSE(rx.has_value());
    auto const rx_told = port.rx_start(RxTimePoint{RxClock::duration{5}});
    EXPECT_FALSE(rx_told.has_value());
    EXPECT_EQ(rx_told.error(), make_error_code(NetError::not_connected));
    EXPECT_FALSE(port.tx_flush().has_value());
    EXPECT_FALSE(port.end_cycle().has_value());
    port.begin_cycle();  // nothing to do, and nothing to crash on
    EXPECT_FALSE(port.join_multicast(ieee::Eui48{}).has_value());
    EXPECT_FALSE(port.leave_multicast(ieee::Eui48{}).has_value());
}

TEST(any_ethernet_port, rawnet_refuses_an_empty_interface_and_ethertype_zero_without_opening_anything)
{
    AnyEthernetPort port;
    auto const no_interface = port.open(EthernetBackend::rawnet, {.interface_name = "", .ethertype = AVTP});
    EXPECT_FALSE(no_interface.has_value());
    EXPECT_EQ(no_interface.error(), make_error_code(NetError::invalid_argument));
    EXPECT_FALSE(port.backend().has_value());

    auto const no_ethertype = port.open(EthernetBackend::rawnet, {.interface_name = LOOPBACK, .ethertype = 0});
    EXPECT_FALSE(no_ethertype.has_value());
    EXPECT_EQ(no_ethertype.error(), make_error_code(NetError::invalid_argument));
    EXPECT_FALSE(port.valid());
}

TEST(rawnet_port, a_handle_that_was_never_handed_out_is_refused)
{
    RawnetPort port;
    EXPECT_FALSE(port.valid());
    EXPECT_EQ(port.tx_cancel(0).error(), make_error_code(NetError::invalid_handle));
    EXPECT_EQ(port.rx_release(RawnetPort::RX_SLOTS).error(), make_error_code(NetError::invalid_handle));
    EXPECT_EQ(port.tx_start().error(), make_error_code(NetError::not_connected));
    EXPECT_EQ(port.rx_start().error(), make_error_code(NetError::not_connected));
    EXPECT_EQ(port.tx_commit(0, 64).error(), make_error_code(NetError::not_connected));
}

#if defined(__linux__)

namespace {

[[nodiscard]] auto open_rawnet(AnyEthernetPort& port) -> bool
{
    return port.open(EthernetBackend::rawnet, {.interface_name = LOOPBACK, .ethertype = AVTP}).has_value();
}

}  // namespace

// Linux only, like the rawnet loopback tests: macOS's lo0 is DLT_NULL, not
// Ethernet, so a BPF on it does not carry the frames this port builds.
TEST(any_ethernet_port, rawnet_round_trips_a_frame_on_loopback)
{
    AnyEthernetPort port;
    if (!open_rawnet(port)) {
        SKIP("needs CAP_NET_RAW (raw socket open refused)");
    }
    EXPECT_TRUE(port.valid());
    EXPECT_TRUE(port.backend().has_value());
    EXPECT_TRUE(*port.backend() == EthernetBackend::rawnet);
    EXPECT_TRUE(port.tx_rx_independent());
    EXPECT_TRUE(port.fd() >= 0);
    EXPECT_EQ(port.describe(), std::string{"rawnet (AF_PACKET, two sockets)"});

    ieee::Eui48 const group{0x91, 0xE0, 0xF0, 0x00, 0x0E, 0x80};
    EXPECT_TRUE(port.join_multicast(group).has_value());

    // One frame: untagged header, then a payload that identifies it.
    std::array<uint8_t, 48> payload{};
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>(0xA0 + i);
    }
    auto slot = port.tx_start();
    EXPECT_TRUE(slot.has_value());
    ieee::EthernetFrame header{};
    header.dest_mac = group;
    header.src_mac = port.hardware_address();
    header.ethertype = AVTP;
    auto const header_length = ieee::store_unchecked(slot->buffer, header);
    EXPECT_EQ(header_length, size_t{14});
    span_copy(slot->buffer.subspan(header_length, payload.size()), make_const_span(payload));
    EXPECT_TRUE(port.tx_commit(slot->handle, header_length + payload.size()).has_value());
    EXPECT_TRUE(port.tx_flush().has_value());

    // Loopback may deliver more than one copy; find ours.
    bool found = false;
    for (int attempt = 0; attempt < 200 && !found; ++attempt) {
        auto rx = port.rx_start();
        EXPECT_TRUE(rx.has_value());
        if (!rx.has_value()) {
            break;
        }
        if (!rx->has_value()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            continue;
        }
        auto const& frame = (*rx)->buffer;
        if (frame.size() == 14 + payload.size() && frame[12] == 0x22 && frame[13] == 0xF0 &&
            std::equal(payload.begin(), payload.end(), frame.begin() + 14)) {
            ieee::EthernetFrame seen{};
            (void)ieee::load_unchecked(frame, &seen);
            EXPECT_TRUE(seen.dest_mac == group);
            EXPECT_FALSE(seen.vlan_tag.is_set());
            found = true;
        }
        EXPECT_TRUE(port.rx_release((*rx)->handle).has_value());
    }
    EXPECT_TRUE(found);
    EXPECT_TRUE(port.leave_multicast(group).has_value());

    // Every TX slot came back: the pool can hand out all of them again.
    for (size_t i = 0; i < RawnetPort::TX_SLOTS; ++i) {
        auto s = port.tx_start();
        EXPECT_TRUE(s.has_value());
        if (s.has_value()) {
            EXPECT_TRUE(port.tx_cancel(s->handle).has_value());
        }
    }
    port.close();
    EXPECT_FALSE(port.valid());
    EXPECT_FALSE(port.backend().has_value());
}

TEST(any_ethernet_port, an_mmap_slot_given_back_is_the_next_one_handed_out)
{
    // The kernel sends an AF_PACKET TX ring in order and stops at the first
    // slot that is not a send request. A cancelled slot left behind the
    // index is therefore a hole that holds every frame committed after it
    // until the index has gone round the ring: a talker that cancels a slot
    // whenever it has nothing to send would stall its TX for a whole ring.
    MmapContext port;
    auto const status = port.open({.interface_name = LOOPBACK, .ethertype = AVTP, .tx_queue_size = 4});
    if (!status.has_value()) {
        SKIP("needs CAP_NET_RAW (AF_PACKET open refused)");
    }
    auto const first = port.tx_start();
    EXPECT_TRUE(first.has_value());
    if (!first.has_value()) {
        return;
    }
    EXPECT_TRUE(port.tx_cancel(first->handle).has_value());

    // The slot given back is the one handed out next: no hole.
    auto const again = port.tx_start();
    EXPECT_TRUE(again.has_value());
    if (again.has_value()) {
        EXPECT_EQ(again->handle, first->handle);
        EXPECT_TRUE(port.tx_cancel(again->handle).has_value());
        // Only the slot last handed out, and only once.
        EXPECT_FALSE(port.tx_cancel(again->handle).has_value());
    }
    port.close();
}

#endif  // __linux__

// A test port carries frames in process: TX is captured with its launch time,
// injected RX comes back, groups are joined and left, and no backend is named.
TEST(any_ethernet_port, a_test_port_captures_tx_and_returns_injected_rx)
{
    AnyEthernetPort port;
    EXPECT_TRUE(port.open_test({.hardware_address = ieee::Eui48{0x02, 0, 0, 0, 0, 1}}).has_value());
    EXPECT_TRUE(port.valid());
    EXPECT_FALSE(port.backend().has_value());
    EXPECT_FALSE(port.tx_rx_independent());
    EXPECT_FALSE(port.honours_launch_time());
    auto const reached = port.untimed_frames_reach({.priority = 3});
    EXPECT_TRUE(reached.has_value() && (!reached->has_value()));  // in process: no interface's queues
    EXPECT_TRUE(port.describe().starts_with("test"));
    auto const slot = port.tx_start(1234);
    EXPECT_TRUE(slot.has_value());
    EXPECT_TRUE(slot.has_value() && port.tx_commit(slot->handle, 60).has_value());
    auto* const test = port.as<TestPortContext>();
    auto const sent = test->pop_tx();
    EXPECT_EQ(sent.has_value() ? sent->frame.size() : 0, size_t{60});
    EXPECT_EQ(sent.has_value() ? sent->launch_time_ns : 0, int64_t{1234});

    std::array<uint8_t, 64> const frame{0xAA};
    EXPECT_TRUE(test->inject_rx(frame).has_value());
    auto const received = port.rx_start(RxTimePoint{RxClock::duration{5}});
    auto const rx = received.value_or(std::nullopt);
    EXPECT_EQ(rx.has_value() ? rx->buffer[0] : 0, uint8_t{0xAA});
    EXPECT_EQ(rx.has_value() ? rx->timestamp_ns : 0, int64_t{5});
    EXPECT_TRUE(rx.has_value() && port.rx_release(rx->handle).has_value());

    ieee::Eui48 const group{0x91, 0xE0, 0xF0, 0, 0, 1};
    EXPECT_TRUE(port.join_multicast(group).has_value());
    EXPECT_EQ(test->joined_multicast_groups().size(), size_t{1});
    EXPECT_TRUE(port.leave_multicast(group).has_value());
    EXPECT_TRUE(test->joined_multicast_groups().empty());
}

// A test port counts its flushes and cycles, and a refused commit sends
// nothing and gives its slot back.
TEST(any_ethernet_port, a_test_port_counts_flushes_and_cycles_and_can_refuse_commits)
{
    AnyEthernetPort port;
    EXPECT_TRUE(port.open_test({.hardware_address = ieee::Eui48{0x02, 0, 0, 0, 0, 1}, .frame_pool_size = 1}).has_value());
    auto* const test = port.as<TestPortContext>();
    port.begin_cycle();
    EXPECT_TRUE(port.tx_flush().has_value());
    EXPECT_TRUE(port.end_cycle().has_value());
    EXPECT_EQ(test->tx_flushes(), size_t{1});
    EXPECT_EQ(test->cycles_begun(), size_t{1});
    EXPECT_EQ(test->cycles_ended(), size_t{1});

    test->refuse_commits(true);
    auto const refused = port.tx_start(0);
    EXPECT_TRUE(refused.has_value());
    EXPECT_FALSE(refused.has_value() && port.tx_commit(refused->handle, 60).has_value());
    EXPECT_EQ(test->tx_pending(), size_t{0});
    test->refuse_commits(false);
    auto const accepted = port.tx_start(0);  // the one slot, given back by the refusal
    EXPECT_TRUE(accepted.has_value() && port.tx_commit(accepted->handle, 60).has_value());
    EXPECT_EQ(test->tx_pending(), size_t{1});
}

// A test port told an error refuses its commits with that error, until it is told to take them again;
// refuse_commits(true) after that refuses with send_failed as it always did.
TEST(any_ethernet_port, a_test_port_refuses_commits_with_the_error_it_is_given)
{
    AnyEthernetPort port;
    EXPECT_TRUE(port.open_test({.hardware_address = ieee::Eui48{0x02, 0, 0, 0, 0, 1}, .frame_pool_size = 1}).has_value());
    auto* const test = port.as<TestPortContext>();
    auto const commit = [&port]() -> Status {
        auto const slot = port.tx_start(0);
        return slot.has_value() ? port.tx_commit(slot->handle, 60) : Status{failure(slot.error())};
    };
    test->refuse_commits_with(NetError::would_block);
    EXPECT_TRUE(commit() == Status{failure(NetError::would_block)});
    test->refuse_commits_with(NetError::no_buffer_space);
    EXPECT_TRUE(commit() == Status{failure(NetError::no_buffer_space)});
    test->refuse_commits(true);
    EXPECT_TRUE(commit() == Status{failure(NetError::send_failed)});
    EXPECT_EQ(test->tx_pending(), size_t{0});
    test->refuse_commits(false);
    EXPECT_TRUE(commit().has_value());
    EXPECT_EQ(test->tx_pending(), size_t{1});
}

// A test port's joins and leaves go to a log its caller owns, which outlives
// the port: what a port left before it closed stays readable
TEST(any_ethernet_port, a_test_ports_membership_log_outlives_the_port)
{
    std::vector<TestPortContext::MembershipChange> log;
    ieee::Eui48 const group{0x91, 0xE0, 0xF0, 0, 0, 2};
    {
        AnyEthernetPort port;
        EXPECT_TRUE(port.open_test({.hardware_address = ieee::Eui48{0x02, 0, 0, 0, 0, 1}}).has_value());
        port.as<TestPortContext>()->record_memberships(&log);
        EXPECT_TRUE(port.join_multicast(group).has_value() && port.leave_multicast(group).has_value());
        port.close();
    }
    EXPECT_TRUE(
        (log ==
         std::vector<TestPortContext::MembershipChange>{{.group = group, .joined = true}, {.group = group, .joined = false}}));
}

// The pin path reaches the xdp backend: one outside bpffs is refused as
// such, before the interface is looked up or anything is attached.
TEST(any_ethernet_port, the_xdp_backend_accepts_the_pin_path)
{
    AnyEthernetPort port;
    auto const opened = port.open(
        EthernetBackend::xdp,
        AnyEthernetPortConfig{.interface_name = "lo", .ethertype = 0x22F0, .xdp_pin_path = "/tmp/statusbar-not-bpffs/lo"});
    EXPECT_FALSE(opened.has_value());
#if defined(__linux__) && defined(HAVE_XDP)
    if (!opened) {
        EXPECT_TRUE(opened.error() == XdpError::invalid_pin_path);
    }
#endif
    EXPECT_FALSE(port.valid());
}

// The one port config stands for a config per backend, and a caller that
// opens a backend itself gets the same translation the port applies.
TEST(any_ethernet_port, the_backend_configs_follow_the_one_port_config)
{
    AnyEthernetPortConfig const config{
        .interface_name = "eth7",
        .ethertype = AVTP,
        .priority = 3,
        .ring_size = 512,
        .xdp_queue_id = 2,
        .xdp_attach_mode = XdpAttachMode::generic,
        .xdp_bind_mode = XdpBindMode::copy,
        .xdp_tx_launch_time = true,
    };

    auto const rawnet = rawnet_config_from(config);
    EXPECT_EQ(rawnet.interface_name, std::string_view{"eth7"});
    EXPECT_EQ(rawnet.ethertype, AVTP);
    EXPECT_EQ(rawnet.priority, 3);

    auto const mmap = mmap_config_from(config);
    EXPECT_EQ(mmap.interface_name, std::string_view{"eth7"});
    EXPECT_EQ(mmap.ethertype, AVTP);
    EXPECT_EQ(mmap.priority, 3U);
    EXPECT_EQ(mmap.rx_queue_size, size_t{512});
    EXPECT_EQ(mmap.tx_queue_size, size_t{512});

    auto const xdp = xdp_config_from(config);
    EXPECT_EQ(xdp.interface_name, std::string_view{"eth7"});
    EXPECT_EQ(xdp.queue_id, 2U);
    EXPECT_EQ(xdp.rx_ring_size, size_t{512});
    EXPECT_EQ(xdp.tx_ring_size, size_t{512});
    EXPECT_EQ(xdp.fill_ring_size, size_t{1024});  // twice the ring: the NIC's side of it
    EXPECT_EQ(xdp.completion_ring_size, size_t{1024});
    EXPECT_TRUE(xdp.tx_launch_time);
    EXPECT_TRUE(xdp.attach_mode == XdpAttachMode::generic);
    EXPECT_TRUE(xdp.bind_mode == XdpBindMode::copy);
    EXPECT_TRUE(xdp.filter_rules.empty());  // none given: none handed on

    // A ring too large to double gets fill and completion sizes no ring can
    // have, which the xdp backend refuses at open.
    auto huge = config;
    huge.ring_size = (SIZE_MAX / 2) + 129;
    EXPECT_EQ(xdp_config_from(huge).fill_ring_size, SIZE_MAX);
    EXPECT_EQ(xdp_config_from(huge).completion_ring_size, SIZE_MAX);
    EXPECT_FALSE(detail::ring_sizes_fit(xdp_config_from(huge)));

    // A negative priority is "leave the socket's default", which mmap spells as 0.
    auto negative = config;
    negative.priority = -1;
    EXPECT_EQ(mmap_config_from(negative).priority, 0U);
    EXPECT_EQ(rawnet_config_from(negative).priority, -1);
}

TEST_MAIN(statusbar_net, net_any_ethernet_port_test)
