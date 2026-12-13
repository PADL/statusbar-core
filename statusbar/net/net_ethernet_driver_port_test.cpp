// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Tests for EthernetDriverPort on a driver the test registers: frames go
/// to its send and come from its take, a lent buffer is not lent twice, and
/// refusals are counted. No network stack, descriptor or real clock.

#include "statusbar/net/net_ethernet_driver_port.hpp"

#include "statusbar/net/net_error.hpp"
#include "statusbar/test/test.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <span>
#include <vector>

using namespace statusbar;
using namespace statusbar::net;

namespace {

constexpr uint16_t AVTP = 0x22F0;

/// The driver, as a test sees it.
struct Driver
{
    std::vector<std::vector<uint8_t>> sent;
    std::deque<std::vector<uint8_t>> waiting;
    uint16_t asked_ethertype{0};
    bool refuse{false};
};

void register_driver(Driver& d)
{
    set_ethernet_driver(EthernetDriver{
        .address = ieee::Eui48{0x02, 0x80, 0xE1, 0x00, 0x00, 0x02},
        .interface_index = 1,
        .send = [&d](std::span<uint8_t const> const f) -> Status {
            d.sent.emplace_back(f.begin(), f.end());
            return d.refuse ? failure(NetError::send_failed) : success();
        },
        .take = [&d](uint16_t const ethertype, std::span<uint8_t> const into) -> std::optional<DriverFrame> {
            d.asked_ethertype = ethertype;
            if (d.waiting.empty()) {
                return std::nullopt;
            }
            auto const f = d.waiting.front();
            d.waiting.pop_front();
            std::ranges::copy(f, into.begin());
            return DriverFrame{.length = f.size(), .hardware_ns = 1234};
        },
    });
}

[[nodiscard]] auto told(int64_t const ns) -> RxTimePoint
{
    return RxTimePoint{std::chrono::nanoseconds{ns}};
}

}  // namespace

TEST(ethernet_driver_port, it_does_not_open_without_a_driver)
{
    set_ethernet_driver(EthernetDriver{});
    EthernetDriverPort port;
    EXPECT_FALSE(port.open(EthernetDriverPortConfig{.interface_name = "", .ethertype = AVTP}).has_value());
    EXPECT_FALSE(port.valid());
}

TEST(ethernet_driver_port, a_committed_frame_goes_to_the_driver)
{
    Driver d;
    register_driver(d);
    EthernetDriverPort port;
    EXPECT_TRUE(port.open(EthernetDriverPortConfig{.interface_name = "", .ethertype = AVTP}).has_value());
    auto const slot = port.tx_start();
    std::ranges::fill(slot->buffer.first(60), uint8_t{7});
    EXPECT_TRUE(port.tx_commit(slot->handle, 60).has_value());
    EXPECT_EQ(d.sent.size(), 1u);
    EXPECT_EQ(d.sent[0].size(), 60u);
    EXPECT_EQ(port.counters().sent, 1u);
}

TEST(ethernet_driver_port, a_lent_buffer_is_not_lent_twice)
{
    Driver d;
    register_driver(d);
    EthernetDriverPort port;
    (void)port.open(EthernetDriverPortConfig{.interface_name = "", .ethertype = AVTP});  // opens: tested above
    auto const first = port.tx_start();
    EXPECT_TRUE(first.has_value());
    EXPECT_FALSE(port.tx_start().has_value());
    EXPECT_EQ(port.counters().tx_drops, 1u);
    EXPECT_TRUE(port.tx_cancel(first->handle).has_value());
    EXPECT_TRUE(port.tx_start().has_value());
}

TEST(ethernet_driver_port, a_frame_the_driver_refuses_is_counted)
{
    Driver d;
    d.refuse = true;
    register_driver(d);
    EthernetDriverPort port;
    (void)port.open(EthernetDriverPortConfig{.interface_name = "", .ethertype = AVTP});  // opens: tested above
    auto const slot = port.tx_start();
    EXPECT_FALSE(port.tx_commit(slot->handle, 60).has_value());
    EXPECT_EQ(port.counters().tx_drops, 1u);
    EXPECT_TRUE(port.tx_start().has_value());
}

TEST(ethernet_driver_port, a_frame_longer_than_the_buffer_is_refused)
{
    Driver d;
    register_driver(d);
    EthernetDriverPort port;
    (void)port.open(EthernetDriverPortConfig{.interface_name = "", .ethertype = AVTP});  // opens: tested above
    auto const slot = port.tx_start();
    EXPECT_FALSE(port.tx_commit(slot->handle, slot->buffer.size() + 1).has_value());
    EXPECT_TRUE(d.sent.empty());
}

TEST(ethernet_driver_port, received_frames_come_from_the_driver_with_its_stamp)
{
    Driver d;
    register_driver(d);
    d.waiting.push_back(std::vector<uint8_t>(80, 3));
    EthernetDriverPort port;
    (void)port.open(EthernetDriverPortConfig{.interface_name = "", .ethertype = AVTP});  // opens: tested above
    auto const slot = port.rx_start(told(5000));
    EXPECT_EQ((*slot)->buffer.size(), 80u);
    EXPECT_EQ((*slot)->timestamp_ns, 5000);
    EXPECT_EQ(port.rx_hardware_timestamp_ns(), 1234);
    EXPECT_EQ(d.asked_ethertype, AVTP);
}

TEST(ethernet_driver_port, a_received_frame_is_lent_until_released)
{
    Driver d;
    register_driver(d);
    d.waiting.push_back(std::vector<uint8_t>(80, 3));
    d.waiting.push_back(std::vector<uint8_t>(90, 4));
    EthernetDriverPort port;
    (void)port.open(EthernetDriverPortConfig{.interface_name = "", .ethertype = AVTP});  // opens: tested above
    auto const first = port.rx_start(told(1));
    EXPECT_FALSE(port.rx_start(told(2)).has_value());
    EXPECT_TRUE(port.rx_release((*first)->handle).has_value());
    EXPECT_EQ((*port.rx_start(told(3)))->buffer.size(), 90u);
}

TEST(ethernet_driver_port, nothing_waiting_is_no_frame_and_no_error)
{
    Driver d;
    register_driver(d);
    EthernetDriverPort port;
    (void)port.open(EthernetDriverPortConfig{.interface_name = "", .ethertype = AVTP});  // opens: tested above
    auto const slot = port.rx_start(told(1));
    EXPECT_TRUE(slot.has_value());
    EXPECT_FALSE(slot->has_value());
    EXPECT_EQ(port.counters().received, 0u);
}

TEST(ethernet_driver_port, a_moved_port_keeps_its_driver)
{
    Driver d;
    register_driver(d);
    EthernetDriverPort first;
    (void)first.open(EthernetDriverPortConfig{.interface_name = "", .ethertype = AVTP});  // opens: tested above
    EthernetDriverPort second{std::move(first)};
    EXPECT_TRUE(second.valid());
    EXPECT_FALSE(first.valid());  // NOLINT(bugprone-use-after-move): a moved-from port is closed
    EXPECT_EQ(second.hardware_address(), (ieee::Eui48{0x02, 0x80, 0xE1, 0x00, 0x00, 0x02}));
}

TEST_MAIN(statusbar_net, net_ethernet_driver_port_test)
