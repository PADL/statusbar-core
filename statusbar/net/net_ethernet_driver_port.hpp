#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_ethernet_driver_port.hpp
/// @brief An EthernetPort that hands each frame straight to the network
/// driver: the `driver` back end of AnyEthernetPort, carried when
/// STATUSBAR_ETHERNET_PORTS=driver (cmake/platform_choices.cmake). Zephyr's
/// implementation is net_ethernet_driver_port_zephyr.cpp.
///
/// Sending: one packet of the stack's, allocated when the port opens with
/// room for the longest frame, is filled with each frame and given to the
/// driver's send, under the interface's transmit lock. The driver returns
/// when the frame has left the MAC, so tx_commit() blocks for the frame's
/// time on the wire, and tx_flush() has nothing to do. Nothing on the path
/// allocates, logs or waits for a buffer. No promiscuous mode is asked for.
///
/// Receiving: a RawnetContext on the 802.1Q ethertype (on Zephyr, a cooked
/// packet socket filtered by ethertype in the stack), the frame's header put
/// back in front as RawnetPort does, so a slot holds the whole frame as it
/// came, tag and all; a reader finds the payload behind the tag
/// (avtp_payload_offset). Stream frames are tagged for their SR class's
/// VLAN, and a stack without VLAN support (Zephyr without CONFIG_NET_VLAN)
/// hands a packet socket every tagged frame under that ethertype, whatever
/// it carries, so the reader drops what is not its own. Untagged frames of
/// the port's ethertype do not reach it. With CONFIG_NET_VLAN the stack moves
/// a tagged frame onto a VLAN interface this socket is not bound to: a build
/// with the driver port leaves it off.
///
/// One frame buffer each way: tx_start() takes the transmit buffer until
/// tx_commit() or tx_cancel() gives it back, and rx_start() the receive
/// buffer until rx_release(). The transmit side holds a lock of its own for
/// that time, a kernel mutex on Zephyr, so a second sending thread waits for
/// the first and lends it its priority; receiving takes no lock. A caller
/// need not serialise the two (AnyEthernetPort::tx_rx_independent() is true
/// for it), and on one core must not with a spin lock: a receive held on a
/// low-priority thread would leave a higher sending thread spinning for ever.
/// The thread that called tx_start() calls tx_commit() or tx_cancel().

#include "statusbar/ieee/ieee.hpp"
#include "statusbar/net/net_ethernet_port.hpp"
#include "statusbar/net/net_rawnet.hpp"
#include "statusbar/status/status.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

struct net_if;
struct net_pkt;

namespace statusbar::net {

struct EthernetDriverPortConfig
{
    /// The interface's name; empty for the stack's default interface.
    std::string_view interface_name;
    /// The ethertype received; any may be sent.
    uint16_t ethertype{0};
};

class EthernetDriverPort
{
  public:
    EthernetDriverPort() noexcept = default;
    ~EthernetDriverPort() noexcept;
    EthernetDriverPort(EthernetDriverPort const&) = delete;
    auto operator=(EthernetDriverPort const&) -> EthernetDriverPort& = delete;
    EthernetDriverPort(EthernetDriverPort&& other) noexcept;
    auto operator=(EthernetDriverPort&& other) noexcept -> EthernetDriverPort&;

    [[nodiscard]] auto open(EthernetDriverPortConfig const& config) noexcept -> Status;
    void close() noexcept;

    // --- EthernetPort ---
    [[nodiscard]] auto valid() const noexcept -> bool { return iface_ != nullptr && packet_ != nullptr && rx_.valid(); }
    [[nodiscard]] auto fd() const noexcept -> int { return rx_.fd(); }
    [[nodiscard]] auto hardware_address() const noexcept -> ieee::Eui48 const& { return mac_; }
    [[nodiscard]] auto interface_index() const noexcept -> unsigned int { return interface_index_; }

    [[nodiscard]] auto tx_start(int64_t launch_time_ns = 0) noexcept -> StatusValue<EthernetTxSlot>;
    [[nodiscard]] auto tx_commit(uint64_t handle, size_t frame_length) noexcept -> Status;
    [[nodiscard]] auto tx_cancel(uint64_t handle) noexcept -> Status;
    [[nodiscard]] auto tx_flush() noexcept -> Status { return success(); }

    [[nodiscard]] auto rx_start(RxTimePoint now) noexcept -> StatusValue<std::optional<EthernetRxSlot>>;
    [[nodiscard]] auto rx_start() noexcept -> StatusValue<std::optional<EthernetRxSlot>> { return rx_start(rx_clock_now()); }
    [[nodiscard]] auto rx_release(uint64_t handle) noexcept -> Status;

    [[nodiscard]] auto join_multicast(ieee::Eui48 const& addr) noexcept -> Status { return rx_.join_multicast(addr); }
    [[nodiscard]] auto leave_multicast(ieee::Eui48 const& addr) noexcept -> Status { return rx_.leave_multicast(addr); }

    void begin_cycle() noexcept {}
    [[nodiscard]] auto end_cycle() noexcept -> Status { return success(); }

  private:
    using FrameBuffer = std::array<uint8_t, ETHERNET_PORT_MIN_FRAME_BUFFER>;

    /// The received frame's length in rx_buffer_, header put back; 0 for none queued.
    [[nodiscard]] auto receive_frame() noexcept -> StatusValue<size_t>;
    /// The interface by name, its transmit packet and its address.
    [[nodiscard]] auto open_transmit(std::string_view interface_name) noexcept -> Status;
    /// The transmit packet filled with @p frame and given to the driver.
    [[nodiscard]] auto send_frame(std::span<uint8_t const> frame) noexcept -> Status;
    /// The transmit packet holding @p frame and nothing else; false when it has no room.
    [[nodiscard]] auto fill_packet(std::span<uint8_t const> frame) noexcept -> bool;
    void take_from(EthernetDriverPort& other) noexcept;
    void take_state_from(EthernetDriverPort& other) noexcept;

    ::net_if* iface_{nullptr};
    ::net_pkt* packet_{nullptr};
    RawnetContext rx_{};
    ieee::Eui48 mac_{};
    unsigned int interface_index_{0};
    bool tx_out_{false};
    bool rx_out_{false};
    FrameBuffer tx_buffer_{};
    FrameBuffer rx_buffer_{};
};

static_assert(EthernetPort<EthernetDriverPort>);

}  // namespace statusbar::net
