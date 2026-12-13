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
/// driver's send. The driver must take sends from more than one thread
/// with no lock of the caller's and must not wait for a stream frame: the
/// STM32 driver with CONFIG_ETH_STM32_HAL_TX_ASYNC and patch 0006 of the
/// statusbar zephyr repository's patches/zephyr-4.5.0 queues the frame and
/// returns, and with no room returns at once. A frame the driver refuses,
/// and a tx_start() while another thread holds the transmit buffer, are
/// counted (tx_drops) and refused: nothing on the path waits, allocates or
/// logs. No promiscuous mode is asked for.
///
/// Receiving: stream frames never enter the stack. A receive rule of the
/// stack's packet filter (CONFIG_NET_PKT_FILTER) runs in the driver's own
/// thread for every frame: a stream data frame of the port's ethertype,
/// tagged for a VLAN (802.1Q, then the ethertype, then a stream subtype,
/// 0x00 to 0x7F), arriving on the port's interface, is copied whole, with
/// its hardware receive timestamp, into the port's ring of RX_RING_FRAMES
/// frames and dropped from the stack; every other frame goes on to it.
/// The ring has one writer (the driver's thread) and one reader (the
/// thread that calls rx_start()) and no lock; a frame that finds it full
/// is counted (rx_ring_drops) and dropped, and nothing waits. A slot holds
/// the frame as it came, tag and all; a reader finds the payload behind
/// the tag (avtp_payload_offset). join_multicast() and leave_multicast()
/// change nothing: the driver passes every group (the STM32 driver does
/// unless CONFIG_ETH_STM32_MULTICAST_FILTER is set).
///
/// One frame each way: tx_start() takes the transmit buffer until
/// tx_commit() or tx_cancel() gives it back, and rx_start() the oldest
/// frame of the ring until rx_release(). The thread that called tx_start()
/// calls tx_commit() or tx_cancel(). A caller need not serialise sending
/// and receiving (AnyEthernetPort::tx_rx_independent() is true for it).

#include "statusbar/ieee/ieee.hpp"
#include "statusbar/net/net_error.hpp"
#include "statusbar/net/net_ethernet_port.hpp"
#include "statusbar/status/status.hpp"

#include <array>
#include <atomic>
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
    /// Frames the ring holds at most: about 1.9 ms of an 8,000 frame/s stream and a 500
    /// frame/s one, where its reader looks every 50 us.
    static constexpr size_t RX_RING_FRAMES = 16;
    /// What the port counted since it opened. Any thread.
    struct Counters
    {
        uint32_t received{0};       ///< stream frames put in the ring
        uint32_t rx_ring_drops{0};  ///< stream frames that found the ring full
        uint32_t rx_ring_peak{0};   ///< the most frames the ring held
        uint32_t tx_drops{0};       ///< frames the driver refused, or sent with the buffer taken
    };

    EthernetDriverPort() noexcept = default;
    ~EthernetDriverPort() noexcept;
    EthernetDriverPort(EthernetDriverPort const&) = delete;
    auto operator=(EthernetDriverPort const&) -> EthernetDriverPort& = delete;
    /// The other port's interface and transmit packet; its ring's frames are not carried over.
    EthernetDriverPort(EthernetDriverPort&& other) noexcept;
    auto operator=(EthernetDriverPort&& other) noexcept -> EthernetDriverPort&;

    [[nodiscard]] auto open(EthernetDriverPortConfig const& config) noexcept -> Status;
    void close() noexcept;

    // --- EthernetPort ---
    [[nodiscard]] auto valid() const noexcept -> bool { return iface_ != nullptr && packet_ != nullptr && receiving_; }
    /// No descriptor: the ring is drained by a thread told when to look.
    [[nodiscard]] auto fd() const noexcept -> int { return -1; }
    [[nodiscard]] auto hardware_address() const noexcept -> ieee::Eui48 const& { return mac_; }
    [[nodiscard]] auto interface_index() const noexcept -> unsigned int { return interface_index_; }

    [[nodiscard]] auto tx_start(int64_t launch_time_ns = 0) noexcept -> StatusValue<EthernetTxSlot>;
    [[nodiscard]] auto tx_commit(uint64_t handle, size_t frame_length) noexcept -> Status;
    [[nodiscard]] auto tx_cancel(uint64_t handle) noexcept -> Status;
    [[nodiscard]] auto tx_flush() noexcept -> Status { return success(); }

    [[nodiscard]] auto rx_start(RxTimePoint now) noexcept -> StatusValue<std::optional<EthernetRxSlot>>;
    [[nodiscard]] auto rx_start() noexcept -> StatusValue<std::optional<EthernetRxSlot>> { return rx_start(rx_clock_now()); }
    [[nodiscard]] auto rx_release(uint64_t handle) noexcept -> Status;

    [[nodiscard]] auto join_multicast(ieee::Eui48 const& /*addr*/) noexcept -> Status { return membership(); }
    [[nodiscard]] auto leave_multicast(ieee::Eui48 const& /*addr*/) noexcept -> Status { return membership(); }

    void begin_cycle() noexcept {}
    [[nodiscard]] auto end_cycle() noexcept -> Status { return success(); }

    [[nodiscard]] auto counters() const noexcept -> Counters;
    /// The hardware receive timestamp of the frame rx_start() last gave, in nanoseconds of the
    /// MAC's PTP clock; 0 when the driver gave none.
    [[nodiscard]] auto rx_hardware_timestamp_ns() const noexcept -> int64_t { return rx_hardware_ns_; }
    /// The stack's receive filter offers each frame: true when it is a stream frame of this port's,
    /// put in the ring or dropped for want of room. The driver's thread.
    [[nodiscard]] auto take_received(::net_pkt* pkt) noexcept -> bool;

  private:
    using FrameBuffer = std::array<uint8_t, ETHERNET_PORT_MIN_FRAME_BUFFER>;
    struct ReceivedFrame
    {
        uint16_t length{0};
        int64_t hardware_ns{0};
        FrameBuffer bytes{};
    };

    [[nodiscard]] auto membership() const noexcept -> Status { return valid() ? success() : failure(NetError::not_connected); }
    /// The interface by name, its transmit packet and its address.
    [[nodiscard]] auto open_transmit(std::string_view interface_name) noexcept -> Status;
    /// The transmit packet filled with @p frame and given to the driver.
    [[nodiscard]] auto send_frame(std::span<uint8_t const> frame) noexcept -> Status;
    /// The transmit packet holding @p frame and nothing else; false when it has no room.
    [[nodiscard]] auto fill_packet(std::span<uint8_t const> frame) noexcept -> bool;
    /// The frame in @p pkt, and its timestamp, into the ring's next slot.
    void put_in_ring(::net_pkt* pkt) noexcept;
    /// The frame in @p pkt, and its timestamp, into @p slot.
    static void fill_slot(ReceivedFrame& slot, ::net_pkt* pkt) noexcept;
    /// The frames the ring holds.
    [[nodiscard]] auto frames_held() const noexcept -> uint32_t;
    /// The ring's oldest frame, @p slot, given to the reader at @p now.
    [[nodiscard]] auto give_frame(ReceivedFrame const& slot, RxTimePoint now) noexcept -> EthernetRxSlot;
    /// This port among those the receive filter offers frames to, or no longer.
    [[nodiscard]] auto start_receiving() noexcept -> Status;
    void stop_receiving() noexcept;
    void take_from(EthernetDriverPort& other) noexcept;
    void take_interface_from(EthernetDriverPort& other) noexcept;

    ::net_if* iface_{nullptr};
    ::net_pkt* packet_{nullptr};
    ieee::Eui48 mac_{};
    unsigned int interface_index_{0};
    uint16_t ethertype_{0};
    bool receiving_{false};
    bool tx_out_{false};
    bool rx_out_{false};
    int64_t rx_hardware_ns_{0};
    FrameBuffer tx_buffer_{};
    std::array<ReceivedFrame, RX_RING_FRAMES> rx_ring_{};
    /// The ring's next slot to fill (the driver's thread) and to read (the reader), counted on.
    std::atomic<uint32_t> rx_head_{0};
    std::atomic<uint32_t> rx_tail_{0};
    std::atomic<uint32_t> received_{0};
    std::atomic<uint32_t> rx_ring_drops_{0};
    std::atomic<uint32_t> rx_ring_peak_{0};
    std::atomic<uint32_t> tx_drops_{0};
};

static_assert(EthernetPort<EthernetDriverPort>);

}  // namespace statusbar::net
