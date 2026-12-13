#pragma once
// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_ethernet_driver_port.hpp
/// @brief An EthernetPort that hands each frame to the code that drives the
/// MAC: the `driver` back end of AnyEthernetPort, carried when
/// STATUSBAR_ETHERNET_PORTS=driver (cmake/platform_choices.cmake).
///
/// The driver is the application's, not core's: on the NUCLEO-H753ZI one
/// loop drives the MAC with no network stack (the statusbar zephyr
/// repository's examples/lib/h7_mac). Before a port opens, the application
/// registers the driver once (set_ethernet_driver()): the interface's
/// address, a function that sends a whole stream frame, and one that copies
/// out the next stream frame received of an ethertype with its hardware
/// stamp. Core makes no call of any operating system here.
///
/// Sending: tx_start() lends the port's one transmit buffer, and
/// tx_commit() gives the frame to the driver's send, which must not wait.
/// A second tx_start() while the buffer is lent, from any thread, is
/// counted (tx_drops) and refused, as is a frame the driver refuses.
///
/// Receiving: rx_start() asks the driver for the next frame into the port's
/// receive buffer, lent until rx_release(). Where frames wait, and how many,
/// is the driver's business. join_multicast() and leave_multicast() change
/// nothing: the driver passes the groups.
///
/// A caller need not serialise sending and receiving
/// (AnyEthernetPort::tx_rx_independent() is true for it).

#include "statusbar/ieee/ieee.hpp"
#include "statusbar/net/net_error.hpp"
#include "statusbar/net/net_ethernet_port.hpp"
#include "statusbar/sg14/inplace_function.h"
#include "statusbar/status/status.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace statusbar::net {

/// A frame the driver copied out: its length and its hardware receive
/// stamp in ns of the MAC's PTP clock (0 when it has none).
struct DriverFrame
{
    size_t length{0};
    int64_t hardware_ns{0};
};

/// What the application that drives the MAC gives the driver ports.
struct EthernetDriver
{
    ieee::Eui48 address{};
    unsigned int interface_index{1};
    /// Sends one whole stream frame; never waits.
    sg14::inplace_function<Status(std::span<uint8_t const>), 32> send;
    /// The next stream frame received of the ethertype, copied into the
    /// buffer; none when none waits. Never waits.
    sg14::inplace_function<std::optional<DriverFrame>(uint16_t, std::span<uint8_t>), 32> take;
};

/// The driver every EthernetDriverPort opened after this uses.
void set_ethernet_driver(EthernetDriver driver) noexcept;

struct EthernetDriverPortConfig
{
    /// The interface's name: there is one interface, and it is not used.
    std::string_view interface_name;
    /// The ethertype received; any may be sent.
    uint16_t ethertype{0};
};

class EthernetDriverPort
{
  public:
    /// What the port counted since it opened. Any thread.
    struct Counters
    {
        uint32_t received{0};  ///< frames rx_start() gave
        uint32_t sent{0};      ///< frames the driver took
        uint32_t tx_drops{0};  ///< frames the driver refused, or sent with the buffer lent
    };

    EthernetDriverPort() noexcept = default;
    ~EthernetDriverPort() noexcept = default;
    EthernetDriverPort(EthernetDriverPort const&) = delete;
    auto operator=(EthernetDriverPort const&) -> EthernetDriverPort& = delete;
    /// The other port's driver and ethertype; neither buffer is carried over.
    EthernetDriverPort(EthernetDriverPort&& other) noexcept;
    auto operator=(EthernetDriverPort&& other) noexcept -> EthernetDriverPort&;

    [[nodiscard]] auto open(EthernetDriverPortConfig const& config) noexcept -> Status;
    void close() noexcept;

    // --- EthernetPort ---
    [[nodiscard]] auto valid() const noexcept -> bool { return open_; }
    /// No descriptor: the driver is asked by a thread told when to look.
    [[nodiscard]] auto fd() const noexcept -> int { return -1; }
    [[nodiscard]] auto hardware_address() const noexcept -> ieee::Eui48 const& { return driver_.address; }
    [[nodiscard]] auto interface_index() const noexcept -> unsigned int { return driver_.interface_index; }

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

  private:
    using FrameBuffer = std::array<uint8_t, ETHERNET_PORT_MIN_FRAME_BUFFER>;

    [[nodiscard]] auto membership() const noexcept -> Status { return valid() ? success() : failure(NetError::not_connected); }
    [[nodiscard]] auto send_lent(size_t frame_length) noexcept -> Status;
    [[nodiscard]] auto lend_received(DriverFrame const& frame, RxTimePoint now) noexcept -> EthernetRxSlot;

    EthernetDriver driver_{};
    uint16_t ethertype_{0};
    bool open_{false};
    bool rx_out_{false};
    int64_t rx_hardware_ns_{0};
    std::atomic<bool> tx_out_{false};
    FrameBuffer tx_buffer_{};
    FrameBuffer rx_buffer_{};
    std::atomic<uint32_t> received_{0};
    std::atomic<uint32_t> sent_{0};
    std::atomic<uint32_t> tx_drops_{0};
};

static_assert(EthernetPort<EthernetDriverPort>);

}  // namespace statusbar::net
