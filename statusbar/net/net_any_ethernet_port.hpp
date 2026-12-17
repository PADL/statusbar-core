#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_any_ethernet_port.hpp
/// @brief AnyEthernetPort: one EthernetPort whose backend is chosen at runtime.
///
/// EthernetPort is a concept, and the backends that satisfy it are distinct
/// types: a caller templated on the port picks one when it is compiled. A
/// daemon that reads its backend from a config file cannot do that, and it
/// should not have to be a template from its main loop down to make the
/// choice. This class holds whichever backend was asked for and forwards
/// every operation of the concept to it, so it satisfies EthernetPort
/// itself, and the choice is a string in a config file:
///
///   rawnet  - a transmit socket and a receive socket, plain AF_PACKET,
///             one syscall and one copy per frame. Works everywhere,
///             needs CAP_NET_RAW, and is what the entities ran on before
///             the choice existed. The default for that reason.
///   mmap    - PACKET_MMAP (TPACKET_V2) rings on one AF_PACKET socket.
///             Linux. No copy into the kernel, one kick per batch.
///   xdp     - AF_XDP on one queue of the NIC, with the XDP program from
///             net_linux_xdp steering frames into it. Linux, needs the
///             program loaded (CAP_BPF/CAP_NET_ADMIN), and on a NIC with
///             a native driver it is the only path that is zero-copy and
///             the only one that can carry a launch time. On a NIC
///             without one (the Pi's macb, say) it runs in generic mode
///             and gains little over rawnet.
///   driver  - frames handed straight to the network driver, where the
///             platform's stack allows it (net_ethernet_driver_port.hpp).
///
/// Which of them a build carries is a platform choice,
/// STATUSBAR_ETHERNET_PORTS (cmake/platform_choices.cmake): `sockets`, the
/// default, is rawnet, mmap and xdp; `driver` is the driver port alone. A
/// name the build does not carry fails to open with NetError::not_supported.
/// Every build carries the in-process test port.
///
/// The one thing the backends do not agree on is threads. The concept
/// says a port is single-threaded. rawnet's two sockets share nothing,
/// so its TX and its RX can be driven from two threads at once; the ring
/// backends share state between the two sides (the UMEM free list, the
/// fill and completion rings) and cannot. tx_rx_independent() says which
/// a caller got, so a caller with a sending thread and a receiving thread
/// can serialise them only when it must.
///
/// Forwarding is one std::visit per call. On the data path that is a
/// switch on the backend index, which costs less than the syscall or the
/// ring write it leads to.

#include "statusbar/ieee/ieee.hpp"
#include "statusbar/net/net_any_ethernet_port_config.hpp"
#include "statusbar/net/net_ethernet_port.hpp"
#include "statusbar/net/net_tc_launch_time.hpp"
#include "statusbar/status/status.hpp"

// The back ends this build carries: the build writes the _chosen header from
// STATUSBAR_ETHERNET_PORTS (cmake/platform_choices.cmake), and a source tree
// read without it carries the default set.
#if __has_include("statusbar/net/net_ethernet_backends_chosen.hpp")
#    include "statusbar/net/net_ethernet_backends_chosen.hpp"
#else
#    include "statusbar/net/net_ethernet_backends.hpp"
#endif

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace statusbar::net {

class AnyEthernetPort
{
  public:
    AnyEthernetPort() noexcept = default;
    ~AnyEthernetPort() noexcept = default;
    AnyEthernetPort(AnyEthernetPort const&) = delete;
    auto operator=(AnyEthernetPort const&) -> AnyEthernetPort& = delete;
    AnyEthernetPort(AnyEthernetPort&&) noexcept = default;
    auto operator=(AnyEthernetPort&&) noexcept -> AnyEthernetPort& = default;

    /// Open `backend` on the interface. A backend this build or platform
    /// does not have fails with its own not_supported_on_platform; a port
    /// that was open is closed first either way.
    [[nodiscard]] auto open(EthernetBackend backend, AnyEthernetPortConfig const& config) -> Status;
    /// Open an in-process TestPortContext, for unit tests of what drives a
    /// port (as<TestPortContext>() injects and captures). Not a backend name.
    [[nodiscard]] auto open_test(TestPortConfig const& config) -> Status;
    void close() noexcept;

    /// The backend in force, or nullopt while closed or on a test port.
    [[nodiscard]] auto backend() const noexcept -> std::optional<EthernetBackend>;

    /// Whether TX and RX may be driven from two threads at once: true for
    /// rawnet, whose two sides are two sockets; false for the ring
    /// backends. False while closed, which is the safe answer.
    [[nodiscard]] auto tx_rx_independent() const noexcept -> bool;

    /// Whether a launch time given to tx_start() goes to the interface with
    /// the frame: true for the xdp backend opened with xdp_tx_launch_time,
    /// false for every other, which accepts the time and ignores it. False
    /// while closed.
    [[nodiscard]] auto honours_launch_time() const noexcept -> bool;

    /// The TX queue in launch-time mode that the frames this port sends by
    /// @p path reach with no launch time on them (tc::timed_queue_reached),
    /// or nullopt. Nullopt without asking for a closed port, a test port and
    /// a port that honours launch time; and always where the ports are the
    /// network driver's (STATUSBAR_ETHERNET_PORTS=driver), whose frames pass
    /// no queueing discipline. Where it asks, it reads the interface's
    /// qdiscs through a socket of its own: for the thread that opened the
    /// port, not for a real-time one.
    [[nodiscard]] auto untimed_frames_reach(tc::TxQueuePath const& path) const -> StatusValue<std::optional<tc::TimedQueue>>;

    /// One line for a startup log: the backend and what it actually got,
    /// e.g. "xdp (native, zero-copy)" or "rawnet (AF_PACKET, two sockets)".
    [[nodiscard]] auto describe() const -> std::string;

    // --- EthernetPort ---
    [[nodiscard]] auto valid() const noexcept -> bool;
    [[nodiscard]] auto fd() const noexcept -> int;
    [[nodiscard]] auto hardware_address() const noexcept -> ieee::Eui48 const&;
    [[nodiscard]] auto interface_index() const noexcept -> unsigned int;

    [[nodiscard]] auto tx_start(int64_t launch_time_ns = 0) -> StatusValue<EthernetTxSlot>;
    [[nodiscard]] auto tx_commit(uint64_t handle, size_t frame_length) -> Status;
    [[nodiscard]] auto tx_cancel(uint64_t handle) -> Status;
    [[nodiscard]] auto tx_flush() -> Status;
    /// The launch time of frame @p handle, started and not yet committed: what tx_start() was given,
    /// set after the fact (xdp, and the test port). not_supported on a backend without launch time.
    [[nodiscard]] auto tx_set_launch_time(uint64_t handle, int64_t launch_time_ns) -> Status;

    /// The next received frame, stamped @p now: the RX clock as the caller
    /// read it for this pass.
    [[nodiscard]] auto rx_start(RxTimePoint now) -> StatusValue<std::optional<EthernetRxSlot>>;
    /// rx_start(now) with the RX clock read here.
    [[nodiscard]] auto rx_start() -> StatusValue<std::optional<EthernetRxSlot>>;
    [[nodiscard]] auto rx_release(uint64_t handle) -> Status;

    [[nodiscard]] auto join_multicast(ieee::Eui48 const& addr) -> Status;
    [[nodiscard]] auto leave_multicast(ieee::Eui48 const& addr) -> Status;

    void begin_cycle() noexcept;
    [[nodiscard]] auto end_cycle() -> Status;

    /// The backend object, when it is that one. For what only it offers:
    /// RawnetPort::rx() for a subtype filter, XdpContext stats, and so on.
    template <typename T>
    [[nodiscard]] auto as() noexcept -> T*
    {
        return std::get_if<T>(&port_);
    }
    template <typename T>
    [[nodiscard]] auto as() const noexcept -> T const*
    {
        return std::get_if<T>(&port_);
    }

  private:
    using Port = EthernetBackendPort;

    [[nodiscard]] auto open_backend(EthernetBackend backend, AnyEthernetPortConfig const& config) -> Status;

    Port port_{};
};

static_assert(EthernetPort<AnyEthernetPort>);

}  // namespace statusbar::net
