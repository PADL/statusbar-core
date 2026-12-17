// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/net/net_any_ethernet_port.hpp"

#include "statusbar/net/net_error.hpp"

namespace statusbar::net {

namespace {

// Every forwarded call has the same shape: closed is not_connected (or the
// closed value), anything else goes to the backend. The forwarding is the
// same whichever back ends the build carries (net_ethernet_backends*.cpp
// opens and describes them); the test port is in every set.
template <typename Variant, typename Fn>
auto on_port(Variant& port, Fn&& fn) -> decltype(fn(std::declval<TestPortContext&>()))
{
    using Result = decltype(fn(std::declval<TestPortContext&>()));
    return std::visit(
        [&](auto& backend) -> Result {
            if constexpr (std::is_same_v<std::decay_t<decltype(backend)>, std::monostate>) {
                return failure(NetError::not_connected);
            } else {
                return fn(backend);
            }
        },
        port);
}

}  // namespace

auto AnyEthernetPort::open(EthernetBackend const backend, AnyEthernetPortConfig const& config) -> Status
{
    close();
    auto status = open_backend(backend, config);
    if (!status) {
        close();
    }
    return status;
}

auto AnyEthernetPort::open_test(TestPortConfig const& config) -> Status
{
    close();
    return port_.emplace<TestPortContext>().open(config);
}

void AnyEthernetPort::close() noexcept
{
    port_.emplace<std::monostate>();
}

auto AnyEthernetPort::valid() const noexcept -> bool
{
    return std::visit(
        [](auto const& backend) -> bool {
            if constexpr (std::is_same_v<std::decay_t<decltype(backend)>, std::monostate>) {
                return false;
            } else {
                return backend.valid();
            }
        },
        port_);
}

auto AnyEthernetPort::fd() const noexcept -> int
{
    return std::visit(
        [](auto const& backend) -> int {
            if constexpr (std::is_same_v<std::decay_t<decltype(backend)>, std::monostate>) {
                return -1;
            } else {
                return backend.fd();
            }
        },
        port_);
}

auto AnyEthernetPort::hardware_address() const noexcept -> ieee::Eui48 const&
{
    static ieee::Eui48 const none{};
    return std::visit(
        [](auto const& backend) -> ieee::Eui48 const& {
            if constexpr (std::is_same_v<std::decay_t<decltype(backend)>, std::monostate>) {
                return none;
            } else {
                return backend.hardware_address();
            }
        },
        port_);
}

auto AnyEthernetPort::interface_index() const noexcept -> unsigned int
{
    return std::visit(
        [](auto const& backend) -> unsigned int {
            if constexpr (std::is_same_v<std::decay_t<decltype(backend)>, std::monostate>) {
                return 0U;
            } else {
                return backend.interface_index();
            }
        },
        port_);
}

auto AnyEthernetPort::tx_start(int64_t const launch_time_ns) -> StatusValue<EthernetTxSlot>
{
    return on_port(port_, [&](auto& backend) -> StatusValue<EthernetTxSlot> { return backend.tx_start(launch_time_ns); });
}

auto AnyEthernetPort::tx_commit(uint64_t const handle, size_t const frame_length) -> Status
{
    return on_port(port_, [&](auto& backend) -> Status { return backend.tx_commit(handle, frame_length); });
}

auto AnyEthernetPort::tx_cancel(uint64_t const handle) -> Status
{
    return on_port(port_, [&](auto& backend) -> Status { return backend.tx_cancel(handle); });
}

auto AnyEthernetPort::tx_set_launch_time(uint64_t const handle, int64_t const launch_time_ns) -> Status
{
    return on_port(port_, [&](auto& backend) -> Status {
        if constexpr (requires { backend.try_tx_set_launch_time(handle, launch_time_ns); }) {
            return backend.try_tx_set_launch_time(handle, launch_time_ns);
        } else if constexpr (requires {
                                 { backend.tx_set_launch_time(handle, launch_time_ns) } -> std::same_as<Status>;
                             }) {
            return backend.tx_set_launch_time(handle, launch_time_ns);
        } else {
            return failure(NetError::not_supported);  // a backend without launch time
        }
    });
}

auto AnyEthernetPort::tx_flush() -> Status
{
    return on_port(port_, [&](auto& backend) -> Status { return backend.tx_flush(); });
}

auto AnyEthernetPort::rx_start(RxTimePoint const now) -> StatusValue<std::optional<EthernetRxSlot>>
{
    return on_port(port_, [&](auto& backend) -> StatusValue<std::optional<EthernetRxSlot>> { return backend.rx_start(now); });
}

auto AnyEthernetPort::rx_start() -> StatusValue<std::optional<EthernetRxSlot>>
{
    return rx_start(rx_clock_now());
}

auto AnyEthernetPort::rx_release(uint64_t const handle) -> Status
{
    return on_port(port_, [&](auto& backend) -> Status { return backend.rx_release(handle); });
}

auto AnyEthernetPort::join_multicast(ieee::Eui48 const& addr) -> Status
{
    return on_port(port_, [&](auto& backend) -> Status { return backend.join_multicast(addr); });
}

auto AnyEthernetPort::leave_multicast(ieee::Eui48 const& addr) -> Status
{
    return on_port(port_, [&](auto& backend) -> Status { return backend.leave_multicast(addr); });
}

void AnyEthernetPort::begin_cycle() noexcept
{
    std::visit(
        [](auto& backend) {
            if constexpr (!std::is_same_v<std::decay_t<decltype(backend)>, std::monostate>) {
                backend.begin_cycle();
            }
        },
        port_);
}

auto AnyEthernetPort::end_cycle() -> Status
{
    return on_port(port_, [&](auto& backend) -> Status { return backend.end_cycle(); });
}

}  // namespace statusbar::net
