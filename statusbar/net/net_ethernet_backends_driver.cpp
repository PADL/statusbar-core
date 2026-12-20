// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// What AnyEthernetPort does that depends on the back ends it carries, for
/// STATUSBAR_ETHERNET_PORTS=driver (cmake/platform_choices.cmake): the
/// driver port and the test port.

#include "statusbar/net/net_any_ethernet_port.hpp"
#include "statusbar/net/net_error.hpp"

namespace statusbar::net {

auto driver_config_from(AnyEthernetPortConfig const& config) noexcept -> EthernetDriverPortConfig
{
    return EthernetDriverPortConfig{
        .interface_name = config.interface_name,
        .ethertype = config.ethertype,
    };
}

auto AnyEthernetPort::open_backend(EthernetBackend const backend, AnyEthernetPortConfig const& config) -> Status
{
    if (backend != EthernetBackend::driver) {
        return failure(NetError::not_supported);
    }
    return port_.emplace<EthernetDriverPort>().open(driver_config_from(config));
}

auto AnyEthernetPort::backend() const noexcept -> std::optional<EthernetBackend>
{
    if (std::holds_alternative<EthernetDriverPort>(port_)) {
        return EthernetBackend::driver;
    }
    return std::nullopt;
}

auto AnyEthernetPort::tx_rx_independent() const noexcept -> bool
{
    // The driver port's send and receive share nothing, and a second
    // tx_start() while its buffer is lent is refused, not waited for: a
    // caller need not serialise them. A caller that did, with a spin lock,
    // would deadlock a single core: a receive on a low-priority thread
    // holding it, a send on a higher one spinning for it.
    return as<EthernetDriverPort>() != nullptr;
}

auto AnyEthernetPort::honours_launch_time() const noexcept -> bool
{
    return false;
}

auto AnyEthernetPort::untimed_frames_reach(tc::TxQueuePath const& /*path*/) const -> StatusValue<std::optional<tc::TimedQueue>>
{
    // A driver port hands its frames to the network driver: no queueing discipline holds them.
    return std::optional<tc::TimedQueue>{};
}

auto AnyEthernetPort::describe() const -> std::string
{
    if (as<EthernetDriverPort>() != nullptr) {
        return "driver (frames to the network driver)";
    }
    if (as<TestPortContext>() != nullptr) {
        return "test (in process)";
    }
    return "closed";
}

}  // namespace statusbar::net
