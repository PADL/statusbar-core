// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// What AnyEthernetPort does that depends on the back ends it carries, for
/// STATUSBAR_ETHERNET_PORTS=sockets (cmake/platform_choices.cmake): rawnet,
/// mmap and xdp, and the test port.

#include "statusbar/net/net_any_ethernet_port.hpp"
#include "statusbar/net/net_error.hpp"
#include "statusbar/safe_arith/safe_arith.hpp"

#include <limits>

namespace statusbar::net {

namespace {

/// Twice @p ring_size, for the fill and completion rings. A ring too large
/// to double gets the largest size_t: no ring can have that size, so
/// XdpContext::open() refuses the configuration.
[[nodiscard]] constexpr auto twice_ring_size(size_t const ring_size) noexcept -> size_t
{
    return can_multiply(ring_size, size_t{2}) ? (ring_size * 2) : std::numeric_limits<size_t>::max();
}

}  // namespace

auto rawnet_config_from(AnyEthernetPortConfig const& config) noexcept -> RawnetPortConfig
{
    return RawnetPortConfig{
        .interface_name = config.interface_name,
        .ethertype = config.ethertype,
        .priority = config.priority,
    };
}

auto mmap_config_from(AnyEthernetPortConfig const& config) noexcept -> MmapConfig
{
    return MmapConfig{
        .interface_name = config.interface_name,
        .ethertype = config.ethertype,
        .priority = config.priority < 0 ? 0U : static_cast<uint32_t>(config.priority),
        .rx_queue_size = config.ring_size,
        .tx_queue_size = config.ring_size,
    };
}

auto xdp_config_from(AnyEthernetPortConfig const& config) noexcept -> XdpConfig
{
    return XdpConfig{
        .interface_name = config.interface_name,
        .filter_rules = config.xdp_filter_rules,
        .queue_id = config.xdp_queue_id,
        .rx_ring_size = config.ring_size,
        .tx_ring_size = config.ring_size,
        .fill_ring_size = twice_ring_size(config.ring_size),
        .completion_ring_size = twice_ring_size(config.ring_size),
        .tx_launch_time = config.xdp_tx_launch_time,
        .bind_mode = config.xdp_bind_mode,
        .attach_mode = config.xdp_attach_mode,
        .pin_path = config.xdp_pin_path,
    };
}

auto AnyEthernetPort::open_backend(EthernetBackend const backend, AnyEthernetPortConfig const& config) -> Status
{
    switch (backend) {
        case EthernetBackend::rawnet:
            return port_.emplace<RawnetPort>().open(rawnet_config_from(config));
        case EthernetBackend::mmap:
            return port_.emplace<MmapContext>().open(mmap_config_from(config));
        case EthernetBackend::xdp:
            return port_.emplace<XdpContext>().open(xdp_config_from(config));
        case EthernetBackend::driver:
            return failure(NetError::not_supported);
    }
    return failure(NetError::invalid_argument);
}

auto AnyEthernetPort::backend() const noexcept -> std::optional<EthernetBackend>
{
    switch (port_.index()) {
        case 1:
            return EthernetBackend::rawnet;
        case 2:
            return EthernetBackend::mmap;
        case 3:
            return EthernetBackend::xdp;
        default:
            return std::nullopt;
    }
}

auto AnyEthernetPort::tx_rx_independent() const noexcept -> bool
{
    return std::holds_alternative<RawnetPort>(port_);
}

auto AnyEthernetPort::honours_launch_time() const noexcept -> bool
{
    auto const* const xdp = as<XdpContext>();
    return (xdp != nullptr) && xdp->tx_launch_time();
}

auto AnyEthernetPort::untimed_frames_reach(tc::TxQueuePath const& path) const -> StatusValue<std::optional<tc::TimedQueue>>
{
    if ((!backend().has_value()) || honours_launch_time()) {
        return std::optional<tc::TimedQueue>{};
    }
    return tc::timed_queue_reached(static_cast<int>(interface_index()), path);
}

auto AnyEthernetPort::describe() const -> std::string
{
    if (auto const* xdp = as<XdpContext>(); xdp != nullptr) {
        std::string out{"xdp ("};
        out += xdp->attach_mode() == XdpAttachMode::native ? "native" : "generic";
        out += xdp->zero_copy() ? ", zero-copy)" : ", copy)";
        return out;
    }
    if (as<MmapContext>() != nullptr) {
        return "mmap (PACKET_MMAP rings)";
    }
    if (as<RawnetPort>() != nullptr) {
        return "rawnet (AF_PACKET, two sockets)";
    }
    if (as<TestPortContext>() != nullptr) {
        return "test (in process)";
    }
    return "closed";
}

}  // namespace statusbar::net
