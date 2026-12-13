#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_ethernet_backends.hpp
/// @brief The back ends an AnyEthernetPort carries where frames go through
/// the operating system's packet sockets: STATUSBAR_ETHERNET_PORTS=sockets,
/// the default (cmake/platform_choices.cmake). rawnet on Linux and Darwin,
/// mmap and xdp on Linux, and the in-process test port.
///
/// Included through net_ethernet_backends_chosen.hpp, which the build
/// writes; a build that chose another set never reads this file.

#include "statusbar/net/net_any_ethernet_port_config.hpp"
#include "statusbar/net/net_linux_mmap.hpp"
#include "statusbar/net/net_linux_xdp.hpp"
#include "statusbar/net/net_rawnet_port.hpp"
#include "statusbar/net/net_test_port.hpp"

#include <variant>

namespace statusbar::net {

/// What an AnyEthernetPort holds: nothing, or one of the back ends.
using EthernetBackendPort = std::variant<std::monostate, RawnetPort, MmapContext, XdpContext, TestPortContext>;

/// The backend configs an AnyEthernetPortConfig stands for, one per backend:
/// what open() hands the backend it was asked for. Public so a caller that
/// opens a backend itself - an XdpContext for a port whose rules it then
/// changes, say - configures it the way the port would have, from the one
/// config its users already read.
[[nodiscard]] auto rawnet_config_from(AnyEthernetPortConfig const& config) noexcept -> RawnetPortConfig;
[[nodiscard]] auto mmap_config_from(AnyEthernetPortConfig const& config) noexcept -> MmapConfig;
/// The xdp ring sizes follow `ring_size`: RX and TX rings of that many
/// slots, fill and completion rings of twice as many.
[[nodiscard]] auto xdp_config_from(AnyEthernetPortConfig const& config) noexcept -> XdpConfig;

}  // namespace statusbar::net
