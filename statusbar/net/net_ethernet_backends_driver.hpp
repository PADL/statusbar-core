#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_ethernet_backends_driver.hpp
/// @brief The back ends an AnyEthernetPort carries where frames go straight
/// to the network driver: STATUSBAR_ETHERNET_PORTS=driver
/// (cmake/platform_choices.cmake). The driver port and the in-process test
/// port; no packet socket back end.
///
/// Included through net_ethernet_backends_chosen.hpp, which the build
/// writes; a build that chose another set never reads this file.

#include "statusbar/net/net_any_ethernet_port_config.hpp"
#include "statusbar/net/net_ethernet_driver_port.hpp"
#include "statusbar/net/net_test_port.hpp"

#include <variant>

namespace statusbar::net {

/// What an AnyEthernetPort holds: nothing, or one of the back ends.
using EthernetBackendPort = std::variant<std::monostate, EthernetDriverPort, TestPortContext>;

/// What open() hands the driver port.
[[nodiscard]] auto driver_config_from(AnyEthernetPortConfig const& config) noexcept -> EthernetDriverPortConfig;

}  // namespace statusbar::net
