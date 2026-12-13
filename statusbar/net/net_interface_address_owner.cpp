// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// interface_hardware_address() from the interface's owner:
/// STATUSBAR_INTERFACE_ADDRESS=owner (cmake/platform_choices.cmake), with
/// STATUSBAR_RAWNET=owner, whose owned_interface() holds the address the
/// owner configured. There is one interface, whatever its name.

#include "statusbar/net/net_interface_address.hpp"
#include "statusbar/net/net_owned_interface.hpp"

namespace statusbar::net {

auto interface_hardware_address(std::string_view /*name*/) noexcept -> std::optional<ieee::Eui48>
{
    auto const& owned = owned_interface();
    return owned.configured() ? std::optional<ieee::Eui48>{owned.address()} : std::nullopt;
}

}  // namespace statusbar::net
