// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// interface_hardware_address() by the kernel's socket interface:
/// STATUSBAR_INTERFACE_ADDRESS=posix, the default (cmake/platform_choices.cmake).

#include "statusbar/net/net_interface_address.hpp"

#include "statusbar/net/net_posix_util.hpp"

namespace statusbar::net {

auto interface_hardware_address(std::string_view const name) noexcept -> std::optional<ieee::Eui48>
{
    return read_interface_mac(name);
}

}  // namespace statusbar::net
