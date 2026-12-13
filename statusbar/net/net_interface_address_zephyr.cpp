// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// interface_hardware_address() from Zephyr's network interfaces:
/// STATUSBAR_INTERFACE_ADDRESS=zephyr (cmake/platform_choices.cmake).

#include "statusbar/net/net_interface_address.hpp"

#include <algorithm>
#include <array>

#include <zephyr/net/net_if.h>

namespace statusbar::net {

namespace {

[[nodiscard]] auto find_interface(std::string_view const name) noexcept -> ::net_if*
{
    if (name.empty()) {
        return net_if_get_default();
    }
    std::array<char, 32> terminated{};
    if (name.size() >= terminated.size()) {
        return nullptr;
    }
    std::copy(name.begin(), name.end(), terminated.begin());
    int const index = net_if_get_by_name(terminated.data());
    return index > 0 ? net_if_get_by_index(index) : nullptr;
}

}  // namespace

auto interface_hardware_address(std::string_view const name) noexcept -> std::optional<ieee::Eui48>
{
    ::net_if* const iface = find_interface(name);
    ::net_linkaddr const* const link = iface != nullptr ? net_if_get_link_addr(iface) : nullptr;
    ieee::Eui48 mac{};
    if (link == nullptr || link->len != mac.size()) {
        return std::nullopt;
    }
    std::copy_n(link->addr, mac.size(), mac.value.begin());
    return mac;
}

}  // namespace statusbar::net
