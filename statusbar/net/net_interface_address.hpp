#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_interface_address.hpp
/// @brief An interface's hardware address, by the interface's name.
///
/// How the address is read is a platform choice, STATUSBAR_INTERFACE_ADDRESS
/// (cmake/platform_choices.cmake): posix asks the kernel through a socket
/// (net_interface_address.cpp, read_interface_mac() of net_posix_util.hpp);
/// zephyr reads the stack's interface (net_interface_address_zephyr.cpp).
/// This header is the same for both.

#include "statusbar/ieee/ieee.hpp"

#include <optional>
#include <string_view>

namespace statusbar::net {

/// The hardware address of the interface named @p name, or nullopt when
/// there is no such interface or it has no six-octet address. On zephyr an
/// empty name is the stack's default interface.
[[nodiscard]] auto interface_hardware_address(std::string_view name) noexcept -> std::optional<ieee::Eui48>;

}  // namespace statusbar::net
