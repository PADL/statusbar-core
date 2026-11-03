#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_any_ethernet_port_config.hpp
/// @brief The back ends an AnyEthernetPort can name, and its configuration.
///
/// Every build knows every back end by name, so a configuration file reads
/// the same on any platform; a build that does not carry the one a file
/// names fails to open it (net_any_ethernet_port.hpp). Nothing here depends
/// on a platform.

#include "statusbar/net/net_compiled_rule.hpp"
#include "statusbar/net/net_xdp_modes.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace statusbar::net {

enum class EthernetBackend : uint8_t
{
    rawnet = 0,
    mmap,
    xdp,
    /// Frames handed straight to the network driver, on a platform whose
    /// stack lets a caller do that (net_ethernet_driver_port.hpp).
    driver,
};

/// The names as a config file or a command line spells them, in enum order.
inline constexpr std::array<std::string_view, 4> ETHERNET_BACKEND_NAMES{"rawnet", "mmap", "xdp", "driver"};

/// The names joined for a usage line: "rawnet|mmap|xdp|driver".
inline constexpr std::string_view ETHERNET_BACKEND_CHOICES = "rawnet|mmap|xdp|driver";

/// A backend by name, or nullopt for a name that is not one. Exact and
/// lower-case: a config file that says "XDP" is asked to say "xdp".
[[nodiscard]] constexpr auto parse_ethernet_backend(std::string_view const name) noexcept -> std::optional<EthernetBackend>
{
    for (size_t i = 0; i < ETHERNET_BACKEND_NAMES.size(); ++i) {
        if (ETHERNET_BACKEND_NAMES[i] == name) {
            return static_cast<EthernetBackend>(i);
        }
    }
    return std::nullopt;
}

[[nodiscard]] constexpr auto ethernet_backend_name(EthernetBackend const backend) noexcept -> std::string_view
{
    auto const index = static_cast<size_t>(backend);
    return index < ETHERNET_BACKEND_NAMES.size() ? ETHERNET_BACKEND_NAMES[index] : std::string_view{"?"};
}

/// What every backend needs, plus what only some of them take. A field a
/// backend has no use for is ignored by it, not refused: the same config
/// serves whichever backend the string names.
struct AnyEthernetPortConfig
{
    std::string_view interface_name;
    /// The ethertype the port carries. rawnet, mmap and driver filter on it;
    /// xdp steers by `xdp_filter_rules` instead and ignores it.
    uint16_t ethertype{0};
    /// skb->priority for transmitted frames (rawnet, mmap). 0 leaves the
    /// socket default.
    int priority{0};
    /// Slots per ring (mmap TX and RX, xdp RX and TX; xdp's fill and
    /// completion rings get twice this).
    size_t ring_size{256};
    // xdp only.
    uint32_t xdp_queue_id{0};
    /// Which frames the XDP program steers into the socket; everything else
    /// goes on to the kernel. Required for xdp: with no rules the socket
    /// receives nothing. The span must outlive open().
    std::span<CompiledRule<tcam_default_window_bytes> const> xdp_filter_rules{};
    XdpAttachMode xdp_attach_mode{XdpAttachMode::native};
    XdpBindMode xdp_bind_mode{XdpBindMode::auto_};
    /// See XdpConfig::tx_launch_time.
    bool xdp_tx_launch_time{false};
    /// See XdpConfig::pin_path: where the program is pinned, to be adopted by
    /// the next open rather than attached afresh. Empty: no pinning.
    std::string_view xdp_pin_path{};
};

}  // namespace statusbar::net
