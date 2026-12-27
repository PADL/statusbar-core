#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Facts about a network interface, from sysfs and unprivileged ioctls.
///
/// A traffic shaper cannot be configured without these. The TX queue
/// count bounds an mqprio map — writing one without knowing how many
/// queues exist produces a request the kernel rejects, or worse, one it
/// accepts with a traffic class pointing at a queue that is never
/// serviced. The link speed sets the scale of a credit-based shaper's
/// idle-slope: the same stream needs ten times the credit at 100 Mbit/s
/// that it needs at 1 Gbit/s, so assuming 1 Gbit/s on a link that
/// negotiated 100 under-reserves by a factor of ten. The driver name is
/// the only way to find out we are on igb or igc, which need specific
/// handling. And every rtnetlink request is addressed by ifindex, not by
/// name.
///
/// None of these needs a privilege, a dependency beyond libc, or a real
/// NIC to exercise: `lo` answers some and cleanly refuses the rest,
/// which is what the tests rely on.
///
/// Linux only. The module does not exist elsewhere rather than stub out,
/// so a caller that needs it fails to compile rather than silently
/// receiving plausible-looking nonsense.

#include "statusbar/status/status.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <system_error>

namespace statusbar::net {

#if defined(__linux__)

/// The error reported when an interface has no link speed to give.
///
/// This is not a fault and must not be treated as one. A daemon that
/// starts before its link comes up hits it every time, so confusing it
/// with a broken NIC means an intermittent startup failure; and reporting
/// 0 instead would make an idle-slope calculation silently reserve
/// nothing. Callers wait for the link rather than give up.
[[nodiscard]] auto make_unknown_link_speed() noexcept -> std::error_code;

/// The kernel's index for an interface, as every rtnetlink request needs.
/// @param interface_name Interface name, e.g. "eth0"
/// @return The ifindex, or `no_such_device` / `filename_too_long`.
[[nodiscard]] auto interface_index(std::string_view interface_name) -> StatusValue<int>;

/// How many TX queues the interface has, counted from
/// /sys/class/net/<if>/queues/tx-*.
///
/// Read from sysfs on purpose: it is cheap, needs no ioctl, and counts
/// the queues that exist. `ETHTOOL_GCHANNELS` reports *configured
/// channels*, which is a subtly different number and the wrong source
/// for an mqprio map.
///
/// @param interface_name Interface name
/// @return The count (never 0 — an interface with no TX queue reports
///         `not_supported`), or `no_such_device` / `filename_too_long`.
[[nodiscard]] auto tx_queue_count(std::string_view interface_name) -> StatusValue<uint16_t>;

/// The interface's driver name, from ETHTOOL_GDRVINFO.
/// @param interface_name Interface name
/// @return The driver name, or `operation_not_supported` for an
///         interface with no ethtool operations (`lo`, some virtual
///         devices), or `no_such_device` / `filename_too_long`.
[[nodiscard]] auto driver_name(std::string_view interface_name) -> StatusValue<std::string>;

/// A link's active forward error correction, as ETHTOOL_GFECPARAM's active_fec
/// reports it (enum ethtool_fec_config_bits in linux/ethtool.h).
enum class LinkFec : uint8_t
{
    none,     ///< the driver has no FEC to configure (ETHTOOL_FEC_NONE)
    off,      ///< no FEC on the link (ETHTOOL_FEC_OFF)
    rs,       ///< Reed-Solomon, IEEE 802.3 Clause 91 / 108 (ETHTOOL_FEC_RS)
    baser,    ///< BASE-R ("FC-FEC"), IEEE 802.3 Clause 74 (ETHTOOL_FEC_BASER)
    llrs,     ///< low-latency Reed-Solomon (ETHTOOL_FEC_LLRS)
    unknown,  ///< no bit, several, or one this enumeration does not name
};

/// The mode in ETHTOOL_GFECPARAM's @p active_fec bits: the one bit set, or
/// `LinkFec::unknown`. Pure, so the mapping is testable without a NIC.
[[nodiscard]] auto parse_active_fec(uint32_t active_fec) noexcept -> LinkFec;

/// The interface's active FEC, from ETHTOOL_GFECPARAM. Needs no privilege.
/// @param interface_name Interface name
/// @return The mode, or `operation_not_supported` for an interface whose
///         driver has no FEC operations (`lo`, most virtual devices), or
///         `no_such_device` / `filename_too_long`.
[[nodiscard]] auto link_fec(std::string_view interface_name) -> StatusValue<LinkFec>;

/// Interpret the text of a sysfs `speed` attribute.
///
/// Exposed because it is the whole down-link verdict in pure form: a
/// caller gets it for free, and the test for "a link with no speed does
/// not report 0" needs neither a NIC nor a privilege nor sysfs.
///
/// @param text Decimal digits, optionally followed by anything (a
///        trailing newline is normal).
/// @return The speed, `make_unknown_link_speed()` for a value that is not
///         a speed (0, or SPEED_UNKNOWN's -1), or `bad_message` if the
///         text does not begin with a number.
[[nodiscard]] auto parse_link_speed(std::string_view text) -> StatusValue<uint32_t>;

/// The interface's negotiated link speed in Mbit/s.
/// @param interface_name Interface name
/// @return The speed, or `make_unknown_link_speed()` when there is no
///         speed to report (link down, or a device with no notion of
///         one), or `no_such_device` / `filename_too_long`.
[[nodiscard]] auto link_speed_mbps(std::string_view interface_name) -> StatusValue<uint32_t>;

/// The interface's MTU, for frame-size validation before we build a
/// descriptor we cannot send.
/// @param interface_name Interface name
/// @return The MTU, or `no_such_device` / `filename_too_long`.
[[nodiscard]] auto interface_mtu(std::string_view interface_name) -> StatusValue<uint32_t>;

/// A NIC's descriptor ring sizes as ETHTOOL_GRINGPARAM reports them: the most
/// the driver allows, and what is set. The mini and jumbo RX rings, which few
/// drivers have, are not reported; set_rx_ring() leaves them as they are.
struct RingParams
{
    uint32_t rx_max{0};
    uint32_t tx_max{0};
    uint32_t rx{0};
    uint32_t tx{0};

    [[nodiscard]] constexpr auto operator==(RingParams const&) const noexcept -> bool = default;
};

/// Whether @p params describe descriptor rings at all. A driver may answer
/// ETHTOOL_GRINGPARAM successfully with every size zero (some Wi-Fi drivers
/// do): it has no rings to read or set, the same as one that refuses the
/// request, and ring_params() reports it the same way.
[[nodiscard]] constexpr auto has_rings(RingParams const& params) noexcept -> bool
{
    return (params.rx_max > 0) || (params.tx_max > 0);
}

/// The interface's ring sizes. Needs no privilege.
/// @param interface_name Interface name
/// @return The sizes, or `operation_not_supported` for an interface with no
///         rings (`lo`, most virtual devices, a driver whose answer is every
///         size zero), or `no_such_device` / `filename_too_long`.
[[nodiscard]] auto ring_params(std::string_view interface_name) -> StatusValue<RingParams>;

/// Whether an RX ring of @p rx_pending descriptors is a change to @p params:
/// false when it is the size already set, `invalid_argument` when it is 0 or
/// more than the driver allows. Pure; set_rx_ring() asks it first, so a ring
/// already the wanted size costs no write.
[[nodiscard]] auto rx_ring_change(RingParams const& params, uint32_t rx_pending) noexcept -> StatusValue<bool>;

/// Set the RX ring alone to @p rx_pending descriptors (ETHTOOL_SRINGPARAM),
/// the TX, mini and jumbo rings left as they are: the sizes are read, the one
/// changed, the lot written back, and the sizes read again, since a driver
/// may round what it was given. So an RX ring can be sized to an AF_XDP fill
/// ring, which it feeds: a ring smaller than the fill ring leaves frames in
/// the fill ring the NIC never takes.
///
/// Needs CAP_NET_ADMIN, and most drivers reset the adapter for it - the link
/// goes down for seconds and a gPTP lock goes with it - which is why a ring
/// already the wanted size is left alone, read and not written.
/// @param interface_name Interface name
/// @param rx_pending The RX ring size wanted, 1 to `RingParams::rx_max`
/// @return The sizes in force afterwards, or `invalid_argument` for a size
///         the driver cannot do, else ring_params()'s errors, else the
///         write's (`operation_not_permitted` without the capability).
[[nodiscard]] auto set_rx_ring(std::string_view interface_name, uint32_t rx_pending) -> StatusValue<RingParams>;

/// A NIC's receive interrupt coalescing as ETHTOOL_GCOALESCE reports it: how
/// long the driver may hold a received frame before its interrupt, and whether
/// it moves that interval itself.
struct RxCoalesce
{
    uint32_t usecs{0};     ///< rx_coalesce_usecs
    bool adaptive{false};  ///< use_adaptive_rx_coalesce

    /// Whether the driver may hold a frame at all.
    [[nodiscard]] constexpr auto on() const noexcept -> bool { return adaptive || usecs != 0; }
    [[nodiscard]] constexpr auto operator==(RxCoalesce const&) const noexcept -> bool = default;
};

/// The interface's receive coalescing. Needs no privilege.
/// @param interface_name Interface name
/// @return The setting, or `operation_not_supported` for a driver without
///         coalescing (`lo`, most virtual devices), or `no_such_device` /
///         `filename_too_long`.
[[nodiscard]] auto rx_coalesce(std::string_view interface_name) -> StatusValue<RxCoalesce>;

/// Set the receive coalescing alone to @p value (ETHTOOL_SCOALESCE): the
/// settings are read, the two receive fields changed and the lot written
/// back, as `ethtool -C <if> adaptive-rx off rx-usecs 0` does over the ioctl.
/// Needs CAP_NET_ADMIN.
/// @return rx_coalesce()'s errors, else the write's (`invalid_argument` for
///         a value the driver cannot do, `operation_not_permitted`).
[[nodiscard]] auto set_rx_coalesce(std::string_view interface_name, RxCoalesce value) -> Status;

#endif  // __linux__

}  // namespace statusbar::net
