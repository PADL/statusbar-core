// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// RawnetContext on Zephyr (STATUSBAR_RAWNET=zephyr in
/// cmake/platform_choices.cmake). It needs CONFIG_NET_SOCKETS_PACKET and
/// CONFIG_NET_SOCKETS_PACKET_DGRAM.
///
/// A context is a cooked packet socket (NET_AF_PACKET, NET_SOCK_DGRAM) bound
/// to its interface and its ethertype. Zephyr gives a raw packet socket every
/// frame the interface receives, whatever its ethertype, so each context
/// would take a copy of every stream frame; a cooked one is filtered by
/// ethertype in the stack, which is what the BPF filter does on Linux. The
/// reactor polls its descriptor like a Linux one.
///
/// What Zephyr does not offer, and so differs from Linux:
/// - recv() reports the source address exactly; the destination comes from
///   the stack's packet type (this host, broadcast, or the group this context
///   joined), since a cooked socket does not keep the header;
/// - send() pads a frame to the Ethernet minimum, since not every driver
///   does; a whole frame is sent only when it is untagged and of the
///   context's ethertype, and send_vlan() and set_subtype_filter() are
///   not_supported;
/// - join_multicast() and leave_multicast() change nothing: the driver must
///   pass the groups, as the STM32 driver does unless
///   CONFIG_ETH_STM32_MULTICAST_FILTER is set.

#include "statusbar/net/net_error.hpp"
#include "statusbar/net/net_rawnet.hpp"
#include "statusbar/net/net_rawnet_filter.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <tuple>
#include <utility>

#include <zephyr/net/ethernet.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_ip.h>
#include <zephyr/net/socket.h>

namespace statusbar::net {

namespace {

/// The shortest Ethernet payload: a 60-byte frame less its 14-byte header.
constexpr size_t MIN_ETHERNET_PAYLOAD = MIN_ETHERNET_FRAME_SIZE - ETHERNET_HEADER_SIZE;

/// A payload copied into a buffer long enough to pad it to the minimum.
struct PaddedPayload
{
    std::array<uint8_t, MAX_ETHERNET_PAYLOAD> bytes{};
    size_t length = 0;
};

/// A received frame's link-layer source, as recvfrom() fills it.
struct LinkSource
{
    net_sockaddr_ll address{};
    net_socklen_t length = sizeof(net_sockaddr_ll);
};

[[nodiscard]] auto find_interface(std::string_view const name) noexcept -> net_if*
{
    if (name.empty()) {
        return net_if_get_default();
    }
    std::array<char, CONFIG_NET_INTERFACE_NAME_LEN + 1> terminated{};
    if (name.size() >= terminated.size()) {
        return nullptr;
    }
    std::ranges::copy(name, terminated.begin());
    int const index = net_if_get_by_name(terminated.data());
    return index > 0 ? net_if_get_by_index(index) : nullptr;
}

[[nodiscard]] auto as_sockaddr(net_sockaddr_ll& address) noexcept -> net_sockaddr*
{
    return static_cast<net_sockaddr*>(static_cast<void*>(&address));
}

[[nodiscard]] auto link_address(int const interface_index, uint16_t const ethertype) noexcept -> net_sockaddr_ll
{
    net_sockaddr_ll address{};
    address.sll_family = NET_AF_PACKET;
    address.sll_protocol = net_htons(ethertype);
    address.sll_ifindex = interface_index;
    return address;
}

[[nodiscard]] auto destination_address(int const interface_index, uint16_t const ethertype, Eui48 const& dest) noexcept
    -> net_sockaddr_ll
{
    auto address = link_address(interface_index, ethertype);
    address.sll_halen = Eui48::LENGTH;
    std::ranges::copy(dest.value, std::begin(address.sll_addr));
    return address;
}

[[nodiscard]] auto mac_of(net_if* const iface) noexcept -> Eui48
{
    Eui48 mac{};
    net_linkaddr const* const link = net_if_get_link_addr(iface);
    if (link != nullptr && link->len == Eui48::LENGTH) {
        std::copy_n(link->addr, Eui48::LENGTH, mac.value.begin());
    }
    return mac;
}

[[nodiscard]] auto bind_socket(int const sock_fd, net_if* const iface, uint16_t const ethertype) noexcept -> bool
{
    auto address = link_address(net_if_get_by_iface(iface), ethertype);
    return zsock_bind(sock_fd, as_sockaddr(address), sizeof(address)) == 0;
}

/// A cooked packet socket on @p iface: bound to @p ethertype, or, for a
/// context that only sends, on protocol 0, to which Zephyr forwards nothing.
[[nodiscard]] auto open_socket(net_if* const iface, uint16_t const ethertype, bool const transmit_only) noexcept -> StatusValue<int>
{
    if (iface == nullptr) {
        return failure(NetError::invalid_address);
    }
    int const sock_fd = zsock_socket(NET_AF_PACKET, NET_SOCK_DGRAM, transmit_only ? 0 : net_htons(ethertype));
    if (sock_fd < 0) {
        return failure(NetError::socket_creation_failed);
    }
    if (!transmit_only && !bind_socket(sock_fd, iface, ethertype)) {
        (void)zsock_close(sock_fd);
        return failure(NetError::bind_failed);
    }
    return sock_fd;
}

[[nodiscard]] auto padded(std::span<uint8_t const> const payload) noexcept -> PaddedPayload
{
    PaddedPayload out{};
    out.length = std::min(payload.size(), out.bytes.size());
    std::copy_n(payload.begin(), out.length, out.bytes.begin());
    return out;
}

[[nodiscard]] auto would_block_or(NetError const otherwise) noexcept -> NetError
{
    return errno == EAGAIN || errno == EWOULDBLOCK ? NetError::would_block : otherwise;
}

[[nodiscard]] auto send_payload(
    int const sock_fd,
    int const interface_index,
    uint16_t const ethertype,
    Eui48 const& dest,
    std::span<uint8_t const> const payload) noexcept -> StatusValue<ssize_t>
{
    if (sock_fd < 0) {
        return failure(NetError::not_connected);
    }
    auto address = destination_address(interface_index, ethertype, dest);
    auto const frame = padded(payload);
    size_t const on_wire = std::max(frame.length, MIN_ETHERNET_PAYLOAD);
    if (zsock_sendto(sock_fd, frame.bytes.data(), on_wire, ZSOCK_MSG_DONTWAIT, as_sockaddr(address), sizeof(address)) < 0) {
        return failure(would_block_or(NetError::send_failed));
    }
    return success(static_cast<ssize_t>(frame.length));
}

[[nodiscard]] auto destination_of(uint8_t const packet_type, Eui48 const& own, Eui48 const& group) noexcept -> Eui48
{
    switch (packet_type) {
        case NET_PACKET_HOST:
            return own;
        case NET_PACKET_BROADCAST:
            return Eui48{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
        case NET_PACKET_MULTICAST:
            return group;
        default:
            return Eui48{};
    }
}

void report_addresses(
    LinkSource const& source, Eui48 const& own, Eui48 const& group, Eui48* const src_mac, Eui48* const dest_mac) noexcept
{
    if (src_mac != nullptr) {
        std::copy_n(std::begin(source.address.sll_addr), Eui48::LENGTH, src_mac->value.begin());
    }
    if (dest_mac != nullptr) {
        *dest_mac = destination_of(source.address.sll_pkttype, own, group);
    }
}

[[nodiscard]] auto frame_destination(std::span<uint8_t const> const full_frame) noexcept -> Eui48
{
    Eui48 dest{};
    std::copy_n(full_frame.begin(), Eui48::LENGTH, dest.value.begin());
    return dest;
}

[[nodiscard]] auto frame_ethertype(std::span<uint8_t const> const full_frame) noexcept -> uint16_t
{
    return static_cast<uint16_t>((full_frame[12] << 8U) | full_frame[13]);
}

}  // namespace

auto RawnetContext::operator=(RawnetContext&& other) noexcept -> RawnetContext&
{
    if (this != &other) {
        close();
        std::tie(fd_, ethertype_, interface_index_, transmit_only_, my_mac_, default_dest_mac_) = std::tuple{
            std::exchange(other.fd_, -1),
            other.ethertype_,
            std::exchange(other.interface_index_, -1),
            std::exchange(other.transmit_only_, false),
            other.my_mac_,
            other.default_dest_mac_};
        tx_tap_ = std::exchange(other.tx_tap_, TxTap{});
    }
    return *this;
}

auto RawnetContext::open(
    std::string_view const interface_name,
    uint16_t const ethertype,
    Eui48 const* const multicast_mac,
    bool /*qdisc_bypass*/,
    bool const transmit_only) noexcept -> Status
{
    if (transmit_only && multicast_mac != nullptr) {
        return failure(NetError::invalid_argument);
    }
    net_if* const iface = find_interface(interface_name);
    auto const sock_fd = open_socket(iface, ethertype, transmit_only);
    if (!sock_fd) {
        return failure(sock_fd.error());
    }
    std::tie(fd_, ethertype_, interface_index_, transmit_only_, my_mac_, default_dest_mac_) = std::tuple{
        *sock_fd,
        ethertype,
        net_if_get_by_iface(iface),
        transmit_only,
        mac_of(iface),
        multicast_mac != nullptr ? *multicast_mac : default_dest_mac_};
    return success();
}

void RawnetContext::close() noexcept
{
    if (fd_ >= 0) {
        (void)zsock_close(fd_);
        fd_ = -1;
    }
    interface_index_ = -1;
    transmit_only_ = false;
}

auto RawnetContext::send(std::span<uint8_t const> const full_frame) const noexcept -> StatusValue<ssize_t>
{
    if (full_frame.size() < ETHERNET_HEADER_SIZE) {
        return failure(NetError::invalid_argument);
    }
    if (frame_ethertype(full_frame) != ethertype_) {
        // A cooked socket writes the header itself, from this context's
        // ethertype: a tagged frame or another ethertype cannot be sent.
        return failure(NetError::not_supported);
    }
    return send_payload(fd_, interface_index_, ethertype_, frame_destination(full_frame), full_frame.subspan(ETHERNET_HEADER_SIZE));
}

auto RawnetContext::send(Eui48 const* const dest_mac, std::span<uint8_t const> const payload) noexcept -> StatusValue<ssize_t>
{
    return send_payload(fd_, interface_index_, ethertype_, dest_mac != nullptr ? *dest_mac : default_dest_mac_, payload);
}

auto RawnetContext::send_vlan(
    Eui48 const* /*dest_mac*/, std::span<uint8_t const> /*payload*/, uint16_t /*vlan_id*/, uint8_t /*pcp*/) noexcept
    -> StatusValue<ssize_t>
{
    // A cooked socket cannot write an 802.1Q tag. On Zephyr, stream frames go
    // out through ZephyrEthPort.
    return failure(NetError::not_supported);
}

auto RawnetContext::recv(Eui48* const src_mac, Eui48* const dest_mac, std::span<uint8_t> const payload_buf) noexcept
    -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    LinkSource source{};
    ssize_t const received = zsock_recvfrom(
        fd_, payload_buf.data(), payload_buf.size(), ZSOCK_MSG_DONTWAIT, as_sockaddr(source.address), &source.length);
    if (received < 0) {
        return failure(would_block_or(NetError::receive_failed));
    }
    report_addresses(source, my_mac_, default_dest_mac_, src_mac, dest_mac);
    return success(received);
}

auto RawnetContext::join_multicast(Eui48 const& /*multicast_mac*/) const noexcept -> Status
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    // As on Linux: a membership is a receive-side thing, refused on a
    // context that never receives.
    return transmit_only_ ? failure(NetError::invalid_argument) : success();
}

auto RawnetContext::leave_multicast(Eui48 const& /*multicast_mac*/) const noexcept -> Status
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    return transmit_only_ ? failure(NetError::invalid_argument) : success();
}

auto RawnetContext::set_subtype_filter(std::span<uint8_t const> const subtypes) const noexcept -> Status
{
    // The arguments are judged first, as on the other backends; past them,
    // Zephyr has no kernel filter to attach.
    if (subtypes.empty() || subtypes.size() > rawnet_filter::MAX_SUBTYPES) {
        return failure(NetError::invalid_argument);
    }
    return failure(NetError::not_supported);
}

auto RawnetContext::set_priority(int const priority) noexcept -> Status
{
    if (priority < 0) {
        return failure(NetError::invalid_argument);
    }
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    if (zsock_setsockopt(fd_, ZSOCK_SOL_SOCKET, ZSOCK_SO_PRIORITY, &priority, sizeof(priority)) < 0) {
        return failure(NetError::socket_option_failed);
    }
    return success();
}

}  // namespace statusbar::net
