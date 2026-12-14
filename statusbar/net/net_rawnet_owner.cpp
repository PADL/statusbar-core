// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// RawnetContext on frames the owner of the interface hands it
/// (STATUSBAR_RAWNET=owner in cmake/platform_choices.cmake): each context is
/// one of owned_interface()'s (net_owned_interface.hpp), and its descriptor
/// the owner's signal. No network stack is involved.
///
/// As a packet socket bound to an ethertype: a receiving context gets every
/// frame of its ethertype the owner delivers, set_subtype_filter() narrows
/// that to some AVTP subtypes, and recv() reports a frame's source and
/// destination exactly. A send goes to the owner whole: send() builds the
/// header, send_vlan() the header and the 802.1Q tag, and a frame shorter
/// than the Ethernet minimum is padded. join_multicast() and
/// leave_multicast() change nothing: the owner's MAC passes the groups.
/// set_priority() has nothing to set.
///
/// Every call is made on the thread that delivers frames.

#include "statusbar/net/net_error.hpp"
#include "statusbar/net/net_owned_interface.hpp"
#include "statusbar/net/net_rawnet.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <tuple>
#include <utility>

namespace statusbar::net {

auto owned_interface() noexcept -> OwnedInterface&
{
    static OwnedInterface interface;
    return interface;
}

namespace {

struct EthernetHeader
{
    Eui48 destination;
    Eui48 source;
    ieee::doublet_t ethertype;
};
static_assert(sizeof(EthernetHeader) == ETHERNET_HEADER_SIZE, "an untagged Ethernet header");

struct TaggedHeader
{
    Eui48 destination;
    Eui48 source;
    ieee::doublet_t tpid;
    ieee::doublet_t tci;
    ieee::doublet_t ethertype;
};
static_assert(sizeof(TaggedHeader) == ETHERNET_HEADER_SIZE + VLAN_TAG_SIZE, "a header with one 802.1Q tag");

constexpr uint16_t TPID_8021Q = 0x8100;

/// A frame built for sending in a block of the interface's pools, the
/// smallest that holds it, padded to the Ethernet minimum.
struct OutFrame
{
    mem::PoolBlock block;
    size_t length{0};
};

/// A block for a frame of @p length octets, its padding zeroed.
[[nodiscard]] auto out_frame(size_t const length) noexcept -> StatusValue<OutFrame>
{
    if (length > MAX_ETHERNET_FRAME_SIZE_QINQ) {
        return failure(NetError::invalid_argument);
    }
    size_t const padded = std::max(length, MIN_ETHERNET_FRAME_SIZE);
    mem::PoolBlock block = owned_interface().block_for(padded);
    if (!block) {
        return failure(NetError::buffer_full);
    }
    std::fill(
        block.bytes().begin() + static_cast<std::ptrdiff_t>(length),
        block.bytes().begin() + static_cast<std::ptrdiff_t>(padded),
        0);
    return OutFrame{.block = std::move(block), .length = padded};
}

template <typename Header>
[[nodiscard]] auto build(Header const& header, std::span<uint8_t const> const payload) noexcept -> StatusValue<OutFrame>
{
    auto out = out_frame(sizeof(Header) + payload.size());
    if (out) {
        auto const octets = out->block.bytes();
        std::ranges::copy(std::bit_cast<std::array<uint8_t, sizeof(Header)>>(header), octets.begin());
        std::ranges::copy(payload, octets.begin() + sizeof(Header));
    }
    return out;
}

[[nodiscard]] auto send_built(StatusValue<OutFrame>&& frame, size_t const payload_length) noexcept -> StatusValue<ssize_t>
{
    if (!frame) {
        return failure(frame.error());
    }
    auto const sent = owned_interface().send(std::move(frame->block), frame->length);
    return sent.transform([payload_length] { return static_cast<ssize_t>(payload_length); });
}

[[nodiscard]] auto header_of(std::span<uint8_t const> const frame) noexcept -> TaggedHeader
{
    std::array<uint8_t, sizeof(TaggedHeader)> bytes{};
    std::copy_n(frame.begin(), std::min(frame.size(), bytes.size()), bytes.begin());
    return std::bit_cast<TaggedHeader>(bytes);
}

void report_addresses(TaggedHeader const& header, Eui48* const src, Eui48* const dest) noexcept
{
    if (src != nullptr) {
        *src = header.source;
    }
    if (dest != nullptr) {
        *dest = header.destination;
    }
}

/// The received @p frame's addresses into @p src and @p dest, and its
/// payload into @p payload: the payload's length.
[[nodiscard]] auto unpack(
    std::span<uint8_t const> const frame, Eui48* const src, Eui48* const dest, std::span<uint8_t> const payload) -> size_t
{
    auto const header = header_of(frame);
    size_t const offset = header.tpid == TPID_8021Q ? sizeof(TaggedHeader) : sizeof(EthernetHeader);
    size_t const length = frame.size() > offset ? std::min(frame.size() - offset, payload.size()) : 0;
    std::copy_n(frame.begin() + static_cast<std::ptrdiff_t>(offset), length, payload.begin());
    report_addresses(header, src, dest);
    return length;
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
    std::string_view /*interface_name*/,
    uint16_t const ethertype,
    Eui48 const* const multicast_mac,
    bool /*qdisc_bypass*/,
    bool const transmit_only) noexcept -> Status
{
    if (transmit_only && multicast_mac != nullptr) {
        return failure(NetError::invalid_argument);
    }
    auto const fd = owned_interface().open(ethertype, transmit_only);
    if (!fd) {
        return failure(fd.error());
    }
    std::tie(fd_, ethertype_, interface_index_, transmit_only_, my_mac_, default_dest_mac_) = std::tuple{
        *fd,
        ethertype,
        owned_interface().interface_index(),
        transmit_only,
        owned_interface().address(),
        multicast_mac != nullptr ? *multicast_mac : default_dest_mac_};
    return success();
}

void RawnetContext::close() noexcept
{
    if (fd_ >= 0) {
        owned_interface().close(fd_);
        fd_ = -1;
    }
    interface_index_ = -1;
    transmit_only_ = false;
}

auto RawnetContext::send(std::span<uint8_t const> const full_frame) const noexcept -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    if (full_frame.size() < ETHERNET_HEADER_SIZE) {
        return failure(NetError::invalid_argument);
    }
    auto out = out_frame(full_frame.size());
    if (out) {
        std::ranges::copy(full_frame, out->block.bytes().begin());
    }
    return send_built(std::move(out), full_frame.size());
}

auto RawnetContext::send(Eui48 const* const dest_mac, std::span<uint8_t const> const payload) noexcept -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    EthernetHeader const header{
        .destination = dest_mac != nullptr ? *dest_mac : default_dest_mac_, .source = my_mac_, .ethertype = ethertype_};
    return send_built(build(header, payload), payload.size());
}

auto RawnetContext::send_vlan(
    Eui48 const* const dest_mac, std::span<uint8_t const> const payload, uint16_t const vlan_id, uint8_t const pcp) noexcept
    -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    TaggedHeader const header{
        .destination = dest_mac != nullptr ? *dest_mac : default_dest_mac_,
        .source = my_mac_,
        .tpid = TPID_8021Q,
        .tci = static_cast<uint16_t>(((pcp & 0x7U) << 13U) | (vlan_id & 0xFFFU)),
        .ethertype = ethertype_};
    return send_built(build(header, payload), payload.size());
}

auto RawnetContext::recv(Eui48* const src_mac, Eui48* const dest_mac, std::span<uint8_t> const payload_buf) noexcept
    -> StatusValue<ssize_t>
{
    auto const frame = owned_interface().oldest(fd_);
    if (!frame) {
        return failure(frame.error());
    }
    if (!*frame) {
        return failure(NetError::would_block);
    }
    size_t const length = unpack(**frame, src_mac, dest_mac, payload_buf);  // read where it is held
    owned_interface().pop(fd_);
    return static_cast<ssize_t>(length);
}

auto RawnetContext::join_multicast(Eui48 const& /*multicast_mac*/) const noexcept -> Status
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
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
    // The arguments are judged before the socket, as on the other
    // backends, so a closed context with a bad set reports the set.
    if (subtypes.empty() || subtypes.size() > OwnedInterface::MAX_SUBTYPES) {
        return failure(NetError::invalid_argument);
    }
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    return transmit_only_ ? failure(NetError::invalid_argument) : owned_interface().set_subtypes(fd_, subtypes);
}

auto RawnetContext::set_priority(int const priority) noexcept -> Status
{
    if (priority < 0) {
        return failure(NetError::invalid_argument);
    }
    return fd_ < 0 ? failure(NetError::not_connected) : success();
}

}  // namespace statusbar::net
