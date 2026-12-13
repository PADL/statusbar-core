// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// EthernetDriverPort on Zephyr (net_ethernet_driver_port.hpp), compiled
/// when STATUSBAR_ETHERNET_PORTS=driver (cmake/platform_choices.cmake). The
/// sending is the talker's of the statusbar zephyr repository's nanoavb
/// entity, which sent 28.8 million frames in an hour with none lost; the
/// receiving is the zephyr RawnetContext (net_rawnet_zephyr.cpp), which
/// needs CONFIG_NET_SOCKETS_PACKET and CONFIG_NET_SOCKETS_PACKET_DGRAM.

#include "statusbar/buffer/span_utils.hpp"
#include "statusbar/ieee/ieee_ethernet.hpp"
#include "statusbar/net/net_error.hpp"
#include "statusbar/net/net_ethernet_driver_port.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

#include <zephyr/kernel.h>
#include <zephyr/net/ethernet.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_pkt.h>

namespace statusbar::net {

namespace {

/// Held from tx_start() to tx_commit() or tx_cancel(): one thread fills and
/// sends at a time, and no receive waits on it. A kernel mutex, so a thread
/// that waits for it lends its priority to the one that holds it: on one
/// core a spinning waiter of higher priority would never let the holder
/// finish. Every driver port shares it; a board has the one.
K_MUTEX_DEFINE(transmit_lock);

/// The interface named @p name, or the stack's default one for an empty name.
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

/// One packet with room for the longest frame, written once so that its
/// buffers are the stack's to fill; every send starts them over.
[[nodiscard]] auto make_packet(::net_if* const iface) noexcept -> ::net_pkt*
{
    return net_pkt_alloc_with_buffer(
        iface, ETHERNET_PORT_MIN_FRAME_BUFFER, NET_AF_UNSPEC, static_cast<net_ip_protocol>(0), K_MSEC(100));
}

/// @p iface's hardware address, or all zeros for one with no six-octet address.
[[nodiscard]] auto link_address(::net_if* const iface) noexcept -> ieee::Eui48
{
    ieee::Eui48 mac{};
    ::net_linkaddr const* const link = net_if_get_link_addr(iface);
    if (link != nullptr && link->len == mac.size()) {
        std::copy_n(link->addr, mac.size(), mac.value.begin());
    }
    return mac;
}

}  // namespace

EthernetDriverPort::~EthernetDriverPort() noexcept
{
    close();
}

EthernetDriverPort::EthernetDriverPort(EthernetDriverPort&& other) noexcept
{
    take_from(other);
}

auto EthernetDriverPort::operator=(EthernetDriverPort&& other) noexcept -> EthernetDriverPort&
{
    if (this != &other) {
        close();
        take_from(other);
    }
    return *this;
}

void EthernetDriverPort::take_from(EthernetDriverPort& other) noexcept
{
    iface_ = std::exchange(other.iface_, nullptr);
    packet_ = std::exchange(other.packet_, nullptr);
    rx_ = std::move(other.rx_);
    take_state_from(other);
}

void EthernetDriverPort::take_state_from(EthernetDriverPort& other) noexcept
{
    mac_ = other.mac_;
    interface_index_ = other.interface_index_;
    tx_out_ = std::exchange(other.tx_out_, false);
    rx_out_ = std::exchange(other.rx_out_, false);
}

auto EthernetDriverPort::open(EthernetDriverPortConfig const& config) noexcept -> Status
{
    close();
    Status opened = open_transmit(config.interface_name);
    if (opened) {
        // The stack hands a packet socket a tagged frame as ethertype 802.1Q, its tag still in front
        // of the payload: stream frames are tagged, so that is the ethertype received.
        opened = rx_.open(config.interface_name, ieee::VlanTag::ETHERTYPE);
    }
    if (!opened) {
        close();
    }
    return opened;
}

auto EthernetDriverPort::open_transmit(std::string_view const interface_name) noexcept -> Status
{
    iface_ = find_interface(interface_name);
    packet_ = iface_ != nullptr ? make_packet(iface_) : nullptr;
    if (packet_ == nullptr) {
        return failure(iface_ == nullptr ? NetError::invalid_argument : NetError::buffer_full);
    }
    mac_ = link_address(iface_);
    interface_index_ = static_cast<unsigned int>(net_if_get_by_iface(iface_));
    return success();
}

void EthernetDriverPort::close() noexcept
{
    rx_.close();
    if (packet_ != nullptr) {
        net_pkt_unref(packet_);
        packet_ = nullptr;
    }
    iface_ = nullptr;
    tx_out_ = false;
    rx_out_ = false;
}

auto EthernetDriverPort::tx_start(int64_t const /*launch_time_ns*/) noexcept -> StatusValue<EthernetTxSlot>
{
    if (packet_ == nullptr) {
        return failure(NetError::not_connected);
    }
    (void)k_mutex_lock(&transmit_lock, K_FOREVER);  // waits for ever, so it never fails
    if (tx_out_) {
        (void)k_mutex_unlock(&transmit_lock);  // this thread locked it just now
        return failure(NetError::buffer_full);
    }
    tx_out_ = true;
    return success(EthernetTxSlot{.handle = 0, .buffer = std::span<uint8_t>{tx_buffer_}});
}

auto EthernetDriverPort::tx_commit(uint64_t const handle, size_t const frame_length) noexcept -> Status
{
    if (handle != 0 || !tx_out_) {
        return failure(NetError::invalid_handle);
    }
    tx_out_ = false;
    Status const sent = frame_length > tx_buffer_.size() ? failure(NetError::invalid_argument)
                                                         : send_frame(std::span<uint8_t const>{tx_buffer_}.first(frame_length));
    (void)k_mutex_unlock(&transmit_lock);  // tx_start() locked it on this thread
    return sent;
}

auto EthernetDriverPort::tx_cancel(uint64_t const handle) noexcept -> Status
{
    if (handle != 0 || !tx_out_) {
        return failure(NetError::invalid_handle);
    }
    tx_out_ = false;
    (void)k_mutex_unlock(&transmit_lock);  // tx_start() locked it on this thread
    return success();
}

auto EthernetDriverPort::send_frame(std::span<uint8_t const> const frame) noexcept -> Status
{
    if (!fill_packet(frame)) {
        return failure(NetError::buffer_full);
    }
    ::device const* const dev = net_if_get_device(iface_);
    auto const* const api = static_cast<::ethernet_api const*>(dev->api);
    net_if_tx_lock(iface_);
    int const sent = api->send(dev, packet_);
    net_if_tx_unlock(iface_);
    return sent < 0 ? failure(NetError::send_failed) : success();
}

auto EthernetDriverPort::fill_packet(std::span<uint8_t const> const frame) noexcept -> bool
{
    // The packet's buffers start over, so a frame of any length fills them
    // from the front; the driver sends what they hold.
    for (::net_buf* buf = packet_->buffer; buf != nullptr; buf = buf->frags) {
        net_buf_reset(buf);
    }
    net_pkt_set_overwrite(packet_, false);
    net_pkt_cursor_init(packet_);
    bool const written = net_pkt_write(packet_, frame.data(), frame.size()) >= 0;
    net_pkt_cursor_init(packet_);
    return written;
}

auto EthernetDriverPort::rx_start(RxTimePoint const now) noexcept -> StatusValue<std::optional<EthernetRxSlot>>
{
    if (!rx_.valid()) {
        return failure(NetError::not_connected);
    }
    if (rx_out_) {
        return failure(NetError::buffer_full);
    }
    auto const frame_length = receive_frame();
    if (!frame_length || *frame_length == 0) {
        return frame_length ? success(std::optional<EthernetRxSlot>{}) : failure(frame_length.error());
    }
    rx_out_ = true;
    return success(std::optional<EthernetRxSlot>{EthernetRxSlot{
        .handle = 0,
        .buffer = make_const_span(rx_buffer_).first(*frame_length),
        .timestamp_ns = rx_timestamp_ns(now),
    }});
}

auto EthernetDriverPort::receive_frame() noexcept -> StatusValue<size_t>
{
    // The context hands back the payload with the L2 header taken off; the
    // header goes back in front so the slot holds a whole frame.
    ieee::EthernetFrame header{};
    auto const received = rx_.recv(&header.src_mac, &header.dest_mac, std::span<uint8_t>{rx_buffer_}.subspan(ETHERNET_HEADER_SIZE));
    if (!received || *received <= 0) {
        bool const nothing = !received ? received.error() == NetError::would_block : true;
        return nothing ? success(size_t{0}) : failure(received.error());
    }
    header.ethertype = rx_.ethertype();
    return success(ieee::store_unchecked(std::span<uint8_t>{rx_buffer_}, header) + static_cast<size_t>(*received));
}

auto EthernetDriverPort::rx_release(uint64_t const handle) noexcept -> Status
{
    if (handle != 0 || !rx_out_) {
        return failure(NetError::invalid_handle);
    }
    rx_out_ = false;
    return success();
}

}  // namespace statusbar::net
