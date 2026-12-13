// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// EthernetDriverPort on Zephyr (net_ethernet_driver_port.hpp), compiled
/// when STATUSBAR_ETHERNET_PORTS=driver (cmake/platform_choices.cmake). The
/// sending is the talker's of the statusbar zephyr repository's nanoavb
/// entity, made never to wait; the receiving is a rule of the stack's packet
/// filter, which needs CONFIG_NET_PKT_FILTER, filling each port's ring.

#include "statusbar/ieee/ieee_ethernet.hpp"
#include "statusbar/net/net_error.hpp"
#include "statusbar/net/net_ethernet_driver_port.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <span>
#include <string_view>
#include <utility>

#include <zephyr/kernel.h>
#include <zephyr/net/ethernet.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_pkt.h>
#include <zephyr/net/net_pkt_filter.h>

namespace statusbar::net {

namespace {

/// Held from tx_start() to tx_commit() or tx_cancel(): one thread fills and
/// sends at a time. Taken without waiting: a second sender is refused and
/// counted. Every driver port shares it; a board has the one.
K_MUTEX_DEFINE(transmit_lock);

constexpr size_t TYPE_AT = 12;             // the 802.1Q tag's TPID
constexpr size_t INNER_TYPE_AT = 16;       // the ethertype behind the tag
constexpr size_t SUBTYPE_AT = 18;          // the AVTPDU's subtype
constexpr uint8_t STREAM_SUBTYPES = 0x80;  // IEEE 1722-2016 4.4.3.2: 0x00 to 0x7F carry streams

/// The ports the receive filter offers frames to, by slot; at most one per AVB interface.
std::array<std::atomic<EthernetDriverPort*>, 2> receivers{};

/// The receive filter's test: true for a stream frame a port took (into its ring, or counted
/// dropped), which the rule then drops from the stack. The driver's thread.
auto take_stream_frame(::npf_test* /*test*/, ::net_pkt* pkt) -> bool
{
    for (auto& receiver : receivers) {
        auto* const port = receiver.load(std::memory_order_acquire);
        if (port != nullptr && port->take_received(pkt)) {
            return true;
        }
    }
    return false;
}

::npf_test stream_test{.fn = take_stream_frame};

/// The rule: a stream frame a port took goes no further. A rule ends in an array of its tests,
/// so it is made in room for the rule and its one test.
alignas(::npf_rule) std::array<std::byte, sizeof(::npf_rule) + sizeof(::npf_test*)> stream_rule_room{};
::npf_rule* stream_rule{nullptr};

/// The rule first, then the stack's own accept-everything rule: with any rule in the list a frame
/// that matches none is dropped.
void install_rules() noexcept
{
    if (stream_rule != nullptr) {
        return;
    }
    stream_rule = new (stream_rule_room.data())::npf_rule{.result = NET_DROP, .nb_tests = 1};
    stream_rule->tests[0] = &stream_test;
    npf_insert_recv_rule(stream_rule);
    npf_append_recv_rule(&npf_default_ok);
}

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

/// Whether @p pkt holds a tagged stream frame of @p ethertype.
[[nodiscard]] auto is_stream_frame(::net_pkt* const pkt, uint16_t const ethertype) noexcept -> bool
{
    std::array<uint8_t, SUBTYPE_AT + 1> head{};
    if (net_buf_linearize(head.data(), head.size(), pkt->frags, 0, head.size()) != head.size()) {
        return false;
    }
    auto const at = [&head](size_t const i) { return static_cast<uint16_t>((head[i] << 8U) | head[i + 1]); };
    return at(TYPE_AT) == ieee::VlanTag::ETHERTYPE && at(INNER_TYPE_AT) == ethertype && head[SUBTYPE_AT] < STREAM_SUBTYPES;
}

/// @p pkt's hardware receive timestamp in nanoseconds, 0 when the driver gave none.
[[nodiscard]] auto hardware_ns(::net_pkt* const pkt) noexcept -> int64_t
{
    if (!net_pkt_is_rx_timestamping(pkt)) {
        return 0;
    }
    ::net_ptp_time const* const time = net_pkt_timestamp(pkt);
    return (static_cast<int64_t>(time->second) * 1'000'000'000) + time->nanosecond;
}

/// One writer: a load and a store raise the peak.
void raise_to(std::atomic<uint32_t>& peak, uint32_t const value) noexcept
{
    if (value > peak.load(std::memory_order_relaxed)) {
        peak.store(value, std::memory_order_relaxed);
    }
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
    bool const was_receiving = other.receiving_;
    other.stop_receiving();
    take_interface_from(other);
    if (was_receiving) {
        (void)start_receiving();  // the slot the other port left is free: this cannot fail
    }
}

void EthernetDriverPort::take_interface_from(EthernetDriverPort& other) noexcept
{
    iface_ = std::exchange(other.iface_, nullptr);
    packet_ = std::exchange(other.packet_, nullptr);
    mac_ = other.mac_;
    interface_index_ = other.interface_index_;
    ethertype_ = other.ethertype_;
}

auto EthernetDriverPort::open(EthernetDriverPortConfig const& config) noexcept -> Status
{
    close();
    ethertype_ = config.ethertype;
    Status opened = open_transmit(config.interface_name);
    if (opened) {
        opened = start_receiving();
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

auto EthernetDriverPort::start_receiving() noexcept -> Status
{
    install_rules();
    for (auto& receiver : receivers) {
        EthernetDriverPort* empty = nullptr;
        if (receiver.compare_exchange_strong(empty, this, std::memory_order_acq_rel)) {
            receiving_ = true;
            return success();
        }
    }
    return failure(NetError::buffer_full);
}

void EthernetDriverPort::stop_receiving() noexcept
{
    for (auto& receiver : receivers) {
        EthernetDriverPort* self = this;
        (void)receiver.compare_exchange_strong(self, nullptr, std::memory_order_acq_rel);  // not this port's: left as it is
    }
    receiving_ = false;
}

void EthernetDriverPort::close() noexcept
{
    stop_receiving();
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
    if (k_mutex_lock(&transmit_lock, K_NO_WAIT) != 0) {
        tx_drops_.fetch_add(1, std::memory_order_relaxed);
        return failure(NetError::buffer_full);
    }
    if (tx_out_) {
        (void)k_mutex_unlock(&transmit_lock);  // this thread locked it just now, a second time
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
    // No interface lock: a sender waiting at the driver's best-effort gate holds it. The driver
    // takes sends from more than one thread (net_ethernet_driver_port.hpp).
    ::device const* const dev = net_if_get_device(iface_);
    auto const* const api = static_cast<::ethernet_api const*>(dev->api);
    if (api->send(dev, packet_) < 0) {
        tx_drops_.fetch_add(1, std::memory_order_relaxed);
        return failure(NetError::send_failed);
    }
    return success();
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

auto EthernetDriverPort::take_received(::net_pkt* const pkt) noexcept -> bool
{
    if (net_pkt_iface(pkt) != iface_ || !is_stream_frame(pkt, ethertype_)) {
        return false;
    }
    if (frames_held() >= RX_RING_FRAMES) {
        rx_ring_drops_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    put_in_ring(pkt);
    return true;
}

auto EthernetDriverPort::frames_held() const noexcept -> uint32_t
{
    return rx_head_.load(std::memory_order_relaxed) - rx_tail_.load(std::memory_order_acquire);
}

void EthernetDriverPort::put_in_ring(::net_pkt* const pkt) noexcept
{
    uint32_t const head = rx_head_.load(std::memory_order_relaxed);
    fill_slot(rx_ring_.at(head % RX_RING_FRAMES), pkt);
    received_.fetch_add(1, std::memory_order_relaxed);
    raise_to(rx_ring_peak_, frames_held() + 1);
    rx_head_.store(head + 1, std::memory_order_release);
}

void EthernetDriverPort::fill_slot(ReceivedFrame& slot, ::net_pkt* const pkt) noexcept
{
    size_t const length = std::min(net_pkt_get_len(pkt), slot.bytes.size());
    slot.length = static_cast<uint16_t>(net_buf_linearize(slot.bytes.data(), slot.bytes.size(), pkt->frags, 0, length));
    slot.hardware_ns = hardware_ns(pkt);
}

auto EthernetDriverPort::rx_start(RxTimePoint const now) noexcept -> StatusValue<std::optional<EthernetRxSlot>>
{
    if (!receiving_) {
        return failure(NetError::not_connected);
    }
    if (rx_out_) {
        return failure(NetError::buffer_full);
    }
    uint32_t const tail = rx_tail_.load(std::memory_order_relaxed);
    if (tail == rx_head_.load(std::memory_order_acquire)) {
        return success(std::optional<EthernetRxSlot>{});
    }
    return success(std::optional<EthernetRxSlot>{give_frame(rx_ring_.at(tail % RX_RING_FRAMES), now)});
}

auto EthernetDriverPort::give_frame(ReceivedFrame const& slot, RxTimePoint const now) noexcept -> EthernetRxSlot
{
    rx_out_ = true;
    rx_hardware_ns_ = slot.hardware_ns;
    return EthernetRxSlot{
        .handle = 0,
        .buffer = std::span<uint8_t const>{slot.bytes}.first(slot.length),
        .timestamp_ns = rx_timestamp_ns(now),
    };
}

auto EthernetDriverPort::rx_release(uint64_t const handle) noexcept -> Status
{
    if (handle != 0 || !rx_out_) {
        return failure(NetError::invalid_handle);
    }
    rx_out_ = false;
    rx_tail_.store(rx_tail_.load(std::memory_order_relaxed) + 1, std::memory_order_release);
    return success();
}

auto EthernetDriverPort::counters() const noexcept -> Counters
{
    return Counters{
        .received = received_.load(std::memory_order_relaxed),
        .rx_ring_drops = rx_ring_drops_.load(std::memory_order_relaxed),
        .rx_ring_peak = rx_ring_peak_.load(std::memory_order_relaxed),
        .tx_drops = tx_drops_.load(std::memory_order_relaxed),
    };
}

}  // namespace statusbar::net
