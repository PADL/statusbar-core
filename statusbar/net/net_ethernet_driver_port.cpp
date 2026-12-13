// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// An EthernetPort on the application's own driver: see
/// net_ethernet_driver_port.hpp.

#include "statusbar/net/net_ethernet_driver_port.hpp"

#include <algorithm>
#include <utility>

namespace statusbar::net {

namespace {

/// The driver set_ethernet_driver() was given: the application sets it once,
/// before a port opens.
EthernetDriver registered{};

}  // namespace

void set_ethernet_driver(EthernetDriver driver) noexcept
{
    registered = std::move(driver);
}

EthernetDriverPort::EthernetDriverPort(EthernetDriverPort&& other) noexcept
{
    *this = std::move(other);
}

auto EthernetDriverPort::operator=(EthernetDriverPort&& other) noexcept -> EthernetDriverPort&
{
    if (this != &other) {
        close();
        driver_ = std::move(other.driver_);
        ethertype_ = other.ethertype_;
        open_ = std::exchange(other.open_, false);
    }
    return *this;
}

auto EthernetDriverPort::open(EthernetDriverPortConfig const& config) noexcept -> Status
{
    close();
    if (!registered.send || !registered.take) {
        return failure(NetError::not_connected);
    }
    driver_ = registered;
    ethertype_ = config.ethertype;
    open_ = true;
    return success();
}

void EthernetDriverPort::close() noexcept
{
    open_ = false;
    rx_out_ = false;
    tx_out_.store(false, std::memory_order_release);
}

auto EthernetDriverPort::tx_start(int64_t const /*launch_time_ns*/) noexcept -> StatusValue<EthernetTxSlot>
{
    if (!open_) {
        return failure(NetError::not_connected);
    }
    if (tx_out_.exchange(true, std::memory_order_acquire)) {
        (void)tx_drops_.fetch_add(1, std::memory_order_relaxed);  // the old count is not wanted
        return failure(NetError::buffer_full);
    }
    return success(EthernetTxSlot{.handle = 0, .buffer = std::span<uint8_t>{tx_buffer_}});
}

auto EthernetDriverPort::tx_commit(uint64_t const handle, size_t const frame_length) noexcept -> Status
{
    if (handle != 0 || !tx_out_.load(std::memory_order_relaxed)) {
        return failure(NetError::invalid_handle);
    }
    Status const sent = send_lent(frame_length);
    tx_out_.store(false, std::memory_order_release);
    return sent;
}

auto EthernetDriverPort::send_lent(size_t const frame_length) noexcept -> Status
{
    if (frame_length > tx_buffer_.size()) {
        return failure(NetError::invalid_argument);
    }
    Status const sent = driver_.send(std::span<uint8_t const>{tx_buffer_}.first(frame_length));
    (void)(sent ? sent_ : tx_drops_).fetch_add(1, std::memory_order_relaxed);  // the old count is not wanted
    return sent;
}

auto EthernetDriverPort::tx_cancel(uint64_t const handle) noexcept -> Status
{
    if (handle != 0 || !tx_out_.load(std::memory_order_relaxed)) {
        return failure(NetError::invalid_handle);
    }
    tx_out_.store(false, std::memory_order_release);
    return success();
}

auto EthernetDriverPort::rx_start(RxTimePoint const now) noexcept -> StatusValue<std::optional<EthernetRxSlot>>
{
    if (!open_) {
        return failure(NetError::not_connected);
    }
    if (rx_out_) {
        return failure(NetError::buffer_full);
    }
    auto const frame = driver_.take(ethertype_, rx_buffer_);
    if (!frame) {
        return success(std::optional<EthernetRxSlot>{});
    }
    return success(std::optional<EthernetRxSlot>{lend_received(*frame, now)});
}

auto EthernetDriverPort::lend_received(DriverFrame const& frame, RxTimePoint const now) noexcept -> EthernetRxSlot
{
    rx_out_ = true;
    rx_hardware_ns_ = frame.hardware_ns;
    (void)received_.fetch_add(1, std::memory_order_relaxed);  // the old count is not wanted
    return EthernetRxSlot{
        .handle = 0,
        .buffer = std::span<uint8_t const>{rx_buffer_}.first(std::min(frame.length, rx_buffer_.size())),
        .timestamp_ns = rx_timestamp_ns(now),
    };
}

auto EthernetDriverPort::rx_release(uint64_t const handle) noexcept -> Status
{
    if (handle != 0 || !rx_out_) {
        return failure(NetError::invalid_handle);
    }
    rx_out_ = false;
    return success();
}

auto EthernetDriverPort::counters() const noexcept -> Counters
{
    return Counters{
        .received = received_.load(std::memory_order_relaxed),
        .sent = sent_.load(std::memory_order_relaxed),
        .tx_drops = tx_drops_.load(std::memory_order_relaxed),
    };
}

}  // namespace statusbar::net
