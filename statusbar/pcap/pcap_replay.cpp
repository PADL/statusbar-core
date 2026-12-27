// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT
#include "statusbar/pcap/pcap_replay.hpp"

#include "statusbar/pcap/pcap_error.hpp"

#include <chrono>
#include <utility>

namespace statusbar::pcap {

auto PcapReplayDriver::open(std::string const& input_path, std::pmr::memory_resource* memory_resource)
    -> StatusValue<PcapReplayDriver>
{
    auto reader_result = PcapngReader::open(input_path, memory_resource);
    if (!reader_result) {
        return forward_failure(reader_result);
    }
    return success(PcapReplayDriver{std::move(*reader_result)});
}

namespace {

/// Set an event's ethertype from the outer ethertype the pcap reader
/// reported.
///
/// If the outer ethertype is 802.1Q, lift the VLAN tag into
/// `frame.vlan_tag` and advance the inner ethertype / payload. The
/// pcap reader hands us the outer ethertype (0x8100) and the 4-byte
/// VLAN field plus inner ethertype sit at the start of `payload`:
/// [TCI_hi, TCI_lo, innerT_hi, innerT_lo, ...].
auto set_ethertype(ReplayEvent& out, uint16_t const outer_ethertype) -> void
{
    if ((outer_ethertype == ieee::VlanTag::ETHERTYPE) && (out.payload.size() >= 4)) {
        uint16_t const raw_tci = static_cast<uint16_t>((static_cast<uint16_t>(out.payload[0]) << 8) | out.payload[1]);
        out.frame.vlan_tag = ieee::VlanTag::from_raw(ieee::VlanTag::ETHERTYPE, raw_tci);
        out.frame.ethertype = static_cast<uint16_t>((static_cast<uint16_t>(out.payload[2]) << 8) | out.payload[3]);
        out.payload = out.payload.subspan(4);
    } else {
        out.frame.ethertype = outer_ethertype;
    }
}

}  // namespace

auto PcapReplayDriver::next(ReplayEvent& out) -> StatusValue<bool>
{
    uint64_t ts_us = 0;
    uint16_t outer_ethertype = 0;
    auto step = read_frame(out, ts_us, outer_ethertype);
    if ((!step) || (!*step)) {
        // An error, or the end of the capture.
        return step;
    }
    return deliver_at(out, replay_time_at(ts_us), outer_ethertype);
}

auto PcapReplayDriver::deliver_at(ReplayEvent& out, std::optional<ReplayTime> const time, uint16_t const outer_ethertype)
    -> StatusValue<bool>
{
    if (!time.has_value()) {
        return failure(PcapError::invalid_timestamp);
    }
    deliver(out, *time, outer_ethertype);
    return success(true);
}

auto PcapReplayDriver::read_frame(ReplayEvent& out, uint64_t& ts_us, uint16_t& outer_ethertype) -> StatusValue<bool>
{
    out.frame = ieee::EthernetFrame{};
    return reader_.read_packet(&ts_us, out.frame.dest_mac, out.frame.src_mac, &outer_ethertype, payload_storage_);
}

auto PcapReplayDriver::deliver(ReplayEvent& out, ReplayTime const time, uint16_t outer_ethertype) -> void
{
    ++stats_.packets_total;
    out.timestamp = time;
    out.payload = std::span<uint8_t const>(payload_storage_);
    current_time_ = out.timestamp;
    set_ethertype(out, outer_ethertype);
}

}  // namespace statusbar::pcap
