// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT
#include "statusbar/pcap/pcapng_reader.hpp"

#include "statusbar/buffer/span_utils.hpp"
#include "statusbar/ieee/ieee_ethernet.hpp"
#include "statusbar/pcap/pcap.hpp"
#include "statusbar/pcap/pcap_base.hpp"
#include "statusbar/pcap/pcap_error.hpp"
#include "statusbar/pcap/pcapng_base.hpp"

#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <string>
#include <utility>

namespace statusbar::pcap {

namespace {

/// The most this reader steps over after the fields it reads of a block
/// it knows: options, padding, packet data it does not take.
constexpr size_t MAX_KNOWN_BLOCK_REST = 1'000'000;
/// The largest body of a block this reader does not know that it steps over.
constexpr size_t MAX_UNKNOWN_BLOCK_BODY = 100'000'000;

}  // namespace

auto PcapngReader::open(std::string const& filename, std::pmr::memory_resource* memory_resource) -> StatusValue<PcapngReader>
{
    PcapngReader reader{memory_resource};
    reader.filename_ = filename;
    reader.file_ = make_file(filename, "rb");
    if (!reader.file_) {
        return failure(PcapError::file_open_failed);
    }
    if (auto const section = reader.read_first_section_header(); !section) {
        return failure(section.error());
    }
    return success(std::move(reader));
}

auto PcapngReader::read_first_section_header() -> Status
{
    PcapngBlockHeader header{};
    if (std::fread(&header, sizeof(header), 1, file_.get()) != 1) {
        return failure(PcapError::invalid_block_header);
    }
    if (header.block_type != static_cast<uint32_t>(PcapngBlockType::SectionHeader)) {
        return failure(PcapError::invalid_section_header);
    }
    PcapngSectionHeaderBody shb{};
    if (std::fread(&shb, sizeof(shb), 1, file_.get()) != 1) {
        return failure(PcapError::invalid_section_header);
    }
    return begin_section(shb.byte_order_magic, header.block_length);
}

auto PcapngReader::set_byte_order(uint32_t const byte_order_magic) -> bool
{
    if ((byte_order_magic != PCAPNG_BYTE_ORDER_MAGIC) && (byte_order_magic != PCAPNG_BYTE_ORDER_MAGIC_SWAPPED)) {
        return false;
    }
    swap_ = (byte_order_magic == PCAPNG_BYTE_ORDER_MAGIC_SWAPPED);
    return true;
}

auto PcapngReader::begin_section(uint32_t const byte_order_magic, uint32_t const raw_block_length) -> Status
{
    // The header, the fixed body and the trailing length: the least a section header takes.
    constexpr size_t FIXED = sizeof(PcapngBlockHeader) + sizeof(PcapngSectionHeaderBody) + 4;
    if (!set_byte_order(byte_order_magic)) {
        return failure(PcapError::invalid_byte_order_magic);
    }
    uint32_t const block_length = swap_ ? swap_bytes32(raw_block_length) : raw_block_length;
    if (block_length < FIXED) {
        return failure(PcapError::invalid_section_header);
    }
    if (!skip_to_next_block(block_length - FIXED, MAX_KNOWN_BLOCK_REST)) {
        return failure(PcapError::invalid_section_header);
    }
    return success();
}

auto PcapngReader::read_packet(uint64_t* timestamp_us, Packet& packet) -> StatusValue<bool>
{
    return read_packet(timestamp_us, packet, nullptr);
}

auto PcapngReader::read_packet(uint64_t* timestamp_us, Packet& packet, uint32_t* original_len) -> StatusValue<bool>
{
    while (true) {
        Block block{};
        auto const more = read_block_header(block);
        if ((!more) || (!*more)) {
            // An error, or the end of the file.
            return more;
        }
        auto const found = read_block_body(block, timestamp_us, packet, original_len);
        if ((!found) || (*found)) {
            // An error, or a packet.
            return found;
        }
    }
}

auto PcapngReader::read_block_header(Block& block) -> StatusValue<bool>
{
    if (std::feof(file_.get()) != 0) {
        return success(false);
    }
    PcapngBlockHeader header{};
    if (std::fread(&header, sizeof(header), 1, file_.get()) != 1) {
        if (std::feof(file_.get()) != 0) {
            return success(false);
        }
        return failure(PcapError::invalid_block_header);
    }
    return decode_block_header(header, block);
}

auto PcapngReader::decode_block_header(PcapngBlockHeader const& header, Block& block) const -> StatusValue<bool>
{
    uint32_t const block_length = swap_ ? swap_bytes32(header.block_length) : header.block_length;
    if (block_length < (sizeof(header) + 4)) {
        return failure(PcapError::invalid_block_header);
    }
    block = Block{
        .type = swap_ ? swap_bytes32(header.block_type) : header.block_type,
        .body_length = block_length - sizeof(header) - 4,
    };
    return success(true);
}

auto PcapngReader::read_block_body(Block const& block, uint64_t* timestamp_us, Packet& packet, uint32_t* original_len)
    -> StatusValue<bool>
{
    if (block.type == static_cast<uint32_t>(PcapngBlockType::InterfaceDescription)) {
        if (!read_interface_description(block.body_length)) {
            return failure(PcapError::invalid_interface_description);
        }
        return success(false);
    }
    if (block.type == static_cast<uint32_t>(PcapngBlockType::EnhancedPacket)) {
        if (auto const read = read_enhanced_packet(block.body_length, timestamp_us, packet, original_len); !read) {
            return failure(read.error());
        }
        return success(true);
    }
    if (block.type == static_cast<uint32_t>(PcapngBlockType::SimplePacket)) {
        if (!read_simple_packet(block.body_length, timestamp_us, packet, original_len)) {
            return failure(PcapError::invalid_simple_packet);
        }
        return success(true);
    }
    if (block.type == static_cast<uint32_t>(PcapngBlockType::SectionHeader)) {
        if (!skip_to_next_block(block.body_length, MAX_KNOWN_BLOCK_REST)) {
            return failure(PcapError::invalid_section_header);
        }
        interfaces_.clear();
        return success(false);
    }
    if (!skip_to_next_block(block.body_length, MAX_UNKNOWN_BLOCK_BODY)) {
        return failure(PcapError::invalid_block_header);
    }
    return success(false);
}

auto PcapngReader::read_packet(uint64_t* timestamp_us, ieee::Eui48& da, ieee::Eui48& sa, uint16_t* ethertype, Packet& payload)
    -> StatusValue<bool>
{
    Packet frame;
    auto step = read_packet(timestamp_us, frame);
    if (!step) {
        return forward_failure(step);
    }
    if (!*step) {
        return success(false);
    }
    if (frame.size() >= 14) {
        std::span<uint8_t const> const frame_span{frame};
        statusbar::span_copy(da.value, frame_span.subspan(0, 6));
        statusbar::span_copy(sa.value, frame_span.subspan(6, 6));
        *ethertype = (static_cast<uint16_t>(frame[12]) << 8) | frame[13];
        size_t const payload_len = frame.size() - 14;
        if (payload_len <= 1524) {
            payload.resize(payload_len);
            statusbar::span_copy(std::span{payload}, frame_span.subspan(14, payload_len));
        } else {
            payload.clear();
        }
    } else {
        da = {};
        sa = {};
        *ethertype = 0;
        payload.clear();
    }
    return success(true);
}

auto PcapngReader::read_interface_description(size_t body_length) -> bool
{
    InterfaceInfo info;
    if ((body_length < sizeof(PcapngInterfaceDescBody)) || (!read_interface_body(info))) {
        return false;
    }
    if (!read_interface_options(body_length - sizeof(PcapngInterfaceDescBody), info)) {
        return false;
    }
    interfaces_.push_back(info);
    return true;
}

auto PcapngReader::read_interface_body(InterfaceInfo& info) -> bool
{
    PcapngInterfaceDescBody idb{};
    if (std::fread(&idb, sizeof(idb), 1, file_.get()) != 1) {
        return false;
    }
    info.link_type = static_cast<LinkType>(swap_ ? swap_bytes16(idb.link_type) : idb.link_type);
    info.snap_length = swap_ ? swap_bytes32(idb.snap_length) : idb.snap_length;
    return true;
}

auto PcapngReader::read_interface_options(size_t remaining, InterfaceInfo& info) -> bool
{
    if (remaining >= 1000000) {
        return false;
    }
    while (remaining >= sizeof(PcapngOptionHeader)) {
        OptionStep const step = read_interface_option(remaining, info);
        if (step == OptionStep::bad) {
            return false;
        }
        if (step == OptionStep::done) {
            break;
        }
    }
    std::fseek(file_.get(), static_cast<long>(remaining + 4), SEEK_CUR);
    return true;
}

auto PcapngReader::read_interface_option(size_t& remaining, InterfaceInfo& info) -> OptionStep
{
    auto const option = read_option_header(remaining);
    if (!option) {
        return OptionStep::bad;
    }
    if (option->code == static_cast<uint16_t>(PcapngIdbOption::end_of_options)) {
        return OptionStep::done;
    }
    if ((option->padded_length > remaining) || (!read_option_value(*option, info))) {
        return OptionStep::bad;
    }
    remaining -= option->padded_length;
    return OptionStep::more;
}

auto PcapngReader::read_option_header(size_t& remaining) -> std::optional<DecodedOption>
{
    PcapngOptionHeader header{};
    if (std::fread(&header, sizeof(header), 1, file_.get()) != 1) {
        return std::nullopt;
    }
    remaining -= sizeof(header);
    uint16_t const length = swap_ ? swap_bytes16(header.length) : header.length;
    return DecodedOption{.code = swap_ ? swap_bytes16(header.code) : header.code, .padded_length = align_to_4(length)};
}

auto PcapngReader::read_option_value(DecodedOption const& option, InterfaceInfo& info) -> bool
{
    if ((option.code != static_cast<uint16_t>(PcapngIdbOption::if_tsresol)) || (option.padded_length != 4)) {
        return std::fseek(file_.get(), static_cast<long>(option.padded_length), SEEK_CUR) == 0;
    }
    uint8_t value[4] = {};
    if (std::fread(value, sizeof(value), 1, file_.get()) != 1) {
        return false;
    }
    uint64_t const units = pcapng_units_per_second(value[0]);
    if (units != 0) {
        info.ts_resol = units;
    }
    return true;
}

auto PcapngReader::read_enhanced_packet(size_t body_length, uint64_t* timestamp_us, Packet& packet, uint32_t* original_len)
    -> Status
{
    PcapngEnhancedPacketBody epb{};
    if ((body_length < sizeof(epb)) || (std::fread(&epb, sizeof(epb), 1, file_.get()) != 1)) {
        return failure(PcapError::invalid_enhanced_packet);
    }
    if (original_len != nullptr) {
        *original_len = swap_ ? swap_bytes32(epb.original_length) : epb.original_length;
    }
    if (!read_captured_bytes(body_length - sizeof(epb), swap_ ? swap_bytes32(epb.captured_length) : epb.captured_length, packet)) {
        return failure(PcapError::invalid_enhanced_packet);
    }
    return tell_epb_time(epb, timestamp_us);
}

auto PcapngReader::tell_epb_time(PcapngEnhancedPacketBody const& epb, uint64_t* timestamp_us) -> Status
{
    auto const absolute = epb_timestamp_us(epb);
    if (!absolute.has_value()) {
        return failure(PcapError::invalid_timestamp);
    }
    *timestamp_us = relative_timestamp_us(*absolute);
    return success();
}

auto PcapngReader::epb_timestamp_us(PcapngEnhancedPacketBody const& epb) const -> std::optional<uint64_t>
{
    uint32_t const ts_high = swap_ ? swap_bytes32(epb.timestamp_high) : epb.timestamp_high;
    uint32_t const ts_low = swap_ ? swap_bytes32(epb.timestamp_low) : epb.timestamp_low;
    uint32_t const iface_id = swap_ ? swap_bytes32(epb.interface_id) : epb.interface_id;
    uint64_t const ts_resol = (iface_id < interfaces_.size()) ? interfaces_[iface_id].ts_resol : InterfaceInfo{}.ts_resol;
    return pcapng_checked_ticks_to_us((static_cast<uint64_t>(ts_high) << 32) | ts_low, ts_resol);
}

auto PcapngReader::read_captured_bytes(size_t after_header, uint32_t captured_len, Packet& packet) -> bool
{
    // The captured length is at most 65535 before it is padded, and the
    // block has to hold the padded bytes.
    if ((captured_len > 65535) || (align_to_4(captured_len) > after_header)) {
        return false;
    }
    packet.resize(captured_len);
    if ((captured_len > 0) && (std::fread(packet.data(), captured_len, 1, file_.get()) != 1)) {
        return false;
    }
    return skip_to_next_block(after_header - captured_len, MAX_KNOWN_BLOCK_REST);
}

auto PcapngReader::skip_to_next_block(size_t const remaining, size_t const limit) -> bool
{
    if (remaining >= limit) {
        return false;
    }
    return std::fseek(file_.get(), static_cast<long>(remaining + 4), SEEK_CUR) == 0;
}

auto PcapngReader::relative_timestamp_us(uint64_t timestamp) -> uint64_t
{
    if (!seen_first_timestamp_) {
        seen_first_timestamp_ = true;
        first_timestamp_us_ = timestamp;
    }
    // A capture is not always in time order: a packet stamped before the first is given the first's time.
    return (timestamp < first_timestamp_us_) ? 0 : (timestamp - first_timestamp_us_);
}

auto PcapngReader::read_simple_packet(size_t body_length, uint64_t* timestamp_us, Packet& packet, uint32_t* original_len) -> bool
{
    auto const wire_len = read_spb_wire_length(body_length);
    if (!wire_len) {
        return false;
    }
    if (original_len != nullptr) {
        *original_len = *wire_len;
    }
    if (!read_spb_bytes(body_length - sizeof(PcapngSimplePacketBody), spb_captured_length(body_length, *wire_len), packet)) {
        return false;
    }
    *timestamp_us = 0;
    return true;
}

auto PcapngReader::read_spb_wire_length(size_t body_length) -> std::optional<uint32_t>
{
    PcapngSimplePacketBody spb{};
    if ((body_length < sizeof(spb)) || (std::fread(&spb, sizeof(spb), 1, file_.get()) != 1)) {
        return std::nullopt;
    }
    return swap_ ? swap_bytes32(spb.original_length) : spb.original_length;
}

auto PcapngReader::spb_captured_length(size_t body_length, uint32_t wire_len) const -> uint32_t
{
    uint32_t captured_len = static_cast<uint32_t>(body_length - sizeof(PcapngSimplePacketBody));
    if ((!interfaces_.empty()) && (captured_len > interfaces_[0].snap_length)) {
        captured_len = interfaces_[0].snap_length;
    }
    if (captured_len > wire_len) {
        captured_len = wire_len;
    }
    return captured_len;
}

auto PcapngReader::read_spb_bytes(size_t const data_length, uint32_t const captured_len, Packet& packet) -> bool
{
    if ((captured_len > 65535) || (captured_len > data_length)) {
        return false;
    }
    packet.resize(captured_len);
    if ((captured_len > 0) && (std::fread(packet.data(), captured_len, 1, file_.get()) != 1)) {
        return false;
    }
    return skip_to_next_block(data_length - captured_len, MAX_KNOWN_BLOCK_REST);
}

}  // namespace statusbar::pcap
