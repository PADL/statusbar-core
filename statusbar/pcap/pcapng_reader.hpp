#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/buffer/buffer.hpp"
#include "statusbar/ieee/ieee.hpp"
#include "statusbar/pcap/pcap_base.hpp"
#include "statusbar/pcap/pcap_error.hpp"
#include "statusbar/pcap/pcapng_base.hpp"
#include "statusbar/status/status.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace statusbar::pcap {

/// Interface information parsed from IDB.
struct InterfaceInfo
{
    LinkType link_type{LinkType::Ethernet};
    uint32_t snap_length{65535};
    uint64_t ts_resol{1000000};  ///< Timestamp resolution (units per second), default microseconds
};

/// PcapNG file reader for Wireshark-compatible capture files.
///
/// Reads Ethernet frames from a PcapNG file. Handles both native and
/// byte-swapped file formats automatically. Supports Section Header,
/// Interface Description, and Enhanced Packet blocks.
///
/// Construct via the static `open()` factory; the ctor is private so callers
/// always see the `StatusValue<PcapngReader>` failure surface.
class PcapngReader
{
  public:
    /// Open a PcapNG file for reading.
    /// @param filename Path to the PcapNG file.
    /// @param memory_resource Memory resource for the interface-description
    ///        table. nullptr → std::pmr::get_default_resource().
    /// @return A configured PcapngReader on success, or a PcapError.
    [[nodiscard]] static auto open(std::string const& filename, std::pmr::memory_resource* memory_resource = nullptr)
        -> StatusValue<PcapngReader>;

    ~PcapngReader() = default;

    // Non-copyable
    PcapngReader(PcapngReader const&) = delete;
    auto operator=(PcapngReader const&) -> PcapngReader& = delete;

    // Movable
    PcapngReader(PcapngReader&&) noexcept = default;
    auto operator=(PcapngReader&&) noexcept -> PcapngReader& = default;

    /// Read the next packet from the file.
    /// @return success(true) if a packet was read, success(false) on clean EOF,
    /// or failure(PcapError::...) on a read error.
    [[nodiscard]] auto read_packet(uint64_t* timestamp_us, Packet& packet) -> StatusValue<bool>;

    /// Read the next packet block and report the length the frame had on the
    /// wire — the EPB's original_length, or the SPB's, which is the only
    /// length an SPB carries.
    /// @param timestamp_us Receives the timestamp (0 for a Simple Packet Block)
    /// @param packet Receives the captured bytes
    /// @param original_len Receives the wire length; may be nullptr
    [[nodiscard]] auto read_packet(uint64_t* timestamp_us, Packet& packet, uint32_t* original_len) -> StatusValue<bool>;

    /// Read the next packet and parse the Ethernet header.
    /// @return success(true) if a packet was read, success(false) on clean EOF,
    /// or failure(PcapError::...) on a read error.
    [[nodiscard]] auto read_packet(uint64_t* timestamp_us, ieee::Eui48& da, ieee::Eui48& sa, uint16_t* ethertype, Packet& payload)
        -> StatusValue<bool>;

  private:
    explicit PcapngReader(std::pmr::memory_resource* memory_resource)
        : interfaces_{memory_resource != nullptr ? memory_resource : std::pmr::get_default_resource()}
    {}

    /// A block header as read: the type and the length of the body between
    /// the header and the trailing length.
    struct Block
    {
        uint32_t type;
        size_t body_length;
    };

    /// Reads the next block header into @p block.
    /// @return true for a block, false at the end of the file.
    [[nodiscard]] auto read_block_header(Block& block) -> StatusValue<bool>;
    /// Sets @p block from a header in the file's byte order. Fails for a
    /// block length too short to hold the header and the trailing length.
    [[nodiscard]] auto decode_block_header(PcapngBlockHeader const& header, Block& block) const -> StatusValue<bool>;
    /// Reads the body of a block: a packet into @p packet, an interface
    /// description or a section header into this reader, and any other
    /// block not at all.
    /// @return true when the block was a packet.
    [[nodiscard]] auto read_block_body(Block const& block, uint64_t* timestamp_us, Packet& packet, uint32_t* original_len)
        -> StatusValue<bool>;
    [[nodiscard]] auto read_interface_description(size_t body_length) -> bool;
    [[nodiscard]] auto read_interface_body(InterfaceInfo& info) -> bool;

    /// An option header as read: the code and the value length padded to 4.
    struct DecodedOption
    {
        uint16_t code;
        size_t padded_length;
    };
    enum class OptionStep : uint8_t
    {
        more,  ///< an option was consumed, keep walking
        done,  ///< opt_endofopt
        bad,   ///< short read or an option longer than the block
    };

    /// Walk the IDB's options to opt_endofopt or the end of the body,
    /// then step over the block's trailing length.
    [[nodiscard]] auto read_interface_options(size_t remaining, InterfaceInfo& info) -> bool;
    [[nodiscard]] auto read_interface_option(size_t& remaining, InterfaceInfo& info) -> OptionStep;
    [[nodiscard]] auto read_option_header(size_t& remaining) -> std::optional<DecodedOption>;
    /// Reads if_tsresol into @p info; any other option's value is skipped.
    [[nodiscard]] auto read_option_value(DecodedOption const& option, InterfaceInfo& info) -> bool;
    /// Reads an EPB: invalid_enhanced_packet when its lengths do not fit
    /// its block or a read fails, invalid_timestamp when its time cannot
    /// be given. The block is stepped over before its time is looked at,
    /// so the read after a refused time finds the next block.
    [[nodiscard]] auto read_enhanced_packet(size_t body_length, uint64_t* timestamp_us, Packet& packet, uint32_t* original_len)
        -> Status;
    /// The EPB's timestamp in microseconds, at its interface's resolution;
    /// nullopt when it is more microseconds than a uint64_t holds.
    [[nodiscard]] auto epb_timestamp_us(PcapngEnhancedPacketBody const& epb) const -> std::optional<uint64_t>;
    /// Gives @p timestamp_us the EPB's time relative to the first packet's,
    /// or fails with invalid_timestamp and leaves it alone.
    [[nodiscard]] auto tell_epb_time(PcapngEnhancedPacketBody const& epb, uint64_t* timestamp_us) -> Status;
    /// Reads the captured bytes into @p packet, then steps over the padding,
    /// any options and the trailing length; @p after_header is the body
    /// length left after the fixed EPB fields. False when the captured
    /// length, padded, is more than @p after_header.
    [[nodiscard]] auto read_captured_bytes(size_t after_header, uint32_t captured_len, Packet& packet) -> bool;
    /// Steps over the @p remaining bytes of a block's body and its
    /// trailing length. False, with nothing stepped over, when @p remaining
    /// is @p limit or more.
    [[nodiscard]] auto skip_to_next_block(size_t remaining, size_t limit) -> bool;
    /// Timestamps are reported relative to the first packet's; 0 for one
    /// before it, since a capture is not always in time order.
    [[nodiscard]] auto relative_timestamp_us(uint64_t timestamp) -> uint64_t;
    /// Reads the file's first block, which has to be a section header,
    /// takes its byte order and steps over the rest of it.
    [[nodiscard]] auto read_first_section_header() -> Status;
    /// Takes the byte order a section header's magic names; false for a
    /// value that is neither order.
    [[nodiscard]] auto set_byte_order(uint32_t byte_order_magic) -> bool;
    /// Takes the byte order of the section header just read, then steps
    /// over what follows its fixed fields; @p raw_block_length is its
    /// length field as read, before the byte order is known.
    [[nodiscard]] auto begin_section(uint32_t byte_order_magic, uint32_t raw_block_length) -> Status;
    [[nodiscard]] auto read_simple_packet(size_t body_length, uint64_t* timestamp_us, Packet& packet, uint32_t* original_len)
        -> bool;
    /// Reads the SPB's fixed part and returns the packet's length on the
    /// wire; nullopt when the body is too short for it or the read fails.
    [[nodiscard]] auto read_spb_wire_length(size_t body_length) -> std::optional<uint32_t>;
    /// The number of packet bytes an SPB holds: what its body has room
    /// for, cut to the first interface's snap length and to @p wire_len.
    [[nodiscard]] auto spb_captured_length(size_t body_length, uint32_t wire_len) const -> uint32_t;
    /// Reads @p captured_len of an SPB's @p data_length bytes of packet
    /// data into @p packet, then steps over the rest of them and the
    /// trailing length.
    [[nodiscard]] auto read_spb_bytes(size_t data_length, uint32_t captured_len, Packet& packet) -> bool;

    FilePtr file_{nullptr, [](FILE*) -> void {}};
    std::string filename_;
    bool swap_{false};
    bool seen_first_timestamp_{false};
    uint64_t first_timestamp_us_{0};
    std::pmr::vector<InterfaceInfo> interfaces_;
};

/// Read all packets from a PcapngReader, calling a callback for each one.
///
/// The callback receives: (timestamp_us, dst_mac, src_mac, ethertype, payload).
/// Returns success() when EOF is reached, or a PcapError if a read fails.
template <typename Func>
[[nodiscard]] auto for_each_packet(PcapngReader& reader, Func const& on_packet) -> Status
{
    uint64_t timestamp_us = 0;
    ieee::Eui48 da{};
    ieee::Eui48 sa{};
    uint16_t ethertype = 0;
    Packet payload;
    for (;;) {
        auto step = reader.read_packet(&timestamp_us, da, sa, &ethertype, payload);
        if (!step) {
            return failure(step.error());
        }
        if (!*step) {
            return success();  // EOF
        }
        on_packet(timestamp_us, da, sa, ethertype, payload);
    }
}

}  // namespace statusbar::pcap
