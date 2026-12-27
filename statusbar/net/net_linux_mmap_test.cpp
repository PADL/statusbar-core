// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Tests for the PACKET_MMAP backend: the rules it applies before the kernel
/// sees a frame, which need no ring, and the ring behaviour that needs
/// CAP_NET_RAW and skips without it.

#include "statusbar/net/net_linux_mmap.hpp"

#include "statusbar/ieee/ieee.hpp"
#include "statusbar/test/test.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <system_error>

using namespace statusbar;
using namespace statusbar::net;

//
// The TX length bound. af_packet refuses a send longer than
// mtu + hard_header_len + VLAN_HLEN with EMSGSIZE and leaves the slot
// TP_STATUS_WRONG_FORMAT at the head of the ring, where the kernel stops
// for good; the bound is applied on our side so that never happens.
//

TEST(mmap_tx_length, a_1500_mtu_device_takes_one_tag_past_the_mtu)
{
    static_assert(mmap_max_tx_frame_length(1500) == 1518);
    EXPECT_EQ(mmap_max_tx_frame_length(1500), 1518U);
}

TEST(mmap_tx_length, the_slot_is_the_limit_on_a_device_whose_mtu_allows_more)
{
    // 1504 is the first MTU whose kernel limit reaches the QinQ slot.
    static_assert(mmap_max_tx_frame_length(1504) == MMAP_MAX_FRAME_LENGTH);
    static_assert(mmap_max_tx_frame_length(9000) == MMAP_MAX_FRAME_LENGTH);
    EXPECT_EQ(mmap_max_tx_frame_length(65536), MMAP_MAX_FRAME_LENGTH);
}

TEST(mmap_tx_length, a_smaller_mtu_bounds_tighter)
{
    static_assert(mmap_max_tx_frame_length(1280) == 1298);
    EXPECT_EQ(mmap_max_tx_frame_length(576), 594U);
}

// The MTU is the kernel's answer to SIOCGIFMTU, an int that reaches the
// bound as a size_t: one below zero is a size at the top of the range. The
// overhead added to it must not wrap to a limit of a few octets.
TEST(mmap_tx_length, an_mtu_at_the_top_of_the_range_has_the_slot_limit)
{
    EXPECT_EQ(mmap_max_tx_frame_length(SIZE_MAX), MMAP_MAX_FRAME_LENGTH);
    EXPECT_EQ(mmap_max_tx_frame_length(SIZE_MAX - 17), MMAP_MAX_FRAME_LENGTH);
    EXPECT_EQ(mmap_max_tx_frame_length(static_cast<size_t>(-18)), MMAP_MAX_FRAME_LENGTH);
    EXPECT_EQ(mmap_max_tx_frame_length(1504), MMAP_MAX_FRAME_LENGTH);
    EXPECT_EQ(mmap_max_tx_frame_length(1503), size_t{1521});
    EXPECT_EQ(mmap_max_tx_frame_length(0), MMAP_TX_MTU_OVERHEAD);
}

TEST(mmap_tx_length, a_context_that_is_not_open_has_the_slot_limit)
{
    MmapContext ctx;
    EXPECT_EQ(ctx.max_tx_frame_length(), MMAP_MAX_FRAME_LENGTH);
}

TEST(mmap_error, frame_too_long_has_a_message_of_its_own)
{
    std::error_code const ec = MmapError::frame_too_long;
    EXPECT_FALSE(ec.message().empty());
    EXPECT_TRUE(ec.message() != std::error_code{MmapError::invalid_index}.message());
    EXPECT_TRUE(ec.message().find("Unknown") == std::string::npos);
}

//
// The ring request. The kernel reads a request of no blocks and no frames as
// "no ring" and succeeds, so a queue size that rounds or narrows to that has
// to be refused before the kernel sees it.
//

TEST(mmap_ring_request, a_queue_takes_whole_blocks_that_hold_it)
{
    EXPECT_TRUE(mmap_ring_blocks(256, 2, 4096) == std::optional<unsigned int>{128});
    EXPECT_TRUE(mmap_ring_blocks(257, 2, 4096) == std::optional<unsigned int>{129});
    EXPECT_TRUE(mmap_ring_blocks(1, 8, 16384) == std::optional<unsigned int>{1});
    EXPECT_TRUE(mmap_ring_blocks(8, 8, 16384) == std::optional<unsigned int>{1});
    EXPECT_TRUE(mmap_ring_blocks(9, 8, 16384) == std::optional<unsigned int>{2});
}

TEST(mmap_ring_request, a_queue_of_no_frames_is_refused)
{
    EXPECT_FALSE(mmap_ring_blocks(0, 2, 4096).has_value());
    EXPECT_FALSE(mmap_ring_blocks(256, 0, 4096).has_value());
}

TEST(mmap_ring_request, a_queue_past_what_the_request_carries_is_refused)
{
    // The round up to whole blocks must not wrap.
    EXPECT_FALSE(mmap_ring_blocks(SIZE_MAX, 2, 4096).has_value());
    // 2^33 frames, and 2^33 + 256: the frame count does not fit an unsigned int.
    EXPECT_FALSE(mmap_ring_blocks(size_t{1} << 33, 2, 4096).has_value());
    EXPECT_FALSE(mmap_ring_blocks((size_t{1} << 33) + 256, 2, 4096).has_value());
    // 2^21 frames of 2048 octets are 2^32 octets, one more than the kernel takes for a ring.
    EXPECT_FALSE(mmap_ring_blocks(size_t{1} << 21, 2, 4096).has_value());
    // 2^20 frames are a 2^31-octet ring, which it takes.
    EXPECT_TRUE(mmap_ring_blocks(size_t{1} << 20, 2, 4096) == std::optional<unsigned int>{1U << 19});
}

TEST(mmap_ring_request, the_two_rings_are_mapped_as_one_size_that_holds_both)
{
    // Two rings of 2^31 octets: 2^32, which 32 bits do not hold.
    EXPECT_TRUE(mmap_rings_octets(size_t{1} << 31, size_t{1} << 31) == std::optional<size_t>{size_t{1} << 32});
    EXPECT_TRUE(mmap_rings_octets(4096, 8192) == std::optional<size_t>{12288});
    EXPECT_FALSE(mmap_rings_octets(SIZE_MAX, 1).has_value());
}

//
// A received slot. tp_mac and tp_snaplen are the kernel's word on where the
// frame lies in the slot; a span is made of them only when it stays inside.
//

TEST(mmap_rx_slot, a_frame_inside_its_slot_is_taken_and_one_that_leaves_it_is_not)
{
    EXPECT_TRUE(mmap_frame_lies_in_slot(84, 1514, MMAP_FRAME_SIZE));
    EXPECT_TRUE(mmap_frame_lies_in_slot(84, MMAP_FRAME_SIZE - 84, MMAP_FRAME_SIZE));
    EXPECT_TRUE(mmap_frame_lies_in_slot(MMAP_FRAME_SIZE, 0, MMAP_FRAME_SIZE));
    EXPECT_FALSE(mmap_frame_lies_in_slot(84, MMAP_FRAME_SIZE - 83, MMAP_FRAME_SIZE));
    EXPECT_FALSE(mmap_frame_lies_in_slot(MMAP_FRAME_SIZE + 1, 0, MMAP_FRAME_SIZE));
    EXPECT_FALSE(mmap_frame_lies_in_slot(UINT16_MAX, UINT32_MAX, MMAP_FRAME_SIZE));
    EXPECT_FALSE(mmap_frame_lies_in_slot(84, SIZE_MAX - 83, MMAP_FRAME_SIZE));
}

#if defined(__linux__)

#endif  // __linux__

TEST_MAIN(statusbar_net, net_linux_mmap_test)
