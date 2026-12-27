// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// RawnetContext on Linux (AF_PACKET) and Darwin (BPF): STATUSBAR_RAWNET=posix
/// in cmake/platform_choices.cmake. The system headers are included here
/// rather than in net_rawnet.hpp, so the header stays portable.

#include "statusbar/net/net_rawnet.hpp"

#include "statusbar/net/net_posix_util.hpp"
#include "statusbar/net/net_rawnet_filter.hpp"
#include "statusbar/net/net_socket.hpp"

#include <unistd.h>

#include <cerrno>
#include <cstring>

#include <net/if.h>
#include <sys/ioctl.h>

#if defined(__linux__)
#    include <arpa/inet.h>
#    include <linux/filter.h>
#    include <linux/if_ether.h>
#    include <linux/if_packet.h>
#    include <sys/socket.h>
#elif defined(__APPLE__)
#    include <fcntl.h>
#    include <ifaddrs.h>

#    include <net/bpf.h>
#    include <net/if_dl.h>
#    include <sys/socket.h>
#    include <sys/types.h>
#endif

namespace statusbar::net {

namespace {

/// The part of set_subtype_filter()'s contract that depends on neither a
/// socket nor a platform. Kept apart so the argument faults are reachable
/// in a unit test with no privilege.
[[nodiscard]] auto validate_subtypes(std::span<uint8_t const> subtypes) noexcept -> Status
{
    if (subtypes.empty() || (subtypes.size() > rawnet_filter::MAX_SUBTYPES)) {
        return failure(NetError::invalid_argument);
    }
    return success();
}

/// Reads to discard while draining frames admitted by a previous, wider
/// filter. The receive queue is bounded by SO_RCVBUF so the drain
/// terminates on its own, but a socket under live flood keeps handing us
/// frames; the cap means attaching a filter cannot become an unbounded
/// loop.
inline constexpr int MAX_DRAIN_READS = 1024;

/// The tag protocol identifier of an 802.1Q VLAN tag.
inline constexpr uint16_t TPID_8021Q = 0x8100;

/// The length of an Ethernet header that carries one VLAN tag: the
/// untagged header, then TPID(2) and TCI(2).
inline constexpr size_t TAGGED_HEADER_SIZE = ETHERNET_HEADER_SIZE + 4;

}  // namespace

auto RawnetContext::operator=(RawnetContext&& other) noexcept -> RawnetContext&
{
    if (this != &other) {
        close();
        fd_ = other.fd_;
        ethertype_ = other.ethertype_;
        interface_index_ = other.interface_index_;
        transmit_only_ = other.transmit_only_;
        my_mac_ = other.my_mac_;
        default_dest_mac_ = other.default_dest_mac_;
        tx_tap_ = std::move(other.tx_tap_);
#if defined(__APPLE__)
        bpf_buffer_size_ = other.bpf_buffer_size_;
#endif
        other.fd_ = -1;
        other.interface_index_ = -1;
        other.transmit_only_ = false;
        other.tx_tap_ = {};
    }
    return *this;
}

void RawnetContext::put_addresses(std::span<uint8_t> const frame, Eui48 const* const dest_mac) const noexcept
{
    Eui48 const& dest = (dest_mac != nullptr) ? *dest_mac : default_dest_mac_;
    span_copy(frame.subspan(0, 6), dest.value);
    span_copy(frame.subspan(6, 6), my_mac_.value);
}

void RawnetContext::put_ethertype(std::span<uint8_t> const frame, size_t const offset) const noexcept
{
    frame[offset] = static_cast<uint8_t>(ethertype_ >> 8);
    frame[offset + 1] = static_cast<uint8_t>(ethertype_ & 0xFF);
}

auto RawnetContext::build_frame(
    std::span<uint8_t> const buffer, Eui48 const* const dest_mac, std::span<uint8_t const> const payload) const noexcept
    -> std::span<uint8_t const>
{
    put_addresses(buffer, dest_mac);
    put_ethertype(buffer, 12);
    size_t const payload_len = std::min(payload.size(), MAX_ETHERNET_FRAME_SIZE - ETHERNET_HEADER_SIZE);
    span_copy(buffer.subspan(ETHERNET_HEADER_SIZE, payload_len), payload.subspan(0, payload_len));
    return buffer.first(payload_len + ETHERNET_HEADER_SIZE);
}

auto RawnetContext::build_tagged_frame(
    std::span<uint8_t> const buffer,
    Eui48 const* const dest_mac,
    std::span<uint8_t const> const payload,
    uint16_t const tci) const noexcept -> std::span<uint8_t const>
{
    put_addresses(buffer, dest_mac);
    put_vlan_tag(buffer, tci);
    // Inner ethertype follows the tag.
    put_ethertype(buffer, 16);
    size_t const payload_len = std::min(payload.size(), MAX_ETHERNET_FRAME_SIZE_VLAN - TAGGED_HEADER_SIZE);
    span_copy(buffer.subspan(TAGGED_HEADER_SIZE, payload_len), payload.subspan(0, payload_len));
    return buffer.first(payload_len + TAGGED_HEADER_SIZE);
}

void RawnetContext::put_vlan_tag(std::span<uint8_t> const frame, uint16_t const tci) noexcept
{
    frame[12] = static_cast<uint8_t>(TPID_8021Q >> 8);
    frame[13] = static_cast<uint8_t>(TPID_8021Q & 0xFF);
    frame[14] = static_cast<uint8_t>(tci >> 8);
    frame[15] = static_cast<uint8_t>(tci & 0xFF);
}

auto RawnetContext::vlan_tag_control(uint16_t const vlan_id, uint8_t const pcp) noexcept -> uint16_t
{
    return static_cast<uint16_t>((static_cast<uint16_t>(pcp & 0x07) << 13) | (vlan_id & 0x0FFF));
}

auto RawnetContext::sent_status(ssize_t const sent_len, size_t const header_size) noexcept -> StatusValue<ssize_t>
{
    if (sent_len < 0) {
        return failure(send_refusal(errno));
    }
    auto const payload = detail::payload_octets_sent(sent_len, header_size);
    if (!payload) {
        return failure(NetError::send_failed);
    }
    return success(*payload);
}

//
// Linux Implementation
//

#if defined(__linux__)

namespace {

/// Attach a classic-BPF program to @p sock_fd: accept only frames whose
/// ethertype is @p ethertype, whether untagged (ethertype at L2 offset 12) or
/// carrying one 802.1Q tag (0x8100 at 12, inner ethertype at 16). A kernel
/// that refuses leaves the socket as it was.
void attach_ethertype_filter(int const sock_fd, uint16_t const ethertype) noexcept
{
    sock_filter code[] = {
        {BPF_LD | BPF_H | BPF_ABS, 0, 0, 12},            // 0: A = ethertype @12
        {BPF_JMP | BPF_JEQ | BPF_K, 4, 0, ethertype},    // 1: A==type -> accept (6)
        {BPF_JMP | BPF_JEQ | BPF_K, 0, 2, ETH_P_8021Q},  // 2: A==0x8100 -> inner (3) else drop (5)
        {BPF_LD | BPF_H | BPF_ABS, 0, 0, 16},            // 3: A = inner ethertype @16
        {BPF_JMP | BPF_JEQ | BPF_K, 1, 0, ethertype},    // 4: inner==type -> accept (6) else drop (5)
        {BPF_RET | BPF_K, 0, 0, 0},                      // 5: drop
        {BPF_RET | BPF_K, 0, 0, 0xFFFFFFFFU},            // 6: accept
    };
    sock_fprog const prog{.len = static_cast<unsigned short>(sizeof(code) / sizeof(code[0])), .filter = code};
    (void)::setsockopt(sock_fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));  // non-fatal
}

/// A packet socket for open(): on protocol 0 when it only transmits,
/// otherwise on ETH_P_ALL with the ethertype filter attached.
/// @return The descriptor, or below zero when the kernel gives none
[[nodiscard]] auto open_packet_socket(bool const transmit_only, uint16_t const ethertype) noexcept -> int
{
    // Create with ETH_P_ALL (not htons(ethertype)) so the socket sits in the
    // kernel's ptype_all list and therefore receives BOTH wire frames AND
    // locally-transmitted (PACKET_OUTGOING) frames via the egress tap. The egress
    // tap (dev_queue_xmit_nit) only feeds ETH_P_ALL sockets, never protocol-bound
    // ones — so a protocol-bound socket cannot hear another process's TX on the
    // same host, and an L2 switch will not reflect a frame back to its source
    // port (802.1Q). ETH_P_ALL is what makes same-host RX work (e.g. an on-box
    // ATDECC controller hearing a co-located entity). A cBPF filter then narrows
    // delivery back down to `ethertype` in the kernel so we don't drown in
    // unrelated traffic. TX is unaffected (sendto carries its own sll_protocol).
    int const sock_fd = ::socket(AF_PACKET, SOCK_RAW, transmit_only ? 0 : htons(ETH_P_ALL));
    if ((sock_fd >= 0) && (!transmit_only)) {
        attach_ethertype_filter(sock_fd, ethertype);
    }
    return sock_fd;
}

/// The MAC address of the interface @p ifr names, asked of @p sock_fd,
/// into @p mac.
[[nodiscard]] auto read_mac(int const sock_fd, ifreq& ifr, Eui48& mac) noexcept -> Status
{
    // Get MAC address
    if (::ioctl(sock_fd, SIOCGIFHWADDR, &ifr) < 0) {
        return failure(NetError::socket_creation_failed);
    }
    for (int i = 0; i < 6; ++i) {
        mac.value[i] = static_cast<uint8_t>(ifr.ifr_hwaddr.sa_data[i]);
    }
    return success();
}

}  // namespace

[[nodiscard]] auto RawnetContext::open(
    std::string_view interface_name, uint16_t ethertype, Eui48 const* multicast_mac, bool qdisc_bypass, bool transmit_only) noexcept
    -> Status
{
    // A transmit-only socket is opened on protocol 0. An AF_PACKET socket
    // with protocol 0 is never registered for receive at all, so the kernel
    // does not queue a single frame for it — no filter to attach, no queue
    // to drain, no wakeups. TX is unaffected: sendto() carries its own
    // sll_protocol. This is also why open() must not bind such a socket,
    // and why join_multicast() refuses on one (bind re-registers it).
    if (transmit_only && (multicast_mac != nullptr)) {
        // A group join is a receive-side operation; asking for both is a
        // contradiction worth reporting rather than silently resolving.
        return failure(NetError::invalid_argument);
    }

    int const sock_fd = open_packet_socket(transmit_only, ethertype);
    if (sock_fd < 0) {
        return failure(NetError::socket_creation_failed);
    }
    if (auto status = read_interface(sock_fd, interface_name); !status) {
        ::close(sock_fd);
        return status;
    }
    apply_qdisc_choice(sock_fd, qdisc_bypass);
    return adopt_socket(sock_fd, ethertype, transmit_only, multicast_mac);
}

auto RawnetContext::read_interface(int const sock_fd, std::string_view const interface_name) noexcept -> Status
{
    // Get interface index
    struct ifreq ifr{};
    if (interface_name.size() >= sizeof(ifr.ifr_name)) {
        return failure(NetError::invalid_address);
    }
    span_copy(ifname_bytes(ifr).first(interface_name.size()), make_const_span(interface_name));

    if (::ioctl(sock_fd, SIOCGIFINDEX, &ifr) < 0) {
        return failure(NetError::invalid_address);
    }
    interface_index_ = ifr.ifr_ifindex;
    return read_mac(sock_fd, ifr, my_mac_);
}

void RawnetContext::apply_qdisc_choice(int const sock_fd, bool const qdisc_bypass) const noexcept
{
    // Optionally bypass the qdisc for lower TX latency (packets go directly to
    // the driver via packet_direct_xmit). OPT-IN and OFF by default.
    //
    // IMPORTANT: PACKET_QDISC_BYPASS does NOT drop frames — frames still reach
    // the wire normally (verified Pi 5 -> Pi 5 over a switch). What it DOES do
    // is skip dev_queue_xmit_nit, the egress tap that feeds AF_PACKET capture.
    // So a frame sent with bypass is INVISIBLE to tcpdump/AF_PACKET on the
    // *sending* host (it is still seen by remote hosts). We default it OFF so
    // local `tcpdump` can observe our own egress — that visibility is worth far
    // more than the marginal latency win for control-plane traffic
    // (ADP/MVRP/MSRP), and its absence caused a long misdiagnosis. Enable it
    // only for latency-critical TX where local capture visibility is not needed.
#    if defined(STATUSBAR_NO_QDISC_BYPASS)
    // Compile-time "local capture visibility" build (ENABLE_PACKET_QDISC_BYPASS=OFF):
    // never bypass the qdisc, so all TX goes through dev_queue_xmit_nit and is
    // visible to AF_PACKET capture / on-box ATDECC tools on the sending host.
    // Also open the socket promiscuous so it receives every frame of its
    // ethertype regardless of multicast-group membership.
    (void)qdisc_bypass;
    {
        struct packet_mreq promisc{};
        promisc.mr_ifindex = interface_index_;
        promisc.mr_type = PACKET_MR_PROMISC;
        (void)::setsockopt(sock_fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &promisc, sizeof(promisc));
    }
#    else
    if (qdisc_bypass) {
        int const bypass = 1;
        if (::setsockopt(sock_fd, SOL_PACKET, PACKET_QDISC_BYPASS, &bypass, sizeof(bypass)) < 0) {
            // Non-fatal: older kernels may not support this option.
        }
    }
#    endif
}

auto RawnetContext::adopt_socket(
    int const sock_fd, uint16_t const ethertype, bool const transmit_only, Eui48 const* const multicast_mac) noexcept -> Status
{
    fd_ = sock_fd;
    ethertype_ = ethertype;
    transmit_only_ = transmit_only;
    if (auto status = configure_adopted(multicast_mac); !status) {
        close();
        return status;
    }
    return success();
}

auto RawnetContext::configure_adopted(Eui48 const* const multicast_mac) noexcept -> Status
{
    // Bind a receiving socket to its interface. Unbound, an AF_PACKET socket
    // on ETH_P_ALL is delivered that ethertype from every interface on the
    // host; the cBPF filter narrows what arrives, not where from.
    // Binding used to be join_multicast()'s, so a port that never joined a
    // group (a gPTP or ATDECC listener on a host with two NICs) heard both.
    //
    // CRITICAL: bind with sll_protocol = ETH_P_ALL, NOT htons(ethertype).
    // Binding to a specific protocol re-registers the socket under that
    // protocol's hash and removes it from the kernel's ptype_all list — which
    // is exactly the list the egress tap (dev_queue_xmit_nit) feeds. A
    // protocol-bound socket therefore stops hearing locally-transmitted
    // (PACKET_OUTGOING) frames, breaking same-host RX (an on-box controller
    // hearing a co-located entity). The socket was opened on ETH_P_ALL
    // precisely to stay in ptype_all; keep it there. The filter already
    // narrows delivery to `ethertype`, so binding to ETH_P_ALL does not widen
    // what we actually receive — it only preserves same-host delivery.
    if (!transmit_only_) {
        if (auto status = bind_to_interface(); !status) {
            return status;
        }
    }

    // Set default destination MAC if provided
    if (multicast_mac != nullptr) {
        default_dest_mac_ = *multicast_mac;
        if (auto status = join_multicast(*multicast_mac); !status) {
            return status;
        }
    }

    // Set non-blocking
    return set_nonblocking(fd_);
}

void RawnetContext::close() noexcept
{
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    interface_index_ = -1;
    transmit_only_ = false;
}

namespace {

/// The link-layer address a frame is sent with: the protocol, the interface
/// and our own MAC address, as an Ethernet frame for another host.
[[nodiscard]] auto link_address(uint16_t const ethertype, int const interface_index, Eui48 const& my_mac) noexcept -> sockaddr_ll
{
    struct sockaddr_ll socket_address{
        .sll_family = PF_PACKET,
        .sll_protocol = htons(ethertype),
        .sll_ifindex = interface_index,
        .sll_hatype = 1,  // ARPHRD_ETHER
        .sll_pkttype = PACKET_OTHERHOST,
        .sll_halen = ETH_ALEN,
        .sll_addr = {},
    };
    span_copy(std::span{socket_address.sll_addr}.first(ETH_ALEN), make_const_span(my_mac.value));
    return socket_address;
}

/// sendto() of one whole frame on a packet socket, tried again when a signal
/// interrupts it.
/// @return What sendto() returned: the bytes sent, or below zero with errno set
[[nodiscard]] auto send_frame(int const fd, std::span<uint8_t const> const frame, sockaddr_ll const& socket_address) noexcept
    -> ssize_t
{
    ssize_t sent_len = 0;
    do {
        sent_len = ::sendto(fd, frame.data(), frame.size(), 0, sockaddr_cast(socket_address), sizeof(socket_address));
    } while ((sent_len < 0) && (errno == EINTR));
    return sent_len;
}

/// recv() of one frame from a packet socket, tried again when a signal
/// interrupts it.
/// @return What recv() returned: the frame's length, or below zero with errno set
[[nodiscard]] auto receive_frame(int const fd, std::span<uint8_t> const buffer) noexcept -> ssize_t
{
    ssize_t buf_len = 0;
    do {
        buf_len = ::recv(fd, buffer.data(), buffer.size(), 0);
    } while ((buf_len < 0) && (errno == EINTR));
    return buf_len;
}

/// L2 header length: 14, or 18 if the frame carries a single 802.1Q VLAN tag
/// (0x8100 at offset 12). The ETH_P_ALL socket can deliver tagged frames when
/// RX VLAN offload is off; the tag is stripped so the returned payload always
/// starts at the upper-layer header. (Untagged frames are unaffected.)
[[nodiscard]] auto l2_header_length(std::span<uint8_t const> const frame) noexcept -> size_t
{
    if (frame.size() < TAGGED_HEADER_SIZE) {
        return ETHERNET_HEADER_SIZE;
    }
    uint16_t const outer_ethertype = (static_cast<uint16_t>(frame[12]) << 8) | frame[13];
    return (outer_ethertype == TPID_8021Q) ? TAGGED_HEADER_SIZE : ETHERNET_HEADER_SIZE;
}

/// Copy a received frame out: its addresses to @p dest_mac and @p src_mac
/// where those are given, and its payload, without a VLAN tag and cut to the
/// buffer's size, to @p payload_buf.
/// @return The number of payload bytes copied
auto copy_payload_out(
    std::span<uint8_t const> const frame,
    Eui48* const src_mac,
    Eui48* const dest_mac,
    std::span<uint8_t> const payload_buf) noexcept -> ssize_t
{
    // Extract MACs
    if (dest_mac != nullptr) {
        span_copy(dest_mac->value, frame.subspan(0, 6));
    }
    if (src_mac != nullptr) {
        span_copy(src_mac->value, frame.subspan(6, 6));
    }
    size_t const l2_header_len = l2_header_length(frame);

    // Copy payload
    size_t const payload_len = std::min(frame.size() - l2_header_len, payload_buf.size());
    span_copy(payload_buf.subspan(0, payload_len), frame.subspan(l2_header_len, payload_len));
    return static_cast<ssize_t>(payload_len);
}

/// What a receive that returned @p received gives the caller: a refusal for
/// a failed or a short read, or the payload of the frame at the front of
/// @p buffer, copied out as copy_payload_out() does. Call it straight after
/// the receive: a failed one is told apart by errno.
/// @return The number of payload bytes copied, or why there are none
[[nodiscard]] auto delivered_payload(
    std::span<uint8_t const> const buffer,
    ssize_t const received,
    Eui48* const src_mac,
    Eui48* const dest_mac,
    std::span<uint8_t> const payload_buf) noexcept -> StatusValue<ssize_t>
{
    if (received < 0) {
        return failure(would_block() ? NetError::would_block : NetError::receive_failed);
    }
    if (received < static_cast<ssize_t>(ETHERNET_HEADER_SIZE)) {
        return failure(NetError::receive_failed);
    }
    return success(copy_payload_out(buffer.first(static_cast<size_t>(received)), src_mac, dest_mac, payload_buf));
}

}  // namespace

[[nodiscard]] auto RawnetContext::send(std::span<uint8_t const> full_frame) const noexcept -> StatusValue<ssize_t>
{
    if (full_frame.size() < ETHERNET_HEADER_SIZE) {
        return failure(NetError::invalid_argument);
    }
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    auto const socket_address = link_address(ethertype_, interface_index_, my_mac_);
    return sent_status(send_frame(fd_, full_frame, socket_address), ETHERNET_HEADER_SIZE);
}

[[nodiscard]] auto RawnetContext::send(Eui48 const* dest_mac, std::span<uint8_t const> payload) noexcept -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    // Build Ethernet frame
    std::array<uint8_t, MAX_ETHERNET_FRAME_SIZE> buffer{};
    std::span<uint8_t const> const frame = build_frame(buffer, dest_mac, payload);

    auto const socket_address = link_address(ethertype_, interface_index_, my_mac_);
    return sent_status(send_frame(fd_, frame, socket_address), ETHERNET_HEADER_SIZE);
}

[[nodiscard]] auto RawnetContext::send_vlan(
    Eui48 const* dest_mac, std::span<uint8_t const> payload, uint16_t vlan_id, uint8_t pcp) noexcept -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    std::array<uint8_t, MAX_ETHERNET_FRAME_SIZE_VLAN> buffer{};
    std::span<uint8_t const> const frame = build_tagged_frame(buffer, dest_mac, payload, vlan_tag_control(vlan_id, pcp));
    auto const sent = sent_status(send_frame(fd_, frame, link_address(ethertype_, interface_index_, my_mac_)), TAGGED_HEADER_SIZE);

    // Egress tap: hand the exact on-wire frame (full L2, VLAN tag included) to an
    // observer. The only way to see a PACKET_QDISC_BYPASS stream's own egress.
    if (sent && tx_tap_) {
        tx_tap_(frame);
    }

    return sent;
}

[[nodiscard]] auto RawnetContext::recv(Eui48* src_mac, Eui48* dest_mac, std::span<uint8_t> payload_buf) noexcept
    -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    std::array<uint8_t, MAX_ETHERNET_FRAME_SIZE> buffer{};
    ssize_t const received = receive_frame(fd_, buffer);
    return delivered_payload(buffer, received, src_mac, dest_mac, payload_buf);
}

[[nodiscard]] auto RawnetContext::bind_to_interface() const noexcept -> Status
{
    struct sockaddr_ll saddr{};
    saddr.sll_family = AF_PACKET;
    saddr.sll_ifindex = interface_index_;
    saddr.sll_protocol = htons(ETH_P_ALL);  // see open(): ETH_P_ALL keeps the socket in ptype_all

    if (::bind(fd_, sockaddr_cast(saddr), sizeof(saddr)) < 0) {
        return failure(NetError::bind_failed);
    }
    return success();
}

[[nodiscard]] auto RawnetContext::join_multicast(Eui48 const& multicast_mac) const noexcept -> Status
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    if (transmit_only_) {
        // A membership is a receive-side thing, and a transmit-only socket
        // is not registered for receive at all (open() never bound it).
        // Refuse rather than silently do nothing, so a caller that needs RX
        // finds out here instead of wondering why no frames arrive.
        return failure(NetError::invalid_argument);
    }

    // The socket is bound to its interface by open(); this only adds the
    // membership.
    // Add multicast membership
    struct packet_mreq mreq{};
    mreq.mr_ifindex = interface_index_;
    mreq.mr_type = PACKET_MR_MULTICAST;
    mreq.mr_alen = 6;
    span_copy(std::span{mreq.mr_address}.first(6), make_const_span(multicast_mac.value));

    if (::setsockopt(fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        return failure(NetError::socket_creation_failed);
    }

    return success();
}

[[nodiscard]] auto RawnetContext::leave_multicast(Eui48 const& multicast_mac) const noexcept -> Status
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    if (transmit_only_) {
        // Symmetric with join_multicast: a transmit-only socket never held a
        // membership, so a successful "leave" would be a lie.
        return failure(NetError::invalid_argument);
    }

    // Symmetric to join_multicast: drop the NIC multicast filter entry. No
    // re-bind needed — leaving membership does not touch the socket's protocol
    // binding.
    struct packet_mreq mreq{};
    mreq.mr_ifindex = interface_index_;
    mreq.mr_type = PACKET_MR_MULTICAST;
    mreq.mr_alen = 6;
    span_copy(std::span{mreq.mr_address}.first(6), make_const_span(multicast_mac.value));

    if (::setsockopt(fd_, SOL_PACKET, PACKET_DROP_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        return failure(NetError::socket_creation_failed);
    }

    return success();
}

[[nodiscard]] auto RawnetContext::check_filter_preconditions(std::span<uint8_t const> subtypes) const noexcept -> Status
{
    // Order matters: the arguments are judged before the socket is, so a
    // caller is told which of the two is wrong rather than only the first
    // one the implementation happened to look at.
    if (auto status = validate_subtypes(subtypes); !status) {
        return status;
    }
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    if (transmit_only_) {
        // Nothing is delivered to a protocol-0 socket, so a filter on one
        // would be a no-op dressed as a success.
        return failure(NetError::invalid_argument);
    }
    return success();
}

void RawnetContext::drain_receive_queue() const noexcept
{
    std::array<uint8_t, MAX_ETHERNET_FRAME_SIZE> scratch{};
    for (int i = 0; i < MAX_DRAIN_READS; ++i) {
        ssize_t const drained = ::recv(fd_, scratch.data(), scratch.size(), MSG_DONTWAIT);
        if (drained < 0) {
            break;
        }
    }
}

[[nodiscard]] auto RawnetContext::replace_filter(std::span<cbpf::Instruction const> program) const noexcept -> Status
{
    // Attach drop-all, drain, then attach the real program. SO_ATTACH_FILTER
    // replaces the old filter but does not touch what the old filter already
    // admitted, so without the first two steps the caller's next reads return
    // frames that arrived under open()'s wider ethertype-only filter — the
    // very frames the narrower one was installed to exclude.
    std::array<cbpf::Instruction, 1> drop_program{};
    auto const drop_length = rawnet_filter::build_drop_all(drop_program);
    if (!drop_length) {
        return forward_failure(drop_length);
    }
    if (auto status = attach_cbpf({drop_program.data(), *drop_length}); !status) {
        return status;
    }
    drain_receive_queue();
    return attach_cbpf(program);
}

[[nodiscard]] auto RawnetContext::set_subtype_filter(std::span<uint8_t const> subtypes) const noexcept -> Status
{
    if (auto status = check_filter_preconditions(subtypes); !status) {
        return status;
    }

    std::array<cbpf::Instruction, rawnet_filter::MAX_PROGRAM_LENGTH> program{};
    auto const length = rawnet_filter::build_subtype_filter(program, ethertype_, subtypes);
    if (!length) {
        return forward_failure(length);
    }
    return replace_filter({program.data(), *length});
}

[[nodiscard]] auto RawnetContext::attach_cbpf(std::span<cbpf::Instruction const> program) const noexcept -> Status
{
    // cbpf::Instruction mirrors struct sock_filter's layout, but copying
    // field by field keeps that a documented coincidence rather than a
    // load-bearing cast.
    std::array<sock_filter, rawnet_filter::MAX_PROGRAM_LENGTH> code{};
    if (program.size() > code.size()) {
        return failure(NetError::invalid_argument);
    }
    for (size_t i = 0; i < program.size(); ++i) {
        code[i] = sock_filter{.code = program[i].code, .jt = program[i].jt, .jf = program[i].jf, .k = program[i].k};
    }

    sock_fprog const prog{.len = static_cast<unsigned short>(program.size()), .filter = code.data()};
    if (::setsockopt(fd_, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0) {
        return failure(NetError::socket_option_failed);
    }
    return success();
}

[[nodiscard]] auto RawnetContext::set_priority(int priority) noexcept -> Status
{
    if (priority < 0) {
        return failure(NetError::invalid_argument);
    }
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    // Permitted on a transmit-only socket on purpose: that is the talker,
    // and the talker is what needs a priority. SO_PRIORITY is what
    // packet_pick_tx_queue reads to pick the TX queue, so without it an
    // mqprio map and its credit-based shaper never see our frames.
    if (::setsockopt(fd_, SOL_SOCKET, SO_PRIORITY, &priority, sizeof(priority)) < 0) {
        return failure(NetError::socket_option_failed);
    }
    return success();
}

#endif  // __linux__

//
// macOS Implementation
//

#if defined(__APPLE__)

namespace {

/// Find and open an available BPF device.
/// @return The descriptor, or below zero when none could be opened
auto open_bpf_device() noexcept -> int
{
    int bpf_fd = -1;
    char dev_path[32];
    for (int i = 0; i < 255; ++i) {
        snprintf(dev_path, sizeof(dev_path), "/dev/bpf%d", i);
        bpf_fd = ::open(dev_path, O_RDWR);
        if (bpf_fd >= 0) {
            break;
        }
        if (errno != EBUSY) {
            continue;  // Try next device
        }
    }
    return bpf_fd;
}

/// Bind an open BPF device to an interface.
/// @return false when the name is too long for an interface request or the
///         device refuses the interface
auto bind_interface(int const bpf_fd, std::string_view const interface_name) noexcept -> bool
{
    struct ifreq ifr{};
    if (interface_name.size() >= sizeof(ifr.ifr_name)) {
        return false;
    }
    span_copy(ifname_bytes(ifr).first(interface_name.size()), make_const_span(interface_name));
    return ::ioctl(bpf_fd, BIOCSETIF, &ifr) >= 0;
}

/// Copy the MAC address getifaddrs reports for an interface into @p mac,
/// which is left as it is when none is reported.
auto find_interface_mac(char const* const interface_name, Eui48& mac) noexcept -> void
{
    struct ifaddrs* ifaddr = nullptr;
    if (::getifaddrs(&ifaddr) == 0) {
        for (struct ifaddrs const* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if ((ifa->ifa_addr == nullptr) || (ifa->ifa_addr->sa_family != AF_LINK)) {
                continue;
            }
            if (std::strncmp(ifa->ifa_name, interface_name, IFNAMSIZ) != 0) {
                continue;
            }
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast) — macOS sockaddr_dl overlay
            auto* sdl = reinterpret_cast<struct sockaddr_dl*>(ifa->ifa_addr);
            if (sdl->sdl_alen == 6) {
                // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast) — LLADDR returns char*
                span_copy(mac.value, std::span<uint8_t const>(reinterpret_cast<uint8_t const*>(LLADDR(sdl)), 6));
                break;
            }
        }
        ::freeifaddrs(ifaddr);
    }
}

/// Set one on/off option of a BPF device.
/// @return false when the ioctl fails
auto set_bpf_option(int const bpf_fd, unsigned long const request, u_int value) noexcept -> bool
{
    return ::ioctl(bpf_fd, request, &value) >= 0;
}

/// Put a BPF device in immediate mode (don't wait for buffer to fill) and
/// in header complete mode (we provide the full Ethernet header), then ask
/// for two things whose refusal is not critical: not to see our own
/// packets, and promiscuous mode.
/// @return false when immediate mode or header complete mode is refused
auto set_capture_modes(int const bpf_fd) noexcept -> bool
{
    if ((!set_bpf_option(bpf_fd, BIOCIMMEDIATE, 1)) || (!set_bpf_option(bpf_fd, BIOCSHDRCMPLT, 1))) {
        return false;
    }

    // Don't see our own packets. Ignore error, not critical
    (void)set_bpf_option(bpf_fd, BIOCSSEESENT, 0);

    // Enable promiscuous mode so multicast control traffic (ATDECC/ACMP/ADP to
    // 91:e0:f0:01:00:00, MSRP/MVRP groups) is reliably delivered to BPF. Without
    // it, reception depends on the NIC's hardware multicast filter, which is not
    // guaranteed to carry these groups — observed as intermittent discovery on a
    // Thunderbolt AVB dongle. Not critical (some virtual ifaces reject it), so
    // the error is ignored. This is a controller/sniffer endpoint, so seeing
    // extra traffic is harmless (the ethertype BPF filter still applies).
    ::ioctl(bpf_fd, BIOCPROMISC, nullptr);
    return true;
}

/// Set up the BPF read filter. A transmit-only device gets a drop-all
/// program, so nothing is ever queued for it; everything else gets the
/// ethertype filter, which set_subtype_filter() may later narrow.
/// @return false when the device refuses the program
auto set_read_filter(int const bpf_fd, uint16_t const ethertype, bool const transmit_only) noexcept -> bool
{
    struct bpf_insn filter[] = {
        // Load ethertype (offset 12)
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 12),
        // Compare with our ethertype
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ethertype, 0, 1),
        // Accept: return max packet size
        BPF_STMT(BPF_RET + BPF_K, 0xFFFFFFFF),
        // Reject: return 0
        BPF_STMT(BPF_RET + BPF_K, 0),
    };

    struct bpf_insn drop_all[] = {
        BPF_STMT(BPF_RET + BPF_K, 0),
    };

    struct bpf_program prog{};
    if (transmit_only) {
        prog.bf_len = sizeof(drop_all) / sizeof(drop_all[0]);
        prog.bf_insns = drop_all;
    } else {
        prog.bf_len = sizeof(filter) / sizeof(filter[0]);
        prog.bf_insns = filter;
    }

    return ::ioctl(bpf_fd, BIOCSETF, &prog) >= 0;
}

/// One write of a frame to a BPF device, tried again when a signal
/// interrupts it.
/// @return What the last write() returned: below zero with errno set on
///         failure
auto write_frame(int const bpf_fd, std::span<uint8_t const> const frame) noexcept -> ssize_t
{
    ssize_t sent_len = 0;
    do {
        sent_len = ::write(bpf_fd, frame.data(), frame.size());
    } while ((sent_len < 0) && (errno == EINTR));
    return sent_len;
}

/// The BPF header at the start of the unread bytes of a read buffer, when a
/// whole packet follows it.
/// @return The header, or nullptr when the header or the frame it declares
///         does not fit in the unread bytes, or when its length would not
///         advance the walk (a corrupt header, which would loop forever)
auto whole_packet_header(std::span<uint8_t const> const unread) noexcept -> struct bpf_hdr const*
{
    // Verify the BPF header itself fits in the remaining buffer before
    // reinterpret_casting and dereferencing it.
    if (unread.size() < sizeof(struct bpf_hdr)) {
        return nullptr;
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast) — macOS BPF packet walker
    auto const* const bh = reinterpret_cast<struct bpf_hdr const*>(unread.data());
    size_t const total = static_cast<size_t>(bh->bh_hdrlen) + static_cast<size_t>(bh->bh_caplen);
    return ((total > unread.size()) || (BPF_WORDALIGN(total) == 0)) ? nullptr : bh;
}

/// Copy a received frame out: its addresses to @p dest_mac and @p src_mac
/// where those are given, and its payload, cut to the buffer's size, to
/// @p payload_buf.
/// @return The number of payload bytes copied
auto copy_frame_out(
    std::span<uint8_t const> const frame_span,
    Eui48* const src_mac,
    Eui48* const dest_mac,
    std::span<uint8_t> const payload_buf) noexcept -> ssize_t
{
    // Extract MACs
    if (dest_mac != nullptr) {
        span_copy(dest_mac->value, frame_span.subspan(0, 6));
    }
    if (src_mac != nullptr) {
        span_copy(src_mac->value, frame_span.subspan(6, 6));
    }

    // Copy payload
    size_t payload_len = frame_span.size() - ETHERNET_HEADER_SIZE;
    if (payload_len > payload_buf.size()) {
        payload_len = payload_buf.size();
    }
    span_copy(payload_buf.subspan(0, payload_len), frame_span.subspan(ETHERNET_HEADER_SIZE, payload_len));
    return static_cast<ssize_t>(payload_len);
}

}  // namespace

[[nodiscard]] auto RawnetContext::open(
    std::string_view interface_name, uint16_t ethertype, Eui48 const* multicast_mac, bool qdisc_bypass, bool transmit_only) noexcept
    -> Status
{
    (void)qdisc_bypass;  // qdisc bypass is a Linux AF_PACKET concept; no-op on macOS BPF

    // There is no protocol-0 trick for a /dev/bpf device: it is opened and
    // bound to an interface to transmit at all, so it is always registered
    // for receive. The portable part of transmit_only is the *behaviour* —
    // no frame is ever delivered — and a drop-all read filter achieves that
    // with the mechanism macOS does have. See set_read_filter().
    if (transmit_only && (multicast_mac != nullptr)) {
        return failure(NetError::invalid_argument);
    }

    int const bpf_fd = open_bpf_device();
    if (bpf_fd < 0) {
        return failure(NetError::socket_creation_failed);
    }

    if (auto const status = set_up_device(bpf_fd, interface_name, ethertype, transmit_only); !status) {
        ::close(bpf_fd);
        return status;
    }

    return adopt_device(bpf_fd, ethertype, multicast_mac, transmit_only);
}

auto RawnetContext::set_up_device(
    int const bpf_fd, std::string_view const interface_name, uint16_t const ethertype, bool const transmit_only) noexcept -> Status
{
    if (!set_buffer_size(bpf_fd)) {
        return failure(NetError::socket_creation_failed);
    }
    if (!bind_interface(bpf_fd, interface_name)) {
        return failure(NetError::invalid_address);
    }
    learn_interface(interface_name);
    bool const ready = set_capture_modes(bpf_fd) && set_read_filter(bpf_fd, ethertype, transmit_only);
    return ready ? success() : failure(NetError::socket_creation_failed);
}

auto RawnetContext::set_buffer_size(int const bpf_fd) noexcept -> bool
{
    u_int buf_len = sizeof(bpf_read_buffer_);
    if (::ioctl(bpf_fd, BIOCSBLEN, &buf_len) < 0) {
        return false;
    }
    bpf_buffer_size_ = buf_len;
    return true;
}

void RawnetContext::learn_interface(std::string_view const interface_name) noexcept
{
    // Get interface index using if_nametoindex. ifname_buf is a char array
    // for if_nametoindex; make_span(arr) views it as the underlying bytes.
    std::array<char, IFNAMSIZ> ifname_buf{};
    span_copy(make_span(ifname_buf).first(interface_name.size()), make_const_span(interface_name));
    interface_index_ = static_cast<int>(if_nametoindex(ifname_buf.data()));

    // Get MAC address from interface
    find_interface_mac(ifname_buf.data(), my_mac_);
}

auto RawnetContext::adopt_device(
    int const bpf_fd, uint16_t const ethertype, Eui48 const* const multicast_mac, bool const transmit_only) noexcept -> Status
{
    fd_ = bpf_fd;
    ethertype_ = ethertype;
    transmit_only_ = transmit_only;

    // Set default destination MAC if provided
    if (multicast_mac != nullptr) {
        default_dest_mac_ = *multicast_mac;
    }

    // Set non-blocking
    if (auto status = set_nonblocking(fd_); !status) {
        close();
        return status;
    }

    return success();
}

void RawnetContext::close() noexcept
{
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    interface_index_ = -1;
    transmit_only_ = false;
    bpf_read_offset_ = 0;
    bpf_read_length_ = 0;
}

[[nodiscard]] auto RawnetContext::send(std::span<uint8_t const> full_frame) const noexcept -> StatusValue<ssize_t>
{
    if (full_frame.size() < ETHERNET_HEADER_SIZE) {
        return failure(NetError::invalid_argument);
    }
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    // Send via BPF write
    ssize_t sent_len = 0;
    do {
        sent_len = ::write(fd_, full_frame.data(), full_frame.size());
    } while ((sent_len < 0) && (errno == EINTR));

    return sent_status(sent_len, ETHERNET_HEADER_SIZE);
}

[[nodiscard]] auto RawnetContext::send(Eui48 const* dest_mac, std::span<uint8_t const> payload) noexcept -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    // Build Ethernet frame
    std::array<uint8_t, MAX_ETHERNET_FRAME_SIZE> buffer{};
    std::span<uint8_t const> const frame = build_frame(buffer, dest_mac, payload);

    // Send via BPF write
    return sent_status(write_frame(fd_, frame), ETHERNET_HEADER_SIZE);
}

[[nodiscard]] auto RawnetContext::send_vlan(
    Eui48 const* dest_mac, std::span<uint8_t const> payload, uint16_t vlan_id, uint8_t pcp) noexcept -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    std::array<uint8_t, MAX_ETHERNET_FRAME_SIZE_VLAN> buffer{};
    std::span<uint8_t const> const frame = build_tagged_frame(buffer, dest_mac, payload, vlan_tag_control(vlan_id, pcp));

    auto const sent = sent_status(write_frame(fd_, frame), TAGGED_HEADER_SIZE);

    // Egress tap: hand the exact on-wire frame (full L2, VLAN tag included) to an
    // observer. The only way to see a PACKET_QDISC_BYPASS stream's own egress.
    if (sent && tx_tap_) {
        tx_tap_(frame);
    }

    return sent;
}

[[nodiscard]] auto RawnetContext::recv(Eui48* src_mac, Eui48* dest_mac, std::span<uint8_t> payload_buf) noexcept
    -> StatusValue<ssize_t>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    for (;;) {
        // Check if we have buffered data from a previous read
        if (auto const frame = next_buffered_frame()) {
            return success(copy_frame_out(*frame, src_mac, dest_mac, payload_buf));
        }

        // Need to read more from BPF
        if (auto const filled = fill_read_buffer(); !filled) {
            return failure(filled.error());
        }
    }
}

auto RawnetContext::next_buffered_frame() noexcept -> std::optional<std::span<uint8_t const>>
{
    while (bpf_read_offset_ < bpf_read_length_) {
        std::span<uint8_t const> const unread{bpf_read_buffer_.data() + bpf_read_offset_, bpf_read_length_ - bpf_read_offset_};
        auto const* const bh = whole_packet_header(unread);
        if (bh == nullptr) {
            break;
        }

        // Advance to next packet (BPF_WORDALIGN).
        bpf_read_offset_ += BPF_WORDALIGN(static_cast<size_t>(bh->bh_hdrlen) + static_cast<size_t>(bh->bh_caplen));

        // Check minimum size
        if (bh->bh_caplen >= ETHERNET_HEADER_SIZE) {
            return unread.subspan(bh->bh_hdrlen, bh->bh_caplen);
        }
    }
    return std::nullopt;
}

auto RawnetContext::fill_read_buffer() noexcept -> Status
{
    ssize_t n = 0;
    do {
        n = ::read(fd_, bpf_read_buffer_.data(), bpf_read_buffer_.size());
    } while ((n < 0) && (errno == EINTR));

    if (n <= 0) {
        bool const nothing_queued = (n == 0) || would_block();
        return failure(nothing_queued ? NetError::would_block : NetError::receive_failed);
    }

    bpf_read_offset_ = 0;
    bpf_read_length_ = static_cast<size_t>(n);
    return success();
}

[[nodiscard]] auto RawnetContext::join_multicast(Eui48 const& /*multicast_mac*/) const noexcept -> Status
{
    if (transmit_only_) {
        // Same refusal as Linux. The mechanism differs (there is no bind to
        // undo here) but the contract must not: a caller that joins a group
        // wants RX, and this device will never deliver any.
        return failure(NetError::invalid_argument);
    }
    // On macOS, BPF in promiscuous mode or with appropriate filter sees multicast
    // No explicit join needed for receive; the filter handles ethertype matching
    // For proper multicast, we'd need to use SIOCADDMULTI on the interface
    return success();
}

[[nodiscard]] auto RawnetContext::leave_multicast(Eui48 const& /*multicast_mac*/) const noexcept -> Status
{
    if (transmit_only_) {
        return failure(NetError::invalid_argument);
    }
    // Symmetric to the macOS join_multicast no-op: nothing was added, so there is
    // nothing to drop (BPF receive does not use explicit multicast membership).
    return success();
}

[[nodiscard]] auto RawnetContext::check_filter_preconditions(std::span<uint8_t const> subtypes) const noexcept -> Status
{
    if (auto status = validate_subtypes(subtypes); !status) {
        return status;
    }
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    if (transmit_only_) {
        return failure(NetError::invalid_argument);
    }
    return success();
}

[[nodiscard]] auto RawnetContext::replace_filter(std::span<cbpf::Instruction const> program) const noexcept -> Status
{
    // BIOCSETF flushes the device's receive buffer as it installs the
    // program, so macOS needs no drop-all/drain dance: the kernel does for
    // free what the Linux path has to arrange by hand.
    return attach_cbpf(program);
}

[[nodiscard]] auto RawnetContext::set_subtype_filter(std::span<uint8_t const> subtypes) const noexcept -> Status
{
    if (auto status = check_filter_preconditions(subtypes); !status) {
        return status;
    }

    std::array<cbpf::Instruction, rawnet_filter::MAX_PROGRAM_LENGTH> program{};
    auto const length = rawnet_filter::build_subtype_filter(program, ethertype_, subtypes);
    if (!length) {
        return forward_failure(length);
    }
    return replace_filter({program.data(), *length});
}

[[nodiscard]] auto RawnetContext::attach_cbpf(std::span<cbpf::Instruction const> program) const noexcept -> Status
{
    std::array<struct bpf_insn, rawnet_filter::MAX_PROGRAM_LENGTH> code{};
    if (program.size() > code.size()) {
        return failure(NetError::invalid_argument);
    }
    for (size_t i = 0; i < program.size(); ++i) {
        code[i] = bpf_insn{.code = program[i].code, .jt = program[i].jt, .jf = program[i].jf, .k = program[i].k};
    }

    struct bpf_program prog{};
    prog.bf_len = static_cast<u_int>(program.size());
    prog.bf_insns = code.data();

    if (::ioctl(fd_, BIOCSETF, &prog) < 0) {
        return failure(NetError::socket_option_failed);
    }
    return success();
}

[[nodiscard]] auto RawnetContext::set_priority(int priority) noexcept -> Status
{
    // The argument and socket checks match Linux so the contract is the
    // same on both platforms up to the point where the mechanism differs.
    if (priority < 0) {
        return failure(NetError::invalid_argument);
    }
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    // There is no SO_PRIORITY for a /dev/bpf descriptor: egress priority on
    // macOS is a property of the interface's own queueing, not of the
    // capture device. Report that rather than pretend.
    return failure(NetError::not_supported);
}

#endif  // __APPLE__

}  // namespace statusbar::net
