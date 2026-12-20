#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Network socket utilities
/// Provides FileDescriptor RAII wrapper and socket configuration functions

#include "statusbar/buffer/file_descriptor.hpp"
#include "statusbar/ip/ip_ipv4_address.hpp"
#include "statusbar/net/net_error.hpp"
#include "statusbar/status/status.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <string_view>
#include <system_error>

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <sys/socket.h>

#if !defined(__linux__)
#    include <ifaddrs.h>
#endif

namespace statusbar::net {

// Re-export socket type constants so users don't need to #include <sys/socket.h>
inline constexpr int SocketStream = SOCK_STREAM;
inline constexpr int SocketDatagram = SOCK_DGRAM;

/// Alias to the canonical POSIX-fd RAII wrapper. The class itself lives in
/// `statusbar/buffer/file_descriptor.hpp` so the `bpf` module can share it
/// without depending on `net`. Existing `statusbar::net::FileDescriptor`
/// call sites continue to compile unchanged.
using FileDescriptor = ::statusbar::FileDescriptor;

/// Set a socket to non-blocking mode
/// @param fd Socket file descriptor
[[nodiscard]] inline auto set_nonblocking(int fd) noexcept -> Status
{
    int const flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return failure(NetError::socket_option_failed);
    }
    if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return failure(NetError::socket_option_failed);
    }
    return success();
}

/// Set a socket to blocking mode
/// @param fd Socket file descriptor
[[nodiscard]] inline auto set_blocking(int fd) noexcept -> Status
{
    int const flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return failure(NetError::socket_option_failed);
    }
    if (::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        return failure(NetError::socket_option_failed);
    }
    return success();
}

/// Set SO_REUSEADDR on a socket
/// @param fd Socket file descriptor
[[nodiscard]] inline auto set_reuse_addr(int fd) noexcept -> Status
{
    int const on = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0) {
        return failure(NetError::socket_option_failed);
    }
    return success();
}

/// Set SO_REUSEPORT on a socket (if available)
/// @param fd Socket file descriptor
[[nodiscard]] inline auto set_reuse_port(int fd) noexcept -> Status
{
#if defined(SO_REUSEPORT)
    int const on = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) < 0) {
        return failure(NetError::socket_option_failed);
    }
#else
    (void)fd;
#endif
    return success();
}

/// Check if an error indicates the operation would block
[[nodiscard]] inline auto would_block() noexcept -> bool
{
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS;
}

/// What a send the kernel refused is reported as, from the errno it left (@p error_number):
/// would_block where the socket's own send buffer is full (EAGAIN: frames sent before are still
/// waiting below), no_buffer_space where the queue below would not take the frame (ENOBUFS),
/// and send_failed for anything else.
[[nodiscard]] inline auto send_refusal(int const error_number) noexcept -> NetError
{
    if ((error_number == EAGAIN) || (error_number == EWOULDBLOCK) || (error_number == EINPROGRESS)) {
        return NetError::would_block;
    }
    if (error_number == ENOBUFS) {
        return NetError::no_buffer_space;
    }
    return NetError::send_failed;
}

/// Check if an error indicates the operation was interrupted
[[nodiscard]] inline auto was_interrupted() noexcept -> bool
{
    return errno == EINTR;
}

/// Bind a socket to a specific network interface ("nic pinning"). Empty
/// `iface` is a no-op (returns success). Linux uses SO_BINDTODEVICE;
/// macOS / BSD use IP_BOUND_IF / IPV6_BOUND_IF (chosen by `family`).
/// Returns false and sets errno on failure; the caller decides whether
/// to log or propagate.
[[nodiscard]] inline auto bind_to_interface(int fd, int family, std::string_view iface) noexcept -> bool
{
    if (iface.empty()) {
        return true;
    }
#if defined(__linux__) && defined(SO_BINDTODEVICE)
    (void)family;
    return ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface.data(), static_cast<socklen_t>(iface.size())) == 0;
#else
    char name[IF_NAMESIZE]{};
    if (iface.size() >= sizeof(name)) {
        errno = EINVAL;
        return false;
    }
    for (size_t i = 0; i < iface.size(); ++i) {
        name[i] = iface[i];
    }
    auto const idx = ::if_nametoindex(name);
    if (idx == 0) {
        return false;
    }
    int const idx_int = static_cast<int>(idx);
    if (family == AF_INET6) {
#    if defined(IPV6_BOUND_IF)
        return ::setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx_int, sizeof(idx_int)) == 0;
#    else
        errno = ENOSYS;
        return false;
#    endif
    }
#    if defined(IP_BOUND_IF)
    return ::setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx_int, sizeof(idx_int)) == 0;
#    else
    errno = ENOSYS;
    return false;
#    endif
#endif
}

/// Set the DSCP (Differentiated Services Code Point) value on a socket
/// Works for both IPv4 and IPv6 sockets on macOS and Linux
/// @param fd The socket file descriptor
/// @param family The address family (AF_INET or AF_INET6)
/// @param dscp The DSCP value (0-63, 6 bits). Will be shifted into TOS/Traffic Class field.
/// @return Status indicating success or failure
[[nodiscard]] inline auto set_dscp(int fd, int family, uint8_t dscp) noexcept -> Status
{
    // DSCP is the upper 6 bits of the TOS/Traffic Class byte
    // The lower 2 bits are ECN (Explicit Congestion Notification)
    int const tos = (dscp & 0x3F) << 2;

    if (family == AF_INET6) {
        // IPv6: use IPV6_TCLASS
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos)) < 0) {
            return failure(NetError::socket_creation_failed);
        }
    } else {
        // IPv4: use IP_TOS
        if (::setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos)) < 0) {
            return failure(NetError::socket_creation_failed);
        }
    }

    return success();
}

/// Set the DSCP value using the raw TOS/Traffic Class byte
/// This preserves any ECN bits if needed
/// @param fd The socket file descriptor
/// @param family The address family (AF_INET or AF_INET6)
/// @param tos The full TOS/Traffic Class byte (DSCP << 2 | ECN)
/// @return Status indicating success or failure
[[nodiscard]] inline auto set_tos(int fd, int family, uint8_t tos) noexcept -> Status
{
    int const tos_val = tos;

    if (family == AF_INET6) {
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tos_val, sizeof(tos_val)) < 0) {
            return failure(NetError::socket_creation_failed);
        }
    } else {
        if (::setsockopt(fd, IPPROTO_IP, IP_TOS, &tos_val, sizeof(tos_val)) < 0) {
            return failure(NetError::socket_creation_failed);
        }
    }

    return success();
}

/// @p err (the current errno by default) as a std::error_code, for the many
/// call sites that would otherwise spell out `{errno, std::system_category()}`.
/// Pass a saved errno once a later call - a close(), a log line - may have
/// changed the current one.
[[nodiscard]] inline auto errno_code(int const err = errno) noexcept -> std::error_code
{
    return {err, std::system_category()};
}

/// An IPv4 UDP socket, close-on-exec and non-blocking from birth.
///
/// Both flags are set at creation where the platform allows it. A descriptor
/// that is briefly inheritable is a descriptor a concurrent fork/exec in
/// another thread can leak into a child, and a daemon that spawns anything at
/// all has that thread.
[[nodiscard]] inline auto make_udp_socket() noexcept -> StatusValue<FileDescriptor>
{
#if defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
    FileDescriptor fd{::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (!fd.valid()) {
        return failure(errno_code());
    }
#else
    FileDescriptor fd{::socket(AF_INET, SOCK_DGRAM, 0)};
    if (!fd.valid()) {
        return failure(errno_code());
    }
    if (::fcntl(fd.get(), F_SETFD, FD_CLOEXEC) != 0) {
        return failure(errno_code());
    }
    if (auto const nonblocking = set_nonblocking(fd.get()); !nonblocking) {
        return failure(errno_code());
    }
#endif
    return fd;
}

#if !defined(__linux__)
/// The first IPv4 address in an interface list that belongs to the interface
/// with index `interface_index`, in network order.
[[nodiscard]] inline auto first_ipv4_of(ifaddrs const* list, unsigned int const interface_index) noexcept -> std::optional<uint32_t>
{
    for (ifaddrs const* ifa = list; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr || ifa->ifa_addr->sa_family != AF_INET || ::if_nametoindex(ifa->ifa_name) != interface_index) {
            continue;
        }
        sockaddr_in address{};
        std::memcpy(&address, ifa->ifa_addr, sizeof(address));
        return address.sin_addr.s_addr;
    }
    return std::nullopt;
}

/// The IPv4 address of the interface with index `interface_index`, in network
/// order, for the BSD socket options that can only name an interface by
/// address. 0 is "any". nullopt for an index no interface has, or one with no
/// IPv4 address - which, to a multicast join, are the same thing.
[[nodiscard]] inline auto ipv4_of_interface(unsigned int const interface_index) noexcept -> std::optional<uint32_t>
{
    if (interface_index == 0) {
        return htonl(INADDR_ANY);
    }
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0) {
        return std::nullopt;
    }
    auto const found = first_ipv4_of(list, interface_index);
    ::freeifaddrs(list);
    return found;
}
#endif

/// Join IPv4 multicast `group` on the interface with index `interface_index`
/// (0: the kernel's choice by routing table).
///
/// The interface is an index rather than a name because the caller has already
/// resolved it; taking a name here would mean a second if_nametoindex() per
/// join. Linux takes the index through ip_mreqn. Darwin accepts an ip_mreqn
/// but reads only the ip_mreq it begins with and ignores the index - a join by
/// lo0's index landed on the default route's interface, checked - so there and
/// on the BSDs the interface is named by its IPv4 address, looked up from the
/// index. An index no interface has fails as ENODEV, as it does on Linux.
/// A group in the source-specific range (is_source_specific_group(),
/// 232.0.0.0/8) is joined for one source with join_source_group(): an
/// any-source join of it is accepted and may receive nothing, since an
/// IGMPv3 router or snooping switch forwards such a group per source.
/// @param fd An IPv4 datagram socket
/// @param group The multicast group to join (224.0.0.0/4)
/// @param interface_index Index of the interface to join on, or 0 for any
[[nodiscard]] inline auto join_group(int fd, ip::IPv4Address const& group, unsigned int interface_index) noexcept -> Status
{
    // Checked here rather than left to the kernel: Linux answers EINVAL but
    // not every stack does, and a membership that was never joined fails
    // later as silence on the socket, a long way from the mistake.
    if (!group.is_multicast()) {
        return failure(std::errc::invalid_argument);
    }
#if defined(__linux__)
    ip_mreqn request{};
    request.imr_ifindex = static_cast<int>(interface_index);
#else
    ip_mreq request{};
    if (auto const address = ipv4_of_interface(interface_index); address) {
        request.imr_interface.s_addr = *address;
    } else {
        return failure(std::error_code{ENODEV, std::system_category()});
    }
#endif
    request.imr_multiaddr.s_addr = htonl(group.to_uint32());
    if (::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &request, sizeof(request)) != 0) {
        return failure(errno_code());
    }
    return success();
}

/// Whether `group` lies in IPv4's source-specific multicast range,
/// 232.0.0.0/8 (RFC 4607 section 1): a group a receiver joins for one source,
/// where an any-source join may be forwarded nothing.
[[nodiscard]] constexpr auto is_source_specific_group(ip::IPv4Address const& group) noexcept -> bool
{
    return group.octet(0) == 232;
}

/// `address` as the sockaddr_in the protocol-independent multicast options
/// take (RFC 3678 section 5). The BSD stacks, Darwin among them, refuse a
/// group_source_req whose addresses carry no sin_len (EINVAL, checked on a
/// Mac), so it is filled where the field exists.
[[nodiscard]] inline auto ipv4_sockaddr_in(ip::IPv4Address const& address) noexcept -> sockaddr_in
{
    sockaddr_in in{};
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
    in.sin_len = sizeof(in);
#endif
    in.sin_family = AF_INET;
    in.sin_addr.s_addr = htonl(address.to_uint32());
    return in;
}

/// `address` and `port` (host order) as a sockaddr_in: what bind(), connect()
/// and sendto() take for an IPv4 endpoint. sin_len is filled where the field
/// exists, as above.
/// @param address The IPv4 address
/// @param port The UDP or TCP port, host byte order
[[nodiscard]] inline auto ipv4_sockaddr_in(ip::IPv4Address const& address, uint16_t const port) noexcept -> sockaddr_in
{
    sockaddr_in in = ipv4_sockaddr_in(address);
    in.sin_port = htons(port);
    return in;
}

/// An IPv4 endpoint as a program reads it: the address and the port in host
/// order, out of the sockaddr_in a recvfrom(), accept() or getsockname()
/// filled. The inverse of ipv4_sockaddr_in(address, port).
struct IPv4Endpoint
{
    ip::IPv4Address address{};
    uint16_t port{0};

    [[nodiscard]] constexpr auto operator==(IPv4Endpoint const&) const noexcept -> bool = default;
};

/// The endpoint `in` names. sin_family is not checked: a sockaddr_in is an
/// IPv4 address by type, and a caller with a sockaddr_storage checks the
/// family before casting.
/// @param in The address as the kernel filled it
[[nodiscard]] inline auto ipv4_endpoint(sockaddr_in const& in) noexcept -> IPv4Endpoint
{
    return IPv4Endpoint{.address = ip::IPv4Address{ntohl(in.sin_addr.s_addr)}, .port = ntohs(in.sin_port)};
}

/// ipv4_sockaddr_in() widened to the sockaddr_storage the options take.
[[nodiscard]] inline auto ipv4_sockaddr_storage(ip::IPv4Address const& address) noexcept -> sockaddr_storage
{
    sockaddr_in const in = ipv4_sockaddr_in(address);
    sockaddr_storage storage{};
    std::memcpy(&storage, &in, sizeof(in));
    return storage;
}

/// The MCAST_JOIN_SOURCE_GROUP request for `group` from `source` on the
/// interface with index `interface_index`.
[[nodiscard]] inline auto source_group_request(
    ip::IPv4Address const& group, ip::IPv4Address const& source, unsigned int interface_index) noexcept -> group_source_req
{
    group_source_req request{};
    request.gsr_interface = interface_index;
    request.gsr_group = ipv4_sockaddr_storage(group);
    request.gsr_source = ipv4_sockaddr_storage(source);
    return request;
}

/// Join IPv4 multicast `group` for datagrams from `source` alone, on the
/// interface with index `interface_index` (0: the routing table's choice):
/// the source-specific join_group(), an IGMPv3 INCLUDE-mode membership
/// (RFC 4607 section 4.1, RFC 3376 section 4.2).
///
/// MCAST_JOIN_SOURCE_GROUP (RFC 3678 section 5.2) takes the interface by
/// index on Linux, Darwin and the BSDs alike, so there is no address lookup
/// here as join_group() needs on the BSDs. A group that is not multicast, or
/// a source that is multicast or unspecified, is refused as invalid_argument
/// before the kernel sees it, for the same reason join_group() checks: a
/// membership that was never taken fails later as silence, far from the
/// mistake.
[[nodiscard]] inline auto join_source_group(
    int fd, ip::IPv4Address const& group, ip::IPv4Address const& source, unsigned int interface_index) noexcept -> Status
{
    if (!group.is_multicast() || source.is_multicast() || source.is_unspecified()) {
        return failure(std::errc::invalid_argument);
    }
    group_source_req const request = source_group_request(group, source, interface_index);
    if (::setsockopt(fd, IPPROTO_IP, MCAST_JOIN_SOURCE_GROUP, &request, sizeof(request)) != 0) {
        return failure(errno_code());
    }
    return success();
}

/// Prepare an IPv4 socket to send multicast: out of the interface with index
/// `interface_index` (0: the routing table's choice), with TTL `ttl`, and
/// looped back to local listeners when `loop`.
///
/// Loopback is a parameter rather than a default because both answers are
/// needed. An RTCP session on a group has to hear its own reports to recognise
/// and skip its own SSRC; a talker that only sends does not, and the copy is
/// wasted work on every packet.
/// Unlike the join, IP_MULTICAST_IF does take the index through ip_mreqn on
/// Darwin and FreeBSD as well as Linux: reading the option back after setting
/// it by index names that interface's address, checked on a Mac.
/// @param fd An IPv4 datagram socket
/// @param interface_index Index of the egress interface, or 0 for the route
/// @param ttl Multicast TTL - 1 keeps traffic on the local link
/// @param loop Whether sends are looped back to listeners on this host
[[nodiscard]] inline auto set_multicast_send(int fd, unsigned int interface_index, uint8_t ttl, bool loop) noexcept -> Status
{
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__)
    if (interface_index != 0) {
        ip_mreqn request{};
        request.imr_ifindex = static_cast<int>(interface_index);
        if (::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &request, sizeof(request)) != 0) {
            return failure(errno_code());
        }
    }
#else
    (void)interface_index;
#endif
    // IP_MULTICAST_TTL and IP_MULTICAST_LOOP take a byte on BSD and macOS and
    // an int on Linux, where a byte is also accepted; a byte works on both.
    unsigned char const hops = ttl;
    unsigned char const looped = loop ? 1 : 0;
    if (::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &hops, sizeof(hops)) != 0) {
        return failure(errno_code());
    }
    if (::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &looped, sizeof(looped)) != 0) {
        return failure(errno_code());
    }
    return success();
}

/// The interface unicast leaves by on an IPv4 or IPv6 (`family`) socket:
/// `interface_index`, or 0 for the routing table's choice again.
///
/// Linux: IP_UNICAST_IF / IPV6_UNICAST_IF (ip(7), ipv6(7)), which read the
/// index in network byte order, and which the kernel refuses with EINVAL on
/// a socket already bound to a device with SO_BINDTODEVICE. Darwin and the
/// BSDs: IP_BOUND_IF / IPV6_BOUND_IF, a host-order int. A platform with
/// neither can only honour 0.
[[nodiscard]] inline auto set_unicast_interface(int fd, int family, unsigned int interface_index) noexcept -> Status
{
#if defined(__linux__)
    uint32_t const index = htonl(interface_index);
    bool const set = family == AF_INET6 ? ::setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_IF, &index, sizeof(index)) == 0
                                        : ::setsockopt(fd, IPPROTO_IP, IP_UNICAST_IF, &index, sizeof(index)) == 0;
    return set ? success() : failure(errno_code());
#elif defined(IP_BOUND_IF) && defined(IPV6_BOUND_IF)
    int const index = static_cast<int>(interface_index);
    bool const set = family == AF_INET6 ? ::setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &index, sizeof(index)) == 0
                                        : ::setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index)) == 0;
    return set ? success() : failure(errno_code());
#else
    (void)fd;
    (void)family;
    return interface_index == 0 ? success() : failure(std::errc::operation_not_supported);
#endif
}

/// The hop limit of unicast from an IPv4 or IPv6 (`family`) socket: `ttl`, or
/// 0 for the host's default again.
///
/// IP_TTL / IPV6_UNICAST_HOPS. For IPv6, -1 asks for the default on every
/// stack (RFC 3493 section 5.1). For IPv4, Linux takes -1 the same way
/// (ip(7)); Darwin and the BSDs document no such value, so the default is
/// written out as IPDEFTTL (64, RFC 1340), which is what their stacks start
/// a socket with.
[[nodiscard]] inline auto set_unicast_hops(int fd, int family, uint8_t ttl) noexcept -> Status
{
#if defined(__linux__)
    int const hops = ttl != 0 ? ttl : -1;
#else
    int const hops = ttl != 0 ? ttl : family == AF_INET6 ? -1 : IPDEFTTL;
#endif
    bool const set = family == AF_INET6 ? ::setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops)) == 0
                                        : ::setsockopt(fd, IPPROTO_IP, IP_TTL, &hops, sizeof(hops)) == 0;
    return set ? success() : failure(errno_code());
}

/// Whether an IPv4 datagram socket receives every multicast group any socket
/// on the host has joined (IP_MULTICAST_ALL, ip(7)), or only the groups it
/// joined itself. Linux delivers every group by default, so a socket joined
/// to one AVB group also hears the mDNS, SSDP and PTP groups its neighbours
/// joined, each a datagram to read and drop: a receiver turns it off. The
/// option is Linux's; Darwin and the BSDs filter per socket already and have
/// no such option, so there `on == false` is the state in force and succeeds,
/// while `on == true` cannot be had and fails as ENOPROTOOPT.
/// @param fd An IPv4 datagram socket
/// @param on Whether every host-wide group is delivered to this socket
[[nodiscard]] inline auto set_multicast_all(int const fd, bool const on) noexcept -> Status
{
#if defined(IP_MULTICAST_ALL)
    int const value = on ? 1 : 0;
    if (::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_ALL, &value, sizeof(value)) != 0) {
        return failure(errno_code());
    }
    return success();
#else
    (void)fd;
    return on ? failure(std::error_code{ENOPROTOOPT, std::system_category()}) : success();
#endif
}

/// Ask an IPv4 datagram socket for the IP_PKTINFO control message on every
/// datagram it receives: the interface it arrived on and the address it was
/// sent to, which destined_for() then reads from the msghdr recvmsg() filled.
/// IP_PKTINFO on Linux (ip(7)), IP_RECVPKTINFO on Darwin and the BSDs.
/// @param fd An IPv4 datagram socket
[[nodiscard]] inline auto set_receive_pktinfo(int const fd) noexcept -> Status
{
    int const on = 1;
#if defined(IP_RECVPKTINFO)
    int const option = IP_RECVPKTINFO;
#else
    int const option = IP_PKTINFO;
#endif
    if (::setsockopt(fd, IPPROTO_IP, option, &on, sizeof(on)) != 0) {
        return failure(errno_code());
    }
    return success();
}

/// The IP_PKTINFO control message in `msg`, if recvmsg() delivered one:
/// nullopt when the socket was not asked for it (set_receive_pktinfo()) or
/// the control buffer was too small to hold it.
/// @param msg The msghdr recvmsg() filled, msg_control pointing at a buffer
[[nodiscard]] inline auto pktinfo_of(msghdr const& msg) noexcept -> std::optional<in_pktinfo>
{
    // CMSG_FIRSTHDR and CMSG_NXTHDR take a non-const msghdr by signature on
    // every libc, and read it only.
    auto* const mutable_msg = const_cast<msghdr*>(&msg);  // NOLINT(cppcoreguidelines-pro-type-const-cast)
    for (cmsghdr const* cmsg = CMSG_FIRSTHDR(mutable_msg); cmsg != nullptr;
         cmsg = CMSG_NXTHDR(mutable_msg, const_cast<cmsghdr*>(cmsg))) {  // NOLINT(cppcoreguidelines-pro-type-const-cast)
        if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO && cmsg->cmsg_len >= CMSG_LEN(sizeof(in_pktinfo))) {
            in_pktinfo info{};
            std::memcpy(&info, CMSG_DATA(cmsg), sizeof(info));
            return info;
        }
    }
    return std::nullopt;
}

/// Whether the datagram recvmsg() described in `msg` was sent to `address`
/// on the interface with index `interface_index` (0: any interface), read
/// from its IP_PKTINFO control message. A socket bound to INADDR_ANY, or to a
/// multicast group, receives datagrams for every address the host answers
/// to on every interface; this is the check that the one in hand is the one
/// the protocol wanted - the AVB group on the AVB port, not the same group
/// arriving over the management interface. False without the control
/// message, so a socket never asked for it (set_receive_pktinfo()) accepts
/// nothing rather than everything.
/// @param msg The msghdr recvmsg() filled, msg_control pointing at a buffer
/// @param address The destination the datagram must carry
/// @param interface_index The interface it must have arrived on, or 0 for any
[[nodiscard]] inline auto destined_for(
    msghdr const& msg, ip::IPv4Address const& address, unsigned int const interface_index) noexcept -> bool
{
    auto const info = pktinfo_of(msg);
    if (!info) {
        return false;
    }
    bool const same_address = ntohl(info->ipi_addr.s_addr) == address.to_uint32();
    bool const same_interface = interface_index == 0 || static_cast<unsigned int>(info->ipi_ifindex) == interface_index;
    return same_address && same_interface;
}

/// Prepare an IPv4 or IPv6 (`family`) socket to send unicast: out of the
/// interface with index `interface_index` (0: the route) with hop limit `ttl`
/// (0: the default). The unicast counterpart of set_multicast_send().
///
/// Both options are written whatever the values, so a socket configured a
/// second time keeps nothing of the first: 0 and 0 is a socket back on the
/// route with the host's TTL, not one left as it was.
[[nodiscard]] inline auto set_unicast_send(int fd, int family, unsigned int interface_index, uint8_t ttl) noexcept -> Status
{
    if (auto const pinned = set_unicast_interface(fd, family, interface_index); !pinned) {
        return pinned;
    }
    return set_unicast_hops(fd, family, ttl);
}

/// The socket's priority (SO_PRIORITY, socket(7)), which an mqprio root maps
/// to a traffic class and a VLAN egress map to a PCP: 0 to 6 for any process,
/// 7 to 15 with CAP_NET_ADMIN (EPERM otherwise).
///
/// Call it after set_dscp() or set_tos(), never before: on Linux IP_TOS sets
/// the priority too, to the one the TOS maps to (rt_tos2priority()), and would
/// undo this. Linux only; elsewhere there is no such option and the call
/// succeeds doing nothing.
[[nodiscard]] inline auto set_priority(int fd, int priority) noexcept -> Status
{
#if defined(__linux__)
    if (::setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &priority, sizeof(priority)) != 0) {
        return failure(errno_code());
    }
#else
    (void)fd;
    (void)priority;
#endif
    return success();
}

/// A UDP socket that exists only to hold an IGMP membership for `group` on the
/// interface with index `interface_index`, for as long as the returned
/// descriptor lives.
///
/// An AF_XDP receiver takes frames before the kernel's IP stack sees them, so
/// nothing in that path ever sends an IGMP report - and a switch doing
/// multicast snooping stops forwarding the group, or never starts. A plain
/// socket joined to the group is what keeps the traffic arriving; it is never
/// read from, and the frames it would receive are the ones XDP already took.
///
/// Closing it leaves the group, so the value must be held for as long as the
/// receiver wants the traffic. That is why the membership is a descriptor
/// rather than a one-shot call.
///
/// @param group The multicast group to join
/// @param interface_index Interface to join on, from `if_nametoindex()`
/// @return The socket holding the membership, or the kernel's refusal: an
///         address that is not a group, or an interface that is not there.
[[nodiscard]] inline auto open_group_membership(ip::IPv4Address const& group, unsigned int interface_index) noexcept
    -> StatusValue<FileDescriptor>
{
    auto socket = make_udp_socket();
    if (!socket) {
        return failure(socket.error());
    }
    if (auto const joined = join_group(socket->get(), group, interface_index); !joined) {
        return failure(joined.error());
    }
    return socket;
}

/// open_group_membership() for `group` from `source` alone, through
/// join_source_group(): what keeps an AF_XDP receiver's source-specific group
/// (is_source_specific_group()) forwarded by an IGMPv3 snooping switch, which
/// forwards such a group per source and would stop on an any-source report.
/// Held for as long as the traffic is wanted, as the any-source one is.
[[nodiscard]] inline auto open_source_group_membership(
    ip::IPv4Address const& group, ip::IPv4Address const& source, unsigned int interface_index) noexcept
    -> StatusValue<FileDescriptor>
{
    auto socket = make_udp_socket();
    if (!socket) {
        return failure(socket.error());
    }
    if (auto const joined = join_source_group(socket->get(), group, source, interface_index); !joined) {
        return failure(joined.error());
    }
    return socket;
}

}  // namespace statusbar::net
