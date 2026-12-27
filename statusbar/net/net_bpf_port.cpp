// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/net/net_bpf_port.hpp"

#include "statusbar/net/net_error.hpp"
#include "statusbar/net/net_posix_util.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <ctime>

#include <net/if.h>
#include <sys/ioctl.h>

#if defined(__linux__)
#    include <arpa/inet.h>
#    include <linux/if_ether.h>
#    include <linux/if_packet.h>
#    include <sys/socket.h>
#elif defined(__APPLE__)
#    include <ifaddrs.h>

#    include <net/bpf.h>
#    include <net/if_dl.h>
#    include <sys/socket.h>
#    include <sys/time.h>
#    include <sys/types.h>
#endif

namespace statusbar::net {

void BpfPortContext::swap(BpfPortContext& other) noexcept
{
    auto tmp_fd = fd_;
    fd_ = other.fd_;
    other.fd_ = tmp_fd;

    auto tmp_mac = hardware_address_;
    hardware_address_ = other.hardware_address_;
    other.hardware_address_ = tmp_mac;

    auto tmp_idx = if_index_;
    if_index_ = other.if_index_;
    other.if_index_ = tmp_idx;

    auto tmp_et = ethertype_;
    ethertype_ = other.ethertype_;
    other.ethertype_ = tmp_et;

    pool_.swap(other.pool_);
    free_list_.swap(other.free_list_);
    launch_times_.swap(other.launch_times_);

#if defined(__APPLE__)
    auto tmp_blen = bpf_buf_len_;
    bpf_buf_len_ = other.bpf_buf_len_;
    other.bpf_buf_len_ = tmp_blen;

    auto tmp_off = bpf_read_offset_;
    bpf_read_offset_ = other.bpf_read_offset_;
    other.bpf_read_offset_ = tmp_off;

    auto tmp_rlen = bpf_read_length_;
    bpf_read_length_ = other.bpf_read_length_;
    other.bpf_read_length_ = tmp_rlen;

    bpf_read_buffer_.swap(other.bpf_read_buffer_);
#endif
}

void BpfPortContext::use_memory_resource(std::pmr::memory_resource* const memory_resource)
{
    mem_resource_ = memory_resource != nullptr ? memory_resource : std::pmr::get_default_resource();
    pool_ = std::pmr::vector<std::array<uint8_t, ETHERNET_PORT_MIN_FRAME_BUFFER>>(mem_resource_);
    free_list_ = std::pmr::vector<uint64_t>(mem_resource_);
    launch_times_ = std::pmr::vector<int64_t>(mem_resource_);
}

//
// ── Linux Implementation ──────────────────────────────────────────────
//

#if defined(__linux__)

namespace {

/// An interface request that names @p interface_name, cut to the length an
/// interface name may have.
auto interface_request(std::string_view const interface_name) -> struct ifreq
{
    struct ifreq ifr{};
    auto const name_len = interface_name.size() < IFNAMSIZ ? interface_name.size() : IFNAMSIZ - 1;
    for (size_t i = 0; i < name_len; ++i) {
        ifr.ifr_name[i] = interface_name[i];
    }
    ifr.ifr_name[name_len] = '\0';
    return ifr;
}

/// The MAC address of @p interface_name, asked of @p sock_fd, into @p mac:
/// false with errno set when the kernel refuses.
[[nodiscard]] auto
read_hardware_address(int const sock_fd, std::string_view const interface_name, ieee::Eui48& mac) -> bool
{
    // Get MAC address via ioctl
    struct ifreq ifr = interface_request(interface_name);
    if (::ioctl(sock_fd, SIOCGIFHWADDR, &ifr) < 0) {
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        mac.value[i] = static_cast<uint8_t>(ifr.ifr_hwaddr.sa_data[i]);
    }
    return true;
}

/// Bind @p sock_fd to the interface @p if_index for the protocol @p proto:
/// false with errno set when the kernel refuses.
[[nodiscard]] auto bind_to_interface(int const sock_fd, unsigned int const if_index, uint16_t const proto) -> bool
{
    struct sockaddr_ll saddr{};
    saddr.sll_family = AF_PACKET;
    saddr.sll_ifindex = static_cast<int>(if_index);
    saddr.sll_protocol = htons(proto);
    return ::bind(sock_fd, sockaddr_cast(saddr), sizeof(saddr)) >= 0;
}

/// Put @p fd in non-blocking mode: false with errno set when either fcntl
/// fails.
[[nodiscard]] auto make_nonblocking(int const fd) -> bool
{
    int const flags = ::fcntl(fd, F_GETFL, 0);
    if ((flags < 0) || (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)) {
        return false;
    }
    return true;
}

}  // namespace

[[nodiscard]] auto BpfPortContext::open(BpfPortConfig const& config, std::pmr::memory_resource* memory_resource) -> Status
{
    close();

    if (config.interface_name.empty()) {
        return failure(NetError::invalid_argument);
    }
    auto const bound = open_bound_socket(config.interface_name, config.ethertype);
    if (!bound) {
        return failure(bound.error());
    }
    adopt_socket(*bound, config, memory_resource);
    return success();
}

/// A raw packet socket for @p ethertype, or for every protocol when that is
/// 0, bound to the interface and non-blocking, with what the kernel says of
/// the interface. On a refusal the socket is closed and errno is the failed
/// call's.
auto BpfPortContext::open_bound_socket(std::string_view const interface_name, uint16_t const ethertype) -> StatusValue<BoundSocket>
{
    // Create AF_PACKET raw socket
    uint16_t const proto = ethertype != 0 ? ethertype : ETH_P_ALL;
    BoundSocket bound;
    bound.fd = ::socket(AF_PACKET, SOCK_RAW, htons(proto));
    if (bound.fd < 0) {
        return failure(std::error_code(errno, std::system_category()));
    }
    if (!bind_socket(bound, interface_name, proto)) {
        ::close(bound.fd);
        return failure(std::error_code(errno, std::system_category()));
    }
    return success(bound);
}

/// Find the interface's index and MAC address, bind the open socket of
/// @p bound to the interface for @p proto and make it non-blocking: false
/// with errno set by the call that failed.
auto BpfPortContext::bind_socket(BoundSocket& bound, std::string_view const interface_name, uint16_t const proto) -> bool
{
    // Get interface index
    bound.if_index = ::if_nametoindex(std::string(interface_name).c_str());
    if (bound.if_index == 0) {
        return false;
    }
    if (!read_hardware_address(bound.fd, interface_name, bound.mac)) {
        return false;
    }
    if (!bind_to_interface(bound.fd, bound.if_index, proto)) {
        return false;
    }
    return make_nonblocking(bound.fd);
}

/// The socket of @p bound becomes this port's socket, with a frame pool on
/// @p memory_resource.
void BpfPortContext::adopt_socket(
    BoundSocket const& bound, BpfPortConfig const& config, std::pmr::memory_resource* const memory_resource)
{
    fd_ = bound.fd;
    hardware_address_ = bound.mac;
    if_index_ = bound.if_index;
    ethertype_ = config.ethertype;
    use_memory_resource(memory_resource);
    allocate_pool(config.frame_pool_size > 0 ? config.frame_pool_size : 256);
}

void BpfPortContext::close() noexcept
{
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    hardware_address_ = {};
    if_index_ = 0;
    ethertype_ = 0;
    pool_.clear();
    free_list_.clear();
    launch_times_.clear();
}

namespace {

/// The link-layer address a frame is sent to: the interface, and the
/// destination MAC the frame itself carries in its first six bytes.
[[nodiscard]] auto destination_of(std::span<uint8_t const> const frame, unsigned int const if_index) noexcept -> sockaddr_ll
{
    struct sockaddr_ll socket_address{};
    socket_address.sll_family = AF_PACKET;
    socket_address.sll_ifindex = static_cast<int>(if_index);
    socket_address.sll_halen = 6;
    // Copy destination MAC from frame header (first 6 bytes)
    for (size_t i = 0; i < 6; ++i) {
        socket_address.sll_addr[i] = frame[i];
    }
    return socket_address;
}

}  // namespace

[[nodiscard]] auto BpfPortContext::send_buffer(uint64_t const handle, size_t const len) const noexcept -> ssize_t
{
    auto const& buf = pool_[static_cast<size_t>(handle)];
    size_t const actual_len = (len > ETHERNET_PORT_MIN_FRAME_BUFFER) ? ETHERNET_PORT_MIN_FRAME_BUFFER : len;
    auto const socket_address = destination_of(buf, if_index_);
    ssize_t sent = 0;
    do {
        sent = ::sendto(fd_, buf.data(), actual_len, 0, sockaddr_cast(socket_address), sizeof(socket_address));
    } while ((sent < 0) && (errno == EINTR));
    return sent;
}

[[nodiscard]] auto BpfPortContext::tx_commit(uint64_t handle, size_t len) -> Status
{
    if (handle >= pool_.size()) {
        return failure(NetError::invalid_handle);
    }
    if (fd_ < 0) {
        free_list_.push_back(handle);
        return failure(NetError::not_connected);
    }

    // Send immediately via AF_PACKET raw socket
    ssize_t const sent = send_buffer(handle, len);

    free_list_.push_back(handle);

    if (sent < 0) {
        return failure(std::error_code(errno, std::system_category()));
    }

    return success();
}

[[nodiscard]] auto BpfPortContext::rx_start(RxTimePoint const now) -> StatusValue<std::optional<EthernetRxSlot>>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    if (free_list_.empty()) {
        return failure(NetError::buffer_full);
    }
    auto const received = receive_frame(free_list_.back());
    if ((!received) || (*received == 0)) {
        return received ? success(std::optional<EthernetRxSlot>{}) : failure(received.error());
    }
    return success(std::optional<EthernetRxSlot>{take_slot(*received, now)});
}

auto BpfPortContext::receive_frame(uint64_t const handle) -> StatusValue<size_t>
{
    auto& buf = pool_[static_cast<size_t>(handle)];
    ssize_t n = 0;
    do {
        n = ::recv(fd_, buf.data(), buf.size(), 0);
    } while ((n < 0) && (errno == EINTR));
    if (n < 0) {
        bool const nothing = (errno == EAGAIN) || (errno == EWOULDBLOCK);
        return nothing ? success(size_t{0}) : failure(std::error_code(errno, std::system_category()));
    }
    return success(static_cast<size_t>(n));
}

auto BpfPortContext::take_slot(size_t const length, RxTimePoint const now) -> EthernetRxSlot
{
    uint64_t const handle = free_list_.back();
    free_list_.pop_back();
    return EthernetRxSlot{
        .handle = handle,
        .buffer = make_const_span(pool_[static_cast<size_t>(handle)]).first(length),
        .timestamp_ns = rx_timestamp_ns(now),
    };
}

[[nodiscard]] auto BpfPortContext::join_multicast(ieee::Eui48 const& addr) -> Status
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    struct packet_mreq mreq{};
    mreq.mr_ifindex = static_cast<int>(if_index_);
    mreq.mr_type = PACKET_MR_MULTICAST;
    mreq.mr_alen = 6;
    for (int i = 0; i < 6; ++i) {
        mreq.mr_address[i] = addr.value[i];
    }

    if (::setsockopt(fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        return failure(std::error_code(errno, std::system_category()));
    }

    return success();
}

#elif defined(__APPLE__)

//
// ── macOS Implementation ──────────────────────────────────────────────
//

namespace {

/// Find and open an available BPF device.
/// @return The descriptor, or below zero with errno set by the last open()
auto open_bpf_device() -> int
{
    int bpf_fd = -1;
    char dev_path[32];
    for (int i = 0; i < 100; ++i) {
        snprintf(dev_path, sizeof(dev_path), "/dev/bpf%d", i);
        bpf_fd = ::open(dev_path, O_RDWR);
        if (bpf_fd >= 0) {
            break;
        }
        if (errno != EBUSY) {
            continue;
        }
    }
    return bpf_fd;
}

/// An interface request that names @p interface_name, cut to the length an
/// interface name may have.
auto interface_request(std::string_view const interface_name) -> struct ifreq
{
    struct ifreq ifr{};
    auto const name_len = interface_name.size() < IFNAMSIZ ? interface_name.size() : IFNAMSIZ - 1;
    for (size_t i = 0; i < name_len; ++i) {
        ifr.ifr_name[i] = interface_name[i];
    }
    ifr.ifr_name[name_len] = '\0';
    return ifr;
}

/// Set one on/off option of a BPF device.
/// @return false with errno set when the ioctl fails
auto set_bpf_option(int const fd, unsigned long const request, u_int value) -> bool
{
    return ::ioctl(fd, request, &value) >= 0;
}

/// Put a BPF device in immediate mode and in header complete mode (we
/// provide the full Ethernet header), and ask it not to show us our own
/// packets. Only the first two are fatal.
/// @return false with errno set by the ioctl that failed
auto set_capture_modes(int const fd) -> bool
{
    if ((!set_bpf_option(fd, BIOCIMMEDIATE, 1)) || (!set_bpf_option(fd, BIOCSHDRCMPLT, 1))) {
        return false;
    }
    (void)set_bpf_option(fd, BIOCSSEESENT, 0);  // non-fatal
    return true;
}

/// Set the BPF filter that passes frames of one ethertype only.
/// @return false with errno set when the ioctl fails
auto set_ethertype_filter(int const fd, uint16_t const ethertype) -> bool
{
    struct bpf_insn filter[] = {
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 12),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ethertype, 0, 1),
        BPF_STMT(BPF_RET + BPF_K, 0xFFFFFFFF),
        BPF_STMT(BPF_RET + BPF_K, 0),
    };

    struct bpf_program prog{};
    prog.bf_len = sizeof(filter) / sizeof(filter[0]);
    prog.bf_insns = filter;

    return ::ioctl(fd, BIOCSETF, &prog) >= 0;
}

/// Bind an open BPF device to the interface @p ifr names, read its buffer
/// length into @p buf_len, set its capture modes and, for an ethertype
/// other than zero, its filter.
/// @return false with errno set by the call that failed
auto prepare_bpf(int const fd, struct ifreq& ifr, uint16_t const ethertype, unsigned int& buf_len) -> bool
{
    if ((::ioctl(fd, BIOCSETIF, &ifr) < 0) || (::ioctl(fd, BIOCGBLEN, &buf_len) < 0)) {
        return false;
    }
    if (!set_capture_modes(fd)) {
        return false;
    }
    return (ethertype == 0) || set_ethertype_filter(fd, ethertype);
}

/// The MAC address getifaddrs reports for an interface; all zero when it
/// reports none.
auto interface_mac(char const* const interface_name) -> ieee::Eui48
{
    ieee::Eui48 mac{};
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
                auto const* lladdr = reinterpret_cast<uint8_t const*>(LLADDR(sdl));
                for (int j = 0; j < 6; ++j) {
                    mac.value[j] = lladdr[j];
                }
                break;
            }
        }
        ::freeifaddrs(ifaddr);
    }
    return mac;
}

/// Set a descriptor non-blocking.
/// @return false with errno set by the fcntl that failed
auto make_nonblocking(int const fd) -> bool
{
    int const flags = ::fcntl(fd, F_GETFL, 0);
    return (flags >= 0) && (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0);
}

}  // namespace

[[nodiscard]] auto BpfPortContext::open(BpfPortConfig const& config, std::pmr::memory_resource* memory_resource) -> Status
{
    close();

    if (config.interface_name.empty()) {
        return failure(NetError::invalid_argument);
    }

    auto const device = open_bound_device(config.interface_name, config.ethertype);
    if (!device) {
        return failure(device.error());
    }

    adopt_device(*device, config, memory_resource);
    return success();
}

/// A BPF device opened, bound to the interface and set up for capture.
auto BpfPortContext::open_bound_device(std::string_view const interface_name, uint16_t const ethertype) -> StatusValue<BoundDevice>
{
    BoundDevice device;
    device.fd = open_bpf_device();
    if (device.fd < 0) {
        return failure(std::error_code(errno, std::system_category()));
    }
    if (!bind_device(device, interface_name, ethertype)) {
        ::close(device.fd);
        return failure(std::error_code(errno, std::system_category()));
    }
    return success(device);
}

/// Bind the open @p device to the interface, set it up for capture and
/// non-blocking reads, and fill in what the kernel says of it and of the
/// interface: false with errno set by the call that failed.
auto BpfPortContext::bind_device(BoundDevice& device, std::string_view const interface_name, uint16_t const ethertype) -> bool
{
    auto ifr = interface_request(interface_name);
    if (!prepare_bpf(device.fd, ifr, ethertype, device.buf_len)) {
        return false;
    }
    device.if_index = ::if_nametoindex(ifr.ifr_name);
    if (device.if_index == 0) {
        return false;
    }
    device.mac = interface_mac(ifr.ifr_name);
    return make_nonblocking(device.fd);
}

/// @p device becomes this port's device, with buffers on
/// @p memory_resource.
void BpfPortContext::adopt_device(
    BoundDevice const& device, BpfPortConfig const& config, std::pmr::memory_resource* const memory_resource)
{
    fd_ = device.fd;
    hardware_address_ = device.mac;
    if_index_ = device.if_index;
    ethertype_ = config.ethertype;
    bpf_buf_len_ = device.buf_len;
    make_buffers(memory_resource, config.frame_pool_size);
}

/// The frame pool and a read buffer of the device's buffer length, empty,
/// on @p memory_resource.
void BpfPortContext::make_buffers(std::pmr::memory_resource* const memory_resource, size_t const frame_pool_size)
{
    use_memory_resource(memory_resource);
    bpf_read_buffer_ = std::pmr::vector<uint8_t>(mem_resource_);
    bpf_read_buffer_.resize(bpf_buf_len_);
    bpf_read_offset_ = 0;
    bpf_read_length_ = 0;
    allocate_pool((frame_pool_size > 0) ? frame_pool_size : 256);
}

void BpfPortContext::close() noexcept
{
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    hardware_address_ = {};
    if_index_ = 0;
    ethertype_ = 0;
    pool_.clear();
    free_list_.clear();
    launch_times_.clear();
    bpf_buf_len_ = 0;
    bpf_read_buffer_.clear();
    bpf_read_offset_ = 0;
    bpf_read_length_ = 0;
}

[[nodiscard]] auto BpfPortContext::tx_commit(uint64_t handle, size_t len) -> Status
{
    if (handle >= pool_.size()) {
        return failure(NetError::invalid_handle);
    }
    if (fd_ < 0) {
        free_list_.push_back(handle);
        return failure(NetError::not_connected);
    }

    ssize_t const sent = write_frame(handle, len);

    free_list_.push_back(handle);

    if (sent < 0) {
        return failure(std::error_code(errno, std::system_category()));
    }

    return success();
}

/// One write to the BPF device of the frame in the slot @p handle, at most
/// a frame buffer long, tried again when a signal interrupts it: what the
/// last write() returned, below zero with errno set on failure.
auto BpfPortContext::write_frame(uint64_t const handle, size_t const len) const -> ssize_t
{
    auto const& buf = pool_[static_cast<size_t>(handle)];
    size_t const actual_len = (len > ETHERNET_PORT_MIN_FRAME_BUFFER) ? ETHERNET_PORT_MIN_FRAME_BUFFER : len;
    ssize_t sent = 0;
    do {
        sent = ::write(fd_, buf.data(), actual_len);
    } while ((sent < 0) && (errno == EINTR));
    return sent;
}

[[nodiscard]] auto BpfPortContext::rx_start(RxTimePoint const now) -> StatusValue<std::optional<EthernetRxSlot>>
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }
    if (free_list_.empty()) {
        return failure(NetError::buffer_full);
    }
    // What a previous read left in the buffer comes first
    if (auto const slot = next_buffered_frame()) {
        return success(std::optional<EthernetRxSlot>{*slot});
    }
    auto const filled = fill_read_buffer();
    if ((!filled) || (!*filled)) {
        return filled ? success(std::optional<EthernetRxSlot>{}) : failure(filled.error());
    }
    // The buffer refilled: walk it (one level, the buffer is spent before
    // the next read)
    return rx_start(now);
}

/// The BPF header at the read offset, when a whole packet follows it;
/// nullptr when the buffer is spent or its next header is corrupt, which
/// ends the buffer rather than spinning the walk forever.
auto BpfPortContext::buffered_bpf_header() const -> struct bpf_hdr const*
{
    size_t const remaining = detail::bpf_unread_octets(bpf_read_offset_, bpf_read_length_);
    if (remaining < sizeof(struct bpf_hdr)) {
        return nullptr;
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast) — macOS BPF packet walker
    auto const* bh = reinterpret_cast<struct bpf_hdr const*>(bpf_read_buffer_.data() + bpf_read_offset_);
    size_t const total = static_cast<size_t>(bh->bh_hdrlen) + static_cast<size_t>(bh->bh_caplen);
    return ((total > remaining) || (BPF_WORDALIGN(total) == 0)) ? nullptr : bh;
}

/// The packet at the read offset, the offset moved past it; nothing when
/// no whole packet remains.
auto BpfPortContext::next_buffered_packet() -> std::optional<BpfPacket>
{
    auto const* bh = buffered_bpf_header();
    if (bh == nullptr) {
        return std::nullopt;
    }
    BpfPacket const packet{
        .data = bpf_read_buffer_.data() + bpf_read_offset_ + bh->bh_hdrlen,
        .caplen = bh->bh_caplen,
        .timestamp_ns = (static_cast<int64_t>(bh->bh_tstamp.tv_sec) * 1'000'000'000LL) +
            (static_cast<int64_t>(bh->bh_tstamp.tv_usec) * 1'000LL),
    };
    bpf_read_offset_ += BPF_WORDALIGN(static_cast<size_t>(bh->bh_hdrlen) + static_cast<size_t>(bh->bh_caplen));
    return packet;
}

/// The next whole frame in the read buffer, copied into a pool slot, or
/// nothing when the buffer is spent. A runt is skipped.
auto BpfPortContext::next_buffered_frame() -> std::optional<EthernetRxSlot>
{
    while (auto const packet = next_buffered_packet()) {
        if (packet->caplen >= ieee::protocols::ETHERNET_HEADER_SIZE) {
            return copy_into_slot(*packet);
        }
    }
    return std::nullopt;
}

/// @p packet copied into the slot at the top of the free list, taken, with
/// the kernel's stamp.
auto BpfPortContext::copy_into_slot(BpfPacket const& packet) -> EthernetRxSlot
{
    uint64_t const handle = free_list_.back();
    free_list_.pop_back();
    auto& buf = pool_[static_cast<size_t>(handle)];
    size_t const copy_len = std::min(packet.caplen, ETHERNET_PORT_MIN_FRAME_BUFFER);
    std::copy_n(packet.data, copy_len, buf.data());
    return EthernetRxSlot{.handle = handle, .buffer = make_const_span(buf).first(copy_len), .timestamp_ns = packet.timestamp_ns};
}

/// One read of the BPF device into the read buffer: true with the buffer
/// refilled, false when nothing was queued.
auto BpfPortContext::fill_read_buffer() -> StatusValue<bool>
{
    ssize_t n = 0;
    do {
        n = ::read(fd_, bpf_read_buffer_.data(), bpf_read_buffer_.size());
    } while ((n < 0) && (errno == EINTR));
    if (n < 0) {
        bool const nothing = (errno == EAGAIN) || (errno == EWOULDBLOCK);
        return nothing ? success(false) : failure(std::error_code(errno, std::system_category()));
    }
    bpf_read_offset_ = 0;
    bpf_read_length_ = static_cast<size_t>(n);
    return success(n > 0);
}

[[nodiscard]] auto BpfPortContext::join_multicast(ieee::Eui48 const& addr) -> Status
{
    if (fd_ < 0) {
        return failure(NetError::not_connected);
    }

    // Use SIOCADDMULTI to join multicast group on the interface
    struct ifreq ifr{};
    // We need the interface name; get it from the index
    char ifname[IFNAMSIZ]{};
    if (::if_indextoname(if_index_, ifname) == nullptr) {
        return failure(std::error_code(errno, std::system_category()));
    }
    std::strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    ifr.ifr_addr.sa_family = AF_UNSPEC;
    for (int i = 0; i < 6; ++i) {
        ifr.ifr_addr.sa_data[i] = static_cast<char>(addr.value[i]);
    }

    // Create a temporary socket for the ioctl (BPF fd doesn't support SIOCADDMULTI)
    int const tmp_sock = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (tmp_sock < 0) {
        return failure(std::error_code(errno, std::system_category()));
    }

    int const result = ::ioctl(tmp_sock, SIOCADDMULTI, &ifr);
    int const saved_errno = errno;
    ::close(tmp_sock);

    if (result < 0) {
        return failure(std::error_code(saved_errno, std::system_category()));
    }

    return success();
}

#else

//
// ── Fallback stub (neither Linux nor macOS) ───────────────────────────
//

[[nodiscard]] auto BpfPortContext::open(BpfPortConfig const&, std::pmr::memory_resource*) -> Status
{
    return failure(NetError::not_supported);
}

void BpfPortContext::close() noexcept
{
    fd_ = -1;
    hardware_address_ = {};
    if_index_ = 0;
    ethertype_ = 0;
    pool_.clear();
    free_list_.clear();
    launch_times_.clear();
}

[[nodiscard]] auto BpfPortContext::tx_commit(uint64_t handle, size_t) -> Status
{
    if (handle < pool_.size()) {
        free_list_.push_back(handle);
    }
    return failure(NetError::not_supported);
}

[[nodiscard]] auto BpfPortContext::rx_start(RxTimePoint) -> StatusValue<std::optional<EthernetRxSlot>>
{
    return failure(NetError::not_supported);
}

[[nodiscard]] auto BpfPortContext::join_multicast(ieee::Eui48 const&) -> Status
{
    return failure(NetError::not_supported);
}

#endif

[[nodiscard]] auto BpfPortContext::rx_start() -> StatusValue<std::optional<EthernetRxSlot>>
{
    return rx_start(rx_clock_now());
}

}  // namespace statusbar::net
