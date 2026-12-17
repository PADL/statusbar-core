[← back to module index](README.md)

# net

Non-blocking async TCP, UDP, and raw Ethernet networking with zero
runtime allocations, built around a `poll()`-driven reactor.

## Overview

A single-threaded `MessageReactor` owns a set of `Pollable` ports,
calls `poll()` once per cycle, and dispatches `on_ready` /
`on_writable` / `tick` callbacks with a nanosecond timestamp from
an injected clock: the control-plane clock (`monotonic_ns` is
`std::chrono::steady_clock`, the same clock as `sm::Clock`), read once
per cycle and told to every port. Buffers and queue capacities are
fixed at construction — nothing on the hot path allocates.

The socket layer adds RAII (`FileDescriptor`), an IPv4/IPv6 address
abstraction (`SocketAddress`) including link-local scope, factory
helpers (`create_udp_socket` / `create_tcp_socket` /
`create_tcp_listener`) that pre-configure DSCP/QoS and address reuse
(call `set_nonblocking()` yourself — the factories return blocking
sockets, as the Quick example shows), and a `NotificationPipe` for
cross-thread reactor wakeup. For Layer-2 work `RawnetContext` wraps `AF_PACKET`
(Linux) and `BPF` (macOS); the `EthernetPort` concept unifies
zero-copy backends `TestPortContext`, paired `LoopbackPortContext`,
`BpfPortContext` (`AF_PACKET` on Linux / `/dev/bpfN` on macOS),
`MmapContext` (`PACKET_MMAP`), and `XdpContext` (AF_XDP via
libbpf/libxdp). `TapBridge` connects the reactor to a kernel TAP
device, `TrafficClassifier` / `TcamClassifier` steer frames by
linear or `CompiledRule<N>`-based match, and `net_cbpf_emit.hpp`
emits cBPF for kernel-side filtering.

## Key types

- `Pollable` — base every reactor port implements: `fd()`, `poll_events()`, `on_ready`, `on_writable`, `tick`, `finished()`.
- `MessageReactor` — single-threaded `poll()` loop; built from a `StopToken`, a `ClockFn` (e.g. `monotonic_ns`), and a poll timeout; `add()` takes `unique_ptr<Pollable>`, `run()` drives the loop.
- `SocketAddress` — sockaddr_storage wrapper with `from_string`, `ipv4` / `ipv4_any` / `ipv4_loopback`, `ipv6` / `ipv6_any` / `ipv6_loopback` / `ipv6_link_local`, `sockaddr()`, `length()`, `family()`, `to_string()`.
- `FileDescriptor` — move-only RAII fd close; `create_udp_socket` / `create_tcp_socket` / `create_tcp_listener` return `StatusValue<FileDescriptor>`.
- `ServerConfig` — `bind_host` / `port` / `max_clients` / `dscp` from a `config::Config` via `from_config()`; `is_valid_dscp(dscp)` validates the QoS field.
- `NotificationPipe` — pipe-based reactor wakeup; `notify(code)` is safe from any thread. Both ends are non-blocking and close-on-exec, set by `pipe2()` as the pipe is made where the C library has it and by `fcntl()` just after elsewhere (`STATUSBAR_NOTIFICATION_PIPE`).
- `MonotonicTimer` — a reactor's timer: a non-blocking `CLOCK_MONOTONIC` timerfd (the clock of `monotonic_ns`), `arm_at_deadline()` once or `arm_every_interval()`, `disarm()`, each a `Status`; `armed()` and `expired()` ask, `drain()` reads the expiry count. Linux only: elsewhere arming fails with `not_supported`.
- `RawnetContext` — Layer-2 socket; `open(iface, ethertype, multicast_mac)` configures `AF_PACKET` (Linux) or BPF (macOS); `MAX_ETHERNET_FRAME_SIZE` / `MAX_ETHERNET_PAYLOAD` / `VLAN_TAG_SIZE` live in this header.
- `EthernetPort` (concept) — zero-copy TX/RX contract satisfied by `TestPortContext`, `LoopbackPortContext`, `BpfPortContext`, `MmapContext`, `XdpContext`, `RawnetPort` and `AnyEthernetPort`; `EthernetTxGuard` / `EthernetRxGuard` provide scoped slot acquisition. `MmapContext`, `XdpContext` and `RawnetPort` also `leave_multicast()`. The RX clock is `RxClock` = `realtime::MonotonicRawClock` (`CLOCK_MONOTONIC_RAW`), not configurable: `rx_start(RxTimePoint now)` is told it and stamps the frame from it where the kernel gave no stamp (mmap, the macOS BPF reader and Zephyr keep the kernel's); `rx_start()` reads it once and forwards. A drain loop reads `rx_clock_now()` once per pass and tells every `rx_start(now)` of the pass. `AnyEthernetPort::tx_set_launch_time()` times a frame after its `tx_start()` (xdp, and the test port, which records it). `TestPortContext::holds()` tells a test whether bytes lie in one of the port's frame buffers, i.e. were written or read in place.
- `RawnetPort` — the `EthernetPort` shape of a `RawnetContext` pair: a transmit-only socket with `PACKET_QDISC_BYPASS` and a receive socket, as the stream entities have always run them. Copy-based, one syscall per frame; its TX and RX are independent sockets and may be driven from two threads. The RX frame comes back with a rebuilt 14-byte header (the socket strips it, and any 802.1Q tag).
- `AnyEthernetPort` — one `EthernetPort` whose backend is chosen at runtime: `EthernetBackend::rawnet`, `mmap` or `xdp`, parsed from a config string by `parse_ethernet_backend` (`ETHERNET_BACKEND_CHOICES` is the usage text). Holds the chosen backend in a variant and forwards every operation of the concept; `tx_rx_independent()` says whether a sender thread and a receiver thread may share it without serialising (only rawnet), `describe()` is the startup-log line ("xdp (native, zero-copy)"), `as<XdpContext>()` reaches the backend for what only it offers. A backend this platform lacks fails to open with its own `not_supported_on_platform`. `rawnet_config_from` / `mmap_config_from` / `xdp_config_from` are the translations open() applies, public for a caller that opens a backend itself from the same config. `open_test(TestPortConfig)` opens an in-process `TestPortContext` instead of a backend, so a unit test can drive the code that holds an `AnyEthernetPort` with no socket: `as<TestPortContext>()` injects RX frames and pops what was sent. A test port is not a backend name (`backend()` answers nullopt) and is never chosen from a config string.
- `netdev::NetdevClient` — generic-netlink client for the kernel's netdev family: `features(ifindex)` returns `DeviceFeatures` (`xdp_features`, `xsk` with `launch_time()`); `netdev::launch_time_supported(ifindex)` is the one answer a host asks once and hands to `tc::launch_time_mode()` and every socket. `probe_tx_launch_time()` asks through it.
- `netdev::NapiClient` — the netdev family's queue and NAPI commands: `queue_napis(ifindex, queue)`, `napi(id)`, `set_threaded(id, mode)`; `netdev::set_queue_threaded()` does all three for one queue and pins each kthread SCHED_OTHER to a CPU.
- `CarrierWatch` — a reactor `Pollable` on rtnetlink link notifications for one ifindex, reporting `LinkCarrier` (`IFLA_CARRIER`, `IFLA_CARRIER_DOWN_COUNT`): event-driven, unlike `LinkMonitor`'s poll, and the down count shows a carrier lost and regained between notifications.
- `TrafficClassifier` / `TcamClassifier` — rule-based steering; `ClassifierRule` for the linear matcher, `CompiledRule<32>` / `CompiledRule<64>` for the TCAM matcher (built via `ClassifierRuleBuilder`).

## Quick example

```cpp
#include "statusbar/itc/itc_stop_token.hpp"
#include "statusbar/net/net.hpp"
using namespace statusbar::net;
struct EchoUdp : Pollable {
    int fd_{-1};
    explicit EchoUdp(SocketAddress const& a) {
        if (auto r = create_udp_socket(a, true)) { fd_ = r->release(); (void)set_nonblocking(fd_); }
    }
    ~EchoUdp() override { if (fd_ >= 0) ::close(fd_); }
    auto fd() const noexcept -> int override { return fd_; }
    auto finished() const noexcept -> bool override { return false; }
    void tick(int64_t) override {}
    void on_ready(int64_t) override {
        SocketAddress src; src.reset_length();
        std::array<uint8_t, 1500> buf{};
        auto n = ::recvfrom(fd_, buf.data(), buf.size(), 0, src.sockaddr(), src.length_ptr());
        if (n > 0) ::sendto(fd_, buf.data(), n, 0, src.sockaddr(), src.length());
    }
};
int main() {
    auto& stop = statusbar::itc::install_stop_signal();
    MessageReactor reactor{stop, monotonic_ns, 100};
    reactor.add(std::make_unique<EchoUdp>(SocketAddress::ipv4_any(8080)));
    reactor.run();
}
```

## Headers

- `statusbar/net/net.hpp` — module header; pulls in the socket, reactor, Ethernet-port, classifier and netlink-framing headers below (with `net_linux_*.hpp` gated on `__linux__`). Include these by name: `net_tcp_server.hpp`, `net_connection_transport.hpp`, `net_told_connection_transport.hpp`, `net_dpll.hpp`, `net_phc.hpp`, `net_rx_flow.hpp`, `net_launch_order.hpp`, `net_tc_launch_time.hpp`, `net_tc_qdisc.hpp`, `net_vlan_link.hpp`, `net_interface_info.hpp`, `net_link_monitor.hpp`.
- `statusbar/net/net_message_reactor.hpp` — `Pollable`, `MessageReactor`, `ClockFn`, `monotonic_ns`.
- `statusbar/net/net_monotonic_timer.hpp` — `MonotonicTimer`.
- `statusbar/net/net_address.hpp` — `SocketAddress` plus `create_udp_socket` / `create_tcp_socket` / `create_tcp_listener`.
- `statusbar/net/net_socket.hpp` — `FileDescriptor`, `set_nonblocking`, `set_reuse_addr`, `set_dscp`, `set_tos`, `would_block`; the IPv4 endpoint pair `ipv4_sockaddr_in(address, port)` / `ipv4_endpoint(sockaddr_in)` (`IPv4Endpoint`); `set_multicast_all(fd, on)` (Linux's IP_MULTICAST_ALL; a receiver turns it off so it hears only the groups it joined; Darwin and the BSDs filter per socket and have no such option); `set_receive_pktinfo(fd)`, `pktinfo_of(msghdr)` and `destined_for(msghdr, address, ifindex)`, which checks the IP_PKTINFO control message says the datagram was sent to that address on that interface (0: any).
- `statusbar/net/net_server_config.hpp`, `net_notify.hpp`, `net_error.hpp` — `ServerConfig`, `NotificationPipe`, `NetError`.
- `statusbar/net/net_connection_transport.hpp` — `TcpConnectionHandler` and `ConnectionTransport`: the seam between a slot-indexed connection engine and what carries its bytes.
- `statusbar/net/net_tcp_server.hpp` — `TcpConnectionPool`, the transport made of real sockets.
- `statusbar/net/net_told_connection_transport.hpp` — `ToldConnectionTransport`, the transport made of memory: told what its peers do, turned by hand with `poll(now_ns)`, for unit-testing an engine's logic with no socket and no clock.
- `statusbar/net/net_rawnet.hpp`, `net_ethernet_port.hpp` — `RawnetContext` and the `EthernetPort` concept + slot/guard types.
- `statusbar/net/net_rawnet_port.hpp`, `net_any_ethernet_port.hpp` — `RawnetPort`, and `AnyEthernetPort` with `EthernetBackend` / `parse_ethernet_backend`.
- `statusbar/net/net_dpll.hpp`, `net_phc.hpp` — `dpll::DpllClient` / `dpll::DpllWatch` (the kernel's DPLLs and their lock status), `phc::PhcDevice` (a PTP hardware clock's pins and periodic outputs).
- `statusbar/net/net_traffic_classifier.hpp`, `net_tcam_classifier.hpp`, `net_compiled_rule.hpp`, `net_cbpf_emit.hpp` — classification and cBPF emission.
- `statusbar/net/net_test_port.hpp`, `net_loopback_port.hpp`, `net_bpf_port.hpp`, `net_tap_bridge.hpp` — `EthernetPort` backends.
- `statusbar/net/net_linux_mmap.hpp`, `net_linux_xdp.hpp` — Linux `PACKET_MMAP` and AF_XDP contexts (Linux-only). `XdpConfig` chooses the bind mode (`auto_` / `zero_copy` / `copy`) and attach mode (`native` / `generic`, native first with a fall back to generic unless zero-copy was demanded; under `auto_` the program is attached before the socket binds and a generic attach, fresh or adopted, binds copy, since a zero-copy queue is driven only by a native program; under an explicit `copy` or `zero_copy` the bind goes first, so a bind the driver refuses costs no attach and detach), retries a bind refused with EBUSY while the previous socket's queue is still being released, and with a `pin_path` pins the program and its maps under `/sys/fs/bpf/statusbar/<interface>` so a restart adopts the running program instead of re-attaching (`XdpProgram::pin_path_for`, `query`, `owner`, `detach`); the identity that decides adoption is a hash of the embedded object, which is compiled with its directories mapped to fixed names so that the same source and compiler give the same identity in every tree, and an upgrade built elsewhere adopts rather than resets the adapter. When the program did change, the new one is put in place of the pinned one in a single request (`XDP_FLAGS_REPLACE`, the old program named by its pin's descriptor): igb and ice swap programs without the reset that a detach and an attach each cost, the kernel refuses the swap if anything else was attached in between, and `program().swapped()` says it happened. `socket_stats()` counts the user-space side of the rings; `kernel_stats()` reads the kernel's `XDP_STATISTICS`. `set_napi_busy_poll(true)` tells a zero-copy context that its queue's NAPI thread busy polls: once a kick has scheduled the thread, `tx_flush()` skips the kick and leaves the pending flag set, so a kick is still owed if busy poll stops. A busy-polled queue with frames pending and no progress since the last flush is kicked anyway, counted in `tx_flush_stalled`.
- `statusbar/net/net_xdp_avtp_rules.hpp` — the TCAM rules that steer an AVTP stream ID into AF_XDP, tagged and untagged, and `avtp_payload_offset`.
- `statusbar/net/net_launch_order.hpp` — `LaunchOrder`, `LaunchKickCheck`, `tai_now_ns()`, `phc_now_ns()` (see "Launch time" below).
- `statusbar/net/net_launch_stamper.hpp` — `launch::Order`, `launch::KickCheck`, `launch::Window`, `launch::Stamper`: launch times on a typed clock (see "Launch time" below).
- `statusbar/net/net_tc_launch_time.hpp`, `net_tc_qdisc.hpp` — the launch-time queue (`settle_launch_time_queue`) and the rtnetlink qdisc client under it (`TcControl`, `TcClient`; mqprio, cbs and etf). Linux only.
- `statusbar/net/net_vlan_link.hpp` — `VlanControl` / `VlanLinkClient`: create and delete an 802.1Q VLAN link over rtnetlink. Linux only.
- `statusbar/net/net_netlink.hpp` — the netlink framing (`netlink::put_header`, `put_attribute`, `walk_messages`, `walk_attributes`, `find_attribute`, `ack_status`, `end_status`) and, on Linux, `netlink::Socket`, the blocking request/reply socket the netlink clients share.
- `statusbar/net/net_netdev_features.hpp` — the netdev generic-netlink family: `netdev::NetdevClient`, `DeviceFeatures` / `XskFeatures`, `query_xsk_features`, `launch_time_supported` (Linux); the framing and parsers build everywhere.
- `statusbar/net/net_rss.hpp` — ethtool RSS indirection: read a NIC's table, steer every bucket to one queue (`RssSteering` puts the table back when it goes out of scope), with a recorder double for tests. The bucket count is the driver's word: a table is read only when it has no more than the number its reader gives (`DefaultMaxRssEntries`, 4096, unless `rss_indirection(name, max_entries)` or `RssEthtool{max_entries}` names another), and a larger one fails with `value_too_large`.
- `statusbar/net/net_rx_flow.hpp` — ethtool RX classifier rules: one EtherType or one VLAN priority steered to an RX queue (`RxFlowRule`, `RxFlowPlan`), and `RxFlowSteering`, which installs a plan's rules with an RSS table that keeps the other traffic off their queues and removes both again; `RxFlowControl` is the seam, `RxFlowEthtool` the NIC, `RxFlowRecorder` (`net_rx_flow_recorder.hpp`) the test double.
- `statusbar/net/net_netdev_napi.hpp`, `net_carrier_watch.hpp` — `netdev::NapiClient` and `CarrierWatch` (Linux-only; not in `net.hpp`).
- `statusbar/net/net_ethtool_stats.hpp` — a driver's statistics (`ethtool -S`: `ethtool_stats`) and the per-queue packet counters among them (`queue_packets`), under igb/igc/ixgbe/ice's, i40e's and mlx5's names.

## Dependencies

- **Statusbar modules:** [`status`](STATUS_MODULE.md) (factories return `Status` / `StatusValue`), [`buffer`](BUFFER_MODULE.md) (frame buffers, span utilities), [`ieee`](IEEE_MODULE.md) (`Eui48`, EtherType constants), [`ip`](IP_MODULE.md) (`ip::Ipv4Address` / `ip::Ipv6Address`), [`itc`](ITC_MODULE.md) (`StopToken` drives `MessageReactor::run`), [`config`](CONFIG_MODULE.md) (`ServerConfig::from_config`), [`mem`](MEM_MODULE.md) (the pool blocks an `OwnedInterface` holds its frames in).
- **System / external:**
  - `<poll.h>`, `<sys/socket.h>`, `<netinet/in.h>` — POSIX socket / `poll()` API.
  - `AF_PACKET` (`<linux/if_packet.h>`) on Linux, `BPF` (`<net/bpf.h>`) on macOS, for `RawnetContext`.
  - `PACKET_MMAP` for `MmapContext`; **libbpf** and **libxdp** (`<bpf/libbpf.h>`, `<xdp/xsk.h>`) for `XdpContext` / AF_XDP — Linux-only, optional.
  - `sg14::inplace_function` from `statusbar/sg14/inplace_function.h` for `ClockFn` and bounded-capture handlers.
  - `<chrono>`, `<expected>`, `<memory_resource>`, `<span>`, `<system_error>` from the C++20/23 standard library.

## Notes & caveats

- `MessageReactor` is single-threaded; only `NotificationPipe::notify()` and the `StopToken` are safe across threads.
- `Pollable::fd()` may return `-1` for tick-only ports — `tick(now_ns)` still fires each cycle. `poll_events()` defaults to `POLLIN`; override for `POLLOUT` / `on_writable`.
- `set_dscp` writes IPv4 TOS or IPv6 traffic-class based on `family`; `is_valid_dscp` accepts `-1` (unset) or `0..63`.
- `RawnetContext` needs `CAP_NET_RAW` on Linux; root or BPF device access on macOS. AF_XDP needs a kernel with `CONFIG_XDP_SOCKETS` (≥ 5.4), libbpf, libxdp, and an XDP-capable driver — otherwise `XdpContext` compiles as a stub. A driver without native XDP (the Raspberry Pi 5's `macb`, for one) gets generic attach and a copy-mode bind, which `attach_mode()` and `zero_copy()` report.
- `XdpContext::join_multicast()` joins through an AF_PACKET socket the context holds (`PACKET_ADD_MEMBERSHIP`, packet(7)), as the mmap and rawnet backends do: memberships are counted per context and end when it closes, a crash included. A leave of a group the context does not hold succeeds and changes nothing (the former `SIOCDELMULTI` leave answered ENOENT). A repeated join only raises the socket's count and does not rewrite the NIC's multicast table, so re-joining no longer repairs a lost table write; a leave and then a join does.
- Threaded busy poll (`NETDEV_NAPI_THREADED_BUSY_POLL`, Linux 6.19; Documentation/networking/napi.rst) is found at run time: `napi-set` answers EOPNOTSUPP before 6.13 and EINVAL where the kernel lacks the mode. Keep the kthread SCHED_OTHER on a CPU of its own: at a real-time policy it never yields and, on PREEMPT_RT, starves that CPU's `rcuc` thread. A driver that registers its NAPIs with `netif_napi_add()` (igc) loses the mode and its NAPI ids across a reset, so a caller resolves the queue again and re-applies it.
- An mqprio root never replaces another mqprio or taprio in place: the old root's destroy runs after the new root's init and clears the device's traffic classes. `tc::remove_other_tc_root()` deletes it first; `settle_launch_time_queue()` does. A replace under a handle the interface already has is a change to the qdisc holding it, which mqprio has no operation for (EINVAL), so a stale root of ours is deleted first as well.
- An AF_UNIX listener with `unix_seqpacket`: `read()` refuses (`buffer_full`) and discards a message longer than its buffer and skips empty messages; 0 is EOF only once the peer has shut down and nothing is queued.
- `SocketAddress::from_string` takes host *and* port plus a socket type (`SocketStream` / `SocketDatagram`) — the type drives `getaddrinfo` hints.
- `NetError::would_block` is the expected end-of-drain on nonblocking `recv` / `send` — treat as success, not failure.
- A raw socket send the kernel refused is named by its errno (`send_refusal`): `would_block` for `EAGAIN`, which for a stream means the socket's send buffer is full of frames the interface has not sent yet; `no_buffer_space` for `ENOBUFS`, the queue below refusing the frame; `send_failed` for anything else.
- **RX flow steering.** `RxFlowSteering::steer(flows, rss, iface, plan)` owns a range of classifier slots: it removes a dead owner's leftovers from that range, turns the ntuple filters on when the plan asks (igb needs them for a VLAN priority rule; they are never turned off again, as igb and igc reset the adapter for it), inserts the plan's rules and spreads the RSS table over the queues the rules leave alone. Its destructor and `restore()` take the rules out and put the table back — the table read before, or the driver's default when leftovers showed the table found was another run's. A NIC without RSS keeps the rules alone; one without a classifier answers `operation_not_supported`. Needs `CAP_NET_ADMIN`. The decoder of a rule read back (`detail::rule_of`) is fuzzed, and a rule it reads cleanly must encode back to itself.
- **Interface facts** (`net_interface_info.hpp`, Linux): index, MTU, TX queue count, driver name, link speed and, from `ETHTOOL_GRINGPARAM`, the descriptor ring sizes (`ring_params`). `set_rx_ring` sizes the RX ring alone - so it can match an AF_XDP fill ring - leaving the TX, mini and jumbo rings as they are, and writes nothing when the ring is already the size wanted, since most drivers reset the adapter for the write. `CAP_NET_ADMIN` for the write; none of the reads need one.
- **LinkMonitor** polls the carrier every 500 ms and reports transitions. Two ways in besides the poll: `recheck(now)` reads the carrier at once, for a caller that reset the adapter, resized a ring or attached a program on a driver that bounces the link and has no message to say so; `told(up, now)` takes the caller's word for the state, reported when it is a transition and remembered so the next poll says nothing more.
- **VLAN links** (`net_vlan_link.hpp`). A NIC with `rx-vlan-filter` on (igb has it fixed on) drops every frame whose VLAN ID nothing registered, before any socket, BPF filter or tap sees it, so an AVB listener on VID 2 hears nothing and no counter says why. The kernel registers a VID with the hardware while a VLAN link on that device exists, up or not. `VlanLinkClient::add_vlan(parent_ifindex, name, vid)` creates one (`vlan_link_name(interface, vid)` gives `eth0.2`) and `remove_link(name)` deletes it; leave the link down, so the host gets no extra interface that might take an address. `read_vlan_link(name)` reads one back. The request builders (`build_new_vlan`, `build_delete_link`) are pure and tested without privilege; writing needs `CAP_NET_ADMIN`; `parse_ack` is fuzzed.
- **Two clocks, told.** The reactor's `now_ns` is control-plane time (`steady_clock`); an `EthernetRxSlot::timestamp_ns` is on `CLOCK_MONOTONIC_RAW`. Neither is read by the code that handles a frame: the reactor tells its ports, a drain tells its port. See [TIME_POLICY.md](TIME_POLICY.md).

### Sockets, multicast groups and local listeners

`net_socket.hpp` holds the small socket helpers the stream and control
code share. Each returns a `Status` and checks its arguments before the
kernel sees them, since a membership that was never taken fails later as
silence, far from the mistake.

- `join_group(fd, group, ifindex)` joins an IPv4 group on an interface
  (0: the routing table's choice). Linux takes the index; on Darwin and
  the BSDs, which read only the address, the interface's IPv4 address is
  looked up from the index.
- `join_source_group(fd, group, source, ifindex)` is the source-specific
  join (RFC 4607, an IGMPv3 INCLUDE membership, `MCAST_JOIN_SOURCE_GROUP`).
  Use it for a group in 232.0.0.0/8 (`is_source_specific_group()`): an
  IGMPv3 snooping switch forwards such a group per source, and an
  any-source join of it may receive nothing.
- `open_group_membership(group, ifindex)` and
  `open_source_group_membership(group, source, ifindex)` return a UDP
  socket that exists only to hold the membership, for as long as the
  `FileDescriptor` lives. An AF_XDP receiver takes frames before the IP
  stack, so nothing on its path sends an IGMP report, and a snooping
  switch stops forwarding the group; hold one of these beside it.
- `set_multicast_send(fd, ifindex, ttl, loop)` prepares an IPv4 socket to
  send to a group: egress interface, TTL, and whether local listeners hear
  a copy (an RTCP session must hear its own reports; a send-only talker
  need not).
- `set_unicast_send(fd, family, ifindex, ttl)` is its unicast
  counterpart for IPv4 or IPv6: pin the egress interface (0: the route)
  and the hop limit (0: the default). Both are written every time, so a
  second call keeps nothing of the first.
- `set_priority(fd, priority)` sets `SO_PRIORITY`, which an mqprio root
  maps to a traffic class and a VLAN egress map to a PCP: 0 to 6 for any
  process, 7 to 15 with `CAP_NET_ADMIN`. Call it after `set_dscp()` or
  `set_tos()`, because on Linux `IP_TOS` resets the priority. Elsewhere it
  does nothing and succeeds.

**Local control sockets.** A `TcpConnectionPool` given an AF_UNIX
address (`SocketAddress::local(path)`) listens on a local socket instead
of TCP, with the same slots and read and write paths. The socket is not
reachable from the network and carries file permissions
(`TcpServerOptions::unix_mode`), so "only this user may drive the
daemon" can be said; `unix_seqpacket` listens on `SOCK_SEQPACKET`, which
keeps message boundaries. The pool claims the path with an exclusive
`flock()` on `<path>.lock`, so a second instance fails at construction
instead of racing the first. The socket file is made in a private 0700
directory beside the path, given its mode there and only then
hard-linked into place, so it never exists at the path with the wrong
mode and nothing at the path is overwritten. A socket file left by a
dead process is replaced; a live one is refused. The pool removes its
own file and lock when it is destroyed.

## Launch time

A NIC in launch-time mode holds each frame until the time the frame
carries, which lets a talker hand frames over early and have them leave
on their slot. On Linux this takes three things: a queue in launch-time
mode, frames that carry a time, and times handed out in order.

**The queue.** `tc::settle_launch_time_queue(tc, ifindex, queue, mode)`
(`net_tc_launch_time.hpp`) lays an `mqprio` root and an offloaded `etf`
on the AF_XDP socket's TX queue. The etf must be offloaded (AF_XDP
frames never enter the qdisc layer), must skip the socket check (an
AF_XDP frame carries its time in UMEM metadata, not `SO_TXTIME`), and
hangs on the class of the socket's own queue, which is why the root is
laid here. The root is a queue layout only: it does not ask the driver to
offload the priority map, as igb and igc reset the adapter when that
offload comes and goes, taking the link down for seconds. Nothing is
steered to the socket's queue, and gPTP event traffic (priority 7,
`PTP_PRIORITY`) can have a queue of its own (`LaunchTimeQueue::ptp_queue`;
`rest_below` puts the other traffic below the socket's queue, for a NIC
like ice that weights every queue the same). `fit_ptp_queue()` drops a
PTP queue the layout has no room for, and `adjacent_ptp_queue()` names the
usual one: the next queue under the socket's with `rest_below`, else two
past it. The call is idempotent: a
restarting talker finds its own root and etf and leaves them, because
rewriting them is what costs the link. `launch_time_mode(wanted, driver)`
turns the driver's answer into `on`, `off` (remove an etf an earlier run
left) or `unsupported` (make no request at all). `etf_delta_ns` (default
150 µs) is how long before its time a frame in etf goes to the driver.
Writing needs `CAP_NET_ADMIN`.

`tc::TcClient` beneath it is an rtnetlink qdisc client for `mqprio`,
`cbs` (the credit-based shaper; `offload` defaults on, and a driver that
refuses is an error, since a software cbs never sees AF_XDP or
qdisc-bypass frames) and `etf`. It reads qdiscs with a dump filtered by
interface and parent, never a single-qdisc get, which the kernel would
announce to every `tc monitor` as a change. The request builders are pure
functions tested without privilege, `parse_qdisc` and `parse_ack` are
fuzzed, and `TcControl` is the interface a caller's tests record against.
`tc::with_interface_tc(interface, settle)` serves a caller that knows the
interface only by name: it looks up the index and the TX queue count, opens
a client and hands all three to `settle`.

**A port that carries no time.** A queue in launch-time mode is only for
frames that carry one. A port that gives its frames none (rawnet, mmap,
or xdp opened without `tx_launch_time`) and sends into such a queue gets
no error from anything: the frames leave late, the socket's send buffer
fills, and sends are refused as `NetError::would_block`.
`tc::timed_queue_reached(ifindex, path)` says whether a port is in that
position. It reads the interface's `mqprio` root, takes the queues the
frames can reach (the queue an AF_XDP socket is bound to, or the queues
of the traffic class the root maps the frames' priority to) and looks
for an offloaded `etf` on each. It only reads and needs no privilege.
`AnyEthernetPort::honours_launch_time()` says whether a port's frames
carry a time at all, and `AnyEthernetPort::untimed_frames_reach(path)`
puts the two together for an open port: it asks only where the port's
frames carry no time. A caller that holds a port asks the port, since
with `STATUSBAR_ETHERNET_PORTS=driver` the frames pass no queueing
discipline, the answer is always "none", and no `tc` source is linked.

**Frames that carry a time.** `XdpConfig::tx_launch_time` registers the
UMEM with room for TX metadata; then `tx_start(launch_time_ns)` or
`tx_set_launch_time(handle, ns)` (`try_tx_set_launch_time` keeps the
answer) puts a time on a frame, 0 meaning "as soon as possible".
`open()` asks the kernel first (`probe_tx_launch_time()`, through the
netdev family below) and fails with `XdpError::launch_time_not_supported`
when the driver does not act on the time (a kernel before 6.15 takes the
metadata and drops the time), or `tx_metadata_not_supported` when this
build or kernel cannot carry the metadata at all. Building it in needs
Linux 6.15 UAPI headers (`XDP_TXMD_FLAGS_LAUNCH_TIME`) and a libxdp that
can register `tx_metadata_len`. The other
backends accept a launch time and ignore it: `MmapContext`, `RawnetPort`
and `BpfPortContext` send the frame at once, and a caller that needs
times needs the XDP backend.

**Times in order.** The queue behind etf is still a FIFO: a frame with a
time earlier than the one before it does not go out early, it goes out
at its turn and everything behind it waits for the earlier time. On igc
one stale time stalls the queue. So the talker must never hand out a time
before the last one, and `LaunchOrder` (`net_launch_order.hpp`) is that
rule:

```cpp
net::LaunchOrder order;

// per frame, on the realtime thread
std::uint64_t const now = net::phc_now_ns(phc);       // or net::tai_now_ns()
std::uint64_t const at = order.next(departure_ns, now);
if (!xdp.try_tx_set_launch_time(handle, static_cast<std::int64_t>(at))) { /* untimed */ }
if (!xdp.tx_commit(handle, length)) {
    order.withdraw();                                  // the ring refused it
}
```

`next(wanted_ns, now_ns)` returns `wanted_ns`, or the last time handed
out when `wanted_ns` is earlier, or `now_ns` when `wanted_ns` is 0. It is
told `now_ns`, the launch clock read for this commit, which is what tells
a late frame from a clock step: a jump back of a second or more
(`STEP_NS`) is the clock moving, and the order follows it instead of
stalling the talker for the length of the step. A `now_ns` of 0 is a
failed clock read: nothing is counted, an untimed frame stays untimed and
a timed one is held at the last time. `withdraw()` puts the order back to
where it stood before the last `next()`, for a frame the ring refused, so
a time never sent holds back no later frame. Counters, readable from any
thread: `clamped()` and `max_clamp_ns()` (frames held back by more than
one 125 µs packet, `PACKET_NS`; a shorter clamp is two senders in one
tick), `steps()`, and `launched_late()` and `max_late_ns()` (frames whose
time had passed at the commit: they keep their time, which the NIC sends
at once). `reset()` zeroes the counters and keeps the order. `next()` and
`withdraw()` allocate nothing, make no system call and take no lock.

**Which clock.** `tai_now_ns()` reads `CLOCK_TAI`: an etf compares
against the clock gPTP drives, and TAI has no leap second. A host whose
TAI offset was never set reads `CLOCK_REALTIME`, 37 s off, which shows as
every frame refused as too far in the past; that is a configuration
fault (`adjtimex`, or a PTP daemon that sets it). Darwin has no
`CLOCK_TAI` and gets `CLOCK_REALTIME` plus 37 s, for the logic and its
tests only. A NIC that takes its time from AF_XDP TX metadata reads it
in its own PHC's time, so `phc_now_ns(phc)` reads that clock through any
nullable callable (a `ClockFn`, a lambda) and answers 0 for no clock or a
read that is not a positive count, which `next()` treats as unclocked.

**Late at the kick.** `LaunchOrder` checks lateness at the commit. A
talker that commits a tick's frames and then hands them over in one kick
(an AF_XDP `sendto`) also has a frame leave untimed when the kick, not
the commit, comes after its time. `LaunchKickCheck` counts those:
`record(given, wanted, now)` after each `next()`, `withdraw()` beside the
order's, and `kicked(now)` after a kick the kernel accepted, with the
launch clock read after it. Each held time before `now` (by less than a
second; more is a clock step) counts in `kicked_late()` and
`max_kicked_late_ns()`, and the held times are then forgotten. Only a
frame that was timed, clocked and on time at the commit is held, so
nothing is counted twice. `holding()` says whether the post-kick clock
read is needed at all; `forget()` drops the held frames uncounted, for a
kick this talker did not make (a busy-polled queue, another thread). Up
to `CAPACITY` (64) times are kept between kicks; past that only the first
and last are kept, and `overflowed()` counts the extra frames. The
after-kick reading is a lower bound of when a zero-copy NIC has the
frames, since its driver posts them later from NAPI, so the check can
miss a late frame there.

**On a typed clock.** `net_launch_stamper.hpp` holds the same rule and
the same check in namespace `net::launch`. Every time is a time point of
the launch clock, which is a template parameter (`realtime::TaiClock`, or
the gPTP domain of the NIC's PHC), and every "none" is an empty
`std::optional` where the classes above use a count of zero. A commit is
a `launch::Commit{.wanted, .now}`. `launch::Order` and
`launch::KickCheck` answer as `LaunchOrder` and `LaunchKickCheck` do,
commit for commit, and a unit test holds them to that.

`launch::Stamper` is the two for one socket, with the NIC's
`launch::Window` beside them: a horizon past which a time is refused
(`out_of_window()`), a NIC that sends an untimed frame at once
(`send_untimed`), a lead for a frame with no departure (`untimed_lead`),
and what becomes of a frame whose clock read failed
(`restart_unclocked`, with the commit's `phc` reading). `stamp()`
answers a `launch::Stamp`: the time, whether it is in the order, and
whether the window refused it. `set_window()` refuses a horizon that is
not more than zero and a negative lead. The caller is told the time:
`wants_kick_time(kick)` says whether a kick needs the launch clock read
after it, and `kicked(kick, now)` takes that reading.

New code uses these. The count-based classes stay for the code that has
them.

To know whether a kick went through, compare
`XdpContext::socket_stats().tx_kicks()` across one `tx_flush()`:
`tx_flush()` answers success for a kick it skipped (nothing pending, or
a busy-polled zero-copy queue) and for one the kernel refused with a
transient errno, while `tx_kicks()` (kicks made less those refused,
transient or not) moves only when a `sendto` succeeded. The other kick
counters in `XdpSocketStats` are `tx_flush_count`, `tx_flush_skipped`,
`tx_flush_failed`, `tx_flush_transient` (with `tx_flush_errno`) and
`tx_flush_stalled`. The struct is trivially copyable, so a reader thread
can take published copies through an `itc::SeqlockValue`.

### The netdev family

`netdev::launch_time_supported(ifindex)` asks the kernel's netdev generic-netlink family (Linux 6.3; `Documentation/netlink/specs/netdev.yaml`) whether the device's driver acts on an AF_XDP launch time: `NETDEV_CMD_DEV_GET`'s `xsk-features`, bit `NETDEV_XSK_FLAGS_TX_LAUNCH_TIME_FIFO` (6.15; igc and stmmac set it). A kernel without the family answers ENOENT, one without the attribute answers no features, and both send untimed frames anyway. Ask once per device and hand the answer to every user of its queues; `XdpContext::open()` asks the same question for its own `XdpConfig::tx_launch_time`. The queue still needs an offloaded ETF qdisc (`net_tc_launch_time.hpp`) for the NIC to hold a frame until its launch time. `NetdevClient` keeps the socket open across several `features()` queries; `netlink::Socket` beneath it is what any other request/reply netlink client in this module builds on: one request under its own sequence number, every reply addressed to it handed over, the acknowledgement (or a dump's `NLMSG_DONE`) its result, a one-second timeout so a dropped request does not hang its caller.

### The dpll family and the PTP hardware clock's pins

`dpll::DpllClient` lists the kernel's digital PLLs (`Documentation/netlink/specs/dpll.yaml`, Linux 6.7: the E810's PPS DPLL, an EEC for SyncE) and reads one - its type, mode, lock status and why it is not locked. `dpll::DpllWatch` joins the family's `monitor` multicast group as a reactor `Pollable` and hands every device notification to a callback with the reactor time, so a daemon follows a lock without polling; read the devices once through the client, then watch. Notifications are not replayed, so the watch says when some were lost: a socket overrun (ENOBUFS), a datagram larger than its buffer (dropped whole), or a lasting error (after which it is `finished()` and opened again) each reach the optional `on_loss()` callback and the `losses()` count, and the caller reads the devices again. Both resolve the family through the generic-netlink controller, which is also where the group's id comes from (`parse_family` reads the nested `CTRL_ATTR_MCAST_GROUPS`). A kernel without the family answers ENOENT; one with no driver registering a device lists none; the family's requests and its monitor group are for `CAP_NET_ADMIN`, and without it a query is refused with EPERM.

The client reads the family's pins too: `pins()` dumps them and `pin(id)` reads one, each a `dpll::Pin` with its labels (the E810's `SMA1`, `U.FL2`), type, capabilities, frequency and the ranges it may take, phase-adjustment range and value, and how each device it is wired to sees it (`on_devices`: direction, state, priority, phase offset in femtoseconds) or, behind a mux, how each mux pin does (`on_pins`). `set_pin(id, PinChange)` is `DPLL_CMD_PIN_SET`: a frequency and a phase adjustment belong to the pin, while a state, a priority or a direction belong to the pin on one device and go in a `parent-device` nest, which is how the kernel frames them and why the change names the device; `set_frequency()`, `set_phase_adjust()`, `set_state()`, `set_priority()` and `set_direction()` each ask for one thing. A word clock out of an SMA is a frequency the pin supports and `connected` as an `output` on the PPS device. The kernel refuses a frequency outside the ranges and a phase adjustment outside its range or off its granularity with EINVAL, and what the hardware cannot do with EOPNOTSUPP, the reason in `last_message()`. `DpllWatch::on_pin()` takes a callback for the pin notifications (create, change, delete), which the watch otherwise passes over. The framing (`build_pin_dump`, `build_pin_get`, `build_pin_set`, `parse_pin`, `PinDump`) builds everywhere, is checked against `linux/dpll.h` where the headers have it, and is tested against hand-laid E810 replies and request bytes; `parse_pin` is under the fuzzer with `parse_device`.

`phc::PhcDevice` opens a `/dev/ptpN` (`phc_index(ifname)` finds the N behind an interface) and drives what the clock then drives: `set_pin()` gives a pin a function and a channel (`PTP_PIN_SETFUNC2`), `periodic_output()` puts a period, a start or a phase, an optional duty cycle and the one-shot flag on a channel (`PTP_PEROUT_REQUEST2`), `capabilities()` says how many of each the clock has and `pin()` reads one back. A phase instead of a start aligns the edges to the clock's seconds whenever the output is enabled, which is what a PPS wants. Reading needs read access to the node, setting needs write access; a device opened read-only says so through `writable()` and refuses the writes with `operation_not_permitted`. `perout_flags()` and `clock_time_from_ns()` are the pure parts, checked and tested without a clock.

## Further reading

- [TIME_POLICY.md](TIME_POLICY.md) — the RX-stamp contract and the reactor's clock in the wider time-handling policy.
- [`ieee`](IEEE_MODULE.md) — wire types (`Eui48`, `EthernetFrame`, EtherType constants) used by `RawnetContext` and the classifiers.
- [`itc`](ITC_MODULE.md) — `StopToken` / `install_stop_signal()` that stops `MessageReactor::run`.
- [`bpf`](BPF_MODULE.md) — historical pointer; the working libbpf / libxdp / XDP code now lives here under `net_linux_xdp.*` and `net_cbpf_emit.hpp`.
