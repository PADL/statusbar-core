#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// TcpConnectionPool — a fixed-capacity, readiness-driven TCP server that
/// occupies ONE slot in the MessageReactor: the pool's fd() is an
/// FdMultiplexer holding the listener and every connection, so any member
/// socket wakes the outer poll (no tick-cadence latency), while connection
/// slots, the free list, and the event buffer are all sized at
/// construction — nothing allocates after startup.
///
/// The pool is a ConnectionTransport (net_connection_transport.hpp): the
/// one made of real sockets. The pool owns the sockets; the handler works
/// purely in slot indices:
///
///   on_accept(slot, peer)   a connection landed in `slot`
///   on_readable(slot)       call read(slot, buf) until would_block
///   on_writable(slot)       a short write() has drained — write the rest
///   on_closed(slot)         the slot's fd is closed (close() or idle sweep)
///
/// read() returning 0 is orderly EOF; the handler decides when to
/// close(slot). write() is unbuffered: it sends what the kernel accepts and
/// returns the count — on a short write the pool arms write interest and
/// on_writable(slot) fires when the socket drains (the caller keeps the
/// unsent remainder in its own storage, which keeps this layer zero-copy
/// and allocation-free). When a write completes fully, write interest is
/// disarmed automatically.
///
/// At capacity, new connections are accepted and immediately closed
/// (otherwise the pending connection would keep the listener readable and
/// spin the poll); on_rejected(peer) reports it.
///
/// An AF_UNIX bind address (SocketAddress::local()) makes this a local
/// control socket instead of a TCP listener, reusing the same reactor slot,
/// connection accounting and read/write paths. A local socket is not
/// reachable from the network at all and carries filesystem permissions, so
/// "only this user may drive the daemon" becomes expressible — see
/// TcpServerOptions::unix_mode and ::unix_seqpacket. The pool owns the
/// socket file: it replaces one left behind by a previous run, refuses to
/// touch a live one, and removes its own on destruction.
///
/// The path is claimed before it is touched: an exclusive flock() on the
/// lock file beside it (`<path>.lock`, mode 0600), held until the pool is
/// destroyed and removed with it. A second instance at the same path fails
/// construction on the lock instead of racing the first between its bind()
/// and its listen(), a window the stale-socket probe cannot see (both a
/// dead process's socket and a not-yet-listening one answer ECONNREFUSED).
/// A lock file left by a crashed process holds nothing and does not block.
///
/// The socket file itself is made in a private 0700 directory beside the
/// path, given its mode there, and hard-linked to the path only then: it is
/// never reachable with the wrong mode, nothing at the path is ever
/// replaced (the link fails instead), and no chmod() can be led through a
/// symlink. The private directory is gone before listen().

#include "statusbar/net/net_address.hpp"
#include "statusbar/net/net_connection_transport.hpp"
#include "statusbar/net/net_fd_multiplexer.hpp"
#include "statusbar/net/net_message_reactor.hpp"
#include "statusbar/net/net_socket.hpp"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace statusbar::net {

struct TcpServerOptions
{
    int backlog = 128;
    int dscp = -1;                ///< applied to accepted sockets when >= 0
    bool nodelay = true;          ///< TCP_NODELAY on accepted sockets
    int64_t idle_timeout_ns = 0;  ///< close slots idle this long; 0 = never

    /// AF_UNIX only: the socket file's mode. The file is made in a private
    /// 0700 directory beside the path, given the mode there, and only then
    /// linked to the path, so it never exists at a reachable name with
    /// whatever the umask happened to allow and no chmod() ever follows a
    /// symlink planted at the path. -1 leaves the umask result alone; a
    /// value that is not a mode (above 07777) is refused before the path is
    /// claimed. The staged name is the path's directory plus about twenty
    /// characters, so a path whose directory is within that of sun_path's
    /// limit (108 bytes on Linux, 104 on macOS) is refused as
    /// invalid_address however short its own name.
    int unix_mode = -1;

    /// AF_UNIX only: listen on SOCK_SEQPACKET rather than SOCK_STREAM.
    /// Seqpacket keeps message boundaries — one write() is one whole
    /// message or nothing — which suits a latest-value telemetry feed where
    /// a dropped sample does not matter. A command/response protocol wants
    /// the stream; picking seqpacket for one of those just moves the
    /// framing problem. The stale-socket probe uses this same type, since a
    /// live socket of the other type must not read as stale.
    bool unix_seqpacket = false;
};

/// The socket file a local TcpConnectionPool owns and its claim on the
/// path. The device and inode are what bind() created, so the destructor
/// can tell our socket apart from anything that replaced it at the name;
/// the lock is the flock() on `<path>.lock` held from before the path was
/// touched until after the file is removed.
struct LocalSocketFile
{
    std::string path{};
    uint64_t dev{0};
    uint64_t ino{0};
    FileDescriptor lock{};
};

class TcpConnectionPool
    : public Pollable
    , public ConnectionTransport
{
  public:
    /// Bind, listen, and make the pool that serves there: what the constructor does, with the
    /// error of a listener that did not come up in place of a pool that serves nobody.
    /// @return The pool, never null, or why it cannot listen on @p bind_addr.
    [[nodiscard]] static auto create(
        SocketAddress const& bind_addr, size_t max_connections, TcpConnectionHandler& handler, TcpServerOptions const& options = {})
        -> StatusValue<std::unique_ptr<TcpConnectionPool>>;

    /// For a pool that is a member of its owner; create() otherwise. The owner reads open_status()
    /// before it serves.
    TcpConnectionPool(
        SocketAddress const& bind_addr,
        size_t max_connections,
        TcpConnectionHandler& handler,
        TcpServerOptions const& options = {});

    /// Removes the AF_UNIX socket file if this pool still owns it: the
    /// check is by device and inode, not by path, so a file somebody else
    /// put there in the meantime is left alone.
    ~TcpConnectionPool();

    TcpConnectionPool(TcpConnectionPool const&) = delete;
    auto operator=(TcpConnectionPool const&) -> TcpConnectionPool& = delete;

    /// Success when the pool listens, else the error that kept the listener or the multiplexer
    /// from coming up.
    [[nodiscard]] auto open_status() const noexcept -> Status const& { return opened_; }

    /// False when the listener or multiplexer failed to come up.
    [[nodiscard]] auto valid() const noexcept -> bool;

    /// The listener's bound address (resolves port 0); for an AF_UNIX
    /// listener, the path clients connect to.
    [[nodiscard]] auto local_addr() const -> StatusValue<SocketAddress>;

    /// Reads into @p out (SOCK_SEQPACKET: one message, empty ones skipped). 0 => orderly EOF; would_block =>
    /// no data now; buffer_full => a message longer than @p out, discarded, the connection still usable;
    /// other errors mean the connection is dead.
    [[nodiscard]] auto read(size_t slot, std::span<uint8_t> out) -> StatusValue<size_t> override;

    /// Sends what the kernel accepts (possibly 0) and returns the count;
    /// a short write arms write interest for an on_writable() follow-up.
    [[nodiscard]] auto write(size_t slot, std::span<uint8_t const> data) -> StatusValue<size_t> override;

    /// Closes the slot's connection and fires on_closed().
    void close(size_t slot) override;

    /// Whether the slot's unread bytes should raise on_readable(). The
    /// multiplexer is level-triggered: a handler that leaves bytes in the
    /// socket on purpose, because it is busy sending a response or waiting
    /// on one, would otherwise be woken for them on every poll. Off, the
    /// bytes wait in the socket and TCP flow control holds the peer; on
    /// again, a pending byte raises on_readable() at the next poll. Every
    /// accepted connection starts with reads on.
    void set_read_interest(size_t slot, bool want_read) override;
    [[nodiscard]] auto read_interest(size_t slot) const noexcept -> bool;

    [[nodiscard]] auto peer(size_t slot) const -> SocketAddress const&;
    [[nodiscard]] auto is_open(size_t slot) const noexcept -> bool override;
    [[nodiscard]] auto active_count() const noexcept -> size_t { return active_; }
    [[nodiscard]] auto capacity() const noexcept -> size_t { return slots_.size(); }

    // -- Pollable --
    [[nodiscard]] auto fd() const noexcept -> int override { return mux_.fd(); }
    void on_ready(int64_t now_ns) override;
    void tick(int64_t now_ns) override;
    [[nodiscard]] auto finished() const noexcept -> bool override { return false; }

  private:
    static constexpr uint32_t LISTENER_TAG = 0xffffffffU;

    struct Slot
    {
        FileDescriptor fd{};
        SocketAddress peer{};
        int64_t last_activity_ns{0};
        bool in_use{false};
        bool want_read{true};
        bool want_write{false};
        /// The multiplexer refused the last change of interest (watch()).
        bool unwatched{false};

        /// Take an accepted descriptor; interest starts as read-only.
        void open(int accepted_fd, SocketAddress const& from, int64_t now_ns) noexcept
        {
            fd = FileDescriptor{accepted_fd};
            peer = from;
            last_activity_ns = now_ns;
            in_use = true;
            reset_interest();
        }

        void close() noexcept
        {
            fd.close();
            in_use = false;
            reset_interest();
        }

        /// The interest an accepted connection starts with, and a closed
        /// slot is left with: reads on, no write owed, the multiplexer told.
        void reset_interest() noexcept
        {
            want_read = true;
            want_write = false;
            unwatched = false;
        }
    };

    void accept_ready(int64_t now_ns);
    /// Puts one accepted descriptor on the multiplexer under the slot at
    /// the top of the free list, or closes it and reports the rejection.
    void adopt_accepted(int fd, SocketAddress const& peer, int64_t now_ns);
    /// Takes the free list's top slot into use.
    [[nodiscard]] auto claim_slot() -> size_t;
    void close_slot(size_t slot, int64_t now_ns);
    /// After a send: note the activity and arm or disarm write interest
    /// according to whether anything is still unsent.
    void finish_write(size_t slot, bool unsent);
    /// Tells the multiplexer what the slot wants now (want_read,
    /// want_write). A refusal leaves the kernel watching for what the slot
    /// wanted before, so its handler would wait for a wake that cannot
    /// come: the slot is marked and close_unwatched() closes it.
    void watch(size_t slot);
    /// Closes every slot watch() marked, firing on_closed() for each. Run
    /// from tick() and on_ready(), the pool's own turns, so a connection is
    /// not closed from inside the handler call that changed its interest.
    void close_unwatched(int64_t now_ns);
    /// read() of a stream: 0 at orderly EOF.
    [[nodiscard]] auto read_stream(Slot& s, std::span<uint8_t> out) -> StatusValue<size_t>;
    /// read() of one SOCK_SEQPACKET message: empty ones skipped, buffer_full
    /// for one longer than @p out.
    [[nodiscard]] auto read_message(Slot& s, std::span<uint8_t> out) -> StatusValue<size_t>;

    /// The constructor's two halves, one per address family: bind, then
    /// hand the listener to register_listener(). Each leaves the pool
    /// invalid on failure with nothing of its own left behind - for the
    /// local one, that includes the socket file bind() created.
    [[nodiscard]] auto open_local_listener(SocketAddress const& bind_addr) -> Status;
    [[nodiscard]] auto open_tcp_listener(SocketAddress const& bind_addr) -> Status;
    /// Take a bound, listening descriptor and put it on the multiplexer.
    /// The error, with the descriptor closed, if the multiplexer refuses it.
    [[nodiscard]] auto register_listener(int fd) -> Status;
    [[nodiscard]] auto slot_ok(size_t slot) const noexcept -> bool { return (slot < slots_.size()) && slots_[slot].in_use; }

    TcpConnectionHandler& handler_;
    TcpServerOptions options_;
    /// The AF_UNIX socket file this pool created, when it did; empty for a
    /// TCP listener or a failed local one.
    LocalSocketFile unix_{};
    FileDescriptor listener_{};
    FdMultiplexer mux_;
    std::vector<Slot> slots_;     ///< sized at construction
    std::vector<uint32_t> free_;  ///< free slot indices, sized at construction
    size_t active_{0};
    Status opened_{};  ///< what the constructor's open gave
    int64_t last_now_ns_{0};
    /// Some slot is marked unwatched: close_unwatched() has work to do.
    bool any_unwatched_{false};
};

}  // namespace statusbar::net
