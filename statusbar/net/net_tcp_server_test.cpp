// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/net/net_tcp_server.hpp"

#include "statusbar/itc/itc_stop_token.hpp"
#include "statusbar/test/test.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

using namespace statusbar;
using namespace statusbar::net;

namespace {

/// Test client: a plain blocking socket connected to the pool.
struct Client
{
    int fd{-1};

    explicit Client(SocketAddress const& to, int sock_type = SOCK_STREAM)
    {
        fd = ::socket(to.family(), sock_type, 0);
        if (fd >= 0 && ::connect(fd, to.sockaddr(), to.length()) < 0) {
            ::close(fd);
            fd = -1;
        }
#if defined(SO_NOSIGPIPE)
        int const one = 1;
        (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    }
    ~Client()
    {
        if (fd >= 0) {
            ::close(fd);
        }
    }
    Client(Client const&) = delete;
    auto operator=(Client const&) -> Client& = delete;

    void send_all(std::string_view text) const
    {
        auto const n = ::send(fd, text.data(), text.size(), 0);
        (void)n;
    }

    [[nodiscard]] auto recv_some() const -> std::string
    {
        std::array<char, 4096> buf{};
        auto const n = ::recv(fd, buf.data(), buf.size(), 0);
        return n > 0 ? std::string(buf.data(), size_t(n)) : std::string{};
    }
};

/// Echo handler that also records lifecycle events.
class EchoHandler : public TcpConnectionHandler
{
  public:
    explicit EchoHandler(TcpConnectionPool*& pool)
        : pool_{pool}
    {}

    void on_accept(size_t slot, SocketAddress const&, int64_t) override { accepts.push_back(slot); }

    void on_readable(size_t slot, int64_t) override
    {
        std::array<uint8_t, 1024> buf{};
        for (;;) {
            auto n = pool_->read(slot, buf);
            if (!n) {
                return;  // would_block (or dead — next event handles it)
            }
            if (*n == 0) {
                pool_->close(slot);
                return;
            }
            (void)pool_->write(slot, std::span<uint8_t const>{buf.data(), *n});
        }
    }

    void on_closed(size_t slot, int64_t) override { closes.push_back(slot); }
    void on_rejected(SocketAddress const&, int64_t) override { ++rejects; }

    std::vector<size_t> accepts;
    std::vector<size_t> closes;
    int rejects{0};
    TcpConnectionPool*& pool_;
};


/// Pump the pool like the reactor would: poll its fd, then on_ready/tick.
void pump(TcpConnectionPool& pool, int rounds = 20, int64_t now0 = 1)
{
    for (int i = 0; i < rounds; ++i) {
        struct pollfd pfd{.fd = pool.fd(), .events = POLLIN, .revents = 0};
        (void)::poll(&pfd, 1, 5);
        pool.on_ready(now0 + i);
        pool.tick(now0 + i);
    }
}

/// Owns a socket path for a test: clears a leftover on the way in, and
/// removes whatever is there on the way out. A failed EXPECT_* leaves a test
/// by return or by exception, so the cleanup has to be a destructor.
class LocalPath
{
  public:
    explicit LocalPath(std::string_view tag)
        : path_{std::string{"/tmp/sb_pool_"} + std::string{tag} + "_" + std::to_string(::getpid()) + ".sock"}
    {
        (void)::unlink(path_.c_str());
        (void)::unlink(lock_str().c_str());
    }
    ~LocalPath()
    {
        (void)::unlink(path_.c_str());
        (void)::unlink(lock_str().c_str());
    }
    LocalPath(LocalPath const&) = delete;
    LocalPath(LocalPath&&) = delete;
    auto operator=(LocalPath const&) -> LocalPath& = delete;
    auto operator=(LocalPath&&) -> LocalPath& = delete;

    [[nodiscard]] auto str() const -> std::string const& { return path_; }
    /// The pool's claim on the path lives in this file beside it.
    [[nodiscard]] auto lock_str() const -> std::string { return path_ + ".lock"; }
    [[nodiscard]] auto lock_exists() const -> bool
    {
        struct stat st{};
        return ::lstat(lock_str().c_str(), &st) == 0;
    }
    [[nodiscard]] auto addr() const -> SocketAddress
    {
        auto a = SocketAddress::local(path_);
        return a ? *a : SocketAddress{};
    }
    [[nodiscard]] auto exists() const -> bool
    {
        struct stat st{};
        return ::lstat(path_.c_str(), &st) == 0;
    }
    [[nodiscard]] auto is_socket() const -> bool
    {
        struct stat st{};
        return ::lstat(path_.c_str(), &st) == 0 && S_ISSOCK(st.st_mode);
    }
    [[nodiscard]] auto mode_bits() const -> unsigned
    {
        struct stat st{};
        if (::lstat(path_.c_str(), &st) != 0) {
            return 0;
        }
        return static_cast<unsigned>(st.st_mode) & 0777U;
    }
    /// Private directories this process's pools staged a socket in and did
    /// not remove: entries beside the path named ".sb<pid>.".
    [[nodiscard]] auto staging_leftovers() const -> int { return count_staging_leftovers(path_); }

    static auto count_staging_leftovers(std::string const& socket_path) -> int
    {
        std::string const dir = socket_path.substr(0, socket_path.rfind('/'));
        std::string const prefix = ".sb" + std::to_string(::getpid()) + ".";
        DIR* d = ::opendir(dir.c_str());
        if (d == nullptr) {
            return -1;
        }
        int count = 0;
        for (struct dirent* e = ::readdir(d); e != nullptr; e = ::readdir(d)) {
            if (std::string_view{e->d_name}.starts_with(prefix)) {
                ++count;
            }
        }
        ::closedir(d);
        return count;
    }

  private:
    std::string path_;
};



}  // namespace






TEST_MAIN(statusbar_net, net_tcp_server_test)

//
// AF_UNIX local control socket
//





/// Records accepts and closes; reads nothing, so a test reads the pool itself.
class QuietHandler : public TcpConnectionHandler
{
  public:
    void on_accept(size_t slot, SocketAddress const&, int64_t) override { accepts.push_back(slot); }
    void on_readable(size_t, int64_t) override {}
    void on_closed(size_t slot, int64_t) override { closes.push_back(slot); }

    std::vector<size_t> accepts;
    std::vector<size_t> closes;
};

TEST(net_tcp_server_local, a_seqpacket_message_longer_than_the_buffer_is_refused)
{
#if !defined(__linux__)
    SKIP("AF_UNIX SOCK_SEQPACKET is Linux-only");
#endif
    LocalPath const path{"seqbig"};
    QuietHandler handler;
    TcpServerOptions options;
    options.unix_seqpacket = true;
    TcpConnectionPool pool{path.addr(), 2, handler, options};
    EXPECT_TRUE(pool.valid());
    int const fd = ::socket(AF_UNIX, SOCK_SEQPACKET, 0);
    auto const addr = path.addr();
    EXPECT_EQ(::connect(fd, addr.sockaddr(), addr.length()), 0);
    pump(pool, 5);
    EXPECT_EQ(handler.accepts.size(), 1U);

    std::array<uint8_t, 8> const big{1, 2, 3, 4, 5, 6, 7, 8};
    std::array<uint8_t, 2> const small{9, 10};
    EXPECT_EQ(::send(fd, big.data(), big.size(), 0), ssize_t{8});
    EXPECT_EQ(::send(fd, small.data(), small.size(), 0), ssize_t{2});
    std::array<uint8_t, 4> in{};
    auto const truncated = pool.read(handler.accepts[0], in);
    EXPECT_TRUE(!truncated && truncated.error() == NetError::buffer_full);
    auto const next = pool.read(handler.accepts[0], in);  // the long one is gone, the next intact
    EXPECT_TRUE(next && *next == 2 && in[0] == 9 && in[1] == 10);
    ::close(fd);
}

TEST(net_tcp_server_local, an_empty_seqpacket_message_is_not_eof)
{
#if !defined(__linux__)
    SKIP("AF_UNIX SOCK_SEQPACKET is Linux-only");
#endif
    LocalPath const path{"seqempty"};
    QuietHandler handler;
    TcpServerOptions options;
    options.unix_seqpacket = true;
    TcpConnectionPool pool{path.addr(), 2, handler, options};
    EXPECT_TRUE(pool.valid());
    int const fd = ::socket(AF_UNIX, SOCK_SEQPACKET, 0);
    auto const addr = path.addr();
    EXPECT_EQ(::connect(fd, addr.sockaddr(), addr.length()), 0);
    pump(pool, 5);
    EXPECT_EQ(handler.accepts.size(), 1U);
    size_t const slot = handler.accepts[0];

    std::array<uint8_t, 16> in{};
    EXPECT_EQ(::send(fd, in.data(), 0, 0), ssize_t{0});
    auto const empty = pool.read(slot, in);  // skipped: nothing else queued yet
    EXPECT_TRUE(!empty && empty.error() == NetError::would_block);
    std::array<uint8_t, 1> const one{7};
    EXPECT_EQ(::send(fd, in.data(), 0, 0), ssize_t{0});
    EXPECT_EQ(::send(fd, one.data(), one.size(), 0), ssize_t{1});
    auto const after = pool.read(slot, in);
    EXPECT_TRUE(after && *after == 1 && in[0] == 7);
    EXPECT_EQ(::send(fd, one.data(), one.size(), 0), ssize_t{1});
    ::close(fd);  // a message queued before the close is still read, then EOF
    auto const last = pool.read(slot, in);
    EXPECT_TRUE(last && *last == 1);
    auto const eof = pool.read(slot, in);
    EXPECT_TRUE(eof && *eof == 0);
}

TEST(net_tcp_server_local, empty_seqpacket_messages_queued_at_close_end_in_eof)
{
#if !defined(__linux__)
    SKIP("AF_UNIX SOCK_SEQPACKET is Linux-only");
#endif
    LocalPath const path{"seqclose"};
    QuietHandler handler;
    TcpServerOptions options;
    options.unix_seqpacket = true;
    TcpConnectionPool pool{path.addr(), 2, handler, options};
    EXPECT_TRUE(pool.valid());
    int const fd = ::socket(AF_UNIX, SOCK_SEQPACKET, 0);
    auto const addr = path.addr();
    EXPECT_EQ(::connect(fd, addr.sockaddr(), addr.length()), 0);
    pump(pool, 5);
    EXPECT_EQ(handler.accepts.size(), 1U);

    std::array<uint8_t, 4> in{};
    EXPECT_EQ(::send(fd, in.data(), 0, 0), ssize_t{0});
    EXPECT_EQ(::send(fd, in.data(), 0, 0), ssize_t{0});
    ::close(fd);
    auto const eof = pool.read(handler.accepts[0], in);
    EXPECT_TRUE(eof && *eof == 0);
}

TEST(net_tcp_server_local, a_seqpacket_peer_shut_down_for_writing_is_eof)
{
#if !defined(__linux__)
    SKIP("AF_UNIX SOCK_SEQPACKET is Linux-only");
#endif
    LocalPath const path{"seqshut"};
    QuietHandler handler;
    TcpServerOptions options;
    options.unix_seqpacket = true;
    TcpConnectionPool pool{path.addr(), 2, handler, options};
    EXPECT_TRUE(pool.valid());
    int const fd = ::socket(AF_UNIX, SOCK_SEQPACKET, 0);
    auto const addr = path.addr();
    EXPECT_EQ(::connect(fd, addr.sockaddr(), addr.length()), 0);
    pump(pool, 5);
    EXPECT_EQ(handler.accepts.size(), 1U);

    std::array<uint8_t, 4> in{};
    EXPECT_EQ(::shutdown(fd, SHUT_WR), 0);
    auto const eof = pool.read(handler.accepts[0], in);
    EXPECT_TRUE(eof && *eof == 0);
    ::close(fd);
}




TEST(net_tcp_server_local, a_regular_file_at_the_path_is_left_alone)
{
    LocalPath const path{"regular"};
    {
        // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
        std::FILE* f = std::fopen(path.str().c_str(), "wb");
        EXPECT_TRUE(f != nullptr);
        if (f != nullptr) {
            EXPECT_EQ(std::fwrite("keep", 4, 1, f), size_t{1});
            (void)std::fclose(f);
        }
    }

    TcpConnectionPool* pool_ptr = nullptr;
    EchoHandler handler{pool_ptr};
    TcpConnectionPool pool{path.addr(), 2, handler};
    pool_ptr = &pool;
    EXPECT_FALSE(pool.valid());

    // Not a socket, so not ours to delete -- whatever it is, it is still here.
    EXPECT_TRUE(path.exists());
    EXPECT_FALSE(path.is_socket());
}


TEST(net_tcp_server_local, a_dangling_symlink_at_the_path_is_refused)
{
    LocalPath const path{"dangling"};
    std::string const target = path.str() + ".missing";
    (void)::unlink(target.c_str());
    EXPECT_EQ(::symlink(target.c_str(), path.str().c_str()), 0);

    TcpConnectionPool* pool_ptr = nullptr;
    EchoHandler handler{pool_ptr};
    TcpConnectionPool pool{path.addr(), 2, handler};
    pool_ptr = &pool;
    EXPECT_FALSE(pool.valid());

    // Nothing was created where it pointed: bind() does not follow a trailing
    // symlink either, so this one is refused twice over.
    struct stat st{};
    EXPECT_EQ(::lstat(path.str().c_str(), &st), 0);
    EXPECT_TRUE(S_ISLNK(st.st_mode));
    EXPECT_TRUE(::lstat(target.c_str(), &st) != 0);

    (void)::unlink(target.c_str());
}



TEST(net_tcp_server_local, a_value_that_is_not_a_mode_is_refused_before_the_path_is_claimed)
{
    LocalPath const path{"badmode"};
    TcpConnectionPool* pool_ptr = nullptr;
    EchoHandler handler{pool_ptr};
    TcpServerOptions options;
    options.unix_mode = 010000;  // one bit above the mode bits
    TcpConnectionPool pool{path.addr(), 2, handler, options};
    pool_ptr = &pool;
    EXPECT_FALSE(pool.valid());
    // Refused before anything was made: no socket, no lock, no staging.
    EXPECT_FALSE(path.exists());
    EXPECT_FALSE(path.lock_exists());
    EXPECT_EQ(path.staging_leftovers(), 0);
}

TEST(net_tcp_server_local, a_path_whose_directory_is_too_long_to_stage_in_is_refused_and_nothing_is_left)
{
    // A directory name that leaves the socket path two bytes inside
    // sun_path's limit: the path fits, the staged name beside it
    // ("<dir>/.sb<pid>.XXXXXX/s") cannot. The directory itself is made for
    // the test and removed after it.
    std::string const name{"/s.sock"};
    std::string dir{"/tmp/sb_pool_longdir_" + std::to_string(::getpid()) + "_"};
    dir.append(sizeof(sockaddr_un{}.sun_path) - 2 - name.size() - dir.size(), 'x');
    EXPECT_EQ(::mkdir(dir.c_str(), 0700), 0);
    std::string const path = dir + name;
    auto const addr = SocketAddress::local(path);
    EXPECT_TRUE(addr.has_value());

    {
        TcpConnectionPool* pool_ptr = nullptr;
        EchoHandler handler{pool_ptr};
        TcpConnectionPool pool{*addr, 2, handler};
        pool_ptr = &pool;
        EXPECT_FALSE(pool.valid());
        struct stat st{};
        EXPECT_TRUE(::lstat(path.c_str(), &st) != 0);
        EXPECT_EQ(LocalPath::count_staging_leftovers(path), 0);
    }
    // The lock went with the pool; the directory is empty again.
    EXPECT_EQ(::rmdir(dir.c_str()), 0);
}

/// Hold a pool's lock file the way a second instance of ours that has
/// claimed the path but not yet listened does.
class PathClaimHolder
{
  public:
    explicit PathClaimHolder(std::string const& lock_path)
        : fd_{::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600)}
    {
        if (fd_ >= 0 && ::flock(fd_, LOCK_EX | LOCK_NB) < 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }
    ~PathClaimHolder()
    {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    PathClaimHolder(PathClaimHolder const&) = delete;
    PathClaimHolder(PathClaimHolder&&) = delete;
    auto operator=(PathClaimHolder const&) -> PathClaimHolder& = delete;
    auto operator=(PathClaimHolder&&) -> PathClaimHolder& = delete;

    [[nodiscard]] auto holding() const -> bool { return fd_ >= 0; }

  private:
    int fd_{-1};
};





