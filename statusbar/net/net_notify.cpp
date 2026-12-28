// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// NotificationPipe::create() from pipe() and fcntl():
/// STATUSBAR_NOTIFICATION_PIPE=fcntl (statusbar/net/CMakeLists.txt).

#include "statusbar/net/net_notify.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <array>

namespace statusbar::net {

namespace {

[[nodiscard]] auto set_pipe_flags(int const fd) noexcept -> Status
{
    if (::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        return failure(errno_code());
    }
    return set_nonblocking(fd);
}

[[nodiscard]] auto set_both_flags(std::array<int, 2> const& fds) noexcept -> Status
{
    if (auto const flagged = set_pipe_flags(std::get<0>(fds)); !flagged) {
        return flagged;
    }
    return set_pipe_flags(std::get<1>(fds));
}

/// A pipe with both flags on both ends, in @p fds; no descriptor is left open when it fails.
[[nodiscard]] auto open_pipe(std::array<int, 2>& fds) noexcept -> Status
{
    if (::pipe(fds.data()) != 0) {
        return failure(errno_code());
    }
    auto const flagged = set_both_flags(fds);
    if (!flagged) {
        ::close(std::get<0>(fds));
        ::close(std::get<1>(fds));
    }
    return flagged;
}

}  // namespace

auto NotificationPipe::create() noexcept -> NotificationPipe
{
    NotificationPipe pipe;
    std::array<int, 2> fds{-1, -1};
    if (auto const opened = open_pipe(fds); !opened) {
        pipe.open_error_ = opened.error();
        return pipe;
    }
    pipe.read_fd_ = std::get<0>(fds);
    pipe.write_fd_ = std::get<1>(fds);
    return pipe;
}

}  // namespace statusbar::net
