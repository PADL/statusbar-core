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

[[nodiscard]] auto set_pipe_flags(int const fd) noexcept -> bool
{
    return (::fcntl(fd, F_SETFD, FD_CLOEXEC) == 0) && set_nonblocking(fd).has_value();
}

}  // namespace

auto NotificationPipe::create() noexcept -> NotificationPipe
{
    NotificationPipe pipe;
    std::array<int, 2> fds{-1, -1};
    if (::pipe(fds.data()) != 0) {
        return pipe;
    }
    pipe.read_fd_ = std::get<0>(fds);
    pipe.write_fd_ = std::get<1>(fds);
    if (!set_pipe_flags(pipe.read_fd_) || !set_pipe_flags(pipe.write_fd_)) {
        pipe.close();
    }
    return pipe;
}

}  // namespace statusbar::net
