// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// NotificationPipe::create() from pipe2(), which makes both ends with their flags set:
/// STATUSBAR_NOTIFICATION_PIPE=pipe2 (statusbar/net/CMakeLists.txt).

#include "statusbar/net/net_notify.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <array>

namespace statusbar::net {

auto NotificationPipe::create() noexcept -> NotificationPipe
{
    NotificationPipe pipe;
    std::array<int, 2> fds{-1, -1};
    if (::pipe2(fds.data(), O_CLOEXEC | O_NONBLOCK) != 0) {
        pipe.open_error_ = errno_code();
        return pipe;
    }
    pipe.read_fd_ = std::get<0>(fds);
    pipe.write_fd_ = std::get<1>(fds);
    return pipe;
}

}  // namespace statusbar::net
