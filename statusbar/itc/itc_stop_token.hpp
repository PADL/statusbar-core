#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Cooperative stop signal for "please stop" coordination across
/// threads, including from POSIX signal handlers. Bundles a
/// signal-safe atomic flag with the platform's way of waking sleeping
/// waiters, so they wake immediately on stop instead of polling.
///
/// Replaces the bare `std::atomic_flag` / `std::atomic<bool>*`
/// patterns previously scattered across the codebase.
///
/// The waking side is chosen by the build (STATUSBAR_STOP_TOKEN in
/// cmake/platform_choices.cmake): a mutex and a condition variable where
/// the standard library has threads (itc_stop_token.cpp), a kernel
/// event on Zephyr (itc_stop_token_zephyr.cpp). The chosen file builds its
/// waker in the storage this class holds, so this header names neither and
/// nothing is allocated.

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>

namespace statusbar::itc {

class StopToken
{
  public:
    StopToken() noexcept;
    ~StopToken();

    StopToken(StopToken const&) = delete;
    StopToken(StopToken&&) = delete;
    StopToken& operator=(StopToken const&) = delete;
    StopToken& operator=(StopToken&&) = delete;

    /// Request a stop. Sets the underlying atomic flag AND wakes
    /// any waiters immediately. Idempotent. NOT signal-safe — call
    /// signal_set() from signal handlers instead.
    void request_stop() noexcept;

    /// Signal-handler-safe variant: sets the underlying atomic flag
    /// only, without waking waiters. Waiters wake on their next
    /// wait_for_stop timeout, or earlier if any regular thread
    /// subsequently calls request_stop().
    void signal_set() noexcept;

    /// Non-blocking check. Race-free for any thread.
    [[nodiscard]] auto stop_requested() const noexcept -> bool;

    /// Wait until stop is requested or `timeout` elapses. Returns
    /// true if stop was requested, false on timeout. Multiple
    /// waiters may call concurrently; all are woken on
    /// request_stop().
    template <typename Rep, typename Period>
    [[nodiscard]] auto wait_for_stop(std::chrono::duration<Rep, Period> timeout) const noexcept -> bool
    {
        return wait_for_stop_ns(std::chrono::duration_cast<std::chrono::nanoseconds>(timeout));
    }

  private:
    /// The platform's waking side, defined by the platform's source file.
    class Waker;

    /// Room for any platform's Waker; each platform's source file checks
    /// that its own fits.
    static constexpr std::size_t WAKER_STORAGE_SIZE = 128;

    [[nodiscard]] auto wait_for_stop_ns(std::chrono::nanoseconds timeout) const noexcept -> bool;
    [[nodiscard]] auto waker() const noexcept -> Waker&;

    std::atomic_flag flag_;
    alignas(std::max_align_t) mutable std::array<std::byte, WAKER_STORAGE_SIZE> waker_storage_{};
};

/// Install SIGINT/SIGTERM handlers that call signal_set() on a
/// process-static StopToken; SIGPIPE is ignored. Returns a reference
/// to the static token. Idempotent across multiple calls. A platform
/// without POSIX signals installs nothing and returns the token.
[[nodiscard]] auto install_stop_signal() noexcept -> StopToken&;

}  // namespace statusbar::itc
