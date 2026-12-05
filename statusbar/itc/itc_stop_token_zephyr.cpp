// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// StopToken on Zephyr, whose standard library is built without threads:
/// no std::mutex, no std::condition_variable (STATUSBAR_STOP_TOKEN=zephyr in
/// cmake/platform_choices.cmake). It needs CONFIG_EVENTS.

#include "statusbar/itc/itc_stop_token.hpp"

#include <cstdint>
#include <memory>
#include <new>

#include <zephyr/kernel.h>

namespace statusbar::itc {

namespace {

constexpr uint32_t STOP_EVENT = 1U;

}  // namespace

/// A kernel event. request_stop() posts its one bit, and a posted bit stays
/// set, so every waiter wakes, and a waiter that starts after the post
/// returns at once: no wake is lost between checking the flag and waiting.
class StopToken::Waker
{
  public:
    Waker() noexcept { k_event_init(&event); }

    k_event event{};
};

StopToken::StopToken() noexcept
{
    static_assert(sizeof(Waker) <= WAKER_STORAGE_SIZE, "StopToken::WAKER_STORAGE_SIZE is too small for this platform");
    static_assert(alignof(Waker) <= alignof(std::max_align_t), "StopToken::Waker needs more alignment than its storage has");
    std::construct_at(static_cast<Waker*>(static_cast<void*>(waker_storage_.data())));
}

StopToken::~StopToken()
{
    std::destroy_at(&waker());
}

auto StopToken::waker() const noexcept -> Waker&
{
    return *std::launder(static_cast<Waker*>(static_cast<void*>(waker_storage_.data())));
}

void StopToken::request_stop() noexcept
{
    flag_.test_and_set(std::memory_order_release);
    (void)k_event_post(&waker().event, STOP_EVENT);
}

void StopToken::signal_set() noexcept
{
    // The same contract as on a POSIX system: the flag only.
    flag_.test_and_set(std::memory_order_release);
}

auto StopToken::stop_requested() const noexcept -> bool
{
    return flag_.test(std::memory_order_acquire);
}

auto StopToken::wait_for_stop_ns(std::chrono::nanoseconds const timeout) const noexcept -> bool
{
    if (!flag_.test(std::memory_order_acquire) && timeout.count() > 0) {
        (void)k_event_wait(&waker().event, STOP_EVENT, false, K_NSEC(timeout.count()));
    }
    return flag_.test(std::memory_order_acquire);
}

auto install_stop_signal() noexcept -> StopToken&
{
    // Zephyr has no POSIX signals to install.
    static StopToken instance;
    return instance;
}

}  // namespace statusbar::itc
