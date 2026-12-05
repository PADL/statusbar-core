// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The critical section as a mutex (STATUSBAR_CRITICAL_SECTION=std): any
/// platform whose standard library has threads. Not for a signal handler.

#include "statusbar/itc/itc_critical_section.hpp"

#include <mutex>

namespace statusbar::itc {

namespace {

[[nodiscard]] auto section_mutex() noexcept -> std::mutex&
{
    static std::mutex mutex;
    return mutex;
}

}  // namespace

auto enter_critical_section() noexcept -> CriticalSectionKey
{
    section_mutex().lock();
    return CriticalSectionKey{};
}

void leave_critical_section(CriticalSectionKey /*key*/) noexcept
{
    section_mutex().unlock();
}

}  // namespace statusbar::itc
