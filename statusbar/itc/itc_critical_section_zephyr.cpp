// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The critical section as a Zephyr kernel spinlock
/// (STATUSBAR_CRITICAL_SECTION=zephyr). On one core a spinlock masks
/// interrupts, so threads and interrupt handlers may both enter it.

#include "statusbar/itc/itc_critical_section.hpp"

#include <zephyr/spinlock.h>

namespace statusbar::itc {

namespace {

k_spinlock section_lock{};

}  // namespace

auto enter_critical_section() noexcept -> CriticalSectionKey
{
    return CriticalSectionKey{.value = k_spin_lock(&section_lock).key};
}

void leave_critical_section(CriticalSectionKey const key) noexcept
{
    k_spin_unlock(&section_lock, k_spinlock_key_t{.key = static_cast<int>(key.value)});
}

}  // namespace statusbar::itc
