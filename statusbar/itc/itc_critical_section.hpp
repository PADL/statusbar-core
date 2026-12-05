#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// A short critical section: a few instructions that must not interleave with
/// the same section on another thread, nor, where the platform's form can
/// promise it, with an interrupt. itc_atomic64_lock.cpp takes it around each
/// 64-bit atomic operation; anything as short may take it too.
///
/// There is one section for the whole program, so it is for work measured in
/// instructions: no blocking call, no allocation, no other lock inside it.
///
/// The build chooses the form (STATUSBAR_CRITICAL_SECTION in
/// cmake/platform_choices.cmake):
/// - std, a mutex (itc_critical_section.cpp);
/// - zephyr, a kernel spinlock, which on one core masks interrupts, so an
///   interrupt handler may enter the section too
///   (itc_critical_section_zephyr.cpp).

#include <cstdint>

namespace statusbar::itc {

/// What leaving the section needs from entering it: the interrupt state a
/// Zephyr spinlock saved, nothing for a mutex.
struct CriticalSectionKey
{
    intptr_t value = 0;
};

[[nodiscard]] auto enter_critical_section() noexcept -> CriticalSectionKey;
void leave_critical_section(CriticalSectionKey key) noexcept;

/// The section, held for the guard's scope.
class CriticalSectionGuard
{
  public:
    CriticalSectionGuard() noexcept
        : key_{enter_critical_section()}
    {}
    ~CriticalSectionGuard() { leave_critical_section(key_); }

    CriticalSectionGuard(CriticalSectionGuard const&) = delete;
    CriticalSectionGuard(CriticalSectionGuard&&) = delete;
    CriticalSectionGuard& operator=(CriticalSectionGuard const&) = delete;
    CriticalSectionGuard& operator=(CriticalSectionGuard&&) = delete;

  private:
    CriticalSectionKey key_;
};

}  // namespace statusbar::itc
