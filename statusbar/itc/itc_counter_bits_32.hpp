#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// STATUSBAR_COUNTER_BITS=32 (cmake/platform_choices.cmake): itc::Count is
/// 32 bits, so a counter is a plain 32-bit atomic on a processor without
/// 64-bit atomics. Include itc_counter.hpp, not this.

#include <cstdint>

namespace statusbar::itc {

using Count = uint32_t;

}  // namespace statusbar::itc
