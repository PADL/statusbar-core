#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// STATUSBAR_COUNTER_BITS=64, the default (cmake/platform_choices.cmake):
/// itc::Count is 64 bits. Include itc_counter.hpp, not this.

#include <cstdint>

namespace statusbar::itc {

using Count = uint64_t;

}  // namespace statusbar::itc
