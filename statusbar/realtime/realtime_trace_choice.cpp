// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// STATUSBAR_REALTIME_TRACE=none, the default.

#include "statusbar/realtime/realtime_trace_backend.hpp"

namespace statusbar::realtime {

auto chosen_trace_backend() noexcept -> TraceBackend const&
{
    return no_trace_backend();
}

}  // namespace statusbar::realtime
