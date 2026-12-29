// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// STATUSBAR_REALTIME_TRACE=ftrace.

#include "statusbar/realtime/realtime_trace_backend.hpp"

namespace statusbar::realtime {

auto chosen_trace_backend() noexcept -> TraceBackend const&
{
    return ftrace_backend();
}

}  // namespace statusbar::realtime
