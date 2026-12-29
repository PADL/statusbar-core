#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file realtime_trace_backend.hpp
/// @brief What captures a trace of the system when a tripwire fires, if anything does.
///
/// Tracing costs time on the threads it watches and changes settings of the whole system, so a
/// build has none unless STATUSBAR_REALTIME_TRACE says ftrace, and a program of such a build traces
/// only when TraceConfig::enable_tracing is set. A tripwire fires and is reported either way.

#include <string>

namespace statusbar::realtime {

struct TraceConfig;

/// How starting to trace went.
struct TraceStarted
{
    bool ok{false};
    bool snapshot_supported{false};
};

/// Result of a capture operation
struct TraceCaptureResult
{
    bool success{false};           ///< True if trace data was captured and saved
    bool tracing_disabled{false};  ///< True if tracing was disabled (intentionally skipped)
    std::string output_file{};     ///< Path to the output file (if success)
};

/// One way to trace.
struct TraceBackend
{
    bool available;  ///< false: it cannot trace, and does nothing
    auto (*switch_off)(TraceConfig const&) -> void;
    auto (*start)(TraceConfig const&) -> TraceStarted;
    auto (*capture)(TraceConfig const&, bool snapshot_supported, std::string const& reason) -> TraceCaptureResult;
};

/// Traces nothing and touches nothing.
[[nodiscard]] auto no_trace_backend() noexcept -> TraceBackend const&;

/// The Linux kernel's ftrace. switch_off() stops a tracer that an earlier run left on.
[[nodiscard]] auto ftrace_backend() noexcept -> TraceBackend const&;

/// The one this build was configured with (STATUSBAR_REALTIME_TRACE).
[[nodiscard]] auto chosen_trace_backend() noexcept -> TraceBackend const&;

}  // namespace statusbar::realtime
