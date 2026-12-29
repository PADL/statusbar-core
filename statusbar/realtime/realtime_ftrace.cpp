// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Tracing by the Linux kernel's ftrace, through the files of tracefs. A program holds this code only
/// where something in it asks for ftrace_backend(): the build's choice (STATUSBAR_REALTIME_TRACE),
/// or a test.

#include "statusbar/realtime/realtime_trace_backend.hpp"
#include "statusbar/realtime/realtime_tripwire.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cstdio>
#include <print>
#include <string>
#include <string_view>

namespace statusbar::realtime {

namespace {

/// The path of a tracefs file under the configured root.
auto tracefs_path(TraceConfig const& cfg, std::string const& leaf) -> std::string
{
    return cfg.tr_root + "/" + leaf;
}

/// Write text to a tracefs file under the configured root.
auto write_tracefs(TraceConfig const& cfg, std::string const& leaf, std::string_view text) -> bool
{
    return detail::write_text(tracefs_path(cfg, leaf).c_str(), text);
}

/// Disable tracing and set tracer to nop (no-op) for zero overhead
auto switch_tracing_off(TraceConfig const& cfg) -> void
{
    (void)write_tracefs(cfg, "tracing_on", "0\n");
    (void)write_tracefs(cfg, "current_tracer", "nop\n");
}

/// The tracing_cpumask bit of the configured CPU.
///
/// cpu mask: bit cpu -> hex
/// CPU3 => 0x8. Clamp to [0, 31] so we never invoke UB by shifting
/// past the width of `unsigned`. CPUs >= 32 require comma-separated
/// bitmask groups in /sys/.../tracing_cpumask, which this code path
/// doesn't generate — better to refuse than to emit a malformed mask.
auto cpu_mask(TraceConfig const& cfg) noexcept -> unsigned
{
    int const cpu_bit = ((cfg.cpu < 0) || (cfg.cpu > 31)) ? 0 : cfg.cpu;
    return 1U << static_cast<unsigned>(cpu_bit);
}

/// The CPU mask as tracing_cpumask takes it: hex, then a newline.
auto cpu_mask_hex(TraceConfig const& cfg) -> std::string
{
    char mask_hex[64];
    std::snprintf(mask_hex, sizeof(mask_hex), "%x\n", cpu_mask(cfg));
    return mask_hex;
}

/// Stop tracing, then set the CPU mask, the buffer size and the tracer.
///
/// Always use the wake latency tracer (wakeup_rt) during operation.
/// The duration_tracer (function_graph) has too much overhead for realtime use.
/// If duration threshold trips, we capture what we can from the wake latency tracer.
auto configure_tracer(TraceConfig const& cfg) -> bool
{
    bool ok = true;
    ok &= write_tracefs(cfg, "tracing_on", "0\n");
    ok &= write_tracefs(cfg, "tracing_cpumask", cpu_mask_hex(cfg));
    ok &= write_tracefs(cfg, "buffer_size_kb", (std::to_string(cfg.buffer_kb) + "\n"));
    ok &= write_tracefs(cfg, "current_tracer", (cfg.tracer + "\n"));
    return ok;
}

/// Enable function tracing within latency tracers for more detail
auto set_trace_options(TraceConfig const& cfg) -> void
{
    std::string const trace_options = tracefs_path(cfg, "trace_options");
    (void)detail::write_text(trace_options.c_str(), "funcgraph-tail\n");  // Show function graph tails
    (void)detail::write_text(trace_options.c_str(), "funcgraph-proc\n");  // Show process names
    (void)detail::write_text(trace_options.c_str(), "latency-format\n");  // Use latency format
}

/// Clear what an earlier run left: the trace buffer, the max latency
/// counter and the snapshot.
/// \return false if the trace buffer could not be cleared.
auto clear_trace(TraceConfig const& cfg) -> bool
{
    // clear trace buffer
    bool const ok = write_tracefs(cfg, "trace", "\n");

    // Reset max latency counter (critical for wakeup_rt tracer)
    // Without this, the tracer only updates when it sees a NEW max latency
    (void)write_tracefs(cfg, "tracing_max_latency", "0\n");

    // clear snapshot if supported
    std::string const snap_clear = tracefs_path(cfg, "snapshot_clear");
    if (detail::file_exists(snap_clear.c_str())) {
        (void)detail::write_text(snap_clear.c_str(), "1\n");
    }
    return ok;
}

/// baseline proc snapshots
auto save_baseline_proc_state(TraceConfig const& cfg) -> void
{
    detail::save_file("/proc/interrupts", cfg.out_dir + "/rt_interrupts_baseline.txt");
    detail::save_file("/proc/softirqs", cfg.out_dir + "/rt_softirqs_baseline.txt");
}

/// Configure the tracer, clear what an earlier run left, save the baseline
/// proc snapshots, and then turn tracing on.
/// \return false if a write that tracing depends on failed.
auto begin_tracing(TraceConfig const& cfg) -> bool
{
    bool ok = configure_tracer(cfg);
    set_trace_options(cfg);
    ok &= clear_trace(cfg);
    save_baseline_proc_state(cfg);
    ok &= write_tracefs(cfg, "tracing_on", "1\n");
    return ok;
}

/// Print the tracer setup that was asked for.
auto print_setup(std::FILE* f, TraceConfig const& cfg) -> void
{
    std::println(f, "TraceController setup:");
    std::println(f, "  active_tracer: {} (always use wake tracer for low overhead)", cfg.tracer);
    std::println(f, "  duration_threshold_ns: {}", cfg.tripwire_duration_threshold_ns);
    std::println(f, "  cpu: {} (mask: {:#x})", cfg.cpu, cpu_mask(cfg));
    std::println(f, "  buffer_kb: {}", cfg.buffer_kb);
    std::println(f, "  tracefs: {}", cfg.tr_root);
}

/// Print how the setup went.
auto print_setup_outcome(std::FILE* f, bool snapshot_supported, bool ok) -> void
{
    std::println(f, "  snapshot_supported: {}", snapshot_supported ? "yes" : "no");
    std::println(f, "  configuration: {}", ok ? "SUCCESS" : "FAILED");
    std::println(f, "");
}

/// Read back current tracer to verify
auto print_current_tracer(std::FILE* f, TraceConfig const& cfg) -> void
{
    std::string current_tracer;
    if (detail::read_all(tracefs_path(cfg, "current_tracer").c_str(), current_tracer)) {
        std::print(f, "Current tracer: {}", current_tracer);
    } else {
        std::println(f, "ERROR: Cannot read current_tracer (permission denied?)");
    }
}

/// Log diagnostic information to help debug trace capture issues
auto write_setup_log(TraceConfig const& cfg, bool snapshot_supported, bool ok) -> void
{
    if (auto* f = std::fopen((cfg.out_dir + "/rt_trace_setup.log").c_str(), "w"); f) {
        print_setup(f, cfg);
        print_setup_outcome(f, snapshot_supported, ok);
        print_current_tracer(f, cfg);
        std::fclose(f);
    }
}

/// Write marker so you can find the event in the trace, then stop tracing
/// to freeze buffers.
auto freeze_trace(TraceConfig const& cfg, std::string const& reason) -> void
{
    (void)write_tracefs(cfg, "trace_marker", reason + "\n");
    (void)write_tracefs(cfg, "tracing_on", "0\n");
}

/// Copy a tracefs file to an output file, when it can be read and is not
/// empty, and record the output file in the result.
auto save_trace_text(std::string const& source, std::string const& output_path, TraceCaptureResult& result) -> void
{
    std::string data;
    if (detail::read_all(source.c_str(), data) && (!data.empty())) {
        int const fd = ::open(output_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            (void)detail::write_all(fd, data);
            ::close(fd);
            result.success = true;
            result.output_file = output_path;
        }
    }
}

/// Trigger snapshot if supported; otherwise dump current trace buffer
auto save_trace(TraceConfig const& cfg, bool snapshot_supported) -> TraceCaptureResult
{
    TraceCaptureResult result;
    std::string const snapshot = tracefs_path(cfg, "snapshot");
    if (snapshot_supported && detail::file_exists(snapshot.c_str())) {
        // Many kernels snapshot on write "1"
        (void)detail::write_text(snapshot.c_str(), "1\n");

        // Try to save snapshot - check if it worked
        save_trace_text(snapshot, cfg.out_dir + "/rt_snapshot.txt", result);
    }
    if (!result.success) {
        // Fallback to trace buffer
        save_trace_text(tracefs_path(cfg, "trace"), cfg.out_dir + "/rt_trace.txt", result);
    }
    return result;
}

/// dump proc state at event
auto save_proc_state_at_event(TraceConfig const& cfg) -> void
{
    detail::save_file("/proc/interrupts", cfg.out_dir + "/rt_interrupts_at_event.txt");
    detail::save_file("/proc/softirqs", cfg.out_dir + "/rt_softirqs_at_event.txt");
}

/// Log capture results
auto log_capture(TraceConfig const& cfg, std::string const& reason, TraceCaptureResult const& result) -> void
{
    if (auto* f = std::fopen((cfg.out_dir + "/rt_late.log").c_str(), "a"); f) {
        std::println(f, "{}", reason);
        if (result.success) {
            std::println(f, "  -> Trace captured successfully: {}", result.output_file);
        } else {
            std::println(f, "  -> WARNING: Failed to capture trace (check permissions and tracer status)");
        }
        std::fclose(f);
    }
}

auto start_ftrace(TraceConfig const& cfg) -> TraceStarted
{
    bool const ok = begin_tracing(cfg);
    bool const snapshot_supported = detail::file_exists(tracefs_path(cfg, "snapshot").c_str());
    write_setup_log(cfg, snapshot_supported, ok);
    return {.ok = ok, .snapshot_supported = snapshot_supported};
}

auto capture_ftrace(TraceConfig const& cfg, bool const snapshot_supported, std::string const& reason) -> TraceCaptureResult
{
    freeze_trace(cfg, reason);
    TraceCaptureResult result = save_trace(cfg, snapshot_supported);
    save_proc_state_at_event(cfg);
    log_capture(cfg, reason, result);
    return result;
}

}  // namespace

auto ftrace_backend() noexcept -> TraceBackend const&
{
    static constexpr TraceBackend FTRACE{
        .available = true, .switch_off = switch_tracing_off, .start = start_ftrace, .capture = capture_ftrace};
    return FTRACE;
}

}  // namespace statusbar::realtime
