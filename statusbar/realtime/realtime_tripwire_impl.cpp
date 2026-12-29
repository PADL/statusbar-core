// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Implementation of large non-template functions extracted from realtime_tripwire.hpp

#include "statusbar/realtime/realtime_tripwire.hpp"
#include "statusbar/status/catch_or_status.hpp"

namespace statusbar::realtime {

namespace {

/// The options that say what is traced and where its files are.
auto add_tracer_specs(statusbar::args::ArgumentSpecs& specs, TraceConfig& config) -> void
{
    specs.add<std::string>(
        "tracer", "Tracer for wake latency trips (wakeup_rt, preemptirqsoff)", config.tracer, [&](auto v) -> void {
            config.tracer = std::move(v);
        });
    specs.add<std::string>(
        "duration_tracer", "Tracer for duration trips (function_graph, function)", config.duration_tracer, [&](auto v) -> void {
            config.duration_tracer = std::move(v);
        });
    specs.add<int>("cpu", "CPU to trace", config.cpu, [&](auto v) -> void { config.cpu = v; });
    specs.add<int>("buffer_kb", "Trace buffer size in KB", config.buffer_kb, [&](auto v) -> void { config.buffer_kb = v; });
    specs.add<std::string>(
        "out_dir", "Directory for trace output files", config.out_dir, [&](auto v) -> void { config.out_dir = std::move(v); });
    specs.add<std::string>("tr_root", "Tracefs root path", config.tr_root, [&](auto v) -> void { config.tr_root = std::move(v); });
}

/// The options that say when the tripwire fires and whether that captures a trace.
auto add_tripwire_specs(statusbar::args::ArgumentSpecs& specs, TraceConfig& config) -> void
{
    specs.add<int64_t>(
        "tripwire_threshold_ns",
        "Tripwire threshold for wake latency in nanoseconds",
        config.tripwire_threshold_ns,
        [&](auto v) -> void { config.tripwire_threshold_ns = v; });
    specs.add<int64_t>(
        "tripwire_duration_threshold_ns",
        "Tripwire threshold for callback duration in nanoseconds (0=disabled)",
        config.tripwire_duration_threshold_ns,
        [&](auto v) -> void { config.tripwire_duration_threshold_ns = v; });
    specs.add<bool>(
        "enable_tracing",
        "Capture a kernel trace when the tripwire fires (only in a build with STATUSBAR_REALTIME_TRACE=ftrace)",
        config.enable_tracing,
        [&](auto v) -> void { config.enable_tracing = v; });
}

}  // namespace

auto build_trace_arg_specs(TraceConfig& config) -> statusbar::args::ArgumentSpecs
{
    statusbar::args::ArgumentSpecs specs;
    add_tracer_specs(specs, config);
    add_tripwire_specs(specs, config);
    return specs;
}

auto monitor_tripwire(
    TraceController& controller,
    Tripwire& tripwire,
    statusbar::itc::StopToken* shutdown_token,
    std::atomic<bool>* running_flag,
    int poll_interval_us) -> std::thread
{
    return std::thread([&controller, &tripwire, shutdown_token, running_flag, poll_interval_us]() -> void {
        // `run_guarded`'s label names the thread in our own diagnostics; this
        // names it for top -H, perf and a core dump, which is where a missed
        // deadline is usually being investigated from.
        set_current_thread_name("rt-tripwire");
        // Exception barrier: a thread entry must never let an exception escape
        // (that calls std::terminate and aborts the process). The body is
        // effectively no-throw today, but run_guarded keeps it that way if a
        // future change introduces a throwing call.
        run_guarded("rt tripwire monitor", [&]() -> void {
            // Poll event_ready() (the triple buffer's can_consume) rather
            // than has_fired(): can_consume only flips true after the
            // producer's publish() completes, so the consumed event is
            // always whole — no torn read between the latch and payload.
            while (!tripwire.event_ready()) {
                // Local running flag allows direct stop() without global shutdown
                if ((running_flag != nullptr) && (!running_flag->load(std::memory_order_acquire))) {
                    break;
                }
                // Stop token signals shutdown
                if ((shutdown_token != nullptr) && shutdown_token->stop_requested()) {
                    break;
                }
                ::usleep(static_cast<useconds_t>(poll_interval_us));
            }

            if (!tripwire.event_ready()) {
                return;  // Clean shutdown without the tripwire firing
            }

            TripwireEvent const ev = tripwire.consume_event();

            char buf[256];
            if (ev.fired_on_duration) {
                std::snprintf(
                    buf,
                    sizeof(buf),
                    "rt_duration_exceeded tick=%" PRIu64 " duration_ns=%" PRId64 " duration_us=%.3f",
                    ev.tick,
                    ev.duration_ns,
                    static_cast<double>(ev.duration_ns) / 1000.0);
            } else {
                std::snprintf(
                    buf,
                    sizeof(buf),
                    "rt_late tick=%" PRIu64 " late_ns=%" PRId64 " late_us=%.3f now_ns=%" PRId64 " sched_ns=%" PRId64,
                    ev.tick,
                    ev.late_ns,
                    static_cast<double>(ev.late_ns) / 1000.0,
                    ev.now_ns,
                    ev.sched_ns);
            }

            controller.capture(buf);
        });
    });
}

namespace {

/// Log the reason of an event that left no trace because tracing is
/// disabled.
auto log_untraced_event(TraceConfig const& cfg, std::string const& reason) -> void
{
    if (auto* f = std::fopen((cfg.out_dir + "/rt_late.log").c_str(), "a"); f) {
        std::println(f, "{} (tracing disabled - no trace captured)", reason);
        std::fclose(f);
    }
}

}  // namespace

auto no_trace_backend() noexcept -> TraceBackend const&
{
    static constexpr TraceBackend NONE{
        .available = false,
        .switch_off = [](TraceConfig const&) {},
        .start = [](TraceConfig const&) { return TraceStarted{}; },
        .capture = [](TraceConfig const&, bool, std::string const&) { return TraceCaptureResult{.tracing_disabled = true}; }};
    return NONE;
}

auto TraceController::start() -> bool
{
    if (!cfg_.enable_tracing) {
        backend_.switch_off(cfg_);
        started_ = true;
        return true;
    }
    if (!backend_.available) {
        logging::console().warning(
            "Warning: tracing was asked for and this build has none (STATUSBAR_REALTIME_TRACE=ftrace builds it in)");
        return false;
    }
    return start_backend();
}

auto TraceController::start_backend() -> bool
{
    TraceStarted const started = backend_.start(cfg_);
    tracing_enabled_ = true;
    started_ = started.ok;
    snapshot_supported_ = started.snapshot_supported;
    return started_;
}

auto TraceController::capture(std::string const& reason) const -> CaptureResult
{
    // If tracing is disabled, just log the reason
    if (!tracing_enabled_) {
        log_untraced_event(cfg_, reason);
        return {.tracing_disabled = true};
    }
    return backend_.capture(cfg_, snapshot_supported_, reason);
}

}  // namespace statusbar::realtime
