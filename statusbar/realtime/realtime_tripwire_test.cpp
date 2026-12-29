// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/realtime/realtime.hpp"
#include "statusbar/test/test.hpp"
#include "statusbar/test/test_temp_dir.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <string>
#include <thread>

using namespace statusbar::realtime;

//
// Tests: Tripwire - Construction and initial state
//

TEST(tripwire_construct, default_thresholds)
{
    Tripwire tripwire;

    EXPECT_EQ(tripwire.threshold_ns, 30000);       // Default 30us
    EXPECT_EQ(tripwire.duration_threshold_ns, 0);  // Disabled by default
    EXPECT_FALSE(tripwire.has_fired());
}

TEST(tripwire_construct, custom_thresholds)
{
    Tripwire tripwire{.threshold_ns = 50000, .duration_threshold_ns = 100000};

    EXPECT_EQ(tripwire.threshold_ns, 50000);
    EXPECT_EQ(tripwire.duration_threshold_ns, 100000);
    EXPECT_FALSE(tripwire.has_fired());
}

//
// Tests: Tripwire - observe() wake latency detection
//

TEST(tripwire_observe, below_threshold_no_fire)
{
    Tripwire tripwire{.threshold_ns = 30000};

    // Wake 29us late - should not fire
    tripwire.observe(1, 1000000, 1029000);

    EXPECT_FALSE(tripwire.has_fired());
}

TEST(tripwire_observe, at_threshold_no_fire)
{
    Tripwire tripwire{.threshold_ns = 30000};

    // Wake exactly 30us late - should not fire (threshold is exclusive)
    tripwire.observe(1, 1000000, 1030000);

    EXPECT_FALSE(tripwire.has_fired());
}

TEST(tripwire_observe, above_threshold_fires)
{
    Tripwire tripwire{.threshold_ns = 30000};

    // Wake 31us late - should fire
    tripwire.observe(1, 1000000, 1031000);

    EXPECT_TRUE(tripwire.has_fired());
    EXPECT_FALSE(tripwire.was_duration_trip());
    EXPECT_EQ(tripwire.late_ns(), 31000);
    EXPECT_EQ(tripwire.tick(), 1U);
    EXPECT_EQ(tripwire.sched_ns(), 1000000);
    EXPECT_EQ(tripwire.now_ns(), 1031000);
}

TEST(tripwire_observe, early_wake_no_fire)
{
    Tripwire tripwire{.threshold_ns = 30000};

    // Wake 10us early - should not fire (negative latency)
    tripwire.observe(1, 1000000, 990000);

    EXPECT_FALSE(tripwire.has_fired());
}

TEST(tripwire_observe, only_first_fire_recorded)
{
    Tripwire tripwire{.threshold_ns = 30000};

    // First violation
    tripwire.observe(1, 1000000, 1040000);  // 40us late

    EXPECT_TRUE(tripwire.has_fired());
    EXPECT_EQ(tripwire.late_ns(), 40000);
    EXPECT_EQ(tripwire.tick(), 1U);

    // Second violation should not update values
    tripwire.observe(2, 2000000, 2100000);  // 100us late

    EXPECT_TRUE(tripwire.has_fired());
    EXPECT_EQ(tripwire.late_ns(), 40000);  // Still first value
    EXPECT_EQ(tripwire.tick(), 1U);        // Still first tick
}

//
// Tests: Tripwire - observe_duration() callback duration detection
//

TEST(tripwire_duration, disabled_no_fire)
{
    Tripwire tripwire{.duration_threshold_ns = 0};  // Disabled

    // Even a very long duration should not fire when disabled
    tripwire.observe_duration(1, 1000000000);

    EXPECT_FALSE(tripwire.has_fired());
}

TEST(tripwire_duration, below_threshold_no_fire)
{
    Tripwire tripwire{.duration_threshold_ns = 100000};

    // 50us duration - should not fire
    tripwire.observe_duration(1, 50000);

    EXPECT_FALSE(tripwire.has_fired());
}

TEST(tripwire_duration, above_threshold_fires)
{
    Tripwire tripwire{.duration_threshold_ns = 100000};

    // 150us duration - should fire
    tripwire.observe_duration(1, 150000);

    EXPECT_TRUE(tripwire.has_fired());
    EXPECT_TRUE(tripwire.was_duration_trip());
    EXPECT_EQ(tripwire.duration_ns(), 150000);
    EXPECT_EQ(tripwire.tick(), 1U);
}

//
// Tests: Tripwire - reset() and trigger()
//

TEST(tripwire_reset, clears_fired_state)
{
    Tripwire tripwire{.threshold_ns = 30000};

    // Fire the tripwire
    tripwire.observe(1, 1000000, 1050000);
    EXPECT_TRUE(tripwire.has_fired());

    // Reset
    tripwire.reset();

    EXPECT_FALSE(tripwire.has_fired());
    EXPECT_EQ(tripwire.late_ns(), 0);
    EXPECT_EQ(tripwire.tick(), 0U);
}

TEST(tripwire_reset, can_fire_again)
{
    Tripwire tripwire{.threshold_ns = 30000};

    // Fire and reset
    tripwire.observe(1, 1000000, 1050000);
    tripwire.reset();

    // Fire again
    tripwire.observe(2, 2000000, 2060000);  // 60us late

    EXPECT_TRUE(tripwire.has_fired());
    EXPECT_EQ(tripwire.late_ns(), 60000);
    EXPECT_EQ(tripwire.tick(), 2U);
}

TEST(tripwire_trigger, manual_trigger)
{
    Tripwire tripwire;

    EXPECT_FALSE(tripwire.has_fired());

    tripwire.trigger();

    EXPECT_TRUE(tripwire.has_fired());
}

//
// Tests: Tripwire - TripwireEvent triple-buffer channel
//

TEST(tripwire_event, not_ready_before_fire)
{
    Tripwire tripwire{.threshold_ns = 30000};

    EXPECT_FALSE(tripwire.event_ready());
}

TEST(tripwire_event, ready_after_wake_fire_with_coherent_payload)
{
    Tripwire tripwire{.threshold_ns = 30000};

    tripwire.observe(7, 1000000, 1100000);  // 100us late

    EXPECT_TRUE(tripwire.event_ready());

    TripwireEvent const ev = tripwire.consume_event();
    EXPECT_FALSE(ev.fired_on_duration);
    EXPECT_EQ(ev.tick, 7U);
    EXPECT_EQ(ev.late_ns, 100000);
    EXPECT_EQ(ev.now_ns, 1100000);
    EXPECT_EQ(ev.sched_ns, 1000000);
    EXPECT_EQ(ev.duration_ns, 0);
}

TEST(tripwire_event, ready_after_duration_fire_with_coherent_payload)
{
    Tripwire tripwire{.duration_threshold_ns = 100000};

    tripwire.observe_duration(42, 150000);  // 150us duration

    EXPECT_TRUE(tripwire.event_ready());

    TripwireEvent const ev = tripwire.consume_event();
    EXPECT_TRUE(ev.fired_on_duration);
    EXPECT_EQ(ev.tick, 42U);
    EXPECT_EQ(ev.duration_ns, 150000);
    EXPECT_EQ(ev.late_ns, 0);
}

TEST(tripwire_event, consume_advances_past_event)
{
    Tripwire tripwire{.threshold_ns = 30000};

    tripwire.observe(1, 1000000, 1050000);
    EXPECT_TRUE(tripwire.event_ready());

    (void)tripwire.consume_event();

    // Nothing published since the consume - no longer ready.
    EXPECT_FALSE(tripwire.event_ready());
}

TEST(tripwire_event, manual_trigger_publishes_event)
{
    Tripwire tripwire;

    tripwire.trigger();

    EXPECT_TRUE(tripwire.event_ready());
    TripwireEvent const ev = tripwire.consume_event();
    EXPECT_EQ(ev.tick, 0U);
    EXPECT_FALSE(ev.fired_on_duration);
}

TEST(tripwire_event, threaded_publish_consume_is_coherent)
{
    // Exercise the RT-producer -> monitor-consumer split many times.
    // If the migration were torn-read-prone, a consumer could observe
    // a half-written event; the triple buffer guarantees it cannot.
    constexpr uint64_t k_tick = 0xABCDEF12U;
    constexpr int64_t k_sched = 1'000'000;
    constexpr int64_t k_now = 1'100'000;  // 100us late

    for (int iter = 0; iter < 200; ++iter) {
        Tripwire tripwire{.threshold_ns = 30000};
        std::atomic<bool> go{false};

        std::thread producer{[&]() noexcept {
            while (!go.load(std::memory_order_acquire)) {
            }
            tripwire.observe(k_tick, k_sched, k_now);
        }};

        go.store(true, std::memory_order_release);

        while (!tripwire.event_ready()) {
        }
        TripwireEvent const ev = tripwire.consume_event();
        producer.join();

        EXPECT_EQ(ev.tick, k_tick);
        EXPECT_EQ(ev.sched_ns, k_sched);
        EXPECT_EQ(ev.now_ns, k_now);
        EXPECT_EQ(ev.late_ns, k_now - k_sched);
        EXPECT_FALSE(ev.fired_on_duration);
    }
}

//
// Tests: TraceConfig - construction and defaults
//

TEST(trace_config, defaults)
{
    TraceConfig config;

    EXPECT_EQ(config.tracer, "wakeup_rt");
    EXPECT_EQ(config.cpu, 3);
    EXPECT_EQ(config.tripwire_threshold_ns, 50000);  // 50us
    EXPECT_FALSE(config.enable_tracing);
}

//
// Tests: TraceController - against a directory of plain files standing in
// for tracefs
//

namespace {

/// A scratch directory holding a stand-in tracefs and an output directory.
struct TraceScratch
{
    statusbar::test::TempDir dir{"tripwire-test"};
    std::filesystem::path root{dir.path() / "tracing"};
    std::filesystem::path out{dir.path() / "out"};

    /// Makes both directories, and an empty file for each named leaf.
    explicit TraceScratch(std::initializer_list<char const*> leaves)
    {
        std::filesystem::create_directories(root);
        std::filesystem::create_directories(out);
        for (char const* leaf : leaves) {
            std::ofstream{root / leaf};
        }
    }

    [[nodiscard]] auto config() const -> TraceConfig
    {
        TraceConfig config;
        config.tr_root = root.string();
        config.out_dir = out.string();
        config.enable_tracing = true;
        config.cpu = 3;
        config.buffer_kb = 64;
        config.tripwire_duration_threshold_ns = 250000;
        return config;
    }
};

/// Every tracefs file the controller writes.
constexpr std::initializer_list<char const*> all_leaves = {
    "tracing_on",
    "trace",
    "snapshot",
    "snapshot_clear",
    "current_tracer",
    "tracing_cpumask",
    "buffer_size_kb",
    "trace_options",
    "tracing_max_latency",
    "trace_marker",
};

[[nodiscard]] auto contents(std::filesystem::path const& file) -> std::string
{
    std::ifstream in{file, std::ios::binary};
    return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

void put_contents(std::filesystem::path const& file, std::string const& text)
{
    std::ofstream{file, std::ios::binary} << text;
}

}  // namespace

TEST(trace_controller, start_writes_the_tracer_setup_and_turns_tracing_on)
{
    TraceScratch const scratch(all_leaves);
    TraceController controller{scratch.config(), ftrace_backend()};

    EXPECT_TRUE(controller.start());
    EXPECT_TRUE(controller.is_started());
    EXPECT_TRUE(controller.is_tracing_enabled());
    EXPECT_EQ(contents(scratch.root / "tracing_on"), "1\n");
    EXPECT_EQ(contents(scratch.root / "tracing_cpumask"), "8\n");
    EXPECT_EQ(contents(scratch.root / "buffer_size_kb"), "64\n");
    EXPECT_EQ(contents(scratch.root / "current_tracer"), "wakeup_rt\n");
    EXPECT_EQ(contents(scratch.root / "trace_options"), "latency-format\n");
    EXPECT_EQ(contents(scratch.root / "trace"), "\n");
    EXPECT_EQ(contents(scratch.root / "tracing_max_latency"), "0\n");
    EXPECT_EQ(contents(scratch.root / "snapshot_clear"), "1\n");
    EXPECT_EQ(contents(scratch.root / "snapshot"), "");
    EXPECT_EQ(contents(scratch.root / "trace_marker"), "");

    std::string const expected_log = "TraceController setup:\n"
                                     "  active_tracer: wakeup_rt (always use wake tracer for low overhead)\n"
                                     "  duration_threshold_ns: 250000\n"
                                     "  cpu: 3 (mask: 0x8)\n"
                                     "  buffer_kb: 64\n"
                                     "  tracefs: " +
        scratch.root.string() +
        "\n"
        "  snapshot_supported: yes\n"
        "  configuration: SUCCESS\n"
        "\n"
        "Current tracer: wakeup_rt\n";
    EXPECT_EQ(contents(scratch.out / "rt_trace_setup.log"), expected_log);
}

TEST(trace_controller, start_clamps_a_cpu_it_cannot_put_in_the_mask)
{
    TraceScratch const scratch(all_leaves);
    auto config = scratch.config();
    config.cpu = 32;
    TraceController controller{config, ftrace_backend()};

    EXPECT_TRUE(controller.start());
    EXPECT_EQ(contents(scratch.root / "tracing_cpumask"), "1\n");
}

TEST(trace_controller, start_fails_without_a_tracefs_and_says_so_in_its_log)
{
    TraceScratch const scratch{};
    TraceController controller{scratch.config(), ftrace_backend()};

    EXPECT_FALSE(controller.start());
    EXPECT_FALSE(controller.is_started());
    EXPECT_TRUE(controller.is_tracing_enabled());

    std::string const expected_log = "TraceController setup:\n"
                                     "  active_tracer: wakeup_rt (always use wake tracer for low overhead)\n"
                                     "  duration_threshold_ns: 250000\n"
                                     "  cpu: 3 (mask: 0x8)\n"
                                     "  buffer_kb: 64\n"
                                     "  tracefs: " +
        scratch.root.string() +
        "\n"
        "  snapshot_supported: no\n"
        "  configuration: FAILED\n"
        "\n"
        "ERROR: Cannot read current_tracer (permission denied?)\n";
    EXPECT_EQ(contents(scratch.out / "rt_trace_setup.log"), expected_log);
}

TEST(trace_controller, start_with_tracing_disabled_turns_an_old_tracer_off)
{
    TraceScratch const scratch(all_leaves);
    put_contents(scratch.root / "tracing_on", "1\n");
    put_contents(scratch.root / "current_tracer", "wakeup_rt\n");
    auto config = scratch.config();
    config.enable_tracing = false;
    TraceController controller{config, ftrace_backend()};

    EXPECT_TRUE(controller.start());
    EXPECT_TRUE(controller.is_started());
    EXPECT_FALSE(controller.is_tracing_enabled());
    EXPECT_EQ(contents(scratch.root / "tracing_on"), "0\n");
    // Written over the start of the old text, as a write to tracefs is.
    EXPECT_EQ(contents(scratch.root / "current_tracer"), "nop\nup_rt\n");
    EXPECT_EQ(contents(scratch.root / "tracing_cpumask"), "");
    EXPECT_FALSE(std::filesystem::exists(scratch.out / "rt_trace_setup.log"));

    auto const result = controller.capture("late");
    EXPECT_TRUE(result.tracing_disabled);
    EXPECT_FALSE(result.success);
    EXPECT_EQ(contents(scratch.out / "rt_late.log"), "late (tracing disabled - no trace captured)\n");
    EXPECT_EQ(contents(scratch.root / "trace_marker"), "");
}

TEST(trace_controller, capture_saves_the_snapshot_when_there_is_one)
{
    TraceScratch const scratch(all_leaves);
    TraceController controller{scratch.config(), ftrace_backend()};
    EXPECT_TRUE(controller.start());

    auto const result = controller.capture("rt_late tick=7");
    std::string const saved = (scratch.out / "rt_snapshot.txt").string();
    EXPECT_TRUE(result.success);
    EXPECT_FALSE(result.tracing_disabled);
    EXPECT_EQ(result.output_file, saved);
    EXPECT_EQ(contents(scratch.root / "trace_marker"), "rt_late tick=7\n");
    EXPECT_EQ(contents(scratch.root / "tracing_on"), "0\n");
    EXPECT_EQ(contents(scratch.root / "snapshot"), "1\n");
    EXPECT_EQ(contents(saved), "1\n");
    EXPECT_FALSE(std::filesystem::exists(scratch.out / "rt_trace.txt"));
    EXPECT_EQ(contents(scratch.out / "rt_late.log"), "rt_late tick=7\n  -> Trace captured successfully: " + saved + "\n");
}

TEST(trace_controller, capture_falls_back_to_the_trace_buffer)
{
    TraceScratch const scratch{
        "tracing_on", "trace", "current_tracer", "tracing_cpumask", "buffer_size_kb", "trace_options", "trace_marker"};
    TraceController controller{scratch.config(), ftrace_backend()};
    EXPECT_TRUE(controller.start());
    put_contents(scratch.root / "trace", "a trace\n");

    auto const result = controller.capture("rt_late tick=8");
    std::string const saved = (scratch.out / "rt_trace.txt").string();
    EXPECT_TRUE(result.success);
    EXPECT_EQ(result.output_file, saved);
    EXPECT_EQ(contents(saved), "a trace\n");
    EXPECT_FALSE(std::filesystem::exists(scratch.out / "rt_snapshot.txt"));
    EXPECT_EQ(contents(scratch.out / "rt_late.log"), "rt_late tick=8\n  -> Trace captured successfully: " + saved + "\n");
}

TEST(trace_controller, capture_reports_a_trace_it_could_not_save)
{
    TraceScratch const scratch{};
    TraceController controller{scratch.config(), ftrace_backend()};
    EXPECT_FALSE(controller.start());

    auto const result = controller.capture("rt_late tick=9");
    EXPECT_FALSE(result.success);
    EXPECT_FALSE(result.tracing_disabled);
    EXPECT_EQ(result.output_file, "");
    EXPECT_EQ(
        contents(scratch.out / "rt_late.log"),
        "rt_late tick=9\n  -> WARNING: Failed to capture trace (check permissions and tracer status)\n");
}

TEST(trace_controller, without_a_tracer_nothing_is_touched_and_a_request_is_refused)
{
    TraceScratch const scratch(all_leaves);
    put_contents(scratch.root / "tracing_on", "1\n");
    auto config = scratch.config();
    TraceController asked{config, no_trace_backend()};
    EXPECT_FALSE(asked.is_available());
    EXPECT_FALSE(asked.start());
    EXPECT_FALSE(asked.is_tracing_enabled());
    EXPECT_TRUE(asked.capture("late").tracing_disabled);
    config.enable_tracing = false;
    TraceController not_asked{config, no_trace_backend()};
    EXPECT_TRUE(not_asked.start());
    EXPECT_TRUE(not_asked.is_started());
    // Someone else's tracing goes on.
    EXPECT_EQ(contents(scratch.root / "tracing_on"), "1\n");
    EXPECT_EQ(contents(scratch.root / "current_tracer"), "");
    EXPECT_EQ(contents(scratch.root / "trace_marker"), "");
}

TEST(trace_controller, a_controller_given_no_backend_has_the_builds_choice)
{
    EXPECT_EQ(TraceController{TraceConfig{}}.is_available(), chosen_trace_backend().available);
}

//
// Tests: TripwireMonitor - construction and lifecycle
//

TEST(tripwire_monitor_construct, inherits_thresholds)
{
    TraceConfig config;
    config.tripwire_threshold_ns = 75000;
    config.tripwire_duration_threshold_ns = 200000;

    TripwireMonitor monitor(config);

    EXPECT_EQ(monitor.tripwire().threshold_ns, 75000);
    EXPECT_EQ(monitor.tripwire().duration_threshold_ns, 200000);
    EXPECT_EQ(monitor.config().tripwire_threshold_ns, 75000);
}

TEST(tripwire_monitor_construct, not_running_initially)
{
    TraceConfig config;
    TripwireMonitor monitor(config);

    EXPECT_FALSE(monitor.is_running());
}

TEST(tripwire_monitor_lifecycle, start_stop)
{
    TraceConfig config;
    config.enable_tracing = false;  // Skip actual ftrace setup

    TripwireMonitor monitor(config);

    // Start monitor
    statusbar::itc::StopToken shutdown;
    monitor.start(&shutdown);

    EXPECT_TRUE(monitor.is_running());

    // Stop monitor - should exit cleanly, wherever its thread has got to
    monitor.stop();

    EXPECT_FALSE(monitor.is_running());
}

TEST(tripwire_monitor_lifecycle, stop_without_shutdown_flag)
{
    TraceConfig config;
    config.enable_tracing = false;

    TripwireMonitor monitor(config);

    // Start without shutdown flag
    monitor.start(nullptr);

    EXPECT_TRUE(monitor.is_running());

    // Stop should work via local running flag, wherever its thread has got to
    monitor.stop();

    EXPECT_FALSE(monitor.is_running());
}

TEST(tripwire_monitor_lifecycle, destructor_stops)
{
    TraceConfig config;
    config.enable_tracing = false;

    std::atomic<bool> was_running = false;
    {
        TripwireMonitor monitor(config);
        monitor.start(nullptr);
        was_running = monitor.is_running();
        // Destructor should call stop()
    }

    EXPECT_TRUE(was_running.load());
    // If we get here without hanging, destructor worked
}

//
// Tests: TripwireMonitor - check_and_handle_fired
//

TEST(monitor_check_handle, not_fired_returns_false)
{
    TraceConfig config;
    config.enable_tracing = false;

    TripwireMonitor monitor(config);

    EXPECT_FALSE(monitor.check_and_handle_fired(1, 1000));
}

TEST(monitor_check_handle, fired_returns_true)
{
    TraceConfig config;
    config.enable_tracing = false;
    config.tripwire_threshold_ns = 30000;

    TripwireMonitor monitor(config);

    // Fire the tripwire
    monitor.tripwire().observe(1, 1000000, 1050000);  // 50us late

    EXPECT_TRUE(monitor.check_and_handle_fired(1, 50000));
}

TEST(monitor_check_handle, sets_shutdown_flag)
{
    TraceConfig config;
    config.enable_tracing = false;
    config.tripwire_threshold_ns = 30000;

    statusbar::itc::StopToken shutdown;
    TripwireMonitor monitor(config);
    monitor.start(&shutdown);

    // Fire the tripwire
    monitor.tripwire().observe(1, 1000000, 1050000);

    // check_and_handle_fired should request stop on shutdown token
    monitor.check_and_handle_fired(1, 50000);

    EXPECT_TRUE(shutdown.stop_requested());

    monitor.stop();
}

//
// Tests: the TimerEvent bridge measures duration on RAW from the told start
//

namespace {

/// A gPTP-scheduled event whose RAW entry instant is the one the timer
/// would have told: scheduled time 2026-ish in TAI nanoseconds, far from
/// any RAW value this machine will ever produce.
[[nodiscard]] auto gptp_event_told_now() -> TimerEvent<GptpClock0>
{
    return TimerEvent<GptpClock0>{
        .scheduled = {.time = GptpClock0::from_ns(1'780'000'000'000'000'000)},
        .error = GptpClock0::duration{0},
        .wake_count = 7,
        .skipped_counts = 0,
        .wake_raw = MonotonicRawClock::from_ns(read_monotonic_raw_ns()),
    };
}

[[nodiscard]] auto duration_only_monitor_config(int64_t duration_threshold_ns) -> TraceConfig
{
    TraceConfig config;
    config.enable_tracing = false;
    config.tripwire_threshold_ns = 1'000'000'000'000;  // never the wake
    config.tripwire_duration_threshold_ns = duration_threshold_ns;
    return config;
}

void spin_raw_for(int64_t ns)
{
    int64_t const until = read_monotonic_raw_ns() + ns;
    while (read_monotonic_raw_ns() < until) {
    }
}

}  // namespace

TEST(tripwire_bridge, the_wake_hands_back_the_told_raw_start_not_a_schedule_clock_value)
{
    TripwireMonitor monitor(duration_only_monitor_config(1'000'000));
    auto const event = gptp_event_told_now();

    int64_t const start = observe_wake_and_handle_tripwire(monitor, event);

    EXPECT_EQ(start, event.wake_raw_ns());
    EXPECT_NE(start, GptpClock0::to_ns(event.scheduled.time) + event.error_ns());
}

TEST(tripwire_bridge, a_late_wake_is_recorded_with_the_instant_it_was_scheduled_for_and_the_instant_it_came)
{
    TraceConfig config;
    config.enable_tracing = false;
    config.tripwire_threshold_ns = 30'000;
    constexpr int64_t SCHEDULED_NS = 1'780'000'000'000'000'000;
    TimerEvent<GptpClock0> const late{
        .scheduled = {.time = GptpClock0::from_ns(SCHEDULED_NS)},
        .error = GptpClock0::duration{50'000},
        .wake_count = 9,
        .skipped_counts = 0,
        .wake_raw = MonotonicRawClock::from_ns(123),
    };

    TripwireMonitor gated(config);
    EXPECT_EQ(observe_wake_and_handle_tripwire(gated, late), int64_t{0});
    EXPECT_TRUE(gated.tripwire().has_fired());
    TripwireEvent const told_gated = gated.tripwire().consume_event();
    EXPECT_FALSE(told_gated.fired_on_duration);
    EXPECT_EQ(told_gated.tick, uint64_t{9});
    EXPECT_EQ(told_gated.sched_ns, SCHEDULED_NS);
    EXPECT_EQ(told_gated.now_ns, SCHEDULED_NS + 50'000);
    EXPECT_EQ(told_gated.late_ns, int64_t{50'000});

    TripwireMonitor plain(config);
    EXPECT_TRUE(observe_and_handle_tripwire(plain, late));
    TripwireEvent const told_plain = plain.tripwire().consume_event();
    EXPECT_EQ(told_plain.sched_ns, SCHEDULED_NS);
    EXPECT_EQ(told_plain.now_ns, SCHEDULED_NS + 50'000);
    EXPECT_EQ(told_plain.late_ns, int64_t{50'000});
}

TEST(tripwire_bridge, a_gptp_scheduled_callback_that_overruns_trips_the_duration_tripwire)
{
    TripwireMonitor monitor(duration_only_monitor_config(1'000'000));  // 1 ms budget
    auto const event = gptp_event_told_now();

    int64_t const start = observe_wake_and_handle_tripwire(monitor, event);
    spin_raw_for(3'000'000);  // 3 ms of "work"

    EXPECT_TRUE(observe_duration_and_handle_tripwire(monitor, event, start));
    EXPECT_TRUE(monitor.tripwire().has_fired());
    EXPECT_TRUE(monitor.tripwire().was_duration_trip());
}

TEST(tripwire_bridge, a_gptp_scheduled_callback_within_budget_does_not_trip)
{
    TripwireMonitor monitor(duration_only_monitor_config(500'000'000));  // 500 ms budget
    auto const event = gptp_event_told_now();

    int64_t const start = observe_wake_and_handle_tripwire(monitor, event);

    EXPECT_FALSE(observe_duration_and_handle_tripwire(monitor, event, start));
    EXPECT_FALSE(monitor.tripwire().has_fired());
}

TEST(tripwire_bridge, an_event_not_told_its_raw_entry_is_stamped_with_one_raw_read)
{
    TripwireMonitor monitor(duration_only_monitor_config(1'000'000));
    TimerEvent<GptpClock0> const event{
        .scheduled = {.time = GptpClock0::from_ns(1'780'000'000'000'000'000)},
        .error = GptpClock0::duration{0},
        .wake_count = 1,
        .skipped_counts = 0,
    };

    int64_t const before = read_monotonic_raw_ns();
    int64_t const start = observe_wake_and_handle_tripwire(monitor, event);
    int64_t const after = read_monotonic_raw_ns();

    EXPECT_TRUE(start >= before);
    EXPECT_TRUE(start <= after);
}

//
// Test runner
//

TEST_MAIN(statusbar_realtime, realtime_tripwire_test)