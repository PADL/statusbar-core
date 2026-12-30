// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Runs one timer under a timing contract for a while and reports how the contract was kept. Its
/// calls read and write memory, so other programs that load the memory or the cache slow them as
/// they would slow real work. Load the system with those, and see what the contract makes of it.
///
/// Exits with 0 when the contract was not blown.

#include "statusbar/config/config.hpp"
#include "statusbar/realtime/realtime.hpp"
#include "statusbar/realtime/realtime_contract_options.hpp"
#include "statusbar/realtime/realtime_contract_report.hpp"
#include "statusbar/status/status.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <expected>
#include <print>
#include <system_error>
#include <vector>

using namespace statusbar;

namespace {

constexpr int MAX_DURATION_S = 86'400;
constexpr size_t MAX_WORK_BYTES = size_t{64} * 1024 * 1024;

struct Config
{
    realtime::TimerConfig timer;
    realtime::ContractOptions contract;
    size_t work_bytes{size_t{32} * 1024};
    int duration_s{10};
    int max_evidence{10};
};

/// The options that are neither the timer's nor the contract's.
auto add_run_specs(args::ArgumentSpecs& specs, Config& config) -> void
{
    specs.add<size_t>("work_bytes", "Memory each call reads and writes", config.work_bytes, [&](auto v) { config.work_bytes = v; });
    specs.add<int>("duration_s", "How long to run, in seconds", config.duration_s, [&](auto v) { config.duration_s = v; });
    specs.add<int>(
        "max_evidence", "The most violations to print the calls of", config.max_evidence, [&](auto v) { config.max_evidence = v; });
}

auto build_arg_specs(Config& config) -> args::ArgumentSpecs
{
    args::ArgumentSpecs specs;
    specs.merge(realtime::build_timer_arg_specs(config.timer), "timer.");
    specs.merge(realtime::build_contract_arg_specs(config.contract), "contract.");
    add_run_specs(specs, config);
    return specs;
}

auto in_range(Config const& config) -> bool
{
    bool const lasts = (config.duration_s >= 1) && (config.duration_s <= MAX_DURATION_S);
    if ((!lasts) || (config.work_bytes > MAX_WORK_BYTES)) {
        std::println(stderr, "Error: --duration_s is 1 to {}, --work_bytes at most {}", MAX_DURATION_S, MAX_WORK_BYTES);
        return false;
    }
    return realtime::validate_timer_config(config.timer, "timer.");
}

auto parse_config(int argc, char** argv) -> StatusValue<Config>
{
    Config config;
    auto specs = build_arg_specs(config);
    if (auto parsed = config::parse_cli_args(argc, argv, specs); !parsed) {
        return failure(parsed.error());
    }
    return in_range(config) ? StatusValue<Config>{config} : failure(std::make_error_code(std::errc::invalid_argument));
}

/// The memory that the calls work on.
class Work
{
  public:
    explicit Work(size_t const bytes)
        : words_(bytes / sizeof(uint64_t))
    {}

    /// Read and write one word of each cache line.
    void run() noexcept
    {
        constexpr size_t WORDS_IN_A_LINE = 64 / sizeof(uint64_t);
        for (size_t i = 0; i < words_.size(); i += WORDS_IN_A_LINE) {
            sum_ += words_[i];
            words_[i] = sum_ + i;
        }
    }

    /// What the work came to, so that it cannot be left out.
    [[nodiscard]] auto sum() const noexcept -> uint64_t { return sum_; }

  private:
    std::vector<uint64_t> words_;
    uint64_t sum_{1};
};

using ContractTimer = realtime::Timer<>;

/// Whether to go on watching @p timer, which stops by itself when its contract says so.
auto goes_on(ContractTimer const& timer, realtime::MonotonicRawClock::time_point const end) -> bool
{
    bool const wanted = (!realtime::is_shutdown_requested()) && timer.is_running();
    return wanted && (realtime::read_monotonic_raw() < end);
}

/// Print the evidence that waits, if there is any and @p left to print.
auto print_evidence(ContractTimer& timer, realtime::Nanoseconds const elapsed, int& left) -> void
{
    constexpr size_t LAST_CALLS = 8;
    auto const evidence = timer.take_evidence();
    if ((!evidence) || (left <= 0)) {
        return;
    }
    --left;
    std::print("{:.1f} s: {}", std::chrono::duration<double>{elapsed}.count(), realtime::evidence_text(*evidence, LAST_CALLS));
}

/// Run @p timer until its time is up.
auto run_timer(ContractTimer& timer, Config const& config) -> void
{
    timer.start(&realtime::shutdown_token());
    auto const start = realtime::read_monotonic_raw();
    int left = config.max_evidence;
    while (goes_on(timer, start + std::chrono::seconds{config.duration_s})) {
        (void)realtime::shutdown_token().wait_for_stop(std::chrono::milliseconds{100});  // goes_on() asks again
        print_evidence(timer, realtime::read_monotonic_raw() - start, left);
    }
    timer.stop();
}

/// Try @p contract out as @p config says, and print how it went.
/// @return whether it was never blown
auto try_out(Config const& config, realtime::CheckedContract const& contract) -> bool
{
    Work work{config.work_bytes};
    ContractTimer timer{
        config.timer, contract, {.call = [&work](auto const&, auto const&) { work.run(); }, .blown = [](auto const&) {}}};
    run_timer(timer, config);
    realtime::print_timer_stats(timer);
    std::print("work came to {:#x}\n{}", work.sum(), realtime::record_text(timer.late_record()));
    return timer.late_record().blown == 0;
}

}  // namespace

auto main(int argc, char** argv) -> int
{
    Config const config = config::parse_config_or_exit(parse_config, argc, argv);
    auto const contract = realtime::contract_of(config.contract);
    if (!contract) {
        std::println(stderr, "Error: {}", realtime::describe(contract.error()));
        return EXIT_FAILURE;
    }
    realtime::setup_shutdown_signal_handlers();
    std::print("{}", realtime::contract_text(*contract));
    return try_out(config, *contract) ? EXIT_SUCCESS : EXIT_FAILURE;
}
