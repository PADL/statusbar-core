// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Interference for the programs beside it: writes to random places of a large memory, then reads
/// from others, as fast as they go and at the lowest priority. On the core of a realtime thread it
/// takes the time that thread leaves over, and leaves it cold caches each time it wakes.
///
/// Exits with 0 when every read found what had been written.

#include "statusbar/config/config.hpp"
#include "statusbar/realtime/realtime.hpp"
#include "statusbar/realtime/realtime_scatter.hpp"
#include "statusbar/status/status.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <expected>
#include <print>
#include <system_error>
#include <vector>

#include <sys/resource.h>

using namespace statusbar;

namespace {

constexpr size_t MAX_MEGABYTES = 65'536;
constexpr size_t MAX_ACCESSES = 1'000'000;
constexpr int MAX_DURATION_S = 86'400;

struct Config
{
    size_t megabytes{256};
    size_t writes{4096};
    size_t reads{4096};
    int cpu{-1};
    int duration_s{10};
    uint64_t seed{1};
};

auto build_arg_specs(Config& config) -> args::ArgumentSpecs
{  // NOLINT(statusbar-block-statements) one table of specs, one per config field, read top to bottom
    args::ArgumentSpecs specs;
    specs.add<size_t>("megabytes", "Memory to scatter over, in MiB", config.megabytes, [&](auto v) { config.megabytes = v; });
    specs.add<size_t>("writes", "Random writes in each round, made first", config.writes, [&](auto v) { config.writes = v; });
    specs.add<size_t>("reads", "Random reads in each round, made after them", config.reads, [&](auto v) { config.reads = v; });
    specs.add<int>("cpu", "CPU to run on (negative = any)", config.cpu, [&](auto v) { config.cpu = v; });
    specs.add<int>("duration_s", "How long to run, in seconds", config.duration_s, [&](auto v) { config.duration_s = v; });
    specs.add<uint64_t>("seed", "Chooses the places", config.seed, [&](auto v) { config.seed = v; });
    return specs;
}

/// Whether the accesses of a round are of a number that ends, and not none.
auto accesses_in_range(Config const& config) -> bool
{
    bool const few_enough = (config.writes <= MAX_ACCESSES) && (config.reads <= MAX_ACCESSES);
    return few_enough && ((config.writes + config.reads) > 0);
}

auto in_range(Config const& config) -> bool
{
    if ((config.megabytes < 1) || (config.megabytes > MAX_MEGABYTES)) {
        std::println(stderr, "Error: --megabytes is 1 to {}", MAX_MEGABYTES);
        return false;
    }
    if (!accesses_in_range(config)) {
        std::println(stderr, "Error: --writes and --reads are at most {} and not both 0", MAX_ACCESSES);
        return false;
    }
    bool const lasts = (config.duration_s >= 1) && (config.duration_s <= MAX_DURATION_S);
    if ((!lasts) || (config.cpu > realtime::MAX_CPU_NUMBER)) {
        std::println(stderr, "Error: --duration_s is 1 to {}, --cpu at most {}", MAX_DURATION_S, realtime::MAX_CPU_NUMBER);
        return false;
    }
    return true;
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

/// Take the lowest priority, and the CPU that was asked for.
/// @return whether both were given
auto take_place(Config const& config) -> bool
{
    constexpr int LOWEST = 19;
    if (::setpriority(PRIO_PROCESS, 0, LOWEST) != 0) {
        std::println(stderr, "Error: the lowest priority was refused");
        return false;
    }
    if ((config.cpu >= 0) && (!realtime::set_realtime_affinity(config.cpu))) {
        std::println(stderr, "Error: CPU {} was refused", config.cpu);
        return false;
    }
    return true;
}

/// Scatter until the time is up or the program is told to stop.
/// @return the rounds made
auto run(realtime::Scatter& scatter, Config const& config) -> uint64_t
{
    uint64_t rounds = 0;
    auto const end = realtime::read_monotonic_raw() + std::chrono::seconds{config.duration_s};
    while ((!realtime::is_shutdown_requested()) && (realtime::read_monotonic_raw() < end)) {
        scatter.write(config.writes);
        scatter.read(config.reads);
        ++rounds;
    }
    return rounds;
}

auto scatter_over(std::vector<uint64_t>& memory, Config const& config) -> bool
{
    auto scatter = realtime::Scatter::create(memory, config.seed);
    if (!scatter) {
        return false;
    }
    uint64_t const rounds = run(*scatter, config);
    std::println(
        "{} MiB: {} rounds of {} writes and {} reads, {} reads found something wrong",
        config.megabytes,
        rounds,
        config.writes,
        config.reads,
        scatter->wrong());
    return scatter->wrong() == 0;
}

}  // namespace

auto main(int argc, char** argv) -> int
{
    Config const config = config::parse_config_or_exit(parse_config, argc, argv);
    realtime::setup_shutdown_signal_handlers();
    if (!take_place(config)) {
        return EXIT_FAILURE;
    }
    constexpr size_t WORDS_PER_MEGABYTE = size_t{1024} * 1024 / sizeof(uint64_t);
    std::vector<uint64_t> memory(config.megabytes * WORDS_PER_MEGABYTE);
    return scatter_over(memory, config) ? EXIT_SUCCESS : EXIT_FAILURE;
}
