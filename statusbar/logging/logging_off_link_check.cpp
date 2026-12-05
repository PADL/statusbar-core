// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// A program that logs through every path: a channel Logger with each kind of
// argument, the console, the collector and render_line(). Built only with
// STATUSBAR_LOGGING=OFF, for the statusbar/logging/no_formatting_symbols test,
// which reads its symbols: it may define or refer to no formatting code.

#include "statusbar/logging/logging.hpp"
#include "statusbar/logging/logging_collector.hpp"
#include "statusbar/logging/logging_sink.hpp"

#include <cstddef>
#include <string_view>

using namespace statusbar::logging;

namespace {

/// Takes the collector's lines and keeps nothing.
class DiscardSink final : public LogSink
{
  public:
    void write(LogLevel /*level*/, std::string_view /*line*/) override {}
};

/// A channel Logger, with each kind of argument.
void log_on_channel(Logger log, int const n)
{
    log.status("ints {} {} double {} bool {} char {}", n, 7U, 2.5, true, 'x');
    log.warning("literal {} table {} copy {}", lit("lit"), static_str("table"), embed<16>("copied"));
}

/// The console.
void log_on_console(int const n)
{
    console().error("console {} {}", n, 0.5);
    console().debug("console {}", lit("lit"));
}

/// The consumer side: the collector, then render_line() on what it left.
auto consume(LogChannelBase& channel) -> size_t
{
    LogCollector<2> collector;
    (void)collector.add(channel);
    DiscardSink sink;
    size_t const lines = collector.poll(sink);
    auto const entry = channel.drain_one();
    return lines + (entry ? render_line(channel.name(), *entry).size() : 0);
}

}  // namespace

auto main(int const argc, char** /*argv*/) -> int
{
    LogChannel<8> channel{lit("check")};
    log_on_channel(channel.logger(), argc);
    log_on_console(argc);
    return static_cast<int>(consume(channel));
}
