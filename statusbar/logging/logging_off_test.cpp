// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// Tests for logging compiled out (STATUSBAR_LOGGING=OFF): every call compiles
// away, so nothing is published, rendered or written, whatever the verbosity.
// Built only with STATUSBAR_LOGGING=OFF.

#include "statusbar/logging/logging.hpp"
#include "statusbar/logging/logging_collector.hpp"
#include "statusbar/logging/logging_sink.hpp"
#include "statusbar/test/test.hpp"

#include <cstddef>
#include <string_view>

using namespace statusbar::logging;

namespace {

auto console_lines() -> int&
{
    static int lines = 0;
    return lines;
}

void count_console_line(LogLevel /*level*/, std::string_view /*line*/) noexcept
{
    ++console_lines();
}

/// Counts the lines a collector writes.
class CountingSink final : public LogSink
{
  public:
    void write(LogLevel /*level*/, std::string_view /*line*/) override { ++lines; }

    int lines{0};
};

auto collect(LogChannelBase& channel, LogSink& sink) -> size_t
{
    LogCollector<1> collector;
    (void)collector.add(channel);
    return collector.poll(sink);
}

}  // namespace

TEST(logging_off, nothing_is_enabled)
{
    static_assert(!compiled_in);
    set_console_verbosity(LogLevel::Debug);
    EXPECT_FALSE(console_enabled(LogLevel::Error));
    EXPECT_FALSE(console().enabled(LogLevel::Error));
}

TEST(logging_off, a_channel_logger_publishes_nothing)
{
    LogChannel<4> channel{lit("off"), LogLevel::Debug};
    auto log = channel.logger();
    log.error("error {} {}", 1, lit("x"));
    EXPECT_FALSE(log.enabled(LogLevel::Error));
    EXPECT_FALSE(channel.drain_one().has_value());
}

TEST(logging_off, the_console_writes_nothing)
{
    console_lines() = 0;
    set_console_writer(&count_console_line);
    console().error("error {} {}", 1, 2.5);
    set_console_writer(nullptr);
    EXPECT_EQ(console_lines(), 0);
}

TEST(logging_off, the_collector_renders_nothing)
{
    LogChannel<4> channel{lit("off")};
    LogEntry entry{};
    channel.publish(entry);  // by hand, as no Logger can publish
    CountingSink sink;
    EXPECT_EQ(collect(channel, sink), size_t{0});
    EXPECT_EQ(sink.lines, 0);
}

TEST(logging_off, render_line_renders_nothing)
{
    EXPECT_TRUE(render_line("off", LogEntry{}).empty());
}

TEST_MAIN(statusbar_logging, logging_off_test)
