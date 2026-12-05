// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// Tests for the console: a Logger with no channel renders each message at once
// and hands it, newline-terminated, to the console writer, under the console's
// own verbosity. Built only with STATUSBAR_LOGGING=ON.

#include "statusbar/logging/logging.hpp"
#include "statusbar/test/test.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

using namespace statusbar::logging;

namespace {

/// One line the capturing writer saw.
struct Line
{
    LogLevel level;
    std::string text;
};

auto captured() -> std::vector<Line>&
{
    static std::vector<Line> lines;
    return lines;
}

void capture(LogLevel const level, std::string_view const line) noexcept
{
    captured().push_back(Line{level, std::string{line}});
}

/// The capturing writer at full verbosity for one test, the defaults after it.
class CapturedConsole
{
  public:
    CapturedConsole()
    {
        captured().clear();
        set_console_writer(&capture);
        set_console_verbosity(LogLevel::Debug);
    }
    CapturedConsole(CapturedConsole const&) = delete;
    auto operator=(CapturedConsole const&) -> CapturedConsole& = delete;
    ~CapturedConsole()
    {
        set_console_writer(nullptr);
        set_console_verbosity(LogLevel::Debug);
    }
};

}  // namespace

TEST(logging_console, a_default_logger_is_the_console)
{
    Logger const log{};
    EXPECT_TRUE(log.channel() == nullptr);
    EXPECT_TRUE(console().channel() == nullptr);
}

TEST(logging_console, renders_at_once_with_a_newline)
{
    CapturedConsole const scope;
    console().warning("port {} lost {} ({})", 3, lit("link"), 2.5);
    EXPECT_EQ(captured().size(), size_t{1});
    EXPECT_EQ(captured().at(0).text, std::string{"port 3 lost link (2.5)\n"});
    EXPECT_TRUE(captured().at(0).level == LogLevel::Warning);
}

TEST(logging_console, keeps_a_message_s_own_newline)
{
    CapturedConsole const scope;
    console().status("summary\n");
    EXPECT_EQ(captured().size(), size_t{1});
    EXPECT_EQ(captured().at(0).text, std::string{"summary\n"});
}

TEST(logging_console, verbosity_gates_the_console)
{
    CapturedConsole const scope;
    set_console_verbosity(LogLevel::Warning);
    console().status("hidden");
    console().error("shown {}", 1);
    EXPECT_EQ(captured().size(), size_t{1});
    EXPECT_EQ(captured().at(0).text, std::string{"shown 1\n"});
}

TEST(logging_console, enabled_follows_the_console_verbosity)
{
    CapturedConsole const scope;
    set_console_verbosity(LogLevel::Status);
    EXPECT_TRUE(console().enabled(LogLevel::Status));
    EXPECT_FALSE(console().enabled(LogLevel::Debug));
    EXPECT_FALSE(console().enabled(LogLevel::None));
}

TEST(logging_console, a_channel_logger_does_not_write_to_the_console)
{
    CapturedConsole const scope;
    LogChannel<4> channel{lit("ch")};
    channel.logger().status("to the channel {}", 1);
    EXPECT_TRUE(captured().empty());
    EXPECT_TRUE(channel.drain_one().has_value());
}

TEST(logging_console, clearing_the_writer_restores_stderr)
{
    set_console_writer(&capture);
    set_console_writer(nullptr);
    EXPECT_TRUE(detail::console_writer.load() == &write_console_to_stderr);
}

TEST_MAIN(statusbar_logging, logging_console_test)
