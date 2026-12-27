// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/buffer/file_read.hpp"

#include "statusbar/test/test.hpp"
#include "statusbar/test/test_temp_dir.hpp"

#include <cstddef>
#include <fstream>
#include <string>
#include <system_error>

using namespace statusbar;

namespace {

// A file of `octets` octets in a directory of the test's own, and its path.
auto file_of(test::TempDir const& dir, size_t const octets) -> std::string
{
    std::string const path = (dir.path() / "held").string();
    std::ofstream out{path, std::ios::binary | std::ios::trunc};
    out << std::string(octets, 'x');
    return path;
}

}  // namespace

TEST(buffer_file_read, a_file_within_the_ceiling_is_read_whole)
{
    test::TempDir const dir{"statusbar-file-read"};
    auto const read = read_file_bounded(file_of(dir, 10000), 10000);
    EXPECT_TRUE(read.has_value());
    EXPECT_EQ(read->size(), size_t{10000});
    EXPECT_TRUE(*read == std::string(10000, 'x'));
}

TEST(buffer_file_read, an_empty_file_is_read_as_no_octets)
{
    test::TempDir const dir{"statusbar-file-read"};
    auto const read = read_file_bounded(file_of(dir, 0), 0);
    EXPECT_TRUE(read.has_value());
    EXPECT_TRUE(read->empty());
}

TEST(buffer_file_read, a_file_one_octet_past_the_ceiling_is_refused)
{
    test::TempDir const dir{"statusbar-file-read"};
    auto const read = read_file_bounded(file_of(dir, 10001), 10000);
    EXPECT_FALSE(read.has_value());
    EXPECT_TRUE(read.error() == std::make_error_code(std::errc::file_too_large));
    EXPECT_FALSE(read_file_bounded(file_of(dir, 1), 0).has_value());
}

TEST(buffer_file_read, the_ceiling_holds_at_the_edges_of_a_chunk)
{
    test::TempDir const dir{"statusbar-file-read"};
    EXPECT_TRUE(read_file_bounded(file_of(dir, 4096), 4096).has_value());
    EXPECT_FALSE(read_file_bounded(file_of(dir, 4097), 4096).has_value());
    EXPECT_TRUE(read_file_bounded(file_of(dir, 4095), 4096).has_value());
    EXPECT_FALSE(read_file_bounded(file_of(dir, 8192), 8191).has_value());
}

TEST(buffer_file_read, a_file_that_is_not_there_is_refused)
{
    test::TempDir const dir{"statusbar-file-read"};
    auto const read = read_file_bounded((dir.path() / "absent").string(), 100);
    EXPECT_FALSE(read.has_value());
    EXPECT_TRUE(read.error() == std::make_error_code(std::errc::no_such_file_or_directory));
}

TEST_MAIN(statusbar_buffer, file_read_test)
