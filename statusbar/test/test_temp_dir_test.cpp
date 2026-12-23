// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// TempDir: a directory of a test's own.

#include "statusbar/test/test_temp_dir.hpp"

#include "statusbar/test/test.hpp"

#include <filesystem>
#include <fstream>
#include <string>

#include <sys/stat.h>

using statusbar::test::TempDir;

TEST(temp_dir, it_exists_empty_under_the_temporary_directory_with_its_stem)
{
    TempDir const scratch{"temp-dir-test"};
    EXPECT_TRUE(std::filesystem::is_directory(scratch.path()));
    EXPECT_TRUE(std::filesystem::is_empty(scratch.path()));
    EXPECT_TRUE(std::filesystem::equivalent(scratch.path().parent_path(), std::filesystem::temp_directory_path()));
    EXPECT_TRUE(scratch.path().filename().string().starts_with("temp-dir-test."));
}

TEST(temp_dir, two_of_one_stem_are_two_directories)
{
    TempDir const one{"temp-dir-test"};
    TempDir const other{"temp-dir-test"};
    EXPECT_TRUE(one.path() != other.path());
    EXPECT_FALSE(std::filesystem::equivalent(one.path(), other.path()));
}

TEST(temp_dir, it_is_its_owner_s_alone)
{
    TempDir const scratch{"temp-dir-test"};
    struct stat made{};
    EXPECT_EQ(::stat(scratch.path().c_str(), &made), 0);
    EXPECT_EQ(made.st_mode & 0777, 0700);
}

TEST(temp_dir, it_is_removed_with_what_is_in_it)
{
    std::filesystem::path where;
    {
        TempDir const scratch{"temp-dir-test"};
        where = scratch.path();
        std::filesystem::create_directories(where / "inner" / "deeper");
        std::ofstream{where / "inner" / "deeper" / "file"} << "kept until the end\n";
        EXPECT_TRUE(std::filesystem::exists(where / "inner" / "deeper" / "file"));
    }
    EXPECT_FALSE(std::filesystem::exists(where));
}

TEST(temp_dir, one_without_a_stem_is_made_too)
{
    TempDir const scratch;
    EXPECT_TRUE(std::filesystem::is_directory(scratch.path()));
}

TEST_MAIN(statusbar_test, test_temp_dir_test)
