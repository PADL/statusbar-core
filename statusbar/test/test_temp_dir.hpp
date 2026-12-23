// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#pragma once

/// A directory of a test's own.
///
/// A test that writes files makes a TempDir and keeps every file inside it:
///
///     test::TempDir const scratch{"config-test"};
///     auto const file = scratch.path() / "config.toml";
///
/// The directory is made by mkdtemp(): the name ends in six characters the
/// system picks, and the directory is created in the same call, for this user
/// alone (mode 0700). So two runs of one test never share a directory, and
/// nothing else can put a file or a link where the test is about to write.
/// ctest runs each test twice at once, in the test's own binary and in the
/// one that holds every test, which a fixed name under the temporary
/// directory does not survive: one run removes it under the other.
///
/// It is made under std::filesystem::temp_directory_path(), which TMPDIR
/// moves. The destructor removes it and all that is in it.

#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

namespace statusbar::test {

class TempDir
{
  public:
    /// Makes the directory. @p stem starts its name, to tell whose it is when one is left behind.
    /// A directory that cannot be made ends the test binary: no test may go on to write elsewhere.
    explicit TempDir(std::string_view const stem = "statusbar-test")
        : path_{make(stem)}
    {}
    ~TempDir()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }
    TempDir(TempDir const&) = delete;
    auto operator=(TempDir const&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;

    /// The directory: it exists, it is empty when made, and it is this object's alone.
    [[nodiscard]] auto path() const noexcept -> std::filesystem::path const& { return path_; }

  private:
    [[nodiscard]] static auto make(std::string_view const stem) -> std::filesystem::path
    {
        std::string name = (std::filesystem::temp_directory_path() / (std::string{stem} + ".XXXXXX")).string();
        if (::mkdtemp(name.data()) == nullptr) {
            std::perror("statusbar::test::TempDir: mkdtemp");
            std::abort();
        }
        return std::filesystem::path{name};
    }

    std::filesystem::path path_;
};

}  // namespace statusbar::test
