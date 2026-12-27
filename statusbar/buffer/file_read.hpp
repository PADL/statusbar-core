#pragma once
// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// A whole file read into memory, with a ceiling on how much is read.
///
/// The length of a file is an outside value: a path may name a device that
/// never ends, or a file far larger than what it was meant to hold. The
/// reader here stops at a ceiling its caller gives and fails for a file past
/// it, so the memory one path can take is known before it is opened.

#include "statusbar/status/status.hpp"

#include <array>
#include <cstddef>
#include <fstream>
#include <ios>
#include <string>
#include <system_error>
#include <utility>

namespace statusbar {

namespace detail {

/// Reads on from an open file to its end, or until more than max_octets are held.
inline auto read_until_past(std::ifstream& file, size_t const max_octets, std::string& held) -> void
{
    std::array<char, 4096> chunk{};
    while (held.size() <= max_octets) {
        file.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        auto const got = static_cast<size_t>(file.gcount());
        if (got == 0) {
            return;
        }
        held.append(chunk.data(), got);
    }
}

}  // namespace detail

/// All the octets of a file that holds no more than max_octets.
///
/// Fails with no_such_file_or_directory for a file that cannot be opened,
/// with file_too_large for one that holds more than max_octets, and with
/// io_error for one that cannot be read. No more than max_octets and one
/// chunk are read from a file that is too large.
///
/// @param path The file.
/// @param max_octets The most octets the file may hold.
[[nodiscard]] inline auto read_file_bounded(std::string const& path, size_t const max_octets) -> StatusValue<std::string>
{
    std::ifstream file{path, std::ios::binary};
    if (!file.is_open()) {
        return failure(std::errc::no_such_file_or_directory);
    }
    std::string held;
    detail::read_until_past(file, max_octets, held);
    if (held.size() > max_octets) {
        return failure(std::errc::file_too_large);
    }
    return file.bad() ? StatusValue<std::string>{failure(std::errc::io_error)} : StatusValue<std::string>{std::move(held)};
}

}  // namespace statusbar
