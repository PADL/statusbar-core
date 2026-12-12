// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// Fixture for run-tidy-tests.sh: a header whose one uncommented cast to void
// of a Status must be reported when it reaches clang-tidy through the gate's
// one-line translation unit, as block_statements_header_fixture.hpp's block
// is. Line numbers are asserted, so edits here move the expectations there.
// A .hh for the reason discarded_status_fixture.cc gives.

#pragma once

namespace std {
class error_code {};
template <class T, class E> class expected {};
}  // namespace std

auto header_status() -> std::expected<void, std::error_code>;

inline void discards_in_a_header()
{
    (void)header_status();
    (void)header_status();  // told why
}
