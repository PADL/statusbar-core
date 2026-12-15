#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// The allocation gates' counter in a build that replaces no operator new
/// (STATUSBAR_ALLOCATION_COUNT=none): the gates run their whole workload on the
/// library's or the sanitizer's own, count nothing, and report the count as
/// skipped.

#include <atomic>
#include <cstdint>

namespace {
/// Whether this build's gates count at all.
constexpr bool ALLOCATIONS_COUNTED = false;
std::atomic<bool> g_alloc_armed{false};
std::atomic<uint64_t> g_alloc_count{0};
}  // namespace
