#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_xdp_modes.hpp
/// @brief How an AF_XDP socket binds and where its program runs: two
/// settings a configuration names on any platform, whether or not the build
/// carries the XDP back end (net_linux_xdp.hpp).

#include <cstdint>

namespace statusbar::net {

/// How the AF_XDP socket binds to the queue.
///
/// Zero-copy is the difference between a socket that can carry a media stream
/// and one that cannot: in copy mode every frame is memcpy'd between UMEM and
/// the driver. It needs driver support, so demanding it unconditionally fails
/// on hardware that would otherwise work, and never asking for it gives up the
/// performance on hardware that has it. Hence three answers, not two.
enum class XdpBindMode : uint8_t
{
    /// Take what the driver offers: zero-copy where available, copy otherwise.
    auto_ = 0,
    /// Insist on zero-copy; fail rather than fall back to copying.
    zero_copy,
    /// Insist on copy mode, even where zero-copy is available.
    copy,
};

/// Where the XDP program runs.
enum class XdpAttachMode : uint8_t
{
    /// In the driver (XDP_FLAGS_DRV_MODE). Faster, and needs driver support.
    native = 0,
    /// In the stack (XDP_FLAGS_SKB_MODE). Slower, and available everywhere -
    /// on veth pairs, which is how this gets tested at all, and on NICs whose
    /// driver has no XDP support.
    generic,
};

// Both zero values are the sensible default, so a caller can leave the
// XdpConfig fields default-initialised and mean it.
static_assert(XdpBindMode{} == XdpBindMode::auto_);
static_assert(XdpAttachMode{} == XdpAttachMode::native);

}  // namespace statusbar::net
