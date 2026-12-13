#pragma once
// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file net_owned_interface.hpp
/// @brief An Ethernet interface a thread of the application owns, handing
/// the control plane its frames: what STATUSBAR_RAWNET=owner and
/// STATUSBAR_INTERFACE_ADDRESS=owner stand on (cmake/platform_choices.cmake).
///
/// On a board whose MAC one loop drives (the statusbar zephyr repository's
/// examples/lib/h7_mac), no network stack gives a RawnetContext its frames.
/// The owner does: it configures the interface once with its address, a
/// function that sends a whole frame, and functions that make, raise and
/// lower a descriptor poll() can wait on. Then, on the thread that runs the
/// contexts, it delivers each control frame it receives; every receiving
/// context of the frame's ethertype gets it, as a packet socket of that
/// ethertype would. A context's descriptor is readable while it holds a
/// frame, so a MessageReactor waits on it as on a socket.
///
/// Memory is fixed: POOL_FRAMES frames held at once, shared by up to
/// CONTEXTS contexts, each holding up to QUEUE of them. A frame no context
/// has room for, or that finds the pool full, is counted and dropped.
/// Nothing here waits, allocates or reads a clock, and nothing is thread
/// safe: one thread delivers, takes, opens and closes.

#include "statusbar/ieee/ieee.hpp"
#include "statusbar/sg14/inplace_function.h"
#include "statusbar/status/status.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace statusbar::net {

/// What the owner of the interface gives it.
struct OwnedInterfaceConfig
{
    ieee::Eui48 address{};
    int interface_index{1};
    /// Sends one whole frame, header and all; never waits.
    sg14::inplace_function<Status(std::span<uint8_t const>), 32> send;
    /// A descriptor poll() can wait on, not readable until raised.
    sg14::inplace_function<StatusValue<int>(), 32> open_signal;
    /// The descriptor readable, or not, or closed.
    sg14::inplace_function<void(int), 32> raise;
    sg14::inplace_function<void(int), 32> lower;
    sg14::inplace_function<void(int), 32> close_signal;
};

class OwnedInterface
{
  public:
    static constexpr size_t POOL_FRAMES = 16;
    static constexpr size_t CONTEXTS = 12;
    static constexpr size_t QUEUE = 8;
    static constexpr size_t FRAME_OCTETS = 1522;
    static constexpr size_t MAX_SUBTYPES = 8;

    struct Counters
    {
        uint32_t delivered{0};   ///< frames at least one context took
        uint32_t unwanted{0};    ///< frames no receiving context's ethertype or subtypes wanted
        uint32_t pool_full{0};   ///< frames dropped: no frame of the pool free
        uint32_t queue_full{0};  ///< copies a context had no room for
        uint32_t sent{0};
        uint32_t send_refused{0};
    };

    /// The owner's address and functions. Contexts already open stay open.
    void configure(OwnedInterfaceConfig config) noexcept;
    [[nodiscard]] auto configured() const noexcept -> bool { return static_cast<bool>(config_.send); }
    [[nodiscard]] auto address() const noexcept -> ieee::Eui48 const& { return config_.address; }
    [[nodiscard]] auto interface_index() const noexcept -> int { return config_.interface_index; }

    /// A context receiving @p ethertype, or sending only: its descriptor.
    [[nodiscard]] auto open(uint16_t ethertype, bool transmit_only) noexcept -> StatusValue<int>;
    /// The context of @p fd closed, the frames it held given back.
    void close(int fd) noexcept;
    /// Context @p fd takes only frames whose first payload octet (an AVTP
    /// subtype) is one of @p subtypes.
    [[nodiscard]] auto set_subtypes(int fd, std::span<uint8_t const> subtypes) noexcept -> Status;

    /// Offers @p frame, a whole received frame, to every receiving context
    /// of its ethertype (the one after an 802.1Q tag, if it has one): how
    /// many took a copy.
    auto deliver(std::span<uint8_t const> frame) noexcept -> size_t;
    /// The oldest frame context @p fd holds, copied into @p into and given
    /// back: its length, or none when it holds none.
    [[nodiscard]] auto take(int fd, std::span<uint8_t> into) noexcept -> StatusValue<std::optional<size_t>>;
    /// @p frame to the owner's send.
    [[nodiscard]] auto send(std::span<uint8_t const> frame) noexcept -> Status;

    [[nodiscard]] auto counters() const noexcept -> Counters const& { return counters_; }
    /// The frames of the pool held now, and at most.
    [[nodiscard]] auto frames_held() const noexcept -> size_t;
    [[nodiscard]] auto frames_peak() const noexcept -> size_t { return frames_peak_; }

  private:
    struct Frame
    {
        uint16_t length{0};
        uint8_t holders{0};
        std::array<uint8_t, FRAME_OCTETS> octets{};
    };

    struct Context
    {
        int fd{-1};
        uint16_t ethertype{0};
        bool receiving{false};
        uint8_t subtype_count{0};
        std::array<uint8_t, MAX_SUBTYPES> subtypes{};
        std::array<uint8_t, QUEUE> queue{};
        uint8_t head{0};
        uint8_t count{0};
    };

    [[nodiscard]] auto find(int fd) noexcept -> Context*;
    [[nodiscard]] auto free_context() noexcept -> Context*;
    [[nodiscard]] auto free_frame() noexcept -> std::optional<uint8_t>;
    [[nodiscard]] static auto wants(Context const& c, uint16_t ethertype, std::optional<uint8_t> subtype) noexcept -> bool;
    [[nodiscard]] auto wanting(uint16_t ethertype, std::optional<uint8_t> subtype) const noexcept -> size_t;
    auto share(uint8_t frame, uint16_t ethertype, std::optional<uint8_t> subtype) noexcept -> size_t;
    void put(Context& c, uint8_t frame) noexcept;
    void note_unwanted(uint16_t ethertype, std::optional<uint8_t> subtype) noexcept;
    [[nodiscard]] auto store(std::span<uint8_t const> frame) noexcept -> std::optional<uint8_t>;
    [[nodiscard]] auto copy_oldest(Context const& c, std::span<uint8_t> into) const noexcept -> size_t;
    void pop(Context& c) noexcept;
    void release(uint8_t frame) noexcept;
    void drop_held(Context& c) noexcept;

    OwnedInterfaceConfig config_{};
    std::array<Context, CONTEXTS> contexts_{};
    std::array<Frame, POOL_FRAMES> pool_{};
    size_t frames_peak_{0};
    Counters counters_{};
};

/// The process's one owned interface: STATUSBAR_RAWNET=owner's contexts and
/// STATUSBAR_INTERFACE_ADDRESS=owner's address are its.
[[nodiscard]] auto owned_interface() noexcept -> OwnedInterface&;

}  // namespace statusbar::net
