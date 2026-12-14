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
/// Frames are held in blocks of the owner's mem::Pools (mem_pools.hpp),
/// each in the smallest block it fits, so a 60-octet ADP frame does not
/// hold 1,522 octets. An owner that received a frame into a block hands
/// the block over and nothing is copied; a frame's readers read it where
/// it is (oldest()), and a send is built in a block and handed to the
/// owner whole. Up to POOL_FRAMES frames are held at once, shared by up
/// to CONTEXTS contexts, each holding up to QUEUE of them. A frame no
/// context has room for, or that finds no block or no slot, is counted
/// and dropped. Nothing here waits, allocates or reads a clock, and
/// nothing is thread safe: one thread delivers, takes, opens and closes.

#include "statusbar/ieee/ieee.hpp"
#include "statusbar/mem/mem_pools.hpp"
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
    int interface_index{0};
    /// The blocks frames are held in, received and sent: the owner's, and
    /// outliving every use of the interface.
    mem::Pools* frames{nullptr};
    /// Sends one whole frame, header and all, the first @p length octets
    /// of the block, which is the owner's from then on; never waits.
    sg14::inplace_function<Status(mem::PoolBlock&&, size_t), 32> send;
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
        uint32_t pool_full{0};   ///< frames dropped: no block or no slot free
        uint32_t queue_full{0};  ///< copies a context had no room for
        uint32_t sent{0};
        uint32_t send_refused{0};
    };

    /// The owner's address and functions. Contexts already open stay open.
    void configure(OwnedInterfaceConfig config) noexcept;
    [[nodiscard]] auto configured() const noexcept -> bool { return config_ && static_cast<bool>(config_->send); }
    /// The configured address: all zeros before configure().
    [[nodiscard]] auto address() const noexcept -> ieee::Eui48 const&;
    /// The configured index: 0 before configure().
    [[nodiscard]] auto interface_index() const noexcept -> int { return config_ ? config_->interface_index : 0; }

    /// A context receiving @p ethertype, or sending only: its descriptor.
    [[nodiscard]] auto open(uint16_t ethertype, bool transmit_only) noexcept -> StatusValue<int>;
    /// The context of @p fd closed, the frames it held given back.
    void close(int fd) noexcept;
    /// Context @p fd takes only frames whose first payload octet (an AVTP
    /// subtype) is one of @p subtypes.
    [[nodiscard]] auto set_subtypes(int fd, std::span<uint8_t const> subtypes) noexcept -> Status;

    /// Offers @p frame, a whole received frame, to every receiving context
    /// of its ethertype (the one after an 802.1Q tag, if it has one): how
    /// many took it. The frame is copied into a block first.
    auto deliver(std::span<uint8_t const> frame) noexcept -> size_t;
    /// The same for the frame in the first @p length octets of @p block,
    /// one of the configured pools' blocks: held where it is, not copied,
    /// and given back to its pools when no context holds it.
    auto deliver(mem::PoolBlock&& block, size_t length) noexcept -> size_t;
    /// The oldest frame context @p fd holds, where it is, until pop(): none
    /// when it holds none.
    [[nodiscard]] auto oldest(int fd) const noexcept -> StatusValue<std::optional<std::span<uint8_t const>>>;
    /// Context @p fd lets go of its oldest frame.
    void pop(int fd) noexcept;
    /// The oldest frame context @p fd holds, copied into @p into and given
    /// back: its length, or none when it holds none.
    [[nodiscard]] auto take(int fd, std::span<uint8_t> into) noexcept -> StatusValue<std::optional<size_t>>;
    /// A block for a frame of @p length octets to send; empty when none.
    [[nodiscard]] auto block_for(size_t length) const noexcept -> mem::PoolBlock;
    /// The frame in the first @p length octets of @p block to the owner's send.
    [[nodiscard]] auto send(mem::PoolBlock&& block, size_t length) noexcept -> Status;
    /// @p frame copied into a block, to the owner's send.
    [[nodiscard]] auto send(std::span<uint8_t const> frame) noexcept -> Status;

    [[nodiscard]] auto counters() const noexcept -> Counters const& { return counters_; }
    /// The frames of the pool held now, and at most.
    [[nodiscard]] auto frames_held() const noexcept -> size_t;
    [[nodiscard]] auto frames_peak() const noexcept -> size_t { return frames_peak_; }

  private:
    struct Frame
    {
        mem::PoolBlock block;
        uint16_t length{0};
        uint8_t holders{0};
    };

    /// Every member's first value is zero, so the process's one interface
    /// (owned_interface()) takes no space in the image: it is zeroed at
    /// start, not copied from flash.
    struct Context
    {
        int fd{0};
        uint16_t ethertype{0};
        bool open{false};
        bool receiving{false};
        uint8_t subtype_count{0};
        std::array<uint8_t, MAX_SUBTYPES> subtypes{};
        std::array<uint8_t, QUEUE> queue{};
        uint8_t head{0};
        uint8_t count{0};
    };

    [[nodiscard]] auto find(int fd) noexcept -> Context*;
    [[nodiscard]] auto find(int fd) const noexcept -> Context const*;
    [[nodiscard]] auto free_context() noexcept -> Context*;
    [[nodiscard]] auto free_frame() noexcept -> std::optional<uint8_t>;
    [[nodiscard]] static auto wants(Context const& c, uint16_t ethertype, std::optional<uint8_t> subtype) noexcept -> bool;
    [[nodiscard]] auto wanting(uint16_t ethertype, std::optional<uint8_t> subtype) const noexcept -> size_t;
    auto share(uint8_t frame, uint16_t ethertype, std::optional<uint8_t> subtype) noexcept -> size_t;
    void put(Context& c, uint8_t frame) noexcept;
    void note_unwanted(uint16_t ethertype, std::optional<uint8_t> subtype) noexcept;
    /// Whether a context wants @p frame and has room; when none wants it, counted.
    [[nodiscard]] auto wanted(std::span<uint8_t const> frame) noexcept -> bool;
    /// The frame in @p block, @p length octets, held and shared: how many contexts took it.
    auto hold(mem::PoolBlock&& block, size_t length) noexcept -> size_t;
    [[nodiscard]] auto store(mem::PoolBlock&& block, size_t length) noexcept -> std::optional<uint8_t>;
    [[nodiscard]] auto oldest_of(Context const& c) const noexcept -> std::span<uint8_t const>;
    void pop(Context& c) noexcept;
    void release(uint8_t frame) noexcept;
    void release_if_unheld(uint8_t frame) noexcept;
    void drop_held(Context& c) noexcept;

    /// None until configure(): an empty inplace_function points at its
    /// empty table, which would put the whole interface in the image.
    std::optional<OwnedInterfaceConfig> config_{};
    std::array<Context, CONTEXTS> contexts_{};
    std::array<Frame, POOL_FRAMES> pool_{};
    size_t frames_peak_{0};
    Counters counters_{};
};

/// The process's one owned interface: STATUSBAR_RAWNET=owner's contexts and
/// STATUSBAR_INTERFACE_ADDRESS=owner's address are its.
[[nodiscard]] auto owned_interface() noexcept -> OwnedInterface&;

}  // namespace statusbar::net
