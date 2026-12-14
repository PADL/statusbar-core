// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// An Ethernet interface a thread of the application owns: see
/// net_owned_interface.hpp.

#include "statusbar/net/net_owned_interface.hpp"

#include "statusbar/net/net_error.hpp"

#include <algorithm>
#include <utility>

namespace statusbar::net {

namespace {

constexpr size_t HEADER_OCTETS = 14;
constexpr size_t TAG_OCTETS = 4;
constexpr uint16_t TPID_8021Q = 0x8100;

[[nodiscard]] auto doublet_at(std::span<uint8_t const> const octets, size_t const at) noexcept -> uint16_t
{
    ieee::doublet_t value{};
    (void)ieee::load_unchecked(octets.subspan(at, 2), &value);  // the caller checked the length
    return static_cast<uint16_t>(value);
}

/// Where a frame's payload starts: after its header, and after its 802.1Q
/// tag when it has one.
[[nodiscard]] auto payload_offset(std::span<uint8_t const> const frame) noexcept -> size_t
{
    bool const tagged = frame.size() >= HEADER_OCTETS + TAG_OCTETS && doublet_at(frame, 12) == TPID_8021Q;
    return tagged ? HEADER_OCTETS + TAG_OCTETS : HEADER_OCTETS;
}

[[nodiscard]] auto ethertype_of(std::span<uint8_t const> const frame) noexcept -> uint16_t
{
    return doublet_at(frame, payload_offset(frame) - 2);
}

[[nodiscard]] auto subtype_of(std::span<uint8_t const> const frame) noexcept -> std::optional<uint8_t>
{
    size_t const at = payload_offset(frame);
    return frame.size() > at ? std::optional<uint8_t>{frame[at]} : std::nullopt;
}

}  // namespace

void OwnedInterface::configure(OwnedInterfaceConfig config) noexcept
{
    config_.emplace(std::move(config));
}

auto OwnedInterface::address() const noexcept -> ieee::Eui48 const&
{
    static constexpr ieee::Eui48 NONE{};
    return config_ ? config_->address : NONE;
}

auto OwnedInterface::find(int const fd) noexcept -> Context*
{
    auto const found = std::ranges::find_if(contexts_, [fd](Context const& c) { return c.open && c.fd == fd; });
    return found != contexts_.end() ? &*found : nullptr;
}

auto OwnedInterface::find(int const fd) const noexcept -> Context const*
{
    auto const found = std::ranges::find_if(contexts_, [fd](Context const& c) { return c.open && c.fd == fd; });
    return found != contexts_.end() ? &*found : nullptr;
}

auto OwnedInterface::free_context() noexcept -> Context*
{
    auto const found = std::ranges::find_if(contexts_, [](Context const& c) { return !c.open; });
    return found != contexts_.end() ? &*found : nullptr;
}

auto OwnedInterface::open(uint16_t const ethertype, bool const transmit_only) noexcept -> StatusValue<int>
{
    Context* const c = free_context();
    if (!configured() || c == nullptr) {
        return failure(configured() ? NetError::handler_limit_reached : NetError::not_connected);
    }
    auto const fd = config_->open_signal();
    if (fd) {
        *c = Context{.fd = *fd, .ethertype = ethertype, .open = true, .receiving = !transmit_only};
    }
    return fd;
}

void OwnedInterface::close(int const fd) noexcept
{
    Context* const c = find(fd);
    if (c == nullptr) {
        return;
    }
    drop_held(*c);
    config_->close_signal(fd);  // a context is open only once configured
    *c = Context{};
}

auto OwnedInterface::set_subtypes(int const fd, std::span<uint8_t const> const subtypes) noexcept -> Status
{
    Context* const c = find(fd);
    if (c == nullptr || !c->receiving || subtypes.empty() || subtypes.size() > MAX_SUBTYPES) {
        return failure(c == nullptr ? NetError::not_connected : NetError::invalid_argument);
    }
    std::ranges::copy(subtypes, c->subtypes.begin());
    c->subtype_count = static_cast<uint8_t>(subtypes.size());
    return success();
}

// ------------------------------------------------------------ receive

auto OwnedInterface::wants(Context const& c, uint16_t const ethertype, std::optional<uint8_t> const subtype) noexcept -> bool
{
    if (!c.open || !c.receiving || c.ethertype != ethertype) {
        return false;
    }
    auto const listed = std::span{c.subtypes}.first(c.subtype_count);
    return c.subtype_count == 0 || (subtype && std::ranges::find(listed, *subtype) != listed.end());
}

auto OwnedInterface::wanting(uint16_t const ethertype, std::optional<uint8_t> const subtype) const noexcept -> size_t
{
    return static_cast<size_t>(
        std::ranges::count_if(contexts_, [&](Context const& c) { return wants(c, ethertype, subtype) && c.count < QUEUE; }));
}

auto OwnedInterface::free_frame() noexcept -> std::optional<uint8_t>
{
    auto const found = std::ranges::find_if(pool_, [](Frame const& f) { return !f.block; });
    if (found == pool_.end()) {
        return std::nullopt;
    }
    return static_cast<uint8_t>(found - pool_.begin());
}

auto OwnedInterface::deliver(std::span<uint8_t const> const frame) noexcept -> size_t
{
    if (frame.size() < HEADER_OCTETS || frame.size() > FRAME_OCTETS || !wanted(frame)) {
        return 0;
    }
    mem::PoolBlock block = block_for(frame.size());
    if (block) {
        std::ranges::copy(frame, block.bytes().begin());
    }
    return hold(std::move(block), frame.size());
}

auto OwnedInterface::deliver(mem::PoolBlock&& block, size_t const length) noexcept -> size_t
{
    mem::PoolBlock held = std::move(block);  // given back on every path that does not hold it
    bool const fits = length >= HEADER_OCTETS && length <= FRAME_OCTETS && length <= held.bytes().size();
    if (!fits || !wanted(std::span<uint8_t const>{held.bytes()}.first(length))) {
        return 0;
    }
    return hold(std::move(held), length);
}

auto OwnedInterface::wanted(std::span<uint8_t const> const frame) noexcept -> bool
{
    uint16_t const ethertype = ethertype_of(frame);
    auto const subtype = subtype_of(frame);
    if (wanting(ethertype, subtype) > 0) {
        return true;
    }
    note_unwanted(ethertype, subtype);
    return false;
}

auto OwnedInterface::hold(mem::PoolBlock&& block, size_t const length) noexcept -> size_t
{
    auto const slot = store(std::move(block), length);
    if (!slot) {
        return 0;
    }
    auto const frame = std::span<uint8_t const>{pool_[*slot].block.bytes()}.first(length);
    return share(*slot, ethertype_of(frame), subtype_of(frame));
}

void OwnedInterface::note_unwanted(uint16_t const ethertype, std::optional<uint8_t> const subtype) noexcept
{
    bool const full = std::ranges::any_of(contexts_, [&](Context const& c) { return wants(c, ethertype, subtype); });
    ++(full ? counters_.queue_full : counters_.unwanted);
}

auto OwnedInterface::store(mem::PoolBlock&& block, size_t const length) noexcept -> std::optional<uint8_t>
{
    auto const slot = free_frame();
    if (!block || !slot) {
        ++counters_.pool_full;
        return std::nullopt;
    }
    pool_[*slot] = Frame{.block = std::move(block), .length = static_cast<uint16_t>(length), .holders = 0};
    return slot;
}

auto OwnedInterface::share(uint8_t const frame, uint16_t const ethertype, std::optional<uint8_t> const subtype) noexcept -> size_t
{
    size_t given = 0;
    for (auto& c : contexts_) {
        if (wants(c, ethertype, subtype)) {
            given += c.count < QUEUE ? 1U : 0U;
            put(c, frame);
        }
    }
    ++counters_.delivered;
    frames_peak_ = std::max(frames_peak_, frames_held());
    release_if_unheld(frame);  // every context's queue was full
    return given;
}

void OwnedInterface::put(Context& c, uint8_t const frame) noexcept
{
    if (c.count >= QUEUE) {
        ++counters_.queue_full;
        return;
    }
    c.queue[(c.head + c.count) % QUEUE] = frame;
    ++c.count;
    ++pool_[frame].holders;
    config_->raise(c.fd);
}

auto OwnedInterface::oldest(int const fd) const noexcept -> StatusValue<std::optional<std::span<uint8_t const>>>
{
    Context const* const c = find(fd);
    if (c == nullptr) {
        return failure(NetError::not_connected);
    }
    if (c->count == 0) {
        return success(std::optional<std::span<uint8_t const>>{});
    }
    return success(std::optional<std::span<uint8_t const>>{oldest_of(*c)});
}

void OwnedInterface::pop(int const fd) noexcept
{
    Context* const c = find(fd);
    if (c != nullptr && c->count > 0) {
        pop(*c);
    }
}

auto OwnedInterface::take(int const fd, std::span<uint8_t> const into) noexcept -> StatusValue<std::optional<size_t>>
{
    auto const frame = oldest(fd);
    if (!frame || !*frame) {
        return frame.transform([](auto const&) { return std::optional<size_t>{}; });
    }
    size_t const length = std::min((*frame)->size(), into.size());
    std::copy_n((*frame)->begin(), length, into.begin());
    pop(fd);
    return success(std::optional<size_t>{length});
}

auto OwnedInterface::oldest_of(Context const& c) const noexcept -> std::span<uint8_t const>
{
    Frame const& f = pool_[c.queue[c.head]];
    return std::span<uint8_t const>{f.block.bytes()}.first(f.length);
}

void OwnedInterface::pop(Context& c) noexcept
{
    release(c.queue[c.head]);
    c.head = static_cast<uint8_t>((c.head + 1) % QUEUE);
    if (--c.count == 0) {
        config_->lower(c.fd);
    }
}

void OwnedInterface::release(uint8_t const frame) noexcept
{
    if (pool_[frame].holders > 0) {
        --pool_[frame].holders;
    }
    release_if_unheld(frame);
}

void OwnedInterface::release_if_unheld(uint8_t const frame) noexcept
{
    if (pool_[frame].holders == 0) {
        pool_[frame] = Frame{};  // the block goes back to its pools
    }
}

void OwnedInterface::drop_held(Context& c) noexcept
{
    for (uint8_t i = 0; i < c.count; ++i) {
        release(c.queue[(c.head + i) % QUEUE]);
    }
    c.count = 0;
}

auto OwnedInterface::frames_held() const noexcept -> size_t
{
    return static_cast<size_t>(std::ranges::count_if(pool_, [](Frame const& f) { return static_cast<bool>(f.block); }));
}

// ------------------------------------------------------------ send

auto OwnedInterface::block_for(size_t const length) const noexcept -> mem::PoolBlock
{
    return config_ && config_->frames != nullptr ? mem::PoolBlock::allocate(*config_->frames, length) : mem::PoolBlock{};
}

auto OwnedInterface::send(mem::PoolBlock&& block, size_t const length) noexcept -> Status
{
    if (!configured()) {
        return failure(NetError::not_connected);
    }
    mem::PoolBlock held = std::move(block);
    if (!held || length > held.bytes().size()) {
        ++counters_.send_refused;
        return failure(held ? NetError::invalid_argument : NetError::buffer_full);
    }
    Status sent = config_->send(std::move(held), length);
    ++(sent ? counters_.sent : counters_.send_refused);
    return sent;
}

auto OwnedInterface::send(std::span<uint8_t const> const frame) noexcept -> Status
{
    mem::PoolBlock block = block_for(frame.size());
    if (block) {
        std::ranges::copy(frame, block.bytes().begin());
    }
    return send(std::move(block), frame.size());
}

}  // namespace statusbar::net
