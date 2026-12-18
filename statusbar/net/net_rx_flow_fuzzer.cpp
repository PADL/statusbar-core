// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// libFuzzer harness for the ETHTOOL_GRXCLSRULE reply decoder. The input's
/// first bytes are the ethtool_rx_flow_spec a driver filled in (a shorter
/// input is passed over), and detail::rule_of reads it as an RxFlowRule. The
/// rule must keep the spec's slot and queue, hold no match field when it says
/// `other_fields`, hold a VLAN priority only from a FLOW_EXT spec and only of
/// 0 to 7, and a rule read cleanly must encode back to itself through
/// detail::flow_spec_of. A broken invariant aborts, as ASan and UBSan do.
///
/// Built on Linux only (net/CMakeLists.txt), as the decoder is.

#include "statusbar/buffer/span_utils.hpp"
#include "statusbar/net/net_rx_flow.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

namespace {

using statusbar::net::RxFlowRule;

constexpr std::uint8_t MAX_VLAN_PCP = 7;

/// What every read keeps of `spec`, whether it reads it cleanly or not.
[[nodiscard]] auto keeps_the_spec(ethtool_rx_flow_spec const& spec, RxFlowRule const& rule) noexcept -> bool
{
    bool const slot = rule.location == spec.location && rule.queue == (spec.ring_cookie & ETHTOOL_RX_FLOW_SPEC_RING);
    bool const fields = !rule.other_fields || (!rule.ethertype && !rule.vlan_pcp);
    bool const pcp = !rule.vlan_pcp || ((spec.flow_type & FLOW_EXT) != 0 && *rule.vlan_pcp <= MAX_VLAN_PCP);
    return slot && fields && pcp;
}

/// Whether a rule read cleanly encodes to a spec that reads back as the same rule.
[[nodiscard]] auto round_trips(RxFlowRule const& rule) noexcept -> bool
{
    return rule.other_fields || statusbar::net::detail::rule_of(statusbar::net::detail::flow_spec_of(rule)) == rule;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    auto const input = std::span<std::uint8_t const>(data, size);
    ethtool_rx_flow_spec spec{};
    if (input.size() < sizeof(spec)) {
        return 0;
    }
    statusbar::span_copy(statusbar::make_span(spec), input.first<sizeof(spec)>());
    auto const rule = statusbar::net::detail::rule_of(spec);
    if (!keeps_the_spec(spec, rule) || !round_trips(rule)) {
        std::abort();
    }
    return 0;
}
