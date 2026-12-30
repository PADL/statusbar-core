// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/realtime/realtime_contract_options.hpp"

#include "statusbar/config/config.hpp"
#include "statusbar/test/test.hpp"

#include <array>
#include <chrono>
#include <string>
#include <vector>

using namespace statusbar;
using namespace statusbar::realtime;
using namespace std::chrono_literals;

namespace {

/// The options after a program was run with @p given.
auto options_from(std::vector<std::string> given) -> ContractOptions
{
    ContractOptions options;
    auto specs = build_contract_arg_specs(options);
    given.insert(given.begin(), "program");
    std::vector<char*> argv;
    for (auto& word : given) {
        argv.push_back(word.data());
    }
    EXPECT_TRUE(static_cast<bool>(config::parse_cli_args(static_cast<int>(argv.size()), argv.data(), specs)));
    return options;
}

}  // namespace

TEST(contract_options, the_defaults_are_a_contract)
{
    auto const contract = contract_of(options_from({})).value();
    EXPECT_TRUE(contract.period() == 1ms);
    EXPECT_TRUE(contract.catches_up());
    EXPECT_TRUE(contract.blown_action() == BlownAction::tell_application);
    EXPECT_TRUE(contract.almost_blown_past() == 2500us);
}

TEST(contract_options, each_option_reaches_its_term)
{
    auto const options = options_from(
        {"--period_ns=125000",
         "--early_ns=1000",
         "--deadline_ns=2000000",
         "--budget_ns=25000",
         "--longest_stall_ns=1000000",
         "--longest_hold_ns=300000",
         "--almost_blown_past_ns=400000",
         "--blown=stop",
         "--claim_earliest_ns=500",
         "--claim_latest_ns=20000"});
    EXPECT_EQ(options.claim_earliest_ns, 500);
    EXPECT_EQ(options.claim_latest_ns, 20'000);
    auto const contract = contract_of(options).value();
    EXPECT_TRUE(contract.period() == 125us);
    EXPECT_TRUE(contract.early() == 1us);
    EXPECT_TRUE(contract.deadline() == 2ms);
    EXPECT_TRUE(contract.budget() == 25us);
    EXPECT_TRUE(contract.longest_stall() == 1ms);
    EXPECT_TRUE(contract.hold_limit() == 300us);
    EXPECT_TRUE(contract.almost_blown_past() == 400us);
    EXPECT_TRUE(contract.blown_action() == BlownAction::tripwire);
}

TEST(contract_options, late_work_can_be_skipped)
{
    auto const contract = contract_of(options_from({"--late=skip", "--longest_stall_ns=3000000"})).value();
    EXPECT_FALSE(contract.catches_up());
    EXPECT_TRUE(contract.longest_stall() == 3ms);
}

TEST(contract_options, what_cannot_be_kept_is_refused)
{
    EXPECT_TRUE(contract_of(options_from({"--period_ns=0"})).error() == ContractFault::period_not_positive);
    EXPECT_TRUE(contract_of(options_from({"--claim_latest_ns=950000"})).error() == ContractFault::wakes_too_late);
    EXPECT_TRUE(contract_of(options_from({"--claim_earliest_ns=1"})).error() == ContractFault::wakes_too_early);
    EXPECT_TRUE(contract_of(options_from({"--almost_blown_past_ns=-1"})).error() == ContractFault::almost_blown_out_of_range);
}

TEST_MAIN(statusbar_realtime, realtime_contract_options_test)
