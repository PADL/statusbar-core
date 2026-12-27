#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Reusable server configuration helper.
///
/// Extracts bind, port, max_clients, dscp from a config::Config.
/// Provides parse_or_exit() for one-liner setup in server mains.

#include "statusbar/config/config.hpp"
#include "statusbar/net/net_address.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <print>
#include <string>
#include <string_view>

namespace statusbar::net {

/// Check whether a DSCP value is valid (0..63) or unset (-1).
[[nodiscard]] constexpr auto is_valid_dscp(int dscp) noexcept -> bool
{
    return (dscp == -1) || ((dscp >= 0) && (dscp <= 63));
}

/// An integer option of a server: the key it has in a config::Config, which
/// is also the name an error reports it by, and the range its value has to
/// lie in.
struct ServerIntegerOption
{
    std::string_view key;
    int64_t lowest;
    int64_t highest;

    [[nodiscard]] constexpr auto holds(int64_t const value) const noexcept -> bool
    {
        return (value >= lowest) && (value <= highest);
    }
};

/// The port to bind: any 16-bit port number.
inline constexpr ServerIntegerOption SERVER_PORT_OPTION{.key = "port", .lowest = 0, .highest = 65535};

/// How many clients a server holds at once. A server allocates a slot for
/// each before it starts, so the count has a limit; this one is far more
/// than a poll() loop serves.
inline constexpr ServerIntegerOption SERVER_MAX_CLIENTS_OPTION{.key = "max_clients", .lowest = 0, .highest = 65536};

/// The DSCP to mark with, 0 to 63, or -1 for none.
inline constexpr ServerIntegerOption SERVER_DSCP_OPTION{.key = "dscp", .lowest = -1, .highest = 63};

namespace detail {

/// Set @p field from the integer @p config holds for @p option. A field the
/// config has no value for keeps what it has.
/// @return false, with an error that names the option printed, for a value
///         outside the option's range: it is not cut to fit the field
template <typename Field>
[[nodiscard]] auto take_server_option(statusbar::config::Config const& config, ServerIntegerOption const& option, Field& field)
    -> bool
{
    auto const value = config.get_integer(option.key);
    if (value && (!option.holds(*value))) {
        std::println(stderr, "Error: {} must be between {} and {}", option.key, option.lowest, option.highest);
        return false;
    }
    field = value ? static_cast<Field>(*value) : field;
    return true;
}

}  // namespace detail

/// Common server configuration extracted from config::Config.
struct ServerConfig
{
    std::string bind_host{"0.0.0.0"};
    uint16_t port{8080};
    size_t max_clients{8};
    int dscp{-1};  // -1 = not set

    /// Parse server config from a config::Config.
    /// Returns nullopt and prints the error when the port, the client count
    /// or the DSCP is outside its range.
    [[nodiscard]] static auto from_config(statusbar::config::Config const& config) -> std::optional<ServerConfig>
    {
        ServerConfig sc;

        if (auto v = config.get_string("bind")) {
            sc.bind_host = std::string{*v};
        }
        if (!sc.take_integers(config)) {
            return std::nullopt;
        }

        return sc;
    }

    /// Take port, max_clients and dscp from @p config where it gives them.
    /// @return false, with the error printed, at the first one outside its range
    [[nodiscard]] auto take_integers(statusbar::config::Config const& config) -> bool
    {
        return detail::take_server_option(config, SERVER_PORT_OPTION, port) &&
            detail::take_server_option(config, SERVER_MAX_CLIENTS_OPTION, max_clients) &&
            detail::take_server_option(config, SERVER_DSCP_OPTION, dscp);
    }

    /// Parse bind address into a SocketAddress.
    [[nodiscard]] auto socket_address() const -> std::expected<SocketAddress, std::error_code>
    {
        return SocketAddress::from_string(bind_host, std::to_string(port), SocketStream);
    }

    /// The command line applied to @p config. A `--config` file it names
    /// that does not load ends the run with its error: the server would
    /// otherwise start on its defaults with nothing said. What is left of
    /// the command line is not this helper's to read.
    static void apply_cli_or_exit(statusbar::config::Config& config, int argc, char** argv)
    {
        (void)config.apply_cli_overrides(argc, argv);  // the arguments left over: a server takes none
        if (auto const& loaded = config.cli_config_status(); !loaded) {
            std::println(
                stderr, "Error: Failed to load config file '{}': {}", config.cli_config_refused(), loaded.error().message());
            std::exit(1);
        }
    }

    /// Parse CLI args, extract server config, exit on --help or errors.
    /// Returns (Config, ServerConfig) pair.
    [[nodiscard]] static auto parse_or_exit(int argc, char** argv, std::string_view usage_header = "")
        -> std::pair<statusbar::config::Config, ServerConfig>
    {
        statusbar::config::Config config;
        apply_cli_or_exit(config, argc, argv);

        if (config.get_boolean("help", false)) {
            if (!usage_header.empty()) {
                std::println(stderr, "{}", usage_header);
            }
            std::println(stderr, "Options:");
            std::println(stderr, "  --bind=ADDRESS      IP address to bind (default: 0.0.0.0)");
            std::println(stderr, "  --port=PORT         Port number (default: 8080)");
            std::println(stderr, "  --max-clients=N     Max concurrent clients (default: 8)");
            std::println(stderr, "  --dscp=VALUE        DSCP value 0-63 (default: none)");
            std::println(stderr, "  --config-load=FILE  Load TOML config file");
            std::println(stderr, "  --help              Show this help");
            std::exit(0);
        }

        auto sc = from_config(config);
        if (!sc) {
            std::exit(1);
        }

        return {std::move(config), std::move(*sc)};
    }
};

}  // namespace statusbar::net
