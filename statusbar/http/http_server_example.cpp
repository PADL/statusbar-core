// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// HTTP Server Example (M1 engine + M2 manifest-driven static files).
/// With --manifest=site/manifest.toml it serves the manifest's routes
/// (mmap or pread sources, ETag/304, HEAD); /health answers 200 either
/// way and anything else 404 — with keep-alive, pipelining, body
/// discard, and the injected-clock timeouts, all allocation-free after
/// startup.
///
/// Usage: statusbar-http-server-example --bind=127.0.0.1 --port=8080 \
///            --manifest=site/manifest.toml

#include "statusbar/http/http_server.hpp"
#include "statusbar/http/http_static.hpp"
#include "statusbar/http/http_ws.hpp"
#include "statusbar/itc/itc_stop_token.hpp"
#include "statusbar/net/net_message_reactor.hpp"
#include "statusbar/net/net_server_config.hpp"

#include <memory>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace statusbar;

namespace {

class ExampleServer : public http::HttpServer
{
  public:
    using HttpServer::HttpServer;

  protected:
    [[nodiscard]] auto dispatch(size_t /*slot*/, http::HttpRequest const& request) -> uint16_t override
    {
        return request.path == "/health" ? 200 : 404;
    }
};

/// /ws echoes every message back — point a browser's `new WebSocket()`
/// at it, or wscat.
class WsEcho : public http::WsEndpoint
{
  public:
    explicit WsEcho(ExampleServer*& server)
        : server_{server}
    {}

    void on_ws_message(size_t slot, std::span<uint8_t const> payload, bool is_text) override
    {
        (void)server_->ws_send_external(slot, payload, is_text);
    }

  private:
    ExampleServer*& server_;
};

/// The command line, with --manifest, which is ours, taken out before the standard server options
/// are read.
struct Arguments
{
    std::string manifest_path;
    std::vector<char*> rest;
};

auto split_arguments(std::span<char*> const given) -> Arguments
{
    Arguments arguments;
    arguments.rest.reserve(given.size());
    for (char* const arg : given) {
        std::string_view const text{arg};
        if (text.starts_with("--manifest=")) {
            arguments.manifest_path = text.substr(11);
        } else {
            arguments.rest.push_back(arg);
        }
    }
    return arguments;
}

/// Load the manifest at @p path into @p manifest; an empty path has none. False, having said why,
/// when it does not load.
auto load_manifest(std::string const& path, std::optional<http::StaticManifest>& manifest) -> bool
{
    if (path.empty()) {
        return true;
    }
    auto loaded = http::StaticManifest::load(path);
    if (!loaded) {
        std::println(stderr, "Error: manifest '{}' failed to load", path);
        return false;
    }
    manifest.emplace(std::move(*loaded));
    std::println(stderr, "Serving {} static route(s) from {}", manifest->size(), path);
    return true;
}

auto limits_for(net::ServerConfig const& sc) -> http::HttpLimits
{
    http::HttpLimits limits;
    limits.max_connections = sc.max_clients;
    return limits;
}

/// Whether @p server listens and has its WebSocket route; false, having said what is wrong, when not.
auto is_ready(ExampleServer& server, WsEcho& ws_echo, net::ServerConfig const& sc) -> bool
{
    if (auto const& opened = server.open_status(); !opened) {
        std::println(stderr, "Error: Failed to listen on {}:{}: {}", sc.bind_host, sc.port, opened.error().message());
        return false;
    }
    if (!server.add_ws_route("/ws", ws_echo)) {
        std::println(stderr, "Error: cannot register /ws");
        return false;
    }
    return true;
}

/// Run @p server in a reactor until a stop signal.
void serve(itc::StopToken& stop, std::unique_ptr<ExampleServer> server)
{
    if (auto local = server->local_addr()) {
        std::println(stderr, "HTTP server listening on {}", local->to_string());
    }
    std::println(stderr, "GET /health -> 200; anything else -> 404. Ctrl+C to stop");
    net::MessageReactor reactor{stop, net::monotonic_ns, 100};
    reactor.add(std::move(server));
    reactor.run();
}

/// Serve on @p addr, with the static routes of @p manifest when there is one.
auto start(
    itc::StopToken& stop,
    net::ServerConfig const& sc,
    net::SocketAddress const& addr,
    std::optional<http::StaticManifest> const& manifest) -> int
{
    auto server = std::make_unique<ExampleServer>(addr, limits_for(sc), manifest ? &*manifest : nullptr);
    ExampleServer* server_raw = server.get();
    WsEcho ws_echo{server_raw};
    if (!is_ready(*server, ws_echo, sc)) {
        return 1;
    }
    serve(stop, std::move(server));
    return 0;
}

/// Load what there is to serve, then serve it.
auto load_and_start(
    itc::StopToken& stop, net::ServerConfig const& sc, net::SocketAddress const& addr, std::string const& manifest_path) -> int
{
    std::optional<http::StaticManifest> manifest;
    if (!load_manifest(manifest_path, manifest)) {
        return 1;
    }
    return start(stop, sc, addr, manifest);
}

}  // namespace

auto main(int argc, char** argv) -> int
{
    auto& stop = itc::install_stop_signal();
    auto arguments = split_arguments({argv, size_t(argc)});
    auto [config, sc] =
        net::ServerConfig::parse_or_exit(int(arguments.rest.size()), arguments.rest.data(), "Embedded HTTP server example (M1+M2)");

    auto addr = sc.socket_address();
    if (!addr) {
        std::println(stderr, "Error: Invalid address '{}:{}'", sc.bind_host, sc.port);
        return 1;
    }
    return load_and_start(stop, sc, *addr, arguments.manifest_path);
}
