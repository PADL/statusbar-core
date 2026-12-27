// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/http/http_ws.hpp"

#include "statusbar/http/http_engine.hpp"
#include "statusbar/http/http_sha1.hpp"
#include "statusbar/http/http_test_support.hpp"
#include "statusbar/test/test.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace statusbar;
using namespace statusbar::http;
using namespace statusbar::http::test_support;

namespace {

// The engine runs here on a made-up wire (http_test_support.hpp): each test
// says what the peer sends, turns the reactor by hand on a clock it makes up,
// and reads back exactly what the engine wrote. No socket, and nothing waits.

/// Builds one masked client frame.
auto masked_frame(WsOpcode opcode, bool fin, std::string_view payload, uint8_t mask_seed = 0x5A) -> std::vector<uint8_t>
{
    std::vector<uint8_t> out;
    out.push_back(uint8_t((fin ? 0x80U : 0x00U) | uint8_t(opcode)));
    std::array<uint8_t, 4> const mask{mask_seed, uint8_t(mask_seed + 1), uint8_t(mask_seed + 2), uint8_t(mask_seed + 3)};
    if (payload.size() <= 125) {
        out.push_back(uint8_t(0x80U | payload.size()));
    } else if (payload.size() <= 0xFFFF) {
        out.push_back(0x80U | 126U);
        out.push_back(uint8_t(payload.size() >> 8));
        out.push_back(uint8_t(payload.size()));
    } else {
        out.push_back(0x80U | 127U);
        for (int i = 0; i < 8; ++i) {
            out.push_back(uint8_t(uint64_t(payload.size()) >> (56 - (8 * i))));
        }
    }
    out.insert(out.end(), mask.begin(), mask.end());
    for (size_t i = 0; i < payload.size(); ++i) {
        out.push_back(uint8_t(payload[i]) ^ mask[i % 4]);
    }
    return out;
}

/// Parses server (unmasked) frames out of a byte stream.
struct ServerFrame
{
    WsOpcode opcode{};
    bool fin{};
    std::string payload;
};

auto parse_server_frames(std::vector<uint8_t> const& bytes) -> std::vector<ServerFrame>
{
    std::vector<ServerFrame> frames;
    size_t at = 0;
    while (at < bytes.size()) {
        WsFrameHeader header;
        auto const state = ws_parse_frame_header(std::span<uint8_t const>{bytes.data() + at, bytes.size() - at}, header);
        if ((state != WsParse::ok) || ((at + header.header_len + header.payload_len) > bytes.size())) {
            break;
        }
        EXPECT_FALSE(header.masked);  // server frames are never masked
        ServerFrame frame;
        frame.opcode = header.opcode;
        frame.fin = header.fin;
        frame.payload.assign(
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
            reinterpret_cast<char const*>(bytes.data() + at + header.header_len),
            size_t(header.payload_len));
        frames.push_back(std::move(frame));
        at += header.header_len + size_t(header.payload_len);
    }
    return frames;
}

// ---- engine fixture --------------------------------------------------------

class EchoEndpoint : public WsEndpoint
{
  public:
    explicit EchoEndpoint(HttpEngine*& server)
        : server_{server}
    {}

    void on_ws_open(size_t slot, HttpRequest const& request) override
    {
        opens.push_back(slot);
        open_path = std::string{request.path};
    }

    void on_ws_message(size_t slot, std::span<uint8_t const> payload, bool is_text) override
    {
        last_text = is_text;
        messages.emplace_back(payload.begin(), payload.end());
        (void)server_->ws_send_external(slot, payload, is_text);  // echo from the reassembly buffer
    }

    void on_ws_closed(size_t slot) override { closes.push_back(slot); }

    HttpEngine*& server_;
    std::vector<size_t> opens;
    std::vector<size_t> closes;
    std::vector<std::vector<uint8_t>> messages;
    std::string open_path;
    bool last_text{false};
};

auto ws_limits() -> HttpLimits
{
    HttpLimits limits;
    limits.max_connections = 2;
    limits.max_ws_message = 4096;
    return limits;
}

struct Fixture
{
    ToldSite<> site{ws_limits()};
    HttpEngine* server{&site.engine};
    EchoEndpoint echo{server};

    Fixture() { EXPECT_TRUE(server->add_ws_route("/ws", echo)); }

    auto pump(int rounds = 20, int64_t now0 = 1) -> size_t { return site.pump(rounds, now0); }

    /// Performs the upgrade handshake; returns the raw 101 response text.
    auto upgrade(ToldClient const& c) -> std::string
    {
        c.send_all("GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        pump();
        return c.received();
    }
};

/// SHA-1 of @p count letters 'a', as hex digits.
auto sha1_hex_of_a(size_t const count) -> std::string
{
    static constexpr std::string_view DIGITS = "0123456789abcdef";
    std::vector<uint8_t> const input(count, uint8_t{'a'});
    std::array<uint8_t, 20> digest{};
    sha1(input, digest);
    std::string out;
    for (uint8_t const byte : digest) {
        out += {DIGITS[byte >> 4U], DIGITS[byte & 0x0fU]};
    }
    return out;
}

/// How many times @p needle starts in @p text.
auto count_of(std::string const& text, std::string_view const needle) -> size_t
{
    size_t count = 0;
    for (size_t at = text.find(needle); at != std::string::npos; at = text.find(needle, at + 1)) {
        ++count;
    }
    return count;
}

/// A message length and its SHA-1, from a reference implementation.
struct Sha1Case
{
    size_t count;
    std::string_view hex;
};

}  // namespace

// ---- pure-codec and hash tests ---------------------------------------------

TEST(http_ws, sha1_pads_right_at_every_length_around_a_block_end)
{
    // 55 is the longest message whose bit count fits behind it in one block; 56 to 64 take a second.
    static constexpr std::array<Sha1Case, 12> CASES{{
        {0, "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
        {1, "86f7e437faa5a7fce15d1ddcb9eaeaea377667b8"},
        {54, "b05d71c64979cb95fa74a33cdb31a40d258ae02e"},
        {55, "c1c8bbdc22796e28c0e15163d20899b65621d65a"},
        {56, "c2db330f6083854c99d4b5bfb6e8f29f201be699"},
        {57, "f08f24908d682555111be7ff6f004e78283d989a"},
        {63, "03f09f5b158a7a8cdad920bddc29b81c18a551f5"},
        {64, "0098ba824b5c16427bd7a1122a5a442a25ec644d"},
        {65, "11655326c708d70319be2610e8a57d9a5b959d3b"},
        {119, "ee971065aaa017e0632a8ca6c77bb3bf8b1dfc56"},
        {120, "f34c1488385346a55709ba056ddd08280dd4c6d6"},
        {128, "ad5b3fdbcb526778c2839d2f151ea753995e26a0"},
    }};
    for (Sha1Case const& c : CASES) {
        EXPECT_TRUE(sha1_hex_of_a(c.count) == c.hex);
    }
}

TEST(http_ws, sha1_of_an_input_with_no_bytes_and_no_address_is_the_empty_digest)
{
    std::array<uint8_t, 20> digest{};
    sha1(std::span<uint8_t const>{}, digest);
    EXPECT_EQ(digest[0], 0xda);
    EXPECT_EQ(digest[19], 0x09);
}

TEST(http_ws, the_accept_key_of_a_missing_or_overlong_key_is_still_an_answer)
{
    // A request without the header gives an empty key with no address: the answer is the GUID's own.
    EXPECT_TRUE(ws_accept_key(std::string_view{}).view() == "Kfh9QIsMVZcl6xEPYxPHzW8SZ8w=");
    // A key longer than any real one is cut at 92 characters and overruns nothing.
    std::string const overlong(200, 'k');
    EXPECT_TRUE(ws_accept_key(overlong).view() == "LY9EluoxzTck+ySKVLqXrQNaqCc=");
    EXPECT_TRUE(ws_accept_key(overlong).view() == ws_accept_key(std::string_view{overlong}.substr(0, 92)).view());
}

TEST(http_ws, sha1_and_base64_vectors)
{
    auto hex = [](std::span<uint8_t const> d) {
        std::string out;
        for (auto const b : d) {
            char pair[3];
            (void)snprintf(pair, sizeof pair, "%02x", b);
            out += pair;
        }
        return out;
    };
    std::array<uint8_t, 20> digest{};
    // RFC 3174 test vectors.
    sha1(
        std::span<uint8_t const>{reinterpret_cast<uint8_t const*>("abc"), 3},
        digest);  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
    EXPECT_TRUE(hex(digest) == "a9993e364706816aba3e25717850c26c9cd0d89d");
    sha1({}, digest);
    EXPECT_TRUE(hex(digest) == "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    std::string const long_input(1000, 'a');
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    sha1(std::span<uint8_t const>{reinterpret_cast<uint8_t const*>(long_input.data()), long_input.size()}, digest);
    EXPECT_TRUE(hex(digest) == "291e9a6c66994949b57ba5e650361e98fc36b1ba");

    // The RFC 6455 §1.3 worked example.
    EXPECT_TRUE(ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==").view() == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

TEST(http_ws, frame_codec_round_trip_and_validation)
{
    // Header writer forms: 7-bit, 16-bit, 64-bit lengths.
    std::array<uint8_t, 16> buf{};
    EXPECT_EQ(ws_write_frame_header(buf, WsOpcode::text, true, 5), 2U);
    EXPECT_EQ(buf[0], 0x81U);
    EXPECT_EQ(buf[1], 5U);
    EXPECT_EQ(ws_write_frame_header(buf, WsOpcode::binary, true, 300), 4U);
    EXPECT_EQ(buf[1], 126U);
    EXPECT_EQ(ws_write_frame_header(buf, WsOpcode::binary, false, uint64_t{1} << 20), 10U);

    // Parser: masked client frame round-trips.
    auto const frame = masked_frame(WsOpcode::text, true, "hello");
    WsFrameHeader header;
    EXPECT_TRUE(ws_parse_frame_header(frame, header) == WsParse::ok);
    EXPECT_TRUE(header.fin);
    EXPECT_TRUE(header.masked);
    EXPECT_TRUE(header.opcode == WsOpcode::text);
    EXPECT_EQ(header.payload_len, 5U);
    std::vector<uint8_t> payload{frame.begin() + long(header.header_len), frame.end()};
    ws_unmask(payload, header.mask);
    EXPECT_TRUE(std::string(payload.begin(), payload.end()) == "hello");

    // Truncated input asks for more.
    EXPECT_TRUE(ws_parse_frame_header(std::span<uint8_t const>{frame.data(), 1}, header) == WsParse::need_more);
    // Reserved bits, bad opcodes, and long/fragmented control frames fail.
    std::array<uint8_t, 8> bad{0xC1, 0x80, 0, 0, 0, 0, 0, 0};
    EXPECT_TRUE(ws_parse_frame_header(bad, header) == WsParse::protocol_error);
    bad = {0x83, 0x80, 0, 0, 0, 0, 0, 0};  // opcode 3 is reserved
    EXPECT_TRUE(ws_parse_frame_header(bad, header) == WsParse::protocol_error);
    bad = {0x09, 0x80, 0, 0, 0, 0, 0, 0};  // fragmented ping
    EXPECT_TRUE(ws_parse_frame_header(bad, header) == WsParse::protocol_error);
    bad = {0x89, 0xFE, 0x00, 0x80, 0, 0, 0, 0};  // 128-byte ping
    EXPECT_TRUE(ws_parse_frame_header(bad, header) == WsParse::protocol_error);
}

// ---- the engine, told its frames --------------------------------------------

TEST(http_ws, upgrade_and_text_echo)
{
    Fixture fx;
    ToldClient c{fx.site.wire};
    auto const response = fx.upgrade(c);
    EXPECT_TRUE(response.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    EXPECT_TRUE(response.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != std::string::npos);
    // No subprotocol offered — none may be selected.
    EXPECT_TRUE(response.find("Sec-WebSocket-Protocol") == std::string::npos);
    EXPECT_EQ(fx.echo.opens.size(), 1U);
    EXPECT_TRUE(fx.echo.open_path == "/ws");

    c.send_all(masked_frame(WsOpcode::text, true, "ping pong"));
    fx.pump();
    auto const frames = parse_server_frames(c.received_bytes());
    EXPECT_EQ(frames.size(), 1U);
    EXPECT_TRUE(frames[0].opcode == WsOpcode::text);
    EXPECT_TRUE(frames[0].payload == "ping pong");
    EXPECT_TRUE(fx.echo.last_text);
}

// RFC 6455 §4.2.2: a client that offered subprotocols MUST fail the
// connection when the 101 selects none — Chrome enforces this and
// closes right after the handshake (found live: the widget-bridge page
// could never connect from Chrome). Endpoints here don't dispatch on
// subprotocol, so the server selects the client's first offer.
TEST(http_ws, upgrade_echoes_first_offered_subprotocol)
{
    Fixture fx;
    ToldClient c{fx.site.wire};
    c.send_all("GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
               "Sec-WebSocket-Protocol: statusbar.widgets.v1 , other.v2\r\n"
               "Sec-WebSocket-Version: 13\r\n\r\n");
    fx.pump();
    auto const raw = c.received_bytes();
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    std::string const response{reinterpret_cast<char const*>(raw.data()), raw.size()};
    EXPECT_TRUE(response.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    EXPECT_TRUE(response.find("Sec-WebSocket-Protocol: statusbar.widgets.v1\r\n") != std::string::npos);
}

TEST(http_ws, fragmentation_reassembles_with_interleaved_ping)
{
    Fixture fx;
    ToldClient c{fx.site.wire};
    (void)fx.upgrade(c);

    // "hello world" in three fragments, a ping wedged between them.
    c.send_all(masked_frame(WsOpcode::text, false, "hel"));
    c.send_all(masked_frame(WsOpcode::ping, true, "pip"));
    c.send_all(masked_frame(WsOpcode::continuation, false, "lo wo"));
    c.send_all(masked_frame(WsOpcode::continuation, true, "rld"));
    fx.pump();
    auto const frames = parse_server_frames(c.received_bytes());
    // The pong answers mid-message; the echo carries the whole message.
    EXPECT_EQ(frames.size(), 2U);
    EXPECT_TRUE(frames[0].opcode == WsOpcode::pong);
    EXPECT_TRUE(frames[0].payload == "pip");
    EXPECT_TRUE(frames[1].opcode == WsOpcode::text);
    EXPECT_TRUE(frames[1].payload == "hello world");
    EXPECT_EQ(fx.echo.messages.size(), 1U);
}

TEST(http_ws, binary_echo_and_server_push)
{
    Fixture fx;
    ToldClient c{fx.site.wire};
    (void)fx.upgrade(c);

    std::string blob(1000, '\0');
    for (size_t i = 0; i < blob.size(); ++i) {
        blob[i] = char(i * 7);
    }
    c.send_all(masked_frame(WsOpcode::binary, true, blob));
    fx.pump();
    auto frames = parse_server_frames(c.received_bytes());
    EXPECT_EQ(frames.size(), 1U);
    EXPECT_TRUE(frames[0].opcode == WsOpcode::binary);
    EXPECT_TRUE(frames[0].payload == blob);

    // Unsolicited server push (the widget-update path).
    std::string_view const push{"{\"gain\":-3.5}"};
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    EXPECT_TRUE(fx.server->ws_send(fx.echo.opens[0], {reinterpret_cast<uint8_t const*>(push.data()), push.size()}, true));
    fx.pump(5);
    frames = parse_server_frames(c.received_bytes());
    EXPECT_EQ(frames.size(), 1U);
    EXPECT_TRUE(frames[0].payload == push);
}

TEST(http_ws, a_send_too_large_to_copy_is_refused_and_the_connection_carries_on)
{
    Fixture fx;
    ToldClient c{fx.site.wire};
    (void)fx.upgrade(c);
    size_t const slot = fx.echo.opens[0];
    // What the tx buffer holds behind a four-byte frame header.
    size_t const room = ws_limits().max_response_head - 4;

    std::vector<uint8_t> const too_large(room + 1, uint8_t{0x55});
    EXPECT_FALSE(fx.server->ws_send(slot, too_large, false));
    fx.pump(5);
    EXPECT_TRUE(c.received_bytes().empty());  // nothing of the refused frame went out

    // The refusal left nothing staged: the largest frame that fits goes out next,
    std::vector<uint8_t> const fits(room, uint8_t{0x33});
    EXPECT_TRUE(fx.server->ws_send(slot, fits, false));
    fx.pump(5);
    auto frames = parse_server_frames(c.received_bytes());
    EXPECT_EQ(frames.size(), 1U);
    EXPECT_EQ(frames[0].payload.size(), room);

    // and the engine still reads what the peer sends.
    c.send_all(masked_frame(WsOpcode::text, true, "hello"));
    fx.pump();
    EXPECT_EQ(fx.echo.messages.size(), 1U);
    frames = parse_server_frames(c.received_bytes());
    EXPECT_EQ(frames.size(), 1U);
    EXPECT_TRUE(frames[0].payload == "hello");
}

TEST(http_ws, close_handshake_and_protocol_errors)
{
    Fixture fx;
    {
        ToldClient c{fx.site.wire};
        (void)fx.upgrade(c);
        c.send_all(masked_frame(WsOpcode::close, true, std::string{"\x03\xe8", 2}));  // 1000
        fx.pump();
        auto const frames = parse_server_frames(c.received_bytes());
        EXPECT_EQ(frames.size(), 1U);
        EXPECT_TRUE(frames[0].opcode == WsOpcode::close);
        EXPECT_TRUE(frames[0].payload == std::string("\x03\xe8", 2));
        EXPECT_TRUE(c.at_eof());
        EXPECT_EQ(fx.echo.closes.size(), 1U);
    }
    {
        // An unmasked client frame is a protocol error: close 1002.
        ToldClient c{fx.site.wire};
        (void)fx.upgrade(c);
        std::array<uint8_t, 4> unmasked{0x81, 0x02, 'h', 'i'};
        c.send_all(unmasked);
        fx.pump();
        auto const frames = parse_server_frames(c.received_bytes());
        EXPECT_EQ(frames.size(), 1U);
        EXPECT_TRUE(frames[0].opcode == WsOpcode::close);
        EXPECT_TRUE(frames[0].payload == std::string("\x03\xea", 2));  // 1002
        EXPECT_TRUE(c.at_eof());
    }
    {
        // A message over max_ws_message closes 1009.
        ToldClient c{fx.site.wire};
        (void)fx.upgrade(c);
        c.send_all(masked_frame(WsOpcode::binary, true, std::string(8192, 'x')));
        fx.pump(40);
        auto const frames = parse_server_frames(c.received_bytes());
        EXPECT_EQ(frames.size(), 1U);
        EXPECT_TRUE(frames[0].opcode == WsOpcode::close);
        EXPECT_TRUE(frames[0].payload == std::string("\x03\xf1", 2));  // 1009
        EXPECT_TRUE(c.at_eof());
    }
}

// A plain GET on a WebSocket path is one request. It is answered once, and a connection that is kept
// alive then waits for the next request.
TEST(http_ws, a_plain_get_on_a_websocket_path_is_answered_once)
{
    Fixture fx;
    ToldClient c{fx.site.wire};
    c.send_all("GET /ws HTTP/1.1\r\nHost: t\r\n\r\n");
    size_t answers = 0;
    for (int round = 0; round < 5; ++round) {
        fx.pump(1, 1 + round);
        answers += count_of(c.received(), "HTTP/1.1 426 ");
    }
    EXPECT_EQ(answers, size_t{1});
    EXPECT_FALSE(c.at_eof());
    // Two more on the same connection, sent together, get one answer each.
    c.send_all("GET /ws HTTP/1.1\r\nHost: t\r\n\r\nGET /ws HTTP/1.1\r\nHost: t\r\n\r\n");
    fx.pump();
    EXPECT_EQ(count_of(c.received(), "HTTP/1.1 426 "), size_t{2});
}

TEST(http_ws, plain_get_answers_426_and_idle_policy_pings_then_drops)
{
    Fixture fx;
    {
        ToldClient c{fx.site.wire};
        c.send_all("GET /ws HTTP/1.1\r\nHost: t\r\n\r\n");
        fx.pump();
        auto const raw = c.received_bytes();
        std::string const response{raw.begin(), raw.end()};
        EXPECT_TRUE(response.starts_with("HTTP/1.1 426 "));
    }
    {
        ToldClient c{fx.site.wire};
        (void)fx.upgrade(c);
        // Idle past ws_ping_ns: a ping goes out.
        fx.server->tick(int64_t(40) * 1'000'000'000);
        auto frames = parse_server_frames(c.received_bytes());
        EXPECT_EQ(frames.size(), 1U);
        EXPECT_TRUE(frames[0].opcode == WsOpcode::ping);
        // No pong ever: past ws_drop_ns the connection is dropped.
        fx.server->tick(int64_t(70) * 1'000'000'000);
        EXPECT_TRUE(c.at_eof());
        EXPECT_EQ(fx.echo.closes.size(), 1U);
    }
}

TEST_MAIN(statusbar_http, http_ws_test)
