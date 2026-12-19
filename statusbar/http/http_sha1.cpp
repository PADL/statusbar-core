// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/http/http_sha1.hpp"

#include <algorithm>
#include <array>
#include <bit>

namespace statusbar::http {

namespace {

constexpr std::string_view WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

void sha1_block(uint32_t state[5], uint8_t const block[64]) noexcept
{
    uint32_t w[80];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = (uint32_t(block[i * 4]) << 24) | (uint32_t(block[(i * 4) + 1]) << 16) | (uint32_t(block[(i * 4) + 2]) << 8) |
            uint32_t(block[(i * 4) + 3]);
    }
    for (int i = 16; i < 80; ++i) {
        w[i] = std::rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t f = 0;
        uint32_t k = 0;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999U;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1U;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCU;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6U;
        }
        uint32_t const temp = std::rotl(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = std::rotl(b, 30);
        b = a;
        a = temp;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

/// The count of message bits, most significant byte first, into the eight
/// bytes at @p at.
void store_bit_count(uint8_t* const at, uint64_t const bits) noexcept
{
    for (int i = 0; i < 8; ++i) {
        at[i] = uint8_t(bits >> (56 - (8 * i)));
    }
}

/// The padded end of the message: what is left of the input after its whole
/// blocks, the 0x80 mark, zeros and the bit count. One block, or two when
/// the count does not fit behind what is left.
void sha1_finish(uint32_t state[5], std::span<uint8_t const> const rest, uint64_t const message_bytes) noexcept
{
    uint8_t tail[128] = {};
    // Copied as a range: an empty input is a view with no bytes and maybe
    // no address, and memcpy may not be handed a null pointer even for
    // zero bytes.
    std::ranges::copy(rest, tail);
    tail[rest.size()] = 0x80;
    size_t const tail_len = rest.size() + 1 + 8 <= 64 ? 64 : 128;
    store_bit_count(tail + tail_len - 8, message_bytes * 8);
    for (size_t at = 0; at < tail_len; at += 64) {
        sha1_block(state, tail + at);
    }
}

/// The five words of the state, most significant byte first.
void store_digest(uint32_t const state[5], std::span<uint8_t, 20> const digest) noexcept
{
    for (int i = 0; i < 5; ++i) {
        digest[size_t(i) * 4] = uint8_t(state[i] >> 24);
        digest[(size_t(i) * 4) + 1] = uint8_t(state[i] >> 16);
        digest[(size_t(i) * 4) + 2] = uint8_t(state[i] >> 8);
        digest[(size_t(i) * 4) + 3] = uint8_t(state[i]);
    }
}

/// SHA-1 of the client's key followed by the protocol's GUID (RFC 6455
/// 4.2.2). A key too long to be one is cut short: the client refuses the
/// answer to it either way.
void sha1_of_key_and_guid(std::string_view const client_key, std::span<uint8_t, 20> const digest) noexcept
{
    std::array<uint8_t, 128> material{};
    std::string_view const key = client_key.substr(0, material.size() - WS_GUID.size());
    // Copied as ranges: a request without the header gives an empty key
    // with no address.
    auto const after_key = std::ranges::copy(key, material.begin()).out;
    std::ranges::copy(WS_GUID, after_key);
    sha1(std::span<uint8_t const>{material}.first(key.size() + WS_GUID.size()), digest);
}

}  // namespace

void sha1(std::span<uint8_t const> input, std::span<uint8_t, 20> digest) noexcept
{
    uint32_t state[5] = {0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U};

    size_t at = 0;
    for (; at + 64 <= input.size(); at += 64) {
        sha1_block(state, input.data() + at);
    }
    sha1_finish(state, input.subspan(at), input.size());
    store_digest(state, digest);
}

auto base64_encode(std::span<uint8_t const> input, std::span<char> out) noexcept -> size_t
{
    static constexpr char ALPHABET[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t const encoded = 4 * ((input.size() + 2) / 3);
    if (out.size() < encoded) {
        return 0;
    }
    size_t o = 0;
    size_t i = 0;
    for (; i + 3 <= input.size(); i += 3) {
        uint32_t const v = (uint32_t(input[i]) << 16) | (uint32_t(input[i + 1]) << 8) | uint32_t(input[i + 2]);
        out[o++] = ALPHABET[(v >> 18) & 63];
        out[o++] = ALPHABET[(v >> 12) & 63];
        out[o++] = ALPHABET[(v >> 6) & 63];
        out[o++] = ALPHABET[v & 63];
    }
    if (i + 1 == input.size()) {
        uint32_t const v = uint32_t(input[i]) << 16;
        out[o++] = ALPHABET[(v >> 18) & 63];
        out[o++] = ALPHABET[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (i + 2 == input.size()) {
        uint32_t const v = (uint32_t(input[i]) << 16) | (uint32_t(input[i + 1]) << 8);
        out[o++] = ALPHABET[(v >> 18) & 63];
        out[o++] = ALPHABET[(v >> 12) & 63];
        out[o++] = ALPHABET[(v >> 6) & 63];
        out[o++] = '=';
    }
    return o;
}

auto ws_accept_key(std::string_view client_key) noexcept -> WsAcceptKey
{
    std::array<uint8_t, 20> digest{};
    sha1_of_key_and_guid(client_key, digest);
    WsAcceptKey key{};
    (void)base64_encode(digest, key.chars);
    return key;
}

}  // namespace statusbar::http
