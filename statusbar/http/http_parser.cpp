// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/http/http_parser.hpp"

#include <algorithm>

namespace statusbar::http {

namespace {

[[nodiscard]] auto ascii_lower(char c) noexcept -> char
{
    return ((c >= 'A') && (c <= 'Z')) ? char(c - 'A' + 'a') : c;
}

[[nodiscard]] auto iequals(std::string_view a, std::string_view b) noexcept -> bool
{
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) {
            return false;
        }
    }
    return true;
}

/// RFC 9110 token characters (header names, methods).
[[nodiscard]] auto is_tchar(char c) noexcept -> bool
{
    if (((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) || ((c >= '0') && (c <= '9'))) {
        return true;
    }
    switch (c) {
        case '!':
        case '#':
        case '$':
        case '%':
        case '&':
        case '\'':
        case '*':
        case '+':
        case '-':
        case '.':
        case '^':
        case '_':
        case '`':
        case '|':
        case '~':
            return true;
        default:
            return false;
    }
}

[[nodiscard]] auto hex_nibble(char c) noexcept -> int
{
    if ((c >= '0') && (c <= '9')) {
        return c - '0';
    }
    if ((c >= 'a') && (c <= 'f')) {
        return c - 'a' + 10;
    }
    if ((c >= 'A') && (c <= 'F')) {
        return c - 'A' + 10;
    }
    return -1;
}

[[nodiscard]] auto trim_ows(std::string_view v) noexcept -> std::string_view
{
    while ((!v.empty()) && ((v.front() == ' ') || (v.front() == '\t'))) {
        v.remove_prefix(1);
    }
    while ((!v.empty()) && ((v.back() == ' ') || (v.back() == '\t'))) {
        v.remove_suffix(1);
    }
    return v;
}

/// Visits each comma-separated, OWS-trimmed element of a list header.
template <typename Visit>
void split_list(std::string_view value, Visit visit)
{
    size_t at = 0;
    while (at <= value.size()) {
        auto comma = value.find(',', at);
        if (comma == std::string_view::npos) {
            comma = value.size();
        }
        auto item = trim_ows(value.substr(at, comma - at));
        if (!item.empty()) {
            visit(item);
        }
        at = comma + 1;
    }
}

/// The text of the line that starts at `begin` and ends with the LF at
/// `terminator`, without the CR of a CRLF.
[[nodiscard]] auto line_text(std::span<uint8_t const> buffer, size_t begin, size_t terminator) noexcept -> std::string_view
{
    size_t end = terminator;
    if ((end > begin) && (buffer[end - 1] == '\r')) {
        --end;
    }
    auto const* data = reinterpret_cast<char const*>(buffer.data());  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
    return {data + begin, end - begin};
}

/// The three parts of a request line.
struct RequestLine
{
    std::string_view method;
    std::string_view target;
    std::string_view version;
};

/// Split `METHOD SP TARGET SP VERSION` at its two spaces; nothing for a
/// line with fewer or more.
[[nodiscard]] auto split_request_line(std::string_view line) noexcept -> std::optional<RequestLine>
{
    auto const sp1 = line.find(' ');
    if (sp1 == std::string_view::npos) {
        return std::nullopt;
    }
    auto const sp2 = line.find(' ', sp1 + 1);
    if ((sp2 == std::string_view::npos) || (line.find(' ', sp2 + 1) != std::string_view::npos)) {
        return std::nullopt;
    }
    return RequestLine{
        .method = line.substr(0, sp1), .target = line.substr(sp1 + 1, sp2 - sp1 - 1), .version = line.substr(sp2 + 1)};
}

/// Whether a request target is in origin-form and printable ASCII. An
/// embedded server has no use for absolute-form, authority-form, or
/// asterisk-form targets.
[[nodiscard]] auto is_origin_form(std::string_view target) noexcept -> bool
{
    if (target.empty() || (target.front() != '/')) {
        return false;
    }
    for (char const c : target) {
        auto const b = uint8_t(c);
        if ((b < 0x21) || (b > 0x7E)) {
            return false;  // control bytes, space, or non-ASCII
        }
    }
    return true;
}

/// The byte the percent-encoding at raw[at] decodes to. Negative where the
/// encoding is cut short or is not two hex digits, and for an encoded NUL
/// or '/': the NUL is an attack, and the '/' would alter segmentation
/// after decoding.
[[nodiscard]] auto percent_decoded_at(std::string_view raw, size_t at) noexcept -> int
{
    if ((at + 2) >= raw.size()) {
        return -1;
    }
    int const hi = hex_nibble(raw[at + 1]);
    int const lo = hex_nibble(raw[at + 2]);
    if ((hi < 0) || (lo < 0)) {
        return -1;
    }
    int const decoded = (hi << 4) | lo;
    return ((decoded == '\0') || (decoded == '/')) ? -1 : decoded;
}

/// Where the path segment that starts with the '/' at `slash` ends: the
/// next '/', or the end of the path.
[[nodiscard]] auto segment_end(std::string_view path, size_t slash) noexcept -> size_t
{
    size_t end = slash + 1;
    while ((end < path.size()) && (path[end] != '/')) {
        ++end;
    }
    return end;
}

/// The kept part of a path during dot-segment removal (RFC 3986 §5.2.4),
/// written in place at the front of the buffer the segments are read from.
struct KeptPath
{
    char* path;
    size_t length{0};
    bool trailing_slash{false};

    /// Take the next segment. ".." above the root is a traversal attempt,
    /// not a path: false. A trailing "." or ".." keeps its directory form
    /// (trailing '/').
    [[nodiscard]] auto take(std::string_view seg) noexcept -> bool
    {
        if (seg.empty() || (seg == ".")) {
            trailing_slash = true;  // collapse "//", drop "."
        } else if (seg == "..") {
            if (length == 0) {
                return false;
            }
            while ((length > 0) && (path[length - 1] != '/')) {
                --length;
            }
            --length;  // drop the '/' too
            trailing_slash = true;
        } else {
            // Shift the kept segment down over any removed bytes.
            path[length++] = '/';
            for (size_t k = 0; k < seg.size(); ++k) {
                path[length++] = seg[k];  // seg aliases the buffer further ahead; length never overtakes it
            }
            trailing_slash = false;
        }
        return true;
    }

    /// Close the path: the root, or a directory form, ends with '/'.
    /// @return the length of the kept path
    [[nodiscard]] auto finish() noexcept -> size_t
    {
        if ((length == 0) || trailing_slash) {
            path[length++] = '/';
        }
        return length;
    }
};

/// The field name of a header line: the token before its colon. Empty for
/// a line that starts with whitespace (obs-fold is obsolete), has no colon
/// or nothing before it, or has a name that is not a token.
[[nodiscard]] auto field_name_of(std::string_view line) noexcept -> std::string_view
{
    if ((line.front() == ' ') || (line.front() == '\t')) {
        return {};
    }
    auto const colon = line.find(':');
    if ((colon == std::string_view::npos) || (colon == 0)) {
        return {};
    }
    auto const name = line.substr(0, colon);
    return std::all_of(name.begin(), name.end(), is_tchar) ? name : std::string_view{};
}

/// Whether a field value holds no control bytes.
/// field-value = VCHAR / SP / HTAB / obs-text (RFC 9110 §5.5): only
/// controls are refused. Compared as unsigned so that bytes >= 0x80
/// (obs-text) get the same verdict whether char is signed or not.
[[nodiscard]] auto is_field_value(std::string_view value) noexcept -> bool
{
    for (char const c : value) {
        auto const b = uint8_t(c);
        if (((b < 0x20) || (b == 0x7F)) && (b != '\t')) {
            return false;
        }
    }
    return true;
}

}  // namespace

auto HttpRequest::header(std::string_view name) const noexcept -> std::string_view
{
    for (auto const& h : headers) {
        if (iequals(h.name, name)) {
            return h.value;
        }
    }
    return {};
}

HttpParser::HttpParser(HttpLimits const& limits)
    : limits_{limits}
    , headers_(limits.max_header_count)
    , path_(limits.max_request_line)
{
    reset();
}

void HttpParser::reset() noexcept
{
    request_ = HttpRequest{};
    phase_ = Phase::request_line;
    state_ = ParseState::need_more;
    error_status_ = 0;
    reset_counts();
    reset_seen();
}

/// Start the counts of what has been read of a request again.
void HttpParser::reset_counts() noexcept
{
    scanned_ = 0;
    consumed_ = 0;
    header_count_ = 0;
    head_bytes_after_line_ = 0;
    blank_bytes_before_line_ = 0;
}

/// Forget the header fields seen in the last request.
void HttpParser::reset_seen() noexcept
{
    seen_host_ = false;
    seen_connection_close_ = false;
    seen_connection_keep_alive_ = false;
}

auto HttpParser::fail(uint16_t status) noexcept -> ParseState
{
    error_status_ = status;
    state_ = ParseState::failed;
    phase_ = Phase::done;
    return state_;
}

auto HttpParser::parse(std::span<uint8_t const> buffer) noexcept -> ParseState
{
    if (state_ != ParseState::need_more) {
        return state_;
    }
    while (phase_ != Phase::done) {
        size_t const i = next_line_end(buffer);
        if (i >= buffer.size()) {
            return incomplete_line(i);
        }
        if (!take_line(line_text(buffer, consumed_, i), (i + 1) - consumed_)) {
            return state_;
        }
        consumed_ = i + 1;
        scanned_ = consumed_;
    }
    return state_;
}

/// Find the next line terminator, resuming where the last feed stopped
/// scanning.
/// @return the index of the LF, or buffer.size() when there is none yet
auto HttpParser::next_line_end(std::span<uint8_t const> buffer) const noexcept -> size_t
{
    size_t i = scanned_;
    while ((i < buffer.size()) && (buffer[i] != '\n')) {
        ++i;
    }
    return i;
}

/// Note how far a still-incomplete line was scanned, and enforce the
/// limits on it so an attacker cannot park an endless line in the rx
/// buffer.
auto HttpParser::incomplete_line(size_t scanned) noexcept -> ParseState
{
    scanned_ = scanned;
    if ((phase_ == Phase::request_line) && ((scanned - consumed_) > (limits_.max_request_line - blank_bytes_before_line_))) {
        return fail(414);
    }
    if ((phase_ == Phase::headers) && ((head_bytes_after_line_ + (scanned - consumed_)) > limits_.max_header_block)) {
        return fail(431);
    }
    return state_;
}

/// Take one complete line of the head; line_total counts its terminator.
auto HttpParser::take_line(std::string_view line, size_t line_total) noexcept -> bool
{
    if (phase_ == Phase::request_line) {
        return take_request_line(line, line_total);
    }
    return take_header_line(line, line_total);
}

auto HttpParser::take_request_line(std::string_view line, size_t line_total) noexcept -> bool
{
    // The blank lines before the request line share its limit, so they
    // cannot fill a receive buffer on their own.
    if (line_total > (limits_.max_request_line - blank_bytes_before_line_)) {
        return fail(414), false;
    }
    if (line.empty()) {
        // RFC 9112 §2.2: ignore blank line(s) before the request line.
        blank_bytes_before_line_ += line_total;
        return true;
    }
    if (!parse_request_line(line)) {
        return false;
    }
    phase_ = Phase::headers;
    return true;
}

auto HttpParser::take_header_line(std::string_view line, size_t line_total) noexcept -> bool
{
    head_bytes_after_line_ += line_total;
    if (head_bytes_after_line_ > limits_.max_header_block) {
        return fail(431), false;
    }
    if (line.empty()) {
        return complete_head();
    }
    return parse_header_line(line);
}

auto HttpParser::parse_request_line(std::string_view line) noexcept -> bool
{
    auto const parts = split_request_line(line);
    if (!parts) {
        return fail(400), false;
    }
    if (!parse_method(parts->method)) {
        return false;
    }
    if (!parse_version(parts->version)) {
        return false;
    }
    return parse_target(parts->target);
}

auto HttpParser::parse_method(std::string_view method) noexcept -> bool
{
    if (method == "GET") {
        request_.method = HttpMethod::get;
    } else if (method == "HEAD") {
        request_.method = HttpMethod::head;
    } else if (method == "PUT") {
        request_.method = HttpMethod::put;
    } else if (method == "POST") {
        request_.method = HttpMethod::post;
    } else if (method == "OPTIONS") {
        request_.method = HttpMethod::options;
    } else {
        bool const token = (!method.empty()) && std::all_of(method.begin(), method.end(), is_tchar);
        return fail(token ? 501 : 400), false;
    }
    return true;
}

auto HttpParser::parse_version(std::string_view version) noexcept -> bool
{
    if (version == "HTTP/1.1") {
        request_.version_minor = 1;
    } else if (version == "HTTP/1.0") {
        request_.version_minor = 0;
    } else if (version.starts_with("HTTP/")) {
        return fail(505), false;
    } else {
        return fail(400), false;
    }
    return true;
}

auto HttpParser::parse_target(std::string_view target) noexcept -> bool
{
    if (!is_origin_form(target)) {
        return fail(400), false;
    }
    request_.target = target;
    auto const question = target.find('?');
    request_.query = question == std::string_view::npos ? std::string_view{} : target.substr(question + 1);
    return decode_and_normalize_path(target.substr(0, question));
}

auto HttpParser::decode_and_normalize_path(std::string_view raw) noexcept -> bool
{
    auto const decoded_length = percent_decode_path(raw);
    if (!decoded_length) {
        return fail(400), false;
    }
    return remove_dot_segments(*decoded_length);
}

/// Pass 1: percent-decode into path_.
/// @return the decoded length, or nothing for an encoding that is refused
auto HttpParser::percent_decode_path(std::string_view raw) noexcept -> std::optional<size_t>
{
    size_t n = 0;
    for (size_t i = 0; i < raw.size(); ++i) {
        char c = raw[i];
        if (c == '%') {
            int const decoded = percent_decoded_at(raw, i);
            if (decoded < 0) {
                return std::nullopt;
            }
            c = char(decoded);
            i += 2;
        }
        path_[n++] = c;
    }
    return n;
}

/// Pass 2: dot-segment removal (RFC 3986 §5.2.4) in place, over the first
/// `length` bytes of path_.
auto HttpParser::remove_dot_segments(size_t length) noexcept -> bool
{
    std::string_view const in{path_.data(), length};
    KeptPath kept{.path = path_.data()};
    size_t i = 0;
    while (i < in.size()) {
        // in[i] == '/' by construction.
        size_t const j = segment_end(in, i);
        if (!kept.take(in.substr(i + 1, j - i - 1))) {
            return fail(400), false;
        }
        i = j;
    }
    request_.path = std::string_view{path_.data(), kept.finish()};
    return true;
}

auto HttpParser::parse_header_line(std::string_view line) noexcept -> bool
{
    auto const name = field_name_of(line);
    if (name.empty()) {
        return fail(400), false;
    }
    auto const value = trim_ows(line.substr(name.size() + 1));
    if (!is_field_value(value)) {
        return fail(400), false;
    }
    return store_header(name, value);
}

/// Keep a header for the request, and act on it where the parser itself
/// understands it.
auto HttpParser::store_header(std::string_view name, std::string_view value) noexcept -> bool
{
    if (header_count_ >= limits_.max_header_count) {
        return fail(431), false;
    }
    headers_[header_count_++] = HttpHeader{.name = name, .value = value};
    return apply_header(name, value);
}

/// Act on the headers that frame the message or the connection: Host,
/// Content-Length, Transfer-Encoding and Connection.
auto HttpParser::apply_header(std::string_view name, std::string_view value) noexcept -> bool
{
    if (iequals(name, "host")) {
        if (seen_host_) {
            return fail(400), false;
        }
        seen_host_ = true;
    } else if (iequals(name, "content-length")) {
        if (request_.has_content_length || value.empty()) {
            return fail(400), false;
        }
        uint64_t length = 0;
        for (char const c : value) {
            if ((c < '0') || (c > '9') || (length > ((UINT64_MAX - 9) / 10))) {
                return fail(400), false;
            }
            length = (length * 10) + uint64_t(c - '0');
        }
        request_.has_content_length = true;
        request_.content_length = length;
    } else if (iequals(name, "transfer-encoding")) {
        return fail(501), false;  // Content-Length framing only
    } else if (iequals(name, "connection")) {
        split_list(value, [&](std::string_view item) {
            if (iequals(item, "close")) {
                seen_connection_close_ = true;
            } else if (iequals(item, "keep-alive")) {
                seen_connection_keep_alive_ = true;
            }
        });
    }
    return true;
}

auto HttpParser::finish_head() noexcept -> bool
{
    if ((request_.version_minor == 1) && (!seen_host_)) {
        return fail(400), false;
    }
    request_.keep_alive = request_.version_minor == 1 ? !seen_connection_close_ : seen_connection_keep_alive_;
    if (((request_.method == HttpMethod::put) || (request_.method == HttpMethod::post)) && (!request_.has_content_length)) {
        return fail(411), false;
    }
    request_.headers = std::span<HttpHeader const>{headers_.data(), header_count_};
    return true;
}

/// The blank line that ends the head: check the head as a whole, and the
/// request is complete.
auto HttpParser::complete_head() noexcept -> bool
{
    if (!finish_head()) {
        return false;
    }
    phase_ = Phase::done;
    state_ = ParseState::complete;
    return true;
}

}  // namespace statusbar::http
