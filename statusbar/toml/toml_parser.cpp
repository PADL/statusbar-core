// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/toml/toml_parser.hpp"

#include "statusbar/buffer/file_read.hpp"

#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace statusbar::toml {

namespace {

// What a from_chars() result means for a number that must fill its text up
// to `end`: number_overflow when it is out of range, invalid_number when
// no number was read or text is left over.
auto from_chars_status(std::from_chars_result const& result, char const* const end) -> Status
{
    if (result.ec == std::errc::result_out_of_range) {
        return failure(TomlError::number_overflow);
    }
    if ((result.ec != std::errc{}) || (result.ptr != end)) {
        return failure(TomlError::invalid_number);
    }
    return success();
}

// Where the digits of a non-decimal literal start: after its sign, if it
// has one, and the two characters of its 0x, 0o or 0b prefix.
auto prefixed_digits(std::string const& num_str) -> char const*
{
    char const* digit_start = num_str.c_str();
    if ((*digit_start == '-') || (*digit_start == '+')) {
        ++digit_start;
    }
    return digit_start + 2;  // skip 0x / 0o / 0b
}

// The integer value of a magnitude and its sign; number_overflow when it
// does not fit in an int64_t.
auto signed_value(uint64_t const uvalue, bool const negative) -> StatusValue<Value>
{
    if (negative) {
        if (uvalue > (static_cast<uint64_t>(INT64_MAX) + 1U)) {
            return failure(TomlError::number_overflow);
        }
        // Negated as unsigned, where every magnitude has a negation, and then
        // read as two's complement: 2^63 becomes the most negative int64_t.
        return success(Value{static_cast<int64_t>(uint64_t{0} - uvalue)});
    }
    if (uvalue > static_cast<uint64_t>(INT64_MAX)) {
        return failure(TomlError::number_overflow);
    }
    return success(Value{static_cast<int64_t>(uvalue)});
}

// True when the collected text of a number holds no digits: it is empty or
// a lone sign, which is how inf and nan begin.
auto has_no_digits(std::string const& num_str) -> bool
{
    return num_str.empty() || (num_str == "+") || (num_str == "-");
}

// The table that holds the last segment of a key path: `table` itself for
// a plain key, else the table the segments before the last name, created
// as needed. nullptr when one of those segments is not a table.
auto parent_of_key(Table& table, std::span<std::string const> const segments) -> Table*
{
    if (segments.size() > 1) {
        return table.get_or_create_table(segments.first(segments.size() - 1));
    }
    return &table;
}

// Set a key path of an inline table to a value. Dotted keys go by the same
// rule as insert_key_value.
auto set_inline_entry(Table& table, std::vector<std::string> segments, Value value) -> Status
{
    Table* const parent = parent_of_key(table, segments);
    if (parent == nullptr) {
        return failure(TomlError::type_mismatch);
    }
    parent->set(std::move(segments.back()), std::move(value));
    return success();
}

}  // namespace

namespace {

/// The parser's error for a file that could not be read whole.
[[nodiscard]] auto file_error_of(std::error_code const& refusal) noexcept -> TomlError
{
    if (refusal == std::errc::no_such_file_or_directory) {
        return TomlError::file_not_found;
    }
    return (refusal == std::errc::file_too_large) ? TomlError::file_too_large : TomlError::file_read_error;
}

}  // namespace

auto Parser::parse_file(std::string_view path) -> StatusValue<Table>
{
    return parse_file(path, ParseLimits{});
}

auto Parser::parse_file(std::string_view path, ParseLimits const& limits) -> StatusValue<Table>
{
    auto const text = read_file_bounded(std::string{path}, limits.file_octets);
    if (!text) {
        return failure(file_error_of(text.error()));
    }
    return parse(*text, limits);
}

auto Parser::parse_table_header(Table& root) -> StatusValue<Table*>
{               // NOLINT(statusbar-block-statements) one header, read token by token
    advance();  // skip '['
    bool is_array_table = false;

    if (peek() == '[') {
        advance();
        is_array_table = true;
    }

    skip_whitespace();

    auto key_result = parse_header_path();
    if (!key_result) {
        return forward_failure(key_result);
    }

    skip_whitespace();

    if (peek() != ']') {
        return failure(TomlError::expected_bracket);
    }
    advance();

    if (is_array_table) {
        if (peek() != ']') {
            return failure(TomlError::expected_bracket);
        }
        advance();
    }

    skip_whitespace();
    if ((!at_end()) && (peek() != '\n') && (peek() != '\r') && (peek() != '#')) {
        return failure(TomlError::expected_newline);
    }

    if (is_array_table) {
        auto* arr = get_or_create_array_of_tables(root, *key_result);
        if (arr == nullptr) {
            return failure(TomlError::type_mismatch);
        }
        arr->push_back(Table{});
        return success(arr->operator[](arr->size() - 1).as_table());
    }

    return open_table(root, std::span<std::string const>{*key_result});
}

auto Parser::open_table(Table& root, std::span<std::string const> path) -> StatusValue<Table*>
{
    Table* parent = resolve_table_path(root, path.first(path.size() - 1));
    if (parent == nullptr) {
        return failure(TomlError::type_mismatch);
    }
    if (!parent->contains(path.back())) {
        parent->set(path.back(), Table{});
    }
    // An array here is `[s]` after `[[s]]`: the header names the array
    // itself, not an element of it, and the keys under it would have been
    // merged into the last element in silence.
    Table* table = parent->get(path.back())->as_table();
    if (table == nullptr) {
        return failure(TomlError::type_mismatch);
    }
    return success(table);
}

auto Parser::insert_key_value(Table* current_table) -> Status
{
    auto kv_result = parse_key_value();
    if (!kv_result) {
        return failure(kv_result.error());
    }

    auto& [segments, value] = *kv_result;

    // The last segment is the key; anything before it is the path to the
    // table that holds it. parse_key_path() never returns an empty path.
    Table* parent = current_table;
    if (segments.size() > 1) {
        parent = current_table->get_or_create_table(std::span<std::string const>{segments}.first(segments.size() - 1));
        if (parent == nullptr) {
            return failure(TomlError::type_mismatch);
        }
    }
    if (parent->contains(segments.back())) {
        return failure(TomlError::duplicate_key);
    }
    parent->set(std::move(segments.back()), std::move(value));

    return success();
}

auto Parser::parse_document() -> StatusValue<Table>
{
    Table root;
    Table* current_table = &root;

    while (!at_end()) {
        skip_whitespace_and_comments();
        if (at_end()) {
            break;
        }

        char const c = peek();

        if (c == '[') {
            auto result = parse_table_header(root);
            if (!result) {
                return forward_failure(result);
            }
            current_table = *result;
        } else if ((c == '\n') || (c == '\r')) {
            advance();
        } else if (is_key_start_char(c)) {
            auto result = insert_key_value(current_table);
            if (!result) {
                return forward_failure(result);
            }
        } else {
            return failure(TomlError::unexpected_character);
        }
    }

    return success(std::move(root));
}

auto Parser::resolve_table_path(Table& root, std::span<std::string const> path) -> Table*
{
    Table* current = &root;
    for (auto const& segment : path) {
        Value* v = current->get(segment);
        if (v == nullptr) {
            current->set(segment, Table{});
            v = current->get(segment);
        }

        if (Array* arr = v->as_array(); arr != nullptr) {
            // `[[s]]` made an array; `[s.x]` belongs to the element that
            // `[[s]]` last appended, not to a table named `s`.
            if (arr->empty()) {
                return nullptr;  // nothing for the header to attach to
            }
            Table* last = (*arr)[arr->size() - 1].as_table();
            if (last == nullptr) {
                return nullptr;  // an array of something other than tables
            }
            current = last;
            continue;
        }

        Table* t = v->as_table();
        if (t == nullptr) {
            return nullptr;  // the key exists and is a plain value
        }
        current = t;
    }
    return current;
}

auto Parser::get_or_create_array_of_tables(Table& root, std::span<std::string const> path) -> Array*
{
    if (path.empty()) {
        return nullptr;
    }
    Table* parent = &root;
    if (path.size() > 1) {
        parent = resolve_table_path(root, path.first(path.size() - 1));
        if (parent == nullptr) {
            return nullptr;
        }
    }

    std::string const& name = path.back();
    Value* v = parent->get(name);
    if (v == nullptr) {
        parent->set(name, Array{});
        v = parent->get(name);
    }

    return v->as_array();
}

auto Parser::expect_equals() -> Status
{
    skip_whitespace();
    if (peek() != '=') {
        return failure(TomlError::expected_equals);
    }
    advance();
    skip_whitespace();
    return success();
}

auto Parser::parse_key_and_value() -> StatusValue<std::pair<std::vector<std::string>, Value>>
{
    auto key_result = parse_key_path();
    if (!key_result) {
        return failure(key_result.error());
    }
    if (auto const equals = expect_equals(); !equals) {
        return failure(equals.error());
    }
    auto value_result = parse_value_under(key_result->size());
    if (!value_result) {
        return failure(value_result.error());
    }
    return success(std::make_pair(std::move(*key_result), std::move(*value_result)));
}

auto Parser::parse_value_under(size_t const segments) -> StatusValue<Value>
{
    // open_segments_ is never more than the limit, so the room left does not wrap.
    size_t const room = limits_.table_depth - open_segments_;
    if (segments > room) {
        return failure(TomlError::key_too_deep);
    }
    open_segments_ += segments;
    auto value = parse_value();
    open_segments_ -= segments;
    return value;
}

auto Parser::parse_header_path() -> StatusValue<std::vector<std::string>>
{
    auto path = parse_key_path();
    if (path && (path->size() > limits_.table_depth)) {
        return failure(TomlError::key_too_deep);
    }
    open_segments_ = path ? path->size() : 0;
    return path;
}

auto Parser::parse_key_value() -> StatusValue<std::pair<std::vector<std::string>, Value>>
{
    auto kv_result = parse_key_and_value();
    if (!kv_result) {
        return kv_result;
    }
    skip_whitespace();
    if (!at_line_end()) {
        return failure(TomlError::expected_newline);
    }
    return kv_result;
}

auto Parser::parse_key_path() -> StatusValue<std::vector<std::string>>
{
    std::vector<std::string> segments;

    do {
        if (segments.size() >= limits_.key_segments) {
            return failure(TomlError::key_too_deep);
        }
        auto key_result = parse_key();
        if (!key_result) {
            return forward_failure(key_result);
        }
        segments.push_back(std::move(*key_result));
    } while (another_segment_follows());

    return success(std::move(segments));
}

auto Parser::another_segment_follows() -> bool
{
    skip_whitespace();
    if (peek() != '.') {
        return false;
    }
    advance();
    skip_whitespace();
    return true;
}

auto Parser::parse_key() -> StatusValue<std::string>
{
    char const c = peek();

    if (c == '"') {
        return parse_basic_string();
    }
    if (c == '\'') {
        return parse_literal_string();
    }
    if (is_bare_key_char(c)) {
        return parse_bare_key();
    }
    return failure(TomlError::invalid_key);
}

auto Parser::parse_bare_key() -> StatusValue<std::string>
{
    std::string result;
    while ((!at_end()) && is_bare_key_char(peek())) {
        result += advance();
    }
    if (result.empty()) {
        return failure(TomlError::invalid_key);
    }
    return success(std::move(result));
}

auto Parser::parse_string_value(char const quote) -> StatusValue<Value>
{
    auto const to_value = [](std::string s) -> Value { return Value{std::move(s)}; };
    bool const multiline = (peek(1) == quote) && (peek(2) == quote);
    if (quote == '"') {
        return (multiline ? parse_multiline_basic_string() : parse_basic_string()).transform(to_value);
    }
    return (multiline ? parse_multiline_literal_string() : parse_literal_string()).transform(to_value);
}

auto Parser::parse_unquoted_value(char const first) -> StatusValue<Value>
{
    if ((first == 't') || (first == 'f')) {
        return parse_boolean().transform([](bool b) -> Value { return Value{b}; });
    }
    if (first == '[') {
        return parse_array().transform([](Array a) -> Value { return Value{std::move(a)}; });
    }
    if (first == '{') {
        return parse_inline_table().transform([](Table t) -> Value { return Value{std::move(t)}; });
    }
    if (is_number_start(first)) {
        return parse_number();
    }
    return failure(TomlError::expected_value);
}

auto Parser::parse_value() -> StatusValue<Value>
{
    skip_whitespace();

    if (at_end()) {
        return failure(TomlError::expected_value);
    }

    char const c = peek();
    if ((c == '"') || (c == '\'')) {
        return parse_string_value(c);
    }
    return parse_unquoted_value(c);
}

auto Parser::parse_escape_sequence(char escaped, std::string& result) -> Status
{
    switch (escaped) {
        case 'b':
            result += '\b';
            break;
        case 't':
            result += '\t';
            break;
        case 'n':
            result += '\n';
            break;
        case 'f':
            result += '\f';
            break;
        case 'r':
            result += '\r';
            break;
        case '"':
            result += '"';
            break;
        case '\\':
            result += '\\';
            break;
        case 'u':
        case 'U': {
            int const digits = (escaped == 'u') ? 4 : 8;
            auto unicode_result = parse_unicode_escape(digits);
            if (!unicode_result) {
                return failure(unicode_result.error());
            }
            result += *unicode_result;
            break;
        }
        default:
            return failure(TomlError::invalid_escape_sequence);
    }
    return success();
}

auto Parser::parse_basic_string() -> StatusValue<std::string>
{
    if (peek() != '"') {
        return failure(TomlError::unterminated_string);
    }
    advance();

    std::string result;
    while (!at_end()) {
        char const c = peek();
        if (c == '"') {
            advance();
            return success(std::move(result));
        }
        if (c == '\\') {
            advance();
            if (at_end()) {
                return failure(TomlError::invalid_escape_sequence);
            }
            char const escaped = advance();
            auto esc_result = parse_escape_sequence(escaped, result);
            if (!esc_result) {
                return forward_failure(esc_result);
            }
        } else if (c == '\n') {
            return failure(TomlError::unterminated_string);
        } else {
            result += advance();
        }
    }

    return failure(TomlError::unterminated_string);
}

void Parser::skip_multiline_opening()
{
    // Skip the three opening quotes
    advance();
    advance();
    advance();

    // Skip immediate newline if present
    if (peek() == '\n') {
        advance();
    } else if ((peek() == '\r') && (peek(1) == '\n')) {
        advance();
        advance();
    }
}

auto Parser::parse_multiline_basic_string() -> StatusValue<std::string>
{
    skip_multiline_opening();

    std::string result;
    while (!at_end()) {
        if ((peek() == '"') && (peek(1) == '"') && (peek(2) == '"')) {
            advance();
            advance();
            advance();
            return success(std::move(result));
        }
        if (peek() == '\\') {
            advance();
            if (at_end()) {
                return failure(TomlError::invalid_escape_sequence);
            }
            auto const is_line_ending_whitespace = [](char ch) {
                return (ch == '\n') || (ch == '\r') || (ch == ' ') || (ch == '\t');
            };
            char const escaped = peek();
            if (is_line_ending_whitespace(escaped)) {
                // Line-ending backslash - skip whitespace and newlines
                skip_whitespace();
                while ((peek() == '\n') || (peek() == '\r')) {
                    advance();
                    skip_whitespace();
                }
            } else {
                advance();
                auto esc_result = parse_escape_sequence(escaped, result);
                if (!esc_result) {
                    return forward_failure(esc_result);
                }
            }
        } else {
            result += advance();
        }
    }

    return failure(TomlError::unterminated_string);
}

auto Parser::parse_literal_string() -> StatusValue<std::string>
{
    if (peek() != '\'') {
        return failure(TomlError::unterminated_string);
    }
    advance();

    std::string result;
    while (!at_end()) {
        char const c = peek();
        if (c == '\'') {
            advance();
            return success(std::move(result));
        }
        if (c == '\n') {
            return failure(TomlError::unterminated_string);
        }
        result += advance();
    }

    return failure(TomlError::unterminated_string);
}

auto Parser::parse_multiline_literal_string() -> StatusValue<std::string>
{
    skip_multiline_opening();

    std::string result;
    while (!at_end()) {
        if ((peek() == '\'') && (peek(1) == '\'') && (peek(2) == '\'')) {
            advance();
            advance();
            advance();
            return success(std::move(result));
        }
        result += advance();
    }

    return failure(TomlError::unterminated_string);
}

auto Parser::parse_unicode_escape(int digits) -> StatusValue<std::string>
{
    uint32_t codepoint = 0;
    for (int i = 0; i < digits; ++i) {
        if (at_end()) {
            return failure(TomlError::invalid_escape_sequence);
        }
        char const c = advance();
        codepoint *= 16;
        if ((c >= '0') && (c <= '9')) {
            codepoint += static_cast<uint32_t>(c - '0');
        } else if ((c >= 'a') && (c <= 'f')) {
            codepoint += static_cast<uint32_t>(c - 'a' + 10);
        } else if ((c >= 'A') && (c <= 'F')) {
            codepoint += static_cast<uint32_t>(c - 'A' + 10);
        } else {
            return failure(TomlError::invalid_escape_sequence);
        }
    }

    // Reject Unicode surrogate codepoints (U+D800-U+DFFF) per TOML spec
    if ((codepoint >= 0xD800) && (codepoint <= 0xDFFF)) {
        return failure(TomlError::invalid_unicode_codepoint);
    }

    // Convert codepoint to UTF-8
    std::string result;
    if (codepoint < 0x80) {
        result += static_cast<char>(codepoint);
    } else if (codepoint < 0x800) {
        result += static_cast<char>(0xC0 | (codepoint >> 6));
        result += static_cast<char>(0x80 | (codepoint & 0x3F));
    } else if (codepoint < 0x10000) {
        result += static_cast<char>(0xE0 | (codepoint >> 12));
        result += static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F));
        result += static_cast<char>(0x80 | (codepoint & 0x3F));
    } else if (codepoint < 0x110000) {
        result += static_cast<char>(0xF0 | (codepoint >> 18));
        result += static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F));
        result += static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F));
        result += static_cast<char>(0x80 | (codepoint & 0x3F));
    } else {
        return failure(TomlError::invalid_escape_sequence);
    }

    return success(std::move(result));
}

auto Parser::parse_boolean() -> StatusValue<bool>
{
    if (match("true")) {
        return success(true);
    }
    if (match("false")) {
        return success(false);
    }
    return failure(TomlError::invalid_boolean);
}

auto Parser::base_of_prefix_letter(char const c) noexcept -> NumberBase
{
    if ((c == 'x') || (c == 'X')) {
        return NumberBase::Hex;
    }
    if ((c == 'o') || (c == 'O')) {
        return NumberBase::Octal;
    }
    if ((c == 'b') || (c == 'B')) {
        return NumberBase::Binary;
    }
    return NumberBase::Decimal;
}

auto Parser::collect_number_prefix(std::string& num_str) -> NumberBase
{
    if ((peek() == '+') || (peek() == '-')) {
        num_str += advance();
    }
    if (peek() != '0') {
        return NumberBase::Decimal;
    }
    num_str += advance();
    auto const base = base_of_prefix_letter(peek());
    if (base != NumberBase::Decimal) {
        num_str += advance();
    }
    return base;
}

void Parser::collect_number_digits(std::string& num_str, NumberBase base, bool& has_dot, bool& has_exp)
{
    auto is_digit_for_base = [base](char c) -> bool {
        auto const uc = static_cast<unsigned char>(c);
        switch (base) {
            case NumberBase::Hex:
                return std::isxdigit(uc) != 0;
            case NumberBase::Octal:
                return (c >= '0') && (c <= '7');
            case NumberBase::Binary:
                return (c == '0') || (c == '1');
            case NumberBase::Decimal:
                return std::isdigit(uc) != 0;
        }
        return false;
    };

    while (!at_end()) {
        char const c = peek();
        if (c == '_') {
            advance();  // Skip underscores in numbers
            continue;
        }
        if (is_digit_for_base(c)) {
            num_str += advance();
            continue;
        }
        if (base != NumberBase::Decimal) {
            break;  // Typed literal saw a non-matching character.
        }
        if ((c == '.') && (!has_dot) && (!has_exp)) {
            has_dot = true;
            num_str += advance();
        } else if (((c == 'e') || (c == 'E')) && (!has_exp)) {
            has_exp = true;
            num_str += advance();
            if ((peek() == '+') || (peek() == '-')) {
                num_str += advance();
            }
        } else {
            break;
        }
    }
}

auto Parser::parse_inf_or_nan(std::string const& num_str) -> StatusValue<Value>
{
    std::string word;
    while ((!at_end()) && (std::isalpha(static_cast<unsigned char>(peek())) != 0)) {
        word += advance();
    }
    if (word == "inf") {
        double const sign = (num_str == "-") ? -1.0 : 1.0;
        return success(Value{sign * std::numeric_limits<double>::infinity()});
    }
    if (word == "nan") {
        return success(Value{std::numeric_limits<double>::quiet_NaN()});
    }
    return failure(TomlError::invalid_number);
}

auto Parser::parse_float_literal(std::string const& num_str) -> StatusValue<Value>
{
    char* end = nullptr;  // NOLINT(misc-const-correctness) - modified by strtod
    double const value = std::strtod(num_str.c_str(), &end);
    if (end != (num_str.c_str() + num_str.size())) {
        return failure(TomlError::invalid_number);
    }
    // Digits that name a number past what a double holds are not the `inf` a text may write.
    if (!std::isfinite(value)) {
        return failure(TomlError::number_overflow);
    }
    return success(Value{value});
}

auto Parser::radix_of(NumberBase const base) noexcept -> int
{
    switch (base) {
        case NumberBase::Hex:
            return 16;
        case NumberBase::Octal:
            return 8;
        case NumberBase::Binary:
            return 2;
        case NumberBase::Decimal:
            break;
    }
    return 10;
}

auto Parser::parse_decimal_literal(std::string const& num_str) -> StatusValue<Value>
{
    char const* const end_ptr = num_str.c_str() + num_str.size();
    int64_t value = 0;
    auto const result = std::from_chars(num_str.c_str(), end_ptr, value, 10);
    if (auto const read = from_chars_status(result, end_ptr); !read) {
        return failure(read.error());
    }
    return success(Value{value});
}

auto Parser::parse_prefixed_literal(std::string const& num_str, NumberBase const base) -> StatusValue<Value>
{
    char const* const end_ptr = num_str.c_str() + num_str.size();
    uint64_t uvalue = 0;
    auto const result = std::from_chars(prefixed_digits(num_str), end_ptr, uvalue, radix_of(base));
    if (auto const read = from_chars_status(result, end_ptr); !read) {
        return failure(read.error());
    }
    return signed_value(uvalue, num_str.starts_with('-'));
}

auto Parser::parse_int_literal(std::string const& num_str, NumberBase base) -> StatusValue<Value>
{
    // Decimal: from_chars handles the sign directly. Non-decimal: the sign
    // is handled by hand and the 2-char base prefix is skipped.
    if (base == NumberBase::Decimal) {
        return parse_decimal_literal(num_str);
    }
    return parse_prefixed_literal(num_str, base);
}

auto Parser::parse_number_text(std::string const& num_str, NumberBase const base, bool const is_float) -> StatusValue<Value>
{
    if (has_no_digits(num_str)) {
        return parse_inf_or_nan(num_str);
    }
    if (is_float) {
        return parse_float_literal(num_str);
    }
    return parse_int_literal(num_str, base);
}

auto Parser::parse_number() -> StatusValue<Value>
{
    std::string num_str;
    auto const base = collect_number_prefix(num_str);

    bool has_dot = false;
    bool has_exp = false;
    collect_number_digits(num_str, base, has_dot, has_exp);
    return parse_number_text(num_str, base, has_dot || has_exp);
}

auto Parser::enter_nesting() -> Status
{
    if (nesting_depth_ >= limits_.nesting_depth) {
        return failure(TomlError::nesting_too_deep);
    }
    ++nesting_depth_;
    return success();
}

auto Parser::parse_array_elements() -> StatusValue<Array>
{
    Array result;
    skip_whitespace_and_newlines();

    while ((!at_end()) && (peek() != ']')) {
        auto value_result = parse_value();
        if (!value_result) {
            return forward_failure(value_result);
        }
        result.push_back(std::move(*value_result));

        skip_whitespace_and_newlines();

        if (peek() == ',') {
            advance();
            skip_whitespace_and_newlines();
        }
    }

    if (peek() != ']') {
        return failure(TomlError::unterminated_array);
    }
    advance();
    return success(std::move(result));
}

auto Parser::parse_array() -> StatusValue<Array>
{
    if (peek() != '[') {
        return failure(TomlError::unterminated_array);
    }
    advance();

    // parse_array -> parse_value -> parse_array recursion is bounded by
    // the nesting guard, on hostile input like `[[[[...]]]]`.
    if (auto const entered = enter_nesting(); !entered) {
        return failure(entered.error());
    }
    auto result = parse_array_elements();
    --nesting_depth_;
    return result;
}

auto Parser::parse_inline_table_entries() -> StatusValue<Table>
{
    Table result;
    skip_whitespace();

    while ((!at_end()) && (peek() != '}')) {
        auto kv_result = parse_key_and_value();
        if (!kv_result) {
            return forward_failure(kv_result);
        }
        auto const stored = set_inline_entry(result, std::move(kv_result->first), std::move(kv_result->second));
        if (!stored) {
            return failure(stored.error());
        }

        skip_whitespace();

        if (peek() == ',') {
            advance();
            skip_whitespace();
        }
    }

    if (peek() != '}') {
        return failure(TomlError::unterminated_inline_table);
    }
    advance();
    return success(std::move(result));
}

auto Parser::parse_inline_table() -> StatusValue<Table>
{
    if (peek() != '{') {
        return failure(TomlError::unterminated_inline_table);
    }
    advance();

    // Same guard as parse_array: parse_inline_table -> parse_value ->
    // parse_inline_table recursion is bounded to limits_.nesting_depth.
    if (auto const entered = enter_nesting(); !entered) {
        return failure(entered.error());
    }
    auto result = parse_inline_table_entries();
    --nesting_depth_;
    return result;
}

auto Parser::advance() -> char
{
    // input_ is a string_view: operator[] at pos_ >= size() is UB (unlike std::string,
    // it does not return '\0'). Fail safe past end, matching peek().
    if (pos_ >= input_.size()) {
        return '\0';
    }
    char const c = input_[pos_++];
    if (c == '\n') {
        ++line_;
        column_ = 1;
    } else {
        ++column_;
    }
    return c;
}

auto Parser::match(std::string_view expected) -> bool
{
    if (input_.substr(pos_, expected.size()) == expected) {
        for (size_t i = 0; i < expected.size(); ++i) {
            advance();
        }
        return true;
    }
    return false;
}

void Parser::skip_whitespace_and_newlines()
{
    auto const is_whitespace_or_newline = [](char ch) { return (ch == ' ') || (ch == '\t') || (ch == '\n') || (ch == '\r'); };
    while (!at_end()) {
        char const c = peek();
        if (is_whitespace_or_newline(c)) {
            advance();
        } else if (c == '#') {
            // Skip comment
            while ((!at_end()) && (peek() != '\n')) {
                advance();
            }
        } else {
            break;
        }
    }
}

void Parser::skip_whitespace_and_comments()
{
    auto const is_horizontal_whitespace_or_cr = [](char ch) { return (ch == ' ') || (ch == '\t') || (ch == '\r'); };
    while (!at_end()) {
        char const c = peek();
        if (is_horizontal_whitespace_or_cr(c)) {
            advance();
        } else if (c == '#') {
            // Comments run to end of line; \r before \n is part of the comment
            while ((!at_end()) && (peek() != '\n')) {
                advance();
            }
        } else {
            break;
        }
    }
}

}  // namespace statusbar::toml
