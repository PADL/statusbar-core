#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// TOML Parser
/// Parses TOML text into a Table structure

#include "statusbar/status/status.hpp"
#include "statusbar/toml/toml_error.hpp"
#include "statusbar/toml/toml_value.hpp"

#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <fstream>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace statusbar::toml {

/// TOML Parser
/// How much a text may ask of the parser.
///
/// A text comes from outside the program: a file, a command line, a request.
/// Each level of a table or an array is one level of recursion when the
/// document is copied, walked or destroyed, and a file is read whole into
/// memory, so both have a limit that the text cannot move. A program with
/// other needs gives its own values where it starts a parse; nothing here is
/// fixed when the library is built.
struct ParseLimits
{
    /// The most arrays and inline tables, one inside another.
    size_t nesting_depth{64};
    /// The most segments one dotted key or one table header may have.
    size_t key_segments{16};
    /// The most key segments above any one value: those of its table's
    /// header, of its own key, and of the keys of the inline tables it is in.
    size_t table_depth{64};
    /// The most octets a file may hold.
    size_t file_octets{size_t{1024} * 1024};
};

/// Parses TOML v1.0 format (subset - most common features)
class Parser
{
  public:
    /// Parse TOML from a string
    /// @param input TOML text to parse
    [[nodiscard]] static auto parse(std::string_view input) -> StatusValue<Table>
    {
        Parser parser{input};
        return parser.parse_document();
    }

    /// Parse TOML from a string, within limits the caller gives
    /// @param input TOML text to parse
    /// @param limits How much the text may ask
    [[nodiscard]] static auto parse(std::string_view input, ParseLimits const& limits) -> StatusValue<Table>
    {
        Parser parser{input, limits};
        return parser.parse_document();
    }

    /// Parse TOML from a file
    /// @param path Filesystem path to the TOML file
    [[nodiscard]] static auto parse_file(std::string_view path) -> StatusValue<Table>;

    /// Parse TOML from a file, within limits the caller gives. A file that
    /// holds more than limits.file_octets fails with file_too_large and is
    /// not read past that many octets.
    /// @param path Filesystem path to the TOML file
    /// @param limits How much the file may ask
    [[nodiscard]] static auto parse_file(std::string_view path, ParseLimits const& limits) -> StatusValue<Table>;

    /// Get the line number of the last error
    [[nodiscard]] auto error_line() const noexcept -> size_t { return line_; }

    /// Get the column number of the last error
    [[nodiscard]] auto error_column() const noexcept -> size_t { return column_; }

    /// Direct construction — useful when a caller wants to retrieve
    /// line/column diagnostics after a parse failure. The static
    /// parse() / parse_file() factories remain the recommended path
    /// for one-shot parsing.
    explicit Parser(std::string_view input)
        : input_{input}
    {}

    /// As above, within limits the caller gives.
    /// @param input TOML text to parse
    /// @param limits How much the text may ask
    Parser(std::string_view input, ParseLimits const& limits)
        : input_{input}
        , limits_{limits}
    {}

    /// Parse the document held by this Parser. After a failure,
    /// error_line() / error_column() report the position.
    [[nodiscard]] auto parse_document_public() -> StatusValue<Table> { return parse_document(); }

  private:
    /// Parse a table header ([key] or [[key]]) and return the target table
    [[nodiscard]] auto parse_table_header(Table& root) -> StatusValue<Table*>;

    /// Insert a key-value pair into the current table, handling dotted keys
    [[nodiscard]] auto insert_key_value(Table* current_table) -> Status;

    [[nodiscard]] auto parse_document() -> StatusValue<Table>;

    [[nodiscard]] auto get_or_create_array_of_tables(Table& root, std::span<std::string const> path) -> Array*;

    /// The table a `[header]` names, created if need be. The segments before
    /// the last go through resolve_table_path(), so `[s.x]` after `[[s]]`
    /// attaches to the last `[[s]]`; the last segment itself must be a
    /// table, so `[s]` after `[[s]]` - which names the array - is refused,
    /// as TOML requires and as this parser did before that descent existed.
    [[nodiscard]] static auto open_table(Table& root, std::span<std::string const> path) -> StatusValue<Table*>;

    /// Walk (creating as needed) the table a `[header]` path names.
    /// Where a segment is already an array of tables, this descends into
    /// its LAST element, which is what `[s.x]` after `[[s]]` means.
    /// Only table headers work this way: a dotted key may not extend an
    /// array, so insert_key_value() keeps using Table::get_or_create_table.
    /// @return The table, or nullptr if a segment is a non-table value or
    ///         an empty array (nothing for the header to attach to)
    [[nodiscard]] static auto resolve_table_path(Table& root, std::span<std::string const> path) -> Table*;

    /// Parse `key = value` and require that nothing but a comment follows it
    /// on its line
    [[nodiscard]] auto parse_key_value() -> StatusValue<std::pair<std::vector<std::string>, Value>>;

    /// Parse `key = value`, with a dotted key as its segments, and stop
    /// right after the value
    [[nodiscard]] auto parse_key_and_value() -> StatusValue<std::pair<std::vector<std::string>, Value>>;

    /// Consume the `=` between a key and its value, with the spaces and
    /// tabs around it
    [[nodiscard]] auto expect_equals() -> Status;

    /// Parse a key path into one string per segment. Segments, not a joined
    /// dotted string: a quoted segment may contain a dot of its own, and
    /// joining would make `["a.b"]` and `[a.b]` the same key path.
    /// No more than limits_.key_segments segments are taken: one more fails
    /// with key_too_deep.
    [[nodiscard]] auto parse_key_path() -> StatusValue<std::vector<std::string>>;
    /// Skip to what follows a key segment, and over the dot that leads to
    /// another segment when there is one.
    /// @return true if another segment follows
    [[nodiscard]] auto another_segment_follows() -> bool;
    /// Parse the key path of a table header. The entries that follow the
    /// header start their depth at its number of segments.
    [[nodiscard]] auto parse_header_path() -> StatusValue<std::vector<std::string>>;
    /// Parse the value of a key of this many segments. Fails with
    /// key_too_deep, and reads nothing, when the value would have more than
    /// limits_.table_depth segments above it.
    /// @param segments The number of segments of the value's key
    [[nodiscard]] auto parse_value_under(size_t segments) -> StatusValue<Value>;

    [[nodiscard]] auto parse_key() -> StatusValue<std::string>;

    [[nodiscard]] auto parse_bare_key() -> StatusValue<std::string>;

    [[nodiscard]] auto parse_value() -> StatusValue<Value>;

    /// Parse a string value of any of the four forms
    /// @param quote The quote character at the current position, `"` or `'`
    [[nodiscard]] auto parse_string_value(char quote) -> StatusValue<Value>;

    /// Parse a value that does not start with a quote: a boolean, an array,
    /// an inline table or a number
    /// @param first The character at the current position
    [[nodiscard]] auto parse_unquoted_value(char first) -> StatusValue<Value>;

    /// Parse a single escape sequence (after the backslash) and append to result
    [[nodiscard]] auto parse_escape_sequence(char escaped, std::string& result) -> Status;

    [[nodiscard]] auto parse_basic_string() -> StatusValue<std::string>;

    /// Skip the three quotes that open a multi-line string, and the newline
    /// right after them if there is one
    void skip_multiline_opening();

    [[nodiscard]] auto parse_multiline_basic_string() -> StatusValue<std::string>;

    [[nodiscard]] auto parse_literal_string() -> StatusValue<std::string>;

    [[nodiscard]] auto parse_multiline_literal_string() -> StatusValue<std::string>;

    [[nodiscard]] auto parse_unicode_escape(int digits) -> StatusValue<std::string>;

    [[nodiscard]] auto parse_boolean() -> StatusValue<bool>;

    [[nodiscard]] auto parse_number() -> StatusValue<Value>;

    // parse_number implementation helpers. Split to keep each step
    // individually testable and to cap cyclomatic complexity.
    enum class NumberBase
    {
        Decimal,
        Hex,
        Octal,
        Binary,
    };

    /// The base the letter after a leading zero selects: x hex, o octal,
    /// b binary, in either case; decimal for any other character
    [[nodiscard]] static auto base_of_prefix_letter(char c) noexcept -> NumberBase;

    /// The radix from_chars() takes for a base
    [[nodiscard]] static auto radix_of(NumberBase base) noexcept -> int;

    [[nodiscard]] auto collect_number_prefix(std::string& num_str) -> NumberBase;

    void collect_number_digits(std::string& num_str, NumberBase base, bool& has_dot, bool& has_exp);

    [[nodiscard]] auto parse_inf_or_nan(std::string const& num_str) -> StatusValue<Value>;

    [[nodiscard]] static auto parse_float_literal(std::string const& num_str) -> StatusValue<Value>;

    [[nodiscard]] static auto parse_int_literal(std::string const& num_str, NumberBase base) -> StatusValue<Value>;

    /// Parse the text of a decimal integer, sign included
    [[nodiscard]] static auto parse_decimal_literal(std::string const& num_str) -> StatusValue<Value>;

    /// Parse the text of a hex, octal or binary integer: an optional sign,
    /// the two-character prefix, then the digits
    [[nodiscard]] static auto parse_prefixed_literal(std::string const& num_str, NumberBase base) -> StatusValue<Value>;

    /// Parse the collected text of a number: inf or nan when it holds no
    /// digits, a float when `is_float`, else an integer in `base`
    [[nodiscard]] auto parse_number_text(std::string const& num_str, NumberBase base, bool is_float) -> StatusValue<Value>;

    [[nodiscard]] auto parse_array() -> StatusValue<Array>;

    /// Parse the values of an array and its closing `]`; the opening `[`
    /// has been consumed
    [[nodiscard]] auto parse_array_elements() -> StatusValue<Array>;

    [[nodiscard]] auto parse_inline_table() -> StatusValue<Table>;

    /// Parse the entries of an inline table and its closing `}`; the
    /// opening `{` has been consumed
    [[nodiscard]] auto parse_inline_table_entries() -> StatusValue<Table>;

    /// Go one level deeper into arrays and inline tables. Guards against
    /// stack exhaustion on hostile deeply-nested input: fails with
    /// nesting_too_deep at limits_.nesting_depth and then changes nothing.
    /// The caller takes one off nesting_depth_ when it leaves the level.
    [[nodiscard]] auto enter_nesting() -> Status;

    // Helper functions
    [[nodiscard]] auto at_end() const noexcept -> bool { return pos_ >= input_.size(); }

    [[nodiscard]] auto peek(size_t offset = 0) const noexcept -> char
    {
        size_t const idx = pos_ + offset;
        return (idx < input_.size()) ? input_[idx] : '\0';
    }

    /// True when nothing but a comment is left on the current line: at the
    /// end of the input, at a newline or at a `#`
    [[nodiscard]] auto at_line_end() const noexcept -> bool
    {
        return at_end() || (peek() == '\n') || (peek() == '\r') || (peek() == '#');
    }

    auto advance() -> char;

    auto match(std::string_view expected) -> bool;

    void skip_whitespace()
    {
        while ((!at_end()) && ((peek() == ' ') || (peek() == '\t'))) {
            advance();
        }
    }

    void skip_whitespace_and_newlines();

    void skip_whitespace_and_comments();

    [[nodiscard]] static auto is_bare_key_char(char c) noexcept -> bool
    {
        return (std::isalnum(static_cast<unsigned char>(c)) != 0) || (c == '_') || (c == '-');
    }

    /// Check if a character can start a number: a sign, a digit, or the
    /// first letter of nan or inf
    [[nodiscard]] static auto is_number_start(char c) noexcept -> bool
    {
        return (c == '-') || (c == '+') || (c == 'n') || (c == 'i') || (std::isdigit(static_cast<unsigned char>(c)) != 0);
    }

    /// Check if a character can start a key (alphabetic, underscore, or quoted string opener)
    [[nodiscard]] static auto is_key_start_char(char c) noexcept -> bool
    {
        return (std::isalpha(static_cast<unsigned char>(c)) != 0) || (c == '_') || (c == '"') || (c == '\'');
    }

    std::string_view input_;
    /// What the text may ask. The recursive descent in parse_array /
    /// parse_inline_table / parse_value goes back through parse_value at each
    /// level, and a table is copied and destroyed one level of recursion per
    /// level of the document, so no depth is left to the text.
    ParseLimits limits_{};
    /// The key segments above the value being parsed; never more than
    /// limits_.table_depth.
    size_t open_segments_{0};
    size_t pos_{0};
    size_t line_{1};
    size_t column_{1};
    size_t nesting_depth_{0};
};

/// Parse TOML from a string
/// @param input TOML text to parse
[[nodiscard]] inline auto parse(std::string_view input) -> StatusValue<Table>
{
    return Parser::parse(input);
}

/// Parse TOML from a string, within limits the caller gives
/// @param input TOML text to parse
/// @param limits How much the text may ask
[[nodiscard]] inline auto parse(std::string_view input, ParseLimits const& limits) -> StatusValue<Table>
{
    return Parser::parse(input, limits);
}

/// Parse TOML from a file
/// @param path Filesystem path to the TOML file
[[nodiscard]] inline auto parse_file(std::string_view path) -> StatusValue<Table>
{
    return Parser::parse_file(path);
}

/// Parse TOML from a file, within limits the caller gives
/// @param path Filesystem path to the TOML file
/// @param limits How much the file may ask
[[nodiscard]] inline auto parse_file(std::string_view path, ParseLimits const& limits) -> StatusValue<Table>
{
    return Parser::parse_file(path, limits);
}

}  // namespace statusbar::toml
