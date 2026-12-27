// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/config/config_store.hpp"

#include "statusbar/status/status.hpp"
#include "statusbar/toml/toml_error.hpp"
#include "statusbar/toml/toml_parser.hpp"
#include "statusbar/toml/toml_value.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace statusbar::config {

auto Config::load_file(std::string_view path) -> Status
{
    auto result = toml::parse_file(path, limits_);
    if (!result) {
        return forward_failure(result);
    }
    merge_table(root_, *result);
    loaded_files_.emplace_back(path);
    return success();
}

auto Config::load_file_if_exists(std::string_view path) -> Status
{
    if (!std::filesystem::exists(path)) {
        return success();
    }
    return load_file(path);
}

auto Config::load_string(std::string_view toml) -> Status
{
    auto result = toml::parse(toml, limits_);
    if (!result) {
        return forward_failure(result);
    }
    merge_table(root_, *result);
    return success();
}

namespace {

/// One option of a command line: its key, and its value ("true" for a flag given none).
struct CliOption
{
    std::string key;
    std::string value;
};

/// @p arg without its "--" or "-", or nothing when it is not an option: a positional argument, or
/// a negative number.
[[nodiscard]] auto cli_option_name(std::string_view const arg) noexcept -> std::optional<std::string_view>
{
    if (arg.starts_with("--")) {
        return arg.substr(2);
    }
    if (arg.starts_with("-") && (arg.size() > 1) && (std::isdigit(static_cast<unsigned char>(arg[1])) == 0)) {
        return arg.substr(1);
    }
    return std::nullopt;
}

/// Whether @p arg, the argument after an option given no "=value", is that option's value:
/// anything but another option. A negative number is a value.
[[nodiscard]] auto is_cli_value(std::string_view const arg) noexcept -> bool
{
    return (!arg.starts_with("-")) || ((arg.size() > 1) && (std::isdigit(static_cast<unsigned char>(arg[1])) != 0));
}

/// Whether a dotted key has no more than @p max_segments segments. Each segment is one table
/// inside another, so a key is held to what a file's keys are held to.
[[nodiscard]] auto key_fits(std::string_view const key, size_t const max_segments) noexcept -> bool
{
    return static_cast<size_t>(std::ranges::count(key, '.')) < max_segments;
}

/// The option at argv[i], or nothing when argv[i] is not one. `--key=value` and `--key value` both
/// give the value; a value taken from the next argument moves @p i onto it. A flag with no value
/// is "true".
[[nodiscard]] auto cli_option_at(int const argc, char const* const* const argv, int& i) -> std::optional<CliOption>
{
    auto const name = cli_option_name(argv[i]);
    if (!name) {
        return std::nullopt;
    }
    if (size_t const eq = name->find('='); eq != std::string_view::npos) {
        return CliOption{.key = std::string{name->substr(0, eq)}, .value = std::string{name->substr(eq + 1)}};
    }
    std::string key{*name};
    bool const value_follows = ((i + 1) < argc) && is_cli_value(argv[i + 1]);
    return CliOption{.key = std::move(key), .value = value_follows ? std::string{argv[++i]} : std::string{"true"}};
}

}  // namespace

void Config::load_cli_config(std::string_view const path)
{
    Status const loaded = load_file(path);
    if ((!loaded) && cli_config_status_.has_value()) {
        cli_config_status_ = loaded;
        cli_config_refused_ = std::string{path};
    }
}

auto Config::apply_cli_overrides(int argc, char const* const* argv) -> std::vector<std::string>
{
    std::vector<std::string> remaining;
    for (int i = 0; i < argc; ++i) {
        int const first = i;
        auto const option = cli_option_at(argc, argv, i);
        if ((!option) || (!key_fits(option->key, limits_.key_segments))) {
            remaining.insert(remaining.end(), argv + first, argv + i + 1);  // not an option this store takes
        } else if (option->key == "config") {
            load_cli_config(option->value);  // one more file, where it stands among the overrides
        } else {
            set_from_string(option->key, option->value);
        }
    }
    return remaining;
}

auto Config::apply_cli_overrides(std::span<char const* const> args) -> std::vector<std::string>
{
    return apply_cli_overrides(static_cast<int>(args.size()), args.data());
}

namespace {

[[nodiscard]] auto find_spec_type(args::ArgumentSpecs const& specs, std::string_view key) -> std::optional<args::ArgType>
{
    for (auto const& s : specs.specs()) {
        if (s.name == key) {
            return s.type;
        }
    }
    return std::nullopt;
}

}  // namespace

auto Config::apply_cli_overrides(int argc, char const* const* argv, args::ArgumentSpecs const& specs) -> std::vector<std::string>
{
    std::vector<std::string> remaining;
    for (int i = 0; i < argc; ++i) {
        int const first = i;
        auto const option = cli_option_at(argc, argv, i);
        if ((!option) || (!key_fits(option->key, limits_.key_segments))) {
            remaining.insert(remaining.end(), argv + first, argv + i + 1);  // not an option this store takes
        } else if (option->key == "config") {
            load_cli_config(option->value);  // one more file, where it stands among the overrides
        } else if (auto const type = find_spec_type(specs, option->key); type.has_value() && args::is_string_shaped(*type)) {
            set_string(option->key, option->value);
        } else {
            set_from_string(option->key, option->value);
        }
    }
    return remaining;
}

void Config::set_from_string(std::string_view key, std::string_view value_str)
{
    set_value(key, parse_value_string(value_str));
}

void Config::set_string(std::string_view key, std::string_view value_str)
{
    set_value(key, toml::Value{std::string{value_str}});
}

auto Config::get_value_as_string(std::string_view key) const -> std::optional<std::string>
{
    if (auto const* v = get(key); v != nullptr) {
        // If it's already a string, return it
        if (auto str = v->as_string(); str.has_value()) {
            return std::string{*str};
        }
        // If it's an integer, convert to string
        if (auto int_val = v->as_integer(); int_val.has_value()) {
            return std::to_string(*int_val);
        }
        // If it's a float, convert to string
        if (auto float_val = v->as_float(); float_val.has_value()) {
            return std::to_string(*float_val);
        }
        // If it's a boolean, return "true" or "false"
        if (auto bool_val = v->as_boolean(); bool_val.has_value()) {
            return *bool_val ? "true" : "false";
        }
    }
    return std::nullopt;
}

auto Config::get_value_as_string(std::string_view key, std::string_view default_value) const -> std::string
{
    return get_value_as_string(key).value_or(std::string{default_value});
}

auto Config::write_file(std::string_view path) const -> Status
{
    std::ofstream file{std::string{path}};
    if (!file.is_open()) {
        return failure(toml::TomlError::file_not_found);
    }

    write_table(file, root_, "");
    return success();
}

auto Config::write_file(std::string_view path, args::ArgumentSpecs const& specs) const -> Status
{
    std::ofstream file{std::string{path}};
    if (!file.is_open()) {
        return failure(toml::TomlError::file_not_found);
    }

    write_table(file, root_, "", &specs);
    return success();
}

auto Config::to_toml_string() const -> std::string
{
    std::ostringstream ss;
    write_table(ss, root_, "");
    return ss.str();
}

auto Config::to_toml_string(args::ArgumentSpecs const& specs) const -> std::string
{
    std::ostringstream ss;
    write_table(ss, root_, "", &specs);
    return ss.str();
}

void Config::set_value(std::string_view key, toml::Value value)
{
    if (!key_fits(key, limits_.key_segments)) {
        return;
    }
    size_t const dot = key.rfind('.');
    if (dot != std::string_view::npos) {
        toml::Table* parent = root_.get_or_create_table(key.substr(0, dot));
        if (parent != nullptr) {
            parent->set(std::string{key.substr(dot + 1)}, std::move(value));
        }
    } else {
        root_.set(std::string{key}, std::move(value));
    }
}

void Config::merge_table(toml::Table& dest, toml::Table const& source)
{
    for (auto const& [key, value] : source) {
        if (value.is_table()) {
            // Recursively merge tables
            auto* dest_val = dest.get(key);
            if ((dest_val != nullptr) && dest_val->is_table()) {
                merge_table(*dest_val->as_table(), *value.as_table());
            } else {
                // Replace with new table
                dest.set(key, value);
            }
        } else {
            // Replace value
            dest.set(key, value);
        }
    }
}

namespace {

/// Write a TOML basic string: the quotes plus the escapes the spec requires.
/// Shared by string values and by keys that cannot be written bare.
void write_basic_string(std::ostream& out, std::string_view text)
{
    out << '"';
    for (char const c : text) {
        switch (c) {
            case '"':
                out << "\\\"";
                break;
            case '\\':
                out << "\\\\";
                break;
            case '\n':
                out << "\\n";
                break;
            case '\r':
                out << "\\r";
                break;
            case '\t':
                out << "\\t";
                break;
            case '\b':
                out << "\\b";
                break;
            case '\f':
                out << "\\f";
                break;
            default:
                if ((static_cast<unsigned char>(c) < 0x20) || (c == 0x7F)) {
                    // TOML spec requires control characters to be escaped as \uXXXX
                    out << "\\u" << std::format("{:04x}", static_cast<unsigned int>(static_cast<unsigned char>(c)));
                } else {
                    out << c;
                }
                break;
        }
    }
    out << '"';
}

/// A bare key may hold only A-Za-z0-9_- . Anything else -- a dot above all,
/// which would otherwise read back as another level of table -- has to be
/// quoted, or the file we write means something different from the document
/// we hold.
[[nodiscard]] auto key_needs_quoting(std::string_view key) -> bool
{
    if (key.empty()) {
        return true;
    }
    return std::ranges::any_of(
        key, [](char const c) { return (std::isalnum(static_cast<unsigned char>(c)) == 0) && (c != '_') && (c != '-'); });
}

/// Write a key as itself, or as a quoted string when it cannot be bare.
void write_key(std::ostream& out, std::string_view key)
{
    if (key_needs_quoting(key)) {
        write_basic_string(out, key);
    } else {
        out << key;
    }
}

/// The key as it appears inside a table header, quoted if it has to be.
[[nodiscard]] auto header_segment(std::string_view key) -> std::string
{
    if (!key_needs_quoting(key)) {
        return std::string{key};
    }
    std::ostringstream segment;
    write_basic_string(segment, key);
    return segment.str();
}

}  // namespace

void Config::write_value(std::ostream& out, toml::Value const& value)
{
    if (auto const str = value.as_string(); str.has_value()) {
        write_basic_string(out, *str);
    } else if (auto const i = value.as_integer(); i.has_value()) {
        out << *i;
    } else if (auto const f = value.as_float(); f.has_value()) {
        out << *f;
    } else if (auto const b = value.as_boolean(); b.has_value()) {
        out << (*b ? "true" : "false");
    } else if (auto const* arr = value.as_array(); arr != nullptr) {
        out << '[';
        for (size_t i = 0; i < arr->size(); ++i) {
            if (i > 0) {
                out << ", ";
            }
            write_value(out, (*arr)[i]);
        }
        out << ']';
    } else if (auto const* tbl = value.as_table(); tbl != nullptr) {
        // Inline table
        out << '{';
        bool first = true;
        for (auto const& [key, val] : *tbl) {
            if (!first) {
                out << ", ";
            }
            first = false;
            write_key(out, key);
            out << " = ";
            write_value(out, val);
        }
        out << '}';
    }
}

namespace {

[[nodiscard]] auto find_spec_by_name(args::ArgumentSpecs const& specs, std::string_view full_key) -> args::ArgumentSpec const*
{
    for (auto const& s : specs.specs()) {
        if (s.name == full_key) {
            return &s;
        }
    }
    return nullptr;
}

// Write each line of a description as its own "# " comment line.
void emit_comment_lines(std::ostream& out, std::string_view desc)
{
    size_t start = 0;
    while (start <= desc.size()) {
        size_t const end = desc.find('\n', start);
        size_t const stop = (end == std::string_view::npos) ? desc.size() : end;
        out << "# " << desc.substr(start, stop - start) << '\n';
        if (end == std::string_view::npos) {
            break;
        }
        start = end + 1;
    }
}

// Write the valid values of a Choice option as one comment line; nothing
// for any other option.
void emit_choices_comment(std::ostream& out, args::ArgumentSpec const& spec)
{
    if ((spec.type == args::ArgType::Choice) && (!spec.choices.empty())) {
        out << "# (choices:";
        for (size_t i = 0; i < spec.choices.size(); ++i) {
            out << (i == 0 ? " " : ", ") << spec.choices[i];
        }
        out << ")\n";
    }
}

void emit_description_comment(std::ostream& out, std::string_view full_key, args::ArgumentSpecs const* specs)
{
    if (specs == nullptr) {
        return;
    }
    auto const* spec = find_spec_by_name(*specs, full_key);
    if ((spec == nullptr) || spec->description.empty()) {
        return;
    }
    out << '\n';
    emit_comment_lines(out, spec->description);
    emit_choices_comment(out, *spec);
}

}  // namespace

void Config::write_table(std::ostream& out, toml::Table const& table, std::string_view prefix, args::ArgumentSpecs const* specs)
{
    // The root table (empty prefix) has no header; every nested table emits
    // its own `[dotted.key]` header before its values, so arbitrarily deep
    // tables serialize completely.
    if (!prefix.empty()) {
        out << '\n';
        out << '[' << prefix << ']' << '\n';
    }

    // First write this table's non-table values
    for (auto const& [key, value] : table) {
        if (!value.is_table()) {
            std::string const full_key = prefix.empty() ? key : std::string{prefix} + "." + key;
            emit_description_comment(out, full_key, specs);
            write_key(out, key);
            out << " = ";
            write_value(out, value);
            out << '\n';
        }
    }

    // Then recurse into nested tables. The prefix carries each segment in
    // the form a header needs, so a key holding a dot is quoted and parses
    // back as the one key it is. A spec description is looked up by the
    // same string, which costs nothing: an argument spec's name is a dotted
    // path of bare keys, so a quoted segment could never have matched one.
    for (auto const& [key, value] : table) {
        if (value.is_table()) {
            std::string const segment = header_segment(key);
            std::string const full_key = prefix.empty() ? segment : std::string{prefix} + "." + segment;
            write_table(out, *value.as_table(), full_key, specs);
        }
    }
}

}  // namespace statusbar::config
