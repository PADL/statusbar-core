// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// Unit tests for Args module

#include "statusbar/args/args.hpp"

#include "statusbar/ieee/ieee.hpp"
#include "statusbar/test/test.hpp"
#include "statusbar/toml/toml_value.hpp"
#include "statusbar/tsn/tsn.hpp"

using namespace statusbar;
using namespace statusbar::args;

//
// ArgumentSpecs basic operations
//

TEST(args_specs, add_flag)
{
    ArgumentSpecs specs;
    specs.add_flag("verbose", "Enable verbose output");

    EXPECT_EQ(specs.specs().size(), 1U);
    EXPECT_EQ(specs.specs()[0].name, "verbose");
    EXPECT_EQ(specs.specs()[0].type, ArgType::Flag);
    EXPECT_EQ(specs.specs()[0].description, "Enable verbose output");
}

TEST(args_specs, add_file)
{
    ArgumentSpecs specs;
    specs.add_file("config", "Config file path", "/etc/app.toml");

    EXPECT_EQ(specs.specs().size(), 1U);
    EXPECT_EQ(specs.specs()[0].name, "config");
    EXPECT_EQ(specs.specs()[0].type, ArgType::File);
    EXPECT_EQ(specs.specs()[0].default_value, "/etc/app.toml");
}

TEST(args_specs, add_choice)
{
    ArgumentSpecs specs;
    specs.add_choice("mode", "Operating mode", {"fast", "slow", "auto"}, "auto");

    EXPECT_EQ(specs.specs().size(), 1U);
    EXPECT_EQ(specs.specs()[0].name, "mode");
    EXPECT_EQ(specs.specs()[0].type, ArgType::Choice);
    EXPECT_EQ(specs.specs()[0].default_value, "auto");
    EXPECT_EQ(specs.specs()[0].choices.size(), 3U);
    EXPECT_EQ(specs.specs()[0].choices[0], "fast");
    EXPECT_EQ(specs.specs()[0].choices[2], "auto");
}

TEST(args_specs, add_typed_int)
{
    ArgumentSpecs specs;
    specs.add<int>("port", "Port number", 8080);

    EXPECT_EQ(specs.specs().size(), 1U);
    EXPECT_EQ(specs.specs()[0].name, "port");
    EXPECT_EQ(specs.specs()[0].type, ArgType::Integer);
    EXPECT_EQ(specs.specs()[0].default_value, "8080");
}

TEST(args_specs, add_typed_double)
{
    ArgumentSpecs specs;
    specs.add<double>("gain", "Gain value", 1.0);

    EXPECT_EQ(specs.specs().size(), 1U);
    EXPECT_EQ(specs.specs()[0].name, "gain");
    EXPECT_EQ(specs.specs()[0].type, ArgType::Float);
}

TEST(args_specs, add_typed_string)
{
    ArgumentSpecs specs;
    specs.add<std::string>("name", "Device name", std::string{"default"});

    EXPECT_EQ(specs.specs().size(), 1U);
    EXPECT_EQ(specs.specs()[0].name, "name");
    EXPECT_EQ(specs.specs()[0].type, ArgType::String);
    EXPECT_EQ(specs.specs()[0].default_value, "default");
}

TEST(args_specs, is_known)
{
    ArgumentSpecs specs;
    specs.add_flag("verbose", "Verbose mode");
    specs.add<int>("port", "Port", 80);

    EXPECT_TRUE(specs.is_known("verbose"));
    EXPECT_TRUE(specs.is_known("port"));
    EXPECT_FALSE(specs.is_known("unknown"));
    EXPECT_FALSE(specs.is_known(""));
}

//
// ArgumentSpecs bindings
//

TEST(args_bindings, flag_binding)
{
    bool verbose = false;
    ArgumentSpecs specs;
    specs.add_flag("verbose", "Verbose mode", [&](bool v) { verbose = v; });

    toml::Table root;
    root.set("verbose", toml::Value{true});
    auto status = specs.apply(root);
    EXPECT_TRUE(status.has_value());
    EXPECT_TRUE(verbose);
}

TEST(args_bindings, int_binding)
{
    int port = 0;
    ArgumentSpecs specs;
    specs.add<int>("port", "Port number", 8080, [&](int v) { port = v; });

    toml::Table root;
    root.set("port", toml::Value{int64_t{9090}});
    auto status = specs.apply(root);
    EXPECT_TRUE(status.has_value());
    EXPECT_EQ(port, 9090);
}

TEST(args_bindings, file_binding)
{
    std::string path;
    ArgumentSpecs specs;
    specs.add_file("config", "Config", "/default.toml", [&](std::string_view v) { path = v; });

    toml::Table root;
    root.set("config", toml::Value{std::string{"/custom.toml"}});
    auto status = specs.apply(root);
    EXPECT_TRUE(status.has_value());
    EXPECT_EQ(path, "/custom.toml");
}

TEST(args_bindings, choice_binding)
{
    std::string mode;
    ArgumentSpecs specs;
    specs.add_choice("mode", "Mode", {"fast", "slow"}, "fast", [&](std::string_view v) { mode = v; });

    toml::Table root;
    root.set("mode", toml::Value{std::string{"slow"}});
    auto status = specs.apply(root);
    EXPECT_TRUE(status.has_value());
    EXPECT_EQ(mode, "slow");
}

TEST(args_bindings, apply_no_bindings)
{
    ArgumentSpecs specs;
    specs.add_flag("verbose", "Verbose");  // no binding

    toml::Table root;
    auto status = specs.apply(root);
    EXPECT_TRUE(status.has_value());
}

//
// Defaults and validation
//

TEST(args_defaults, create_default_config)
{
    ArgumentSpecs specs;
    specs.add<int>("port", "Port", 8080);
    specs.add_flag("verbose", "Verbose");
    specs.add<std::string>("name", "Name", std::string{"test"});

    auto table = specs.create_default_config();
    auto const* port_val = table.get_path("port");
    EXPECT_TRUE(port_val != nullptr);
    EXPECT_EQ(port_val->as_integer().value_or(0), int64_t{8080});

    auto const* name_val = table.get_path("name");
    EXPECT_TRUE(name_val != nullptr);
    EXPECT_EQ(name_val->as_string().value_or(""), "test");
}

TEST(args_defaults, populate_does_not_overwrite)
{
    ArgumentSpecs specs;
    specs.add<int>("port", "Port", 8080);

    toml::Table root;
    root.set("port", toml::Value{int64_t{9090}});  // existing value
    specs.populate_defaults(root);

    auto const* port_val = root.get_path("port");
    EXPECT_TRUE(port_val != nullptr);
    EXPECT_EQ(port_val->as_integer().value_or(0), int64_t{9090});  // not overwritten
}

TEST(args_defaults, find_unknown_keys)
{
    ArgumentSpecs specs;
    specs.add_flag("verbose", "Verbose");
    specs.add<int>("port", "Port", 80);

    toml::Table root;
    root.set("verbose", toml::Value{true});
    root.set("port", toml::Value{int64_t{8080}});
    root.set("unknown_key", toml::Value{int64_t{42}});

    auto unknown = specs.find_unknown_keys(root);
    EXPECT_EQ(unknown.size(), 1U);
    EXPECT_EQ(unknown[0], "unknown_key");
}

//
// Merge
//

TEST(args_merge, merge_without_prefix)
{
    ArgumentSpecs specs1;
    specs1.add_flag("verbose", "Verbose");

    ArgumentSpecs specs2;
    specs2.add<int>("port", "Port", 80);

    specs1.merge(specs2);
    EXPECT_EQ(specs1.specs().size(), 2U);
    EXPECT_TRUE(specs1.is_known("verbose"));
    EXPECT_TRUE(specs1.is_known("port"));
}

TEST(args_merge, merge_with_prefix)
{
    ArgumentSpecs main_specs;
    main_specs.add_flag("verbose", "Verbose");

    ArgumentSpecs sub_specs;
    sub_specs.add<int>("port", "Port", 80);

    main_specs.merge(sub_specs, "server.");
    EXPECT_EQ(main_specs.specs().size(), 2U);
    EXPECT_TRUE(main_specs.is_known("verbose"));
    EXPECT_TRUE(main_specs.is_known("server.port"));
    EXPECT_FALSE(main_specs.is_known("port"));
}

//
// Script generation
//

TEST(args_generate, bash_contains_program_name)
{
    ArgumentSpecs specs;
    specs.add_flag("verbose", "Verbose");
    specs.add<int>("port", "Port", 80);
    specs.add_choice("mode", "Mode", {"fast", "slow"}, "fast");

    auto script = specs.generate_bash("my-app");
    EXPECT_TRUE(script.find("my-app") != std::string::npos);
    EXPECT_TRUE(script.find("--verbose") != std::string::npos);
    EXPECT_TRUE(script.find("--port") != std::string::npos);
    EXPECT_TRUE(script.find("fast") != std::string::npos);
    EXPECT_TRUE(script.find("slow") != std::string::npos);
}

TEST(args_generate, zsh_contains_program_name)
{
    ArgumentSpecs specs;
    specs.add_flag("verbose", "Verbose");
    specs.add<int>("port", "Port", 80);

    auto script = specs.generate_zsh("my-app");
    EXPECT_TRUE(script.find("my-app") != std::string::npos);
    EXPECT_TRUE(script.find("verbose") != std::string::npos);
    EXPECT_TRUE(script.find("port") != std::string::npos);
}

TEST(args_generate, fish_contains_program_name)
{
    ArgumentSpecs specs;
    specs.add_flag("verbose", "Verbose");
    specs.add_file("config", "Config file", "/etc/app.toml");

    auto script = specs.generate_fish("my-app");
    EXPECT_TRUE(script.find("my-app") != std::string::npos);
    EXPECT_TRUE(script.find("verbose") != std::string::npos);
    EXPECT_TRUE(script.find("config") != std::string::npos);
}

TEST(args_generate, bash_handles_device_type)
{
    ArgumentSpecs specs;
    std::string device;
    specs.add_device("interface", "Network interface", "eth0", [&](std::string_view v) { device = v; });

    auto script = specs.generate_bash("net-tool");
    EXPECT_TRUE(script.find("--interface") != std::string::npos);
    // Device type should trigger network interface completion
    EXPECT_TRUE((script.find("ifconfig") != std::string::npos) || (script.find("ip ") != std::string::npos));
}

//
// ArgTypeTraits - type specializations
//

TEST(args_type_traits, uint64_get)
{
    toml::Table root;
    root.set("val", toml::Value{int64_t{1000}});
    ArgumentSpecs specs;
    uint64_t out = 0;
    specs.add<uint64_t>("val", "test", uint64_t{0}, [&](uint64_t v) { out = v; });
    (void)specs.apply(root);
    EXPECT_EQ(out, uint64_t{1000});
}

TEST(args_type_traits, uint32_get)
{
    toml::Table root;
    root.set("val", toml::Value{int64_t{500}});
    ArgumentSpecs specs;
    uint32_t out = 0;
    specs.add<uint32_t>("val", "test", uint32_t{0}, [&](uint32_t v) { out = v; });
    (void)specs.apply(root);
    EXPECT_EQ(out, uint32_t{500});
}

TEST(args_type_traits, uint16_get)
{
    toml::Table root;
    root.set("val", toml::Value{int64_t{300}});
    ArgumentSpecs specs;
    uint16_t out = 0;
    specs.add<uint16_t>("val", "test", uint16_t{0}, [&](uint16_t v) { out = v; });
    (void)specs.apply(root);
    EXPECT_EQ(out, uint16_t{300});
}

TEST(args_type_traits, int16_get)
{
    toml::Table root;
    root.set("val", toml::Value{int64_t{-100}});
    ArgumentSpecs specs;
    int16_t out = 0;
    specs.add<int16_t>("val", "test", int16_t{0}, [&](int16_t v) { out = v; });
    (void)specs.apply(root);
    EXPECT_EQ(out, int16_t{-100});
}

TEST(args_type_traits, uint8_get)
{
    toml::Table root;
    root.set("val", toml::Value{int64_t{200}});
    ArgumentSpecs specs;
    uint8_t out = 0;
    specs.add<uint8_t>("val", "test", uint8_t{0}, [&](uint8_t v) { out = v; });
    (void)specs.apply(root);
    EXPECT_EQ(out, uint8_t{200});
}

TEST(args_type_traits, int8_get)
{
    toml::Table root;
    root.set("val", toml::Value{int64_t{-50}});
    ArgumentSpecs specs;
    int8_t out = 0;
    specs.add<int8_t>("val", "test", int8_t{0}, [&](int8_t v) { out = v; });
    (void)specs.apply(root);
    EXPECT_EQ(out, int8_t{-50});
}

// An integer outside the option's type is refused by apply(): the setter is
// not called, with the value cut to fit or with anything else.

namespace {

/// What apply() does with @p value given to an option of type T: the Status,
/// and the value the setter was called with, if it was.
template <typename T>
struct Applied
{
    Status status;
    std::optional<T> set;
};

template <typename T, typename V>
[[nodiscard]] auto apply_value(V value) -> Applied<T>
{
    toml::Table root;
    root.set("val", toml::Value{value});
    ArgumentSpecs specs;
    std::optional<T> set;
    specs.add<T>("val", "test", T{}, [&](T v) { set = v; });
    auto const status = specs.apply(root);
    return {.status = status, .set = set};
}

}  // namespace

TEST(args_type_traits, an_integer_above_the_options_type_is_refused)
{
    auto const applied = apply_value<uint8_t>(int64_t{300});
    EXPECT_FALSE(applied.status.has_value());
    EXPECT_TRUE(applied.status.error() == make_error_code(toml::TomlError::number_overflow));
    EXPECT_FALSE(applied.set.has_value());

    EXPECT_FALSE(apply_value<int16_t>(int64_t{100000}).status.has_value());
    EXPECT_FALSE(apply_value<uint16_t>(int64_t{65538}).status.has_value());
    EXPECT_FALSE(apply_value<uint16_t>(int64_t{65538}).set.has_value());
    EXPECT_FALSE(apply_value<int32_t>(int64_t{2147483648}).status.has_value());
    EXPECT_FALSE(apply_value<uint32_t>(int64_t{4294967296}).status.has_value());
}

TEST(args_type_traits, an_integer_below_the_options_type_is_refused)
{
    auto const applied = apply_value<uint32_t>(int64_t{-1});
    EXPECT_FALSE(applied.status.has_value());
    EXPECT_FALSE(applied.set.has_value());

    EXPECT_FALSE(apply_value<uint64_t>(int64_t{-1}).status.has_value());
    EXPECT_FALSE(apply_value<uint8_t>(int64_t{-1}).status.has_value());
    EXPECT_FALSE(apply_value<int8_t>(int64_t{-129}).status.has_value());
    EXPECT_FALSE(apply_value<int32_t>(int64_t{-2147483649}).status.has_value());
}

TEST(args_type_traits, the_ends_of_the_options_type_are_taken)
{
    EXPECT_TRUE(apply_value<uint8_t>(int64_t{255}).set == uint8_t{255});
    EXPECT_TRUE(apply_value<uint8_t>(int64_t{0}).set == uint8_t{0});
    EXPECT_TRUE(apply_value<int8_t>(int64_t{-128}).set == int8_t{-128});
    EXPECT_TRUE(apply_value<int8_t>(int64_t{127}).set == int8_t{127});
    EXPECT_TRUE(apply_value<uint16_t>(int64_t{65535}).set == uint16_t{65535});
    EXPECT_TRUE(apply_value<int32_t>(int64_t{-2147483648}).set == std::numeric_limits<int32_t>::min());
    EXPECT_TRUE(apply_value<uint32_t>(int64_t{4294967295}).set == uint32_t{4294967295});
    EXPECT_TRUE(apply_value<int64_t>(std::numeric_limits<int64_t>::min()).set == std::numeric_limits<int64_t>::min());
    EXPECT_TRUE(apply_value<uint64_t>(std::numeric_limits<int64_t>::max()).status.has_value());
}

TEST(args_type_traits, a_float_outside_the_options_type_is_refused)
{
    auto const applied = apply_value<float>(1e300);
    EXPECT_FALSE(applied.status.has_value());
    EXPECT_TRUE(applied.status.error() == make_error_code(toml::TomlError::number_overflow));
    EXPECT_FALSE(applied.set.has_value());
    EXPECT_FALSE(apply_value<float>(-1e300).status.has_value());

    // A value a float holds, an infinity, and any double for a double option.
    EXPECT_TRUE(apply_value<float>(2.5).set == 2.5F);
    EXPECT_TRUE(apply_value<float>(std::numeric_limits<double>::infinity()).set == std::numeric_limits<float>::infinity());
    EXPECT_TRUE(apply_value<double>(1e300).set == 1e300);
    // An integer given to a float option is converted, as before.
    EXPECT_TRUE(apply_value<float>(int64_t{3}).set == 3.0F);
}

TEST(args_type_traits, a_refused_value_stops_apply_and_a_merged_option_is_refused_the_same)
{
    uint16_t vlan = 7;
    bool later = false;
    ArgumentSpecs inner;
    inner.add<uint16_t>("vlan_id", "test", uint16_t{2}, [&](uint16_t v) { vlan = v; });
    ArgumentSpecs specs;
    specs.merge(inner, "stream.");
    specs.add_flag("later", "test", [&](bool) { later = true; });

    toml::Table root;
    root.get_or_create_table("stream")->set("vlan_id", toml::Value{int64_t{65538}});
    auto const refused = specs.apply(root);
    EXPECT_FALSE(refused.has_value());
    EXPECT_EQ(vlan, uint16_t{7});
    EXPECT_FALSE(later);

    root.get_or_create_table("stream")->set("vlan_id", toml::Value{int64_t{100}});
    EXPECT_TRUE(specs.apply(root).has_value());
    EXPECT_EQ(vlan, uint16_t{100});
    EXPECT_TRUE(later);
}

TEST(args_type_traits, a_list_with_a_number_outside_the_element_type_is_refused)
{
    std::vector<uint16_t> out{9};
    ArgumentSpecs specs;
    specs.add_list<uint16_t>("ports", "test", [&](std::vector<uint16_t> const& v) { out = v; });

    // As a command line gives it, and as a file's array gives it.
    toml::Table from_cli;
    from_cli.set("ports", toml::Value{std::string{"80,70000,443"}});
    EXPECT_FALSE(specs.apply(from_cli).has_value());
    toml::Array array;
    array.push_back(toml::Value{int64_t{80}});
    array.push_back(toml::Value{int64_t{-1}});
    toml::Table from_file;
    from_file.set("ports", toml::Value{array});
    EXPECT_FALSE(specs.apply(from_file).has_value());
    toml::Table scalar;
    scalar.set("ports", toml::Value{int64_t{65536}});
    EXPECT_FALSE(specs.apply(scalar).has_value());
    EXPECT_EQ(out.size(), size_t{1});
    EXPECT_EQ(out[0], uint16_t{9});

    toml::Table good;
    good.set("ports", toml::Value{std::string{"80,65535"}});
    EXPECT_TRUE(specs.apply(good).has_value());
    EXPECT_EQ(out.size(), size_t{2});
    EXPECT_EQ(out[1], uint16_t{65535});
}

TEST(args_type_traits, integer_get_falls_back_to_default_on_string_value)
{
    // toml::Value::as_integer() returns nullopt when the node is not an
    // integer — the trait then uses value_or(default).
    toml::Table root;
    root.set("val", toml::Value{std::string{"not-a-number"}});
    ArgumentSpecs specs;
    int32_t out = 0;
    specs.add<int32_t>("val", "test", int32_t{-7}, [&](int32_t v) { out = v; });
    (void)specs.apply(root);
    EXPECT_EQ(out, int32_t{-7});
}

TEST(args_type_traits, float_get_falls_back_to_default_on_string_value)
{
    toml::Table root;
    root.set("val", toml::Value{std::string{"not-a-float"}});
    ArgumentSpecs specs;
    float out = 0.0f;
    specs.add<float>("val", "test", 3.5f, [&](float v) { out = v; });
    (void)specs.apply(root);
    EXPECT_TRUE((out > 3.4f) && (out < 3.6f));
}

TEST(args_type_traits, float_get)
{
    toml::Table root;
    root.set("val", toml::Value{2.5});
    ArgumentSpecs specs;
    float out = 0.0f;
    specs.add<float>("val", "test", 0.0f, [&](float v) { out = v; });
    (void)specs.apply(root);
    EXPECT_TRUE((out > 2.4f) && (out < 2.6f));
}

TEST(args_type_traits, string_view_get)
{
    toml::Table root;
    root.set("val", toml::Value{std::string{"hello_sv"}});
    ArgumentSpecs specs;
    std::string out;
    specs.add<std::string_view>("val", "test", std::string_view{"default"}, [&](std::string_view v) { out = std::string{v}; });
    (void)specs.apply(root);
    EXPECT_TRUE(out == "hello_sv");
}

TEST(args_type_traits, string_get)
{
    toml::Table root;
    root.set("val", toml::Value{std::string{"hello_str"}});
    ArgumentSpecs specs;
    std::string out;
    specs.add<std::string>("val", "test", std::string{"default"}, [&](std::string v) { out = std::move(v); });
    (void)specs.apply(root);
    EXPECT_TRUE(out == "hello_str");
}

TEST(args_type_traits, eui48_get)
{
    toml::Table root;
    statusbar::ieee::Eui48 mac{};
    mac.value = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    root.set("mac", toml::Value{ieee::to_string(mac)});
    ArgumentSpecs specs;
    statusbar::ieee::Eui48 out{};
    specs.add<statusbar::ieee::Eui48>("mac", "test", statusbar::ieee::Eui48{}, [&](statusbar::ieee::Eui48 v) { out = v; });
    (void)specs.apply(root);
    EXPECT_TRUE(out == mac);
}

TEST(args_type_traits, eui64_get)
{
    toml::Table root;
    statusbar::ieee::Eui64 eui{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    root.set("eui", toml::Value{ieee::to_string(eui)});
    ArgumentSpecs specs;
    statusbar::ieee::Eui64 out{};
    specs.add<statusbar::ieee::Eui64>("eui", "test", statusbar::ieee::Eui64{}, [&](statusbar::ieee::Eui64 v) { out = v; });
    (void)specs.apply(root);
    EXPECT_TRUE(out == eui);
}

TEST(args_type_traits, stream_id_get)
{
    toml::Table root;
    statusbar::ieee::Eui48 sid_mac{};
    sid_mac.value = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    statusbar::tsn::StreamId sid{sid_mac, 0x6677};
    root.set("sid", toml::Value{tsn::to_string(sid)});
    ArgumentSpecs specs;
    statusbar::tsn::StreamId out{};
    specs.add<statusbar::tsn::StreamId>("sid", "test", statusbar::tsn::StreamId{}, [&](statusbar::tsn::StreamId v) { out = v; });
    (void)specs.apply(root);
    EXPECT_TRUE(out == sid);
}

//
// CLI arg type direct get_value
//

TEST(args_cli_types, get_value_gives_the_default_for_a_value_outside_the_type)
{
    toml::Table root;
    root.set("count", toml::Value{int64_t{65538}});
    root.set("rate", toml::Value{1e300});
    EXPECT_EQ(ArgTypeTraits<uint16_t>::get_value(root, "count", uint16_t{5}), uint16_t{5});
    EXPECT_EQ(ArgTypeTraits<int32_t>::get_value(root, "count", int32_t{5}), int32_t{65538});
    EXPECT_EQ(ArgTypeTraits<float>::get_value(root, "rate", 1.5F), 1.5F);
    EXPECT_EQ(ArgTypeTraits<double>::get_value(root, "rate", 1.5), 1e300);
}

TEST(args_cli_types, long_get_value)
{
    toml::Table root;
    root.set("count", toml::Value{int64_t{42}});
    auto val = ArgTypeTraits<int64_t>::get_value(root, "count", int64_t{0});
    EXPECT_EQ(val, int64_t{42});
}

TEST(args_cli_types, double_get_value)
{
    toml::Table root;
    root.set("rate", toml::Value{48000.0});
    auto val = ArgTypeTraits<double>::get_value(root, "rate", 0.0);
    EXPECT_TRUE((val > 47999.0) && (val < 48001.0));
}

TEST(args_cli_types, bool_get_value)
{
    toml::Table root;
    root.set("flag", toml::Value{true});
    auto val = ArgTypeTraits<bool>::get_value(root, "flag", false);
    EXPECT_TRUE(val);
}

//
// A choice is held to its list
//

namespace {

// A choice option of two modes and an option after it, and what their setters were given.
struct ModeOptions
{
    std::string mode{"unset"};
    bool later{false};
    ArgumentSpecs specs;

    ModeOptions()
    {
        specs.add_choice("mode", "Mode", {"fast", "slow"}, "fast", [this](std::string_view v) { mode = v; });
        specs.add_flag("later", "test", [this](bool) { later = true; });
    }
};

// What the setter of a choice among `choices` is given for `value`: nothing when apply() refuses the value.
auto chosen_for(std::initializer_list<char const*> choices, toml::Value const& value) -> std::optional<std::string>
{
    std::optional<std::string> given;
    ArgumentSpecs specs;
    specs.add_choice("pick", "test", choices, "", [&](std::string_view v) { given = std::string{v}; });
    toml::Table root;
    root.set("pick", value);
    return specs.apply(root).has_value() ? given : std::nullopt;
}

}  // namespace

TEST(args_choices, a_choice_off_its_list_is_refused_and_no_setter_after_it_is_called)
{
    ModeOptions options;
    toml::Table root;
    root.set("mode", toml::Value{std::string{"quick"}});
    EXPECT_FALSE(options.specs.apply(root).has_value());
    EXPECT_EQ(options.mode, "unset");
    EXPECT_FALSE(options.later);
}

TEST(args_choices, a_choice_on_its_list_is_given_to_its_setter)
{
    ModeOptions options;
    toml::Table root;
    root.set("mode", toml::Value{std::string{"slow"}});
    EXPECT_TRUE(options.specs.apply(root).has_value());
    EXPECT_EQ(options.mode, "slow");
    EXPECT_TRUE(options.later);
}

TEST(args_choices, a_choice_that_is_not_given_takes_its_default_whatever_the_list_holds)
{
    ModeOptions options;
    EXPECT_TRUE(options.specs.apply(toml::Table{}).has_value());
    EXPECT_EQ(options.mode, "fast");

    std::string action{"unset"};
    ArgumentSpecs specs;
    specs.add_choice("action", "test", {"pass", "drop"}, "", [&](std::string_view v) { action = v; });
    EXPECT_TRUE(specs.apply(toml::Table{}).has_value());
    EXPECT_EQ(action, "");
}

TEST(args_choices, a_choice_is_matched_as_it_is_written)
{
    EXPECT_FALSE(chosen_for({"fast", "slow"}, toml::Value{std::string{"Fast"}}).has_value());
    EXPECT_FALSE(chosen_for({"fast", "slow"}, toml::Value{std::string{"fast "}}).has_value());
    EXPECT_FALSE(chosen_for({"fast", "slow"}, toml::Value{std::string{""}}).has_value());
    EXPECT_FALSE(chosen_for({"zero_copy", "copy"}, toml::Value{std::string{"zero-copy"}}).has_value());
}

TEST(args_choices, a_choice_written_as_a_number_is_matched_by_its_digits)
{
    EXPECT_EQ(chosen_for({"44100", "48000"}, toml::Value{int64_t{44100}}), std::optional<std::string>{"44100"});
    EXPECT_FALSE(chosen_for({"44100", "48000"}, toml::Value{int64_t{22050}}).has_value());
    EXPECT_EQ(chosen_for({"23.976", "24"}, toml::Value{23.976}), std::optional<std::string>{"23.976"});
    EXPECT_EQ(chosen_for({"23.976", "24"}, toml::Value{24.0}), std::optional<std::string>{"24"});
    EXPECT_FALSE(chosen_for({"23.976", "24"}, toml::Value{29.97}).has_value());
}

TEST(args_choices, a_choice_given_a_value_that_is_no_text_and_no_number_is_refused)
{
    EXPECT_FALSE(chosen_for({"true", "false"}, toml::Value{true}).has_value());
    EXPECT_FALSE(chosen_for({"fast", "slow"}, toml::Value{toml::Table{}}).has_value());
}

TEST(args_choices, a_choice_without_a_setter_is_held_to_its_list)
{
    ArgumentSpecs specs;
    specs.add_choice("mode", "Mode", {"fast", "slow"}, "fast");
    toml::Table root;
    root.set("mode", toml::Value{std::string{"quick"}});
    EXPECT_FALSE(specs.apply(root).has_value());
    root.set("mode", toml::Value{std::string{"slow"}});
    EXPECT_TRUE(specs.apply(root).has_value());
    EXPECT_TRUE(specs.apply(toml::Table{}).has_value());
}

TEST(args_choices, a_merged_choice_is_held_to_its_list_under_its_new_name)
{
    ModeOptions inner;
    ArgumentSpecs specs;
    specs.merge(inner.specs, "stream.");

    toml::Table root;
    root.get_or_create_table("stream")->set("mode", toml::Value{std::string{"quick"}});
    EXPECT_FALSE(specs.apply(root).has_value());
    EXPECT_EQ(inner.mode, "unset");

    root.get_or_create_table("stream")->set("mode", toml::Value{std::string{"slow"}});
    EXPECT_TRUE(specs.apply(root).has_value());
    EXPECT_EQ(inner.mode, "slow");
}

#if __cpp_exceptions

//
// A setter that throws
//

TEST(args_setters, a_setter_that_throws_stops_apply_with_a_failure)
{
    bool later = false;
    ArgumentSpecs specs;
    specs.add<std::string>("rate", "test", std::string{}, [](std::string const& v) { (void)std::stoul(v); });
    specs.add_flag("later", "test", [&](bool) { later = true; });

    toml::Table root;
    root.set("rate", toml::Value{std::string{"abc"}});
    EXPECT_FALSE(specs.apply(root).has_value());
    EXPECT_FALSE(later);

    root.set("rate", toml::Value{std::string{"48000"}});
    EXPECT_TRUE(specs.apply(root).has_value());
    EXPECT_TRUE(later);
}

TEST(args_setters, a_setter_that_throws_what_is_no_exception_type_stops_apply_with_a_failure)
{
    bool later = false;
    ArgumentSpecs specs;
    specs.add_flag("first", "test", [](bool) { throw 7; });
    specs.add_flag("later", "test", [&](bool) { later = true; });
    EXPECT_FALSE(specs.apply(toml::Table{}).has_value());
    EXPECT_FALSE(later);
}

TEST(args_setters, a_status_a_setter_throws_is_given_back_as_it_is)
{
    ArgumentSpecs specs;
    specs.add_flag("first", "test", [](bool) { throw Status{failure(std::errc::no_such_device)}; });
    auto const applied = specs.apply(toml::Table{});
    EXPECT_FALSE(applied.has_value());
    EXPECT_TRUE(applied.error() == std::make_error_code(std::errc::no_such_device));
}

#endif

//
// A default read back from its text
//

TEST(args_defaults, a_default_is_read_back_from_its_text)
{
    EXPECT_EQ(parse_default<int>(default_to_string(-42)), -42);
    EXPECT_EQ(
        parse_default<uint64_t>(default_to_string(std::numeric_limits<uint64_t>::max())), std::numeric_limits<uint64_t>::max());
    EXPECT_TRUE(parse_default<double>(default_to_string(1.5)) == 1.5);
    EXPECT_TRUE(parse_default<bool>("true"));
    EXPECT_EQ(parse_default<std::string>("text"), "text");
}

TEST(args_defaults, a_default_text_that_is_no_number_reads_as_zero)
{
    EXPECT_EQ(parse_default<int>(""), 0);
    EXPECT_EQ(parse_default<int>("abc"), 0);
    EXPECT_EQ(parse_default<int>("12x"), 0);
    EXPECT_EQ(parse_default<uint8_t>("256"), uint8_t{0});
    EXPECT_EQ(parse_default<uint32_t>("-1"), 0U);
    EXPECT_TRUE(parse_default<double>("abc") == 0.0);
    EXPECT_TRUE(parse_default<float>("1e999") == 0.0F);
}

TEST_MAIN(statusbar_args, args_test)
