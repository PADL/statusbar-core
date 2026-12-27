// Fixture for statusbar-unchecked-calls. run-tidy-tests.sh asserts the exact
// lines reported here. Named .cc so the gate, which reads *.cpp, *.hpp and
// *.h of a change, does not refuse what this file exists to hold.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

struct Header
{
    static constexpr std::size_t LENGTH = 8;
    std::array<std::uint8_t, 8> octets;
};

// A type with no LENGTH and no generic load: the check cannot tell what it takes.
struct Unsized
{
    std::array<std::uint8_t, 4> octets;
};

// A type the generic load takes sizeof octets for, which is more than its LENGTH.
struct Padded
{
    static constexpr std::size_t LENGTH = 6;
    std::uint32_t word;
    std::uint16_t doublet;
};

// What the library's own tests give back: true when the call would fit.
struct Result
{
    explicit operator bool() const noexcept;
};

template <std::size_t N>
struct ProvenSpan
{
    std::uint8_t const* data;
    template <std::size_t Count>
    auto first() const -> ProvenSpan<Count>;
    auto span() const -> std::span<std::uint8_t const, N>;
};

struct Builder
{
    void append_unchecked(Header const& item);
};

auto load_unchecked(std::span<std::uint8_t const> buf, Header* item) noexcept -> std::size_t;
auto load_unchecked(std::span<std::uint8_t const> buf, Unsized* item) noexcept -> std::size_t;
template <typename T>
auto load_unchecked(std::span<std::uint8_t const> buf, T* item) noexcept -> std::size_t;
auto store_unchecked(std::span<std::uint8_t> buf, Header const& item) noexcept -> std::size_t;
auto can_load(std::span<std::uint8_t const> buf, Header const* item) noexcept -> Result;
template <typename T>
auto can_load(std::span<std::uint8_t const> buf, T const* item) noexcept -> Result;
auto count_of(std::span<std::uint8_t const> buf) -> std::size_t;
void refill(std::span<std::uint8_t const>& buf);
auto peek_unchecked(std::span<std::uint8_t const> buf, std::size_t at) noexcept -> std::uint8_t;
[[noreturn]] void give_up();

//
// Shown: nothing below is reported until the line that says so.
//

auto guard_that_returns(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() < Header::LENGTH) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto guard_on_the_other_side(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (Header::LENGTH > buf.size()) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto guard_joined_with_or(std::span<std::uint8_t const> const buf, Header& header, bool const off) -> std::size_t
{
    if (off || (buf.size() < 8)) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto guard_that_gives_up(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() <= 7) {
        give_up();
    }
    return load_unchecked(buf, &header);
}

auto guard_whose_else_leaves(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() >= Header::LENGTH) {
        header = Header{};
    } else {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto enclosing_if(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    std::size_t taken = 0;
    if ((buf.size() >= Header::LENGTH) && (taken == 0)) {
        taken = load_unchecked(buf, &header);
    }
    return taken;
}

auto else_of_an_if(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() < Header::LENGTH) {
        return 0;
    } else {
        return load_unchecked(buf, &header);
    }
}

auto right_of_and(std::span<std::uint8_t const> const buf, Header& header) -> bool
{
    return (buf.size() >= Header::LENGTH) && (load_unchecked(buf, &header) == Header::LENGTH);
}

auto right_of_or(std::span<std::uint8_t const> const buf, Header& header) -> bool
{
    return (buf.size() < Header::LENGTH) || (load_unchecked(buf, &header) == Header::LENGTH);
}

auto arm_of_a_choice(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    return (buf.size() >= Header::LENGTH) ? load_unchecked(buf, &header) : 0;
}

auto part_after_an_offset(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() < 12) {
        return 0;
    }
    return load_unchecked(buf.subspan(4), &header) + load_unchecked(buf.subspan(2, 8), &header) + load_unchecked(buf.first(8), &header);
}

auto bound_in_a_named_constant(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    auto const required = Header::LENGTH + 4;
    if (buf.size() < required) {
        return 0;
    }
    return load_unchecked(buf.subspan(4), &header);
}

auto size_in_the_type(Header const& header) -> std::size_t
{
    std::array<std::uint8_t, 16> octets{};
    std::uint8_t plain[8] = {};
    std::size_t const stored = store_unchecked(octets, header) + store_unchecked(std::span<std::uint8_t>{plain}, header);
    Header back{};
    return stored + load_unchecked(std::span{octets}.subspan(8), &back);
}

auto fixed_extent(std::span<std::uint8_t const, 8> const buf, ProvenSpan<12> const proven, Header& header) -> std::size_t
{
    return load_unchecked(buf, &header) + load_unchecked(proven.span(), &header) + load_unchecked(proven.first<8>().span(), &header);
}

auto load_header_unchecked(std::span<std::uint8_t const> const buf, Header* const header) -> std::size_t
{
    return load_unchecked(buf, header);
}

auto generic_load_of_a_number(std::span<std::uint8_t const> const buf) -> std::uint32_t
{
    std::uint32_t word = 0;
    if (buf.size() < sizeof(word)) {
        return 0;
    }
    (void)load_unchecked(buf, &word);
    return word;
}

template <typename T>
auto generic_load_in_a_template(std::span<std::uint8_t const> const buf) -> T
{
    T value{};
    if (buf.size() < sizeof(T)) {
        return value;
    }
    (void)load_unchecked(buf, &value);
    return value;
}

auto loop_that_tests_each_time(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    std::size_t taken = 0;
    while (buf.size() >= Header::LENGTH) {
        taken += load_unchecked(buf, &header);
        buf = buf.subspan(Header::LENGTH);
    }
    return taken;
}

auto reads_between_test_and_call(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    if (buf.size() < Header::LENGTH) {
        return 0;
    }
    std::size_t const counted = count_of(buf) + buf.size();
    return counted + load_unchecked(buf, &header);
}

auto checker_in_the_if(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    if (auto status = can_load(buf, &header); !status) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto checker_in_a_result(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    auto const fits = can_load(buf, &header);
    if (!fits) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto checker_in_the_condition(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    return can_load(buf, &header) ? load_unchecked(buf, &header) : 0;
}

template <typename T>
auto checker_in_a_template(std::span<std::uint8_t const> const buf, T* const item) -> std::size_t
{
    if (auto const status = can_load(buf, static_cast<T const*>(item)); !status) {
        return 0;
    }
    return load_unchecked(buf, item);
}

auto guard_after_its_case(std::span<std::uint8_t const> const buf, Header& header, int const kind) -> std::size_t
{
    switch (kind) {
        case 1:
            if (buf.size() < Header::LENGTH) {
                return 0;
            }
            {
                header = Header{};
                return load_unchecked(buf, &header);
            }
        default:
            return 0;
    }
}

auto generic_load_of_all_its_octets(std::span<std::uint8_t const> const buf, Padded& padded) -> std::size_t
{
    if (buf.size() < sizeof(Padded)) {
        return 0;
    }
    return load_unchecked(buf, &padded);
}

auto marked_with_its_reason(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    return load_unchecked(buf, &header);  // NOLINT(statusbar-unchecked-calls) the caller parsed the length field
}

//
// Reported: every call below, one a line.
//

auto no_test(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    return load_unchecked(buf, &header);
}

auto test_too_small(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() < 7) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto test_of_another_span(std::span<std::uint8_t const> const buf, std::span<std::uint8_t const> const other, Header& header)
    -> std::size_t
{
    if (other.size() < Header::LENGTH) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto test_that_does_not_leave(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    std::size_t taken = 0;
    if (buf.size() < Header::LENGTH) {
        taken = 1;
    }
    return taken + load_unchecked(buf, &header);
}

auto test_the_wrong_way_round(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() >= Header::LENGTH) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto test_against_a_variable(std::span<std::uint8_t const> const buf, Header& header, std::size_t const wanted) -> std::size_t
{
    if (buf.size() < wanted) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto offset_past_the_test(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() < Header::LENGTH) {
        return 0;
    }
    return load_unchecked(buf.subspan(4), &header);
}

auto part_shorter_than_the_value(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() < 16) {
        return 0;
    }
    return load_unchecked(buf.first(4), &header);
}

auto part_from_the_end(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() < 16) {
        return 0;
    }
    return load_unchecked(buf.last(8), &header);
}

auto fixed_extent_written_over_any_span(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    return load_unchecked(std::span<std::uint8_t const, 8>{buf}, &header);
}

auto fixed_part_of_any_span(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    return load_unchecked(buf.first<8>(), &header);
}

auto span_changed_after_its_test(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    if (buf.size() < Header::LENGTH) {
        return 0;
    }
    buf = buf.subspan(4);
    return load_unchecked(buf, &header);
}

auto span_handed_out_after_its_test(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    if (buf.size() < Header::LENGTH) {
        return 0;
    }
    refill(buf);
    return load_unchecked(buf, &header);
}

auto loop_with_its_test_outside(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    std::size_t taken = 0;
    if (buf.size() < Header::LENGTH) {
        return 0;
    }
    for (int i = 0; i < 2; ++i) {
        taken += load_unchecked(buf, &header);
        buf = buf.subspan(Header::LENGTH);
    }
    return taken;
}

auto loop_that_tests_too_late(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    std::size_t taken = 0;
    do {
        taken += load_unchecked(buf, &header);
    } while (buf.size() >= Header::LENGTH);
    return taken;
}

auto array_too_small(Header const& header) -> std::size_t
{
    std::array<std::uint8_t, 4> octets{};
    return store_unchecked(octets, header);
}

auto value_of_no_known_length(std::span<std::uint8_t const> const buf, Unsized& value) -> std::size_t
{
    if (buf.size() < 4) {
        return 0;
    }
    return load_unchecked(buf, &value);
}

auto test_outside_a_lambda(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (buf.size() < Header::LENGTH) {
        return 0;
    }
    auto const later = [&] { return load_unchecked(buf, &header); };
    return later();
}

void builder_with_no_test(Builder& builder, Header const& header)
{
    builder.append_unchecked(header);
}

template <typename T>
auto template_with_no_test(std::span<std::uint8_t const> const buf) -> T
{
    T value{};
    (void)load_unchecked(buf, &value);
    return value;
}

template <typename T>
auto template_tested_for_another_type(std::span<std::uint8_t const> const buf) -> T
{
    T value{};
    if (buf.size() < sizeof(std::uint16_t)) {
        return value;
    }
    (void)load_unchecked(buf, &value);
    return value;
}

auto checker_for_another_item(std::span<std::uint8_t const> const buf, Header& header, Header& other) -> std::size_t
{
    if (!can_load(buf, &other)) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto checker_for_another_span(std::span<std::uint8_t const> const buf, std::span<std::uint8_t const> const other, Header& header)
    -> std::size_t
{
    if (!can_load(other, &header)) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto checker_for_the_whole_and_a_part_loaded(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (!can_load(buf, &header)) {
        return 0;
    }
    return load_unchecked(buf.subspan(4), &header);
}

auto checker_whose_result_is_changed(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    auto fits = can_load(buf, &header);
    fits = Result{};
    if (!fits) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto span_changed_after_its_checker(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    auto const fits = can_load(buf, &header);
    buf = buf.subspan(4);
    if (!fits) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto checker_that_failed(std::span<std::uint8_t const> const buf, Header& header) -> std::size_t
{
    if (can_load(buf, &header)) {
        return 0;
    }
    return load_unchecked(buf, &header);
}

auto guard_before_another_case(std::span<std::uint8_t const> const buf, Header& header, int const kind) -> std::size_t
{
    switch (kind) {
        case 1:
            if (buf.size() < Header::LENGTH) {
                return 0;
            }
            [[fallthrough]];
        case 2:
            return load_unchecked(buf, &header);
        default:
            return 0;
    }
}

auto guard_before_a_label(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    std::size_t taken = 0;
    if (buf.size() < Header::LENGTH) {
        return 0;
    }
again:
    taken += load_unchecked(buf, &header);
    buf = buf.subspan(Header::LENGTH);
    if (taken < 16) {
        goto again;
    }
    return taken;
}

auto goto_round_a_tested_call(std::span<std::uint8_t const> buf, Header& header) -> std::size_t
{
    std::size_t taken = 0;
    if (buf.size() < Header::LENGTH) {
        return 0;
    }
    {
    again:
        ++taken;
        taken += load_unchecked(buf, &header);
        buf = buf.subspan(Header::LENGTH);
        if (taken < 16) {
            goto again;
        }
    }
    return taken;
}

auto generic_load_tested_for_its_length_only(std::span<std::uint8_t const> const buf, Padded& padded) -> std::size_t
{
    if (buf.size() < Padded::LENGTH) {
        return 0;
    }
    return load_unchecked(buf, &padded);
}

auto function_whose_arguments_are_not_read(std::span<std::uint8_t const> const buf) -> std::uint8_t
{
    if (buf.size() < 16) {
        return 0;
    }
    return peek_unchecked(buf, 100);
}
