#pragma once
// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// A span whose length was tested once and is then carried in its type.
///
/// A ProvenSpan<N> views exactly N octets. One is made from a buffer of
/// unknown length only by of(), which tests the length at run time and gives
/// nothing for a buffer that is too short, or from storage whose type states
/// its length, where the compiler does the test. Its parts are taken with
/// part<Offset, Count>(), first<Count>(), last<Count>() and from<Offset>();
/// a part that does not fit is a compile error.
///
/// protocol::load<T>() and protocol::store() take a span of exactly the size
/// of T and so need no test of their own and have no precondition: a caller
/// that has the argument has made the test.
///
///     auto const frame = ProvenSpan<IcmpHeader::LENGTH>::of(payload);
///     if (!frame.has_value()) {
///         return failure(BufferError::insufficient_data);
///     }
///     auto const header = protocol::load<IcmpHeader>(*frame);
///
/// A length that a frame states about itself is still tested at run time:
/// take the stated octets with std::span::subspan() after comparing, or
/// test again with of() for each fixed part they hold.

#include "statusbar/buffer/buffer_base.hpp"
#include "statusbar/buffer/buffer_traits.hpp"

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <type_traits>

namespace statusbar {

namespace traits {

/// True when Count octets at Offset lie within a length of N octets.
template <size_t Offset, size_t Count, size_t N>
inline constexpr bool part_fits_v = (Offset <= N) && (Count <= (N - Offset));

/// A type whose value is its octets and can be given back by a function:
/// what load<T>() gives and store() takes. An array of the language is left
/// out because a function cannot give one back; use a std::array.
template <typename T>
concept LoadableValue =
    (PlainType<T> || SerializableWireFixedStruct<T>) && std::is_trivially_copyable_v<T> && (!std::is_array_v<T>);

}  // namespace traits

/// A view of exactly N octets, const or not, whose length is part of its type.
///
/// @tparam Octet uint8_t for octets that may be written, uint8_t const for octets that are only read.
/// @tparam N How many octets are viewed.
template <typename Octet, size_t N>
    requires std::same_as<std::remove_const_t<Octet>, uint8_t>
class BasicProvenSpan
{
  public:
    /// The first N octets of a buffer, when it holds that many: nothing for a shorter one.
    /// @param buffer A buffer of a length not known until now.
    [[nodiscard]] static constexpr auto of(std::span<Octet> const buffer) noexcept -> std::optional<BasicProvenSpan>
    {
        return (buffer.size() >= N) ? std::optional<BasicProvenSpan>{BasicProvenSpan{buffer.data()}} : std::nullopt;
    }

    /// The first N octets of an array that holds at least N: the array's type states its length,
    /// so the compiler makes the test. An array too short does not compile.
    /// @param storage The array, which must outlive the view.
    template <size_t M>
        requires(M >= N)
    constexpr explicit BasicProvenSpan(std::array<uint8_t, M>& storage) noexcept
        : data_{storage.data()}
    {}

    /// The first N octets of a const array that holds at least N, for a view that only reads.
    /// @param storage The array, which must outlive the view.
    template <size_t M>
        requires(M >= N) && std::is_const_v<Octet>
    constexpr explicit BasicProvenSpan(std::array<uint8_t, M> const& storage) noexcept
        : data_{storage.data()}
    {}

    /// No view is made of an array that is about to go away.
    template <size_t M>
    BasicProvenSpan(std::array<uint8_t, M> const&&) = delete;

    /// A view that only reads, of the octets a writable view has.
    /// @param writable The writable view.
    template <typename Other>
        requires std::is_const_v<Octet> && std::same_as<Other, uint8_t>
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,cppcoreguidelines-explicit-constructor) - giving up the right to write loses nothing
    constexpr BasicProvenSpan(BasicProvenSpan<Other, N> const writable) noexcept
        : data_{writable.data()}
    {}

    /// Count octets starting Offset octets in. A part outside the N octets does not compile.
    template <size_t Offset, size_t Count>
        requires traits::part_fits_v<Offset, Count, N>
    [[nodiscard]] constexpr auto part() const noexcept -> BasicProvenSpan<Octet, Count>
    {
        return BasicProvenSpan<Octet, Count>{span().template subspan<Offset, Count>()};
    }

    /// The first Count octets.
    template <size_t Count>
        requires(Count <= N)
    [[nodiscard]] constexpr auto first() const noexcept -> BasicProvenSpan<Octet, Count>
    {
        return part<0, Count>();
    }

    /// The last Count octets.
    template <size_t Count>
        requires(Count <= N)
    [[nodiscard]] constexpr auto last() const noexcept -> BasicProvenSpan<Octet, Count>
    {
        return part<N - Count, Count>();
    }

    /// The octets from Offset to the end.
    template <size_t Offset>
        requires(Offset <= N)
    [[nodiscard]] constexpr auto from() const noexcept -> BasicProvenSpan<Octet, N - Offset>
    {
        return part<Offset, N - Offset>();
    }

    /// The same octets as a span of the standard library, its length still in its type.
    [[nodiscard]] constexpr auto span() const noexcept -> std::span<Octet, N> { return std::span<Octet, N>{data_, N}; }

    /// The first of the N octets.
    [[nodiscard]] constexpr auto data() const noexcept -> Octet* { return data_; }

    /// N.
    [[nodiscard]] static constexpr auto size() noexcept -> size_t { return N; }

  private:
    template <typename OtherOctet, size_t M>
        requires std::same_as<std::remove_const_t<OtherOctet>, uint8_t>
    friend class BasicProvenSpan;

    /// Made only where N octets at `data` have been shown to be there.
    constexpr explicit BasicProvenSpan(Octet* const data) noexcept
        : data_{data}
    {}

    /// Made from a part of another proven span, whose length the compiler has tested.
    constexpr explicit BasicProvenSpan(std::span<Octet, N> const proven) noexcept
        : data_{proven.data()}
    {}

    Octet* data_;
};

/// All of an array that may be written.
template <size_t M>
BasicProvenSpan(std::array<uint8_t, M>&) -> BasicProvenSpan<uint8_t, M>;

/// All of an array that is only read.
template <size_t M>
BasicProvenSpan(std::array<uint8_t, M> const&) -> BasicProvenSpan<uint8_t const, M>;

/// A view of exactly N octets that are only read.
template <size_t N>
using ProvenSpan = BasicProvenSpan<uint8_t const, N>;

/// A view of exactly N octets that may be written.
template <size_t N>
using ProvenMutableSpan = BasicProvenSpan<uint8_t, N>;

namespace protocol {

/// The value the octets of a proven span hold.
///
/// The span is exactly as long as T, so there is nothing to test and nothing a caller must promise.
/// As with the other loads here, the octets are taken as they are: byte order belongs to the type.
///
/// @tparam T A plain type or a wire struct.
/// @param octets The octets of one T.
template <traits::LoadableValue T>
[[nodiscard]] auto load(ProvenSpan<sizeof(T)> const octets) noexcept -> T
{
    T value{};
    std::memcpy(&value, octets.data(), sizeof(T));
    return value;
}

/// A value's octets written to a proven span.
///
/// @tparam T A plain type or a wire struct.
/// @param octets Room for exactly one T.
/// @param value The value to write.
template <traits::LoadableValue T>
auto store(ProvenMutableSpan<sizeof(T)> const octets, T const& value) noexcept -> void
{
    std::memcpy(octets.data(), &value, sizeof(T));
}

}  // namespace protocol

}  // namespace statusbar
