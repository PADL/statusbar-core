#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// When something happened, told by two reads of CLOCK_MONOTONIC_RAW around
/// it; a value read that way; and a reading of a clock paired with RAW that
/// way.
///
/// A read takes time, and the thread that makes it can be put aside in the
/// middle of it. What was read then belongs to an instant somewhere between
/// the moment before the read and the moment after, and one read alone
/// cannot say where. Two reads of RAW around it can: it belongs to their
/// middle, give or take half their distance.
///
/// - raw_between() is that bracket alone: the RAW instant of whatever lay
///   between two RAW reads, with half the bracket as its accuracy. A thread
///   that was put aside in between shows as a wide accuracy, not as a time
///   that is quietly late.
/// - RawSample<Value> is a value with that instant. take_raw_sample() and
///   read_raw_sample() make the reads.
///   Asked for more than one try, they keep the value with the narrowest
///   bracket, so one interrupted read costs nothing. The number of tries is
///   fixed by the caller: there is no loop that waits for a good one.
/// - ClockSample<Clock> is a RawSample of a clock's time_point with how
///   well that clock is known added (clock_sample_of()): its accuracy is
///   the clock's own there plus half the bracket. It is what a line from
///   RAW to that clock is anchored on. clock_sample_between(),
///   take_clock_sample() and read_clock_sample() are the three steps in
///   one.
///
/// A caller that cannot use a wide sample refuses it with
/// BoundedTime::within().

#include "statusbar/realtime/realtime_clock.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <type_traits>

namespace statusbar::realtime {

/// Told form: the CLOCK_MONOTONIC_RAW instant of something that happened
/// between two readings of that clock. It is the middle of the two, and its
/// accuracy is half their distance, rounded up. Two readings that are the
/// same instant give that instant exactly. A bracket that runs backwards,
/// or that does not fit, gives @p before and claims no accuracy.
/// @param before The CLOCK_MONOTONIC_RAW reading taken first
/// @param after The CLOCK_MONOTONIC_RAW reading taken last
[[nodiscard]] constexpr auto raw_between(
    MonotonicRawClock::time_point const before, MonotonicRawClock::time_point const after) noexcept
    -> BoundedTime<MonotonicRawClock>
{
    std::optional<Nanoseconds> const bracket = checked_subtract(after.time_since_epoch(), before.time_since_epoch());
    if ((!bracket) || (*bracket < Nanoseconds::zero()) || (*bracket == Nanoseconds::max())) {
        return {.time = before, .accuracy = UNBOUNDED_ACCURACY};
    }
    Nanoseconds const half = (*bracket + Nanoseconds{1}) / 2;
    return {.time = before + half, .accuracy = half};
}

/// A value that was read, and the CLOCK_MONOTONIC_RAW instant it belongs
/// to.
/// @tparam ValueT The type the read returns
template <typename ValueT>
struct RawSample
{
    using value_type = ValueT;

    /// The RAW instant the value belongs to, known to half the bracket
    BoundedTime<MonotonicRawClock> when{};

    /// What was read
    ValueT value{};

    auto operator==(RawSample const&) const -> bool = default;
};

/// Told form: a value read between two readings of CLOCK_MONOTONIC_RAW. It
/// belongs to raw_between() of the two.
/// @param before The CLOCK_MONOTONIC_RAW reading taken first
/// @param value What was read between the two
/// @param after The CLOCK_MONOTONIC_RAW reading taken last
template <typename ValueT>
[[nodiscard]] constexpr auto raw_sample_between(
    MonotonicRawClock::time_point const before, ValueT const& value, MonotonicRawClock::time_point const after) -> RawSample<ValueT>
{
    return {.when = raw_between(before, after), .value = value};
}

/// The better of two samples: the one with the narrower bracket, and
/// @p later when the two are as narrow. A bracket that claims nothing loses
/// to any that claims something.
template <typename ValueT>
[[nodiscard]] constexpr auto better_sample(RawSample<ValueT> const& earlier, RawSample<ValueT> const& later) -> RawSample<ValueT>
{
    return (earlier.when.accuracy < later.when.accuracy) ? earlier : later;
}

namespace detail {

/// One read of the value and the RAW read after it, bracketed from
/// @p last_raw, which becomes that RAW read: the read that ends one bracket
/// begins the next.
template <typename ReadRaw, typename Read>
[[nodiscard]] auto bracketed_read(ReadRaw& read_raw, Read& read, MonotonicRawClock::time_point& last_raw)
    -> RawSample<std::decay_t<std::invoke_result_t<Read&>>>
{
    auto const value = read();
    MonotonicRawClock::time_point const after = read_raw();
    auto const sample = raw_sample_between(last_raw, value, after);
    last_raw = after;
    return sample;
}

}  // namespace detail

/// A sample made with the caller's own two reads: @p read_raw for CLOCK_MONOTONIC_RAW and @p read for the value. It
/// reads RAW, then the value and RAW again @p tries times, and returns the
/// sample with the narrowest bracket (better_sample()). That is
/// 2 * tries + 1 reads, and one sample is still taken when @p tries is 0.
/// @param read_raw Returns a MonotonicRawClock::time_point
/// @param read Returns the value
/// @param tries How many reads of the value to choose from
template <typename ReadRaw, typename Read>
[[nodiscard]] auto take_raw_sample(ReadRaw&& read_raw, Read&& read, uint32_t const tries = 1)
    -> RawSample<std::decay_t<std::invoke_result_t<Read&>>>
{
    MonotonicRawClock::time_point last_raw = read_raw();
    auto best = detail::bracketed_read(read_raw, read, last_raw);
    for (uint32_t taken = 1; taken < tries; ++taken) {
        best = better_sample(best, detail::bracketed_read(read_raw, read, last_raw));
    }
    return best;
}

/// Asking form, for the owner of a tick: take_raw_sample() with
/// read_monotonic_raw(). It reads a clock, so it is an edge: what it
/// returns is told to everything after it.
/// @param read Returns the value
/// @param tries How many reads of the value to choose from
template <typename Read>
[[nodiscard]] auto read_raw_sample(Read&& read, uint32_t const tries = 1) -> RawSample<std::decay_t<std::invoke_result_t<Read&>>>
{
    return take_raw_sample([]() noexcept { return read_monotonic_raw(); }, read, tries);
}

/// A reading of a clock and the CLOCK_MONOTONIC_RAW instant it belongs to.
/// @tparam ClockT The clock that was read
template <ClockType ClockT>
struct ClockSample
{
    using clock_type = ClockT;

    /// The RAW instant the reading belongs to
    MonotonicRawClock::time_point raw{};

    /// What the clock read then, how well that is known, and on which of
    /// the clock's timelines
    BoundedTime<ClockT> reading{};

    auto operator==(ClockSample const&) const noexcept -> bool = default;
};

/// Told form: a sampled reading of a clock, with how well the clock is
/// known. Half the bracket is added to the clock's own accuracy at the
/// sample's instant. A sample whose bracket claims nothing gives a reading
/// that claims nothing.
/// @param sample The clock's time_point and the RAW instant it belongs to
/// @param quality How well the clock is known
template <ClockType ClockT>
[[nodiscard]] constexpr auto clock_sample_of(
    RawSample<std::chrono::time_point<ClockT, Nanoseconds>> const& sample, ClockQuality const& quality) noexcept
    -> ClockSample<ClockT>
{
    return {
        .raw = sample.when.time,
        .reading = {
            .time = sample.value,
            .accuracy = detail::add_accuracy(quality.uncertainty(sample.when.time), sample.when.accuracy),
            .epoch = quality.epoch}};
}

/// Told form: a reading of a clock taken between two readings of
/// CLOCK_MONOTONIC_RAW. The reading belongs to the middle of the two
/// (raw_between()), and half their distance is added to how well the clock
/// is known there. A bracket that runs backwards, or that does not fit,
/// pairs the reading with @p before and claims no accuracy.
/// @param before The CLOCK_MONOTONIC_RAW reading taken first
/// @param reading The reading of the clock taken between the two
/// @param after The CLOCK_MONOTONIC_RAW reading taken last
/// @param quality How well the clock is known
template <ClockType ClockT>
[[nodiscard]] constexpr auto clock_sample_between(
    MonotonicRawClock::time_point const before,
    std::chrono::time_point<ClockT, Nanoseconds> const reading,
    MonotonicRawClock::time_point const after,
    ClockQuality const& quality) noexcept -> ClockSample<ClockT>
{
    return clock_sample_of(raw_sample_between(before, reading, after), quality);
}

/// A sample of a clock, made with the caller's own two ways to read:
/// take_raw_sample() of the clock's time_point, with how well the clock is
/// known (clock_sample_of()).
/// @param read_raw Returns a MonotonicRawClock::time_point
/// @param read Returns the clock's time_point
/// @param quality How well the clock is known
/// @param tries How many readings of the clock to choose from
template <typename ReadRaw, typename Read>
[[nodiscard]] auto take_clock_sample(ReadRaw&& read_raw, Read&& read, ClockQuality const& quality, uint32_t const tries = 1)
{
    return clock_sample_of(take_raw_sample(read_raw, read, tries), quality);
}

/// Asking form, for the owner of a tick: take_clock_sample() with
/// read_monotonic_raw(). It reads clocks, so it is an edge: what it returns
/// is told to everything after it.
/// @param read Returns the clock's time_point
/// @param quality How well the clock is known
/// @param tries How many readings of the clock to choose from
template <typename Read>
[[nodiscard]] auto read_clock_sample(Read&& read, ClockQuality const& quality, uint32_t const tries = 1)
{
    return clock_sample_of(read_raw_sample(read, tries), quality);
}

}  // namespace statusbar::realtime
