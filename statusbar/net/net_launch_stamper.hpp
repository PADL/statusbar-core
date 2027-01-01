#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Launch times for one socket, on a typed clock.
///
/// A NIC in launch-time mode holds each frame until the time the frame
/// carries, and its queue is a FIFO: a frame handed in with a time earlier
/// than the frame before it holds back everything behind it. So the talker
/// keeps its launch times in commit order (Order), may check them again at the
/// kick that hands them to the NIC (KickCheck), and keeps them inside what the
/// NIC's queue reads a time against (Window). A Stamper is the three for one
/// socket.
///
/// Every time here is a time point of the launch clock, and every "none" is an
/// empty std::optional:
///
///   * the launch clock is a template parameter, because it is whichever clock
///     the NIC keeps: realtime::TaiClock, or the gPTP domain of its PHC;
///   * a frame with no departure, a clock read that failed and an untimed
///     frame are each an empty optional, never a time of zero;
///   * the caller is told the time: nothing here reads a clock;
///   * the difference of two times is elapsed(), held at the type's limits,
///     and a time moved by a duration is moved(), empty where it does not fit.
///
/// next(), stamp(), record(), withdraw(), kicked(), restart() and forget() run
/// on the real-time thread and do no allocation, no syscall and no locking.
/// The counters are atomic: any thread reads them.

#include "statusbar/params/params_required.hpp"
#include "statusbar/realtime/realtime_clock.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>

namespace statusbar::net::launch {

using realtime::Nanoseconds;

/// A clamp shorter than this is not counted. One packet time at 48 kHz with
/// six samples to the packet: a clamp below it is two senders committing in
/// one tick, not a frame that missed its slot.
inline constexpr Nanoseconds PACKET{125'000};

/// A time this far from the launch clock's reading is the clock having
/// stepped, not a frame that is early or late: far longer than any queue held
/// here, far shorter than a PTP lock acquiring or a domain change.
inline constexpr Nanoseconds STEP{1'000'000'000};

/// How far @p to lies past @p from, negative when it lies before it; held at
/// the limits of Nanoseconds where the difference does not fit.
template <typename TimeT>
[[nodiscard]] constexpr auto elapsed(TimeT const from, TimeT const to) noexcept -> Nanoseconds
{
    auto const fits = realtime::checked_subtract(to.time_since_epoch(), from.time_since_epoch());
    Nanoseconds const limit = (to >= from) ? Nanoseconds::max() : Nanoseconds::min();
    return fits.value_or(limit);
}

/// @p time moved later by @p by, or nothing where the sum does not fit.
template <typename TimeT>
[[nodiscard]] constexpr auto moved(TimeT const time, Nanoseconds const by) noexcept -> std::optional<TimeT>
{
    auto const sum = realtime::checked_add(time.time_since_epoch(), by);
    return sum ? std::optional{TimeT{*sum}} : std::nullopt;
}

/// @p most raised to @p seen where that is more. One writer.
inline auto raise(std::atomic<std::int64_t>& most, Nanoseconds const seen) noexcept -> void
{
    if (seen.count() > most.load(std::memory_order_relaxed)) {
        most.store(seen.count(), std::memory_order_relaxed);
    }
}

/// One frame at its commit, as the talker knows it.
template <typename ClockT>
struct Commit
{
    using time_point = typename ClockT::time_point;

    /// The departure wanted for the frame; none: the caller has none for it.
    params::Required<std::optional<time_point>> wanted;
    /// The launch clock as the caller read it for this commit; none: the read
    /// failed. It is what tells a stale frame from a clock that stepped.
    params::Required<std::optional<time_point>> now;
    /// The NIC's PHC where the launch clock maps it, for a frame with no
    /// reading under Window::restart_unclocked; none: not read. Only
    /// Stamper::stamp() looks at it.
    std::optional<time_point> phc{};
};

/// Whether the frame of @p commit has a departure and a reading, and the
/// departure is not before the reading: on time at its commit.
template <typename ClockT>
[[nodiscard]] constexpr auto on_time_at_commit(Commit<ClockT> const& commit) noexcept -> bool
{
    auto const& wanted = commit.wanted.value;
    auto const& now = commit.now.value;
    return wanted.has_value() && now.has_value() && (*wanted >= *now);
}

/// Launch times in commit order: never a time before the last one handed out,
/// unless the clock stepped back, with the counters that say how often the
/// rule had to act.
template <typename ClockT>
class Order
{
  public:
    using time_point = typename ClockT::time_point;

    /// The time to give the frame of @p commit: its departure, or the reading
    /// where it has none; never before the time last handed out, unless the
    /// clock stepped back. With no reading nothing is counted: a frame with no
    /// departure stays untimed (none) and leaves the ordering alone, one with
    /// a departure is held at the last time handed out.
    [[nodiscard]] auto next(Commit<ClockT> const& commit) noexcept -> std::optional<time_point>
    {
        before_ = last_;
        if (!commit.now.value) {
            return unclocked(commit.wanted.value);
        }
        time_point const now = *commit.now.value;
        note_lateness(commit.wanted.value, now);
        last_ = ordered(commit.wanted.value.value_or(now), now);
        return last_;
    }

    /// The frame the last next() timed was never committed: the ordering goes
    /// back to where it stood before that call. The counters keep what that
    /// call counted. Before the next next(); safe to call twice.
    auto withdraw() noexcept -> void { last_ = before_; }

    /// The ordering forgotten: no time handed out so far holds back a later
    /// frame. The counters are kept. Safe to call twice.
    auto restart() noexcept -> void
    {
        last_.reset();
        before_.reset();
    }

    /// Frames held at the previous time by more than PACKET.
    [[nodiscard]] auto clamped() const noexcept -> std::uint64_t { return clamped_.load(std::memory_order_relaxed); }
    /// The longest such hold.
    [[nodiscard]] auto max_clamp() const noexcept -> Nanoseconds { return Nanoseconds{max_clamp_.load(std::memory_order_relaxed)}; }
    /// Times the clock stepped back under the ordering.
    [[nodiscard]] auto steps() const noexcept -> std::uint64_t { return steps_.load(std::memory_order_relaxed); }
    /// Frames whose departure had passed when they were committed. Each keeps
    /// its time and is ordered like any other.
    [[nodiscard]] auto launched_late() const noexcept -> std::uint64_t { return late_.load(std::memory_order_relaxed); }
    /// The most a late frame's departure was behind the reading.
    [[nodiscard]] auto max_late() const noexcept -> Nanoseconds { return Nanoseconds{max_late_.load(std::memory_order_relaxed)}; }

    /// Zero the counters, keeping the ordering. Any thread.
    auto reset() noexcept -> void
    {
        clamped_.store(0, std::memory_order_relaxed);
        max_clamp_.store(0, std::memory_order_relaxed);
        steps_.store(0, std::memory_order_relaxed);
        late_.store(0, std::memory_order_relaxed);
        max_late_.store(0, std::memory_order_relaxed);
    }

  private:
    /// A commit with no reading: see next().
    [[nodiscard]] auto unclocked(std::optional<time_point> const wanted) noexcept -> std::optional<time_point>
    {
        if (!wanted) {
            return std::nullopt;
        }
        bool const held = last_.has_value() && (*wanted < *last_);
        last_ = held ? *last_ : *wanted;
        return last_;
    }

    /// @p asked, held at the last time handed out where it must be, with the
    /// counters moved on.
    [[nodiscard]] auto ordered(time_point const asked, time_point const now) noexcept -> time_point
    {
        if ((!last_) || (asked >= *last_)) {
            return asked;
        }
        if (elapsed(now, *last_) >= STEP) {
            return stepped(asked);
        }
        Nanoseconds const behind = elapsed(asked, *last_);
        if (behind > PACKET) {
            count_clamp(behind);
        }
        return *last_;
    }

    /// The clock, not the frame, went back: the ordering follows it. Withdrawn,
    /// the frame leaves no time on the new timescale to hold the next one at.
    [[nodiscard]] auto stepped(time_point const asked) noexcept -> time_point
    {
        steps_.fetch_add(1, std::memory_order_relaxed);
        before_.reset();
        return asked;
    }

    auto count_clamp(Nanoseconds const behind) noexcept -> void
    {
        clamped_.fetch_add(1, std::memory_order_relaxed);
        raise(max_clamp_, behind);
    }

    /// A frame committed after its departure is late, and counted with how far
    /// behind it was. STEP or more behind is the clock having stepped forward,
    /// and a frame with no departure has none to be late for.
    auto note_lateness(std::optional<time_point> const wanted, time_point const now) noexcept -> void
    {
        if ((!wanted) || (*wanted >= now)) {
            return;
        }
        Nanoseconds const behind = elapsed(*wanted, now);
        if (behind >= STEP) {
            return;
        }
        late_.fetch_add(1, std::memory_order_relaxed);
        raise(max_late_, behind);
    }

    /// Only the real-time thread touches these two.
    std::optional<time_point> last_{};    ///< the time last handed out; none: nothing holds a frame back
    std::optional<time_point> before_{};  ///< last_ before the last next(): what withdraw() restores

    std::atomic<std::uint64_t> clamped_{0};
    std::atomic<std::int64_t> max_clamp_{0};
    std::atomic<std::uint64_t> steps_{0};
    std::atomic<std::uint64_t> late_{0};
    std::atomic<std::int64_t> max_late_{0};
};

/// Counts the frames committed before their launch time but kicked to the NIC
/// after it (they leave untimed), for a talker that kicks once after a tick's
/// commits. Beside its Order: record() after each next(), withdraw() with it,
/// kicked() after a kick that went through.
template <typename ClockT>
class KickCheck
{
  public:
    using time_point = typename ClockT::time_point;

    /// Frames held between two kicks: a tick's on one socket. Past it a frame
    /// is counted by the first and last overflowing times alone.
    static constexpr std::size_t CAPACITY = 64;

    /// A frame given @p given by Order::next(@p commit) and committed: held
    /// for kicked() when it is timed and was on time at its commit (a frame
    /// late there is the order's to count, one with no reading nobody's).
    auto record(std::optional<time_point> const given, Commit<ClockT> const& commit) noexcept -> void
    {
        last_ = Held::none;
        if (given && on_time_at_commit(commit)) {
            hold(*given);
        }
    }

    /// The frame last recorded was never committed: forgotten if it was held.
    /// Before the next record(); safe to call twice.
    auto withdraw() noexcept -> void
    {
        if (last_ == Held::in_array) {
            --count_;
        } else if (last_ == Held::overflow) {
            --overflow_count_;
            overflow_last_ = overflow_before_;
        }
        last_ = Held::none;
    }

    /// Whether a frame is held for kicked(); without one a caller need not read its clock.
    [[nodiscard]] auto holding() const noexcept -> bool { return (count_ != 0) || (overflow_count_ != 0); }

    /// The frames held were handed to the NIC by a kick, and the launch clock
    /// read after it gave @p now: each whose time is before it by less than
    /// STEP counts late, then all are forgotten. No reading forgets them
    /// uncounted. Not for a kick refused or skipped: its frames wait for the
    /// next.
    auto kicked(std::optional<time_point> const now) noexcept -> void
    {
        if (now && holding()) {
            count_late(*now);
        }
        forget();
    }

    /// Forget the frames held, uncounted: they were handed over by no kick
    /// this talker made.
    auto forget() noexcept -> void
    {
        overflowed_.fetch_add(overflow_count_, std::memory_order_relaxed);
        count_ = 0;
        overflow_count_ = 0;
        last_ = Held::none;
    }

    /// Frames counted late at a kick (none of them counted by the order).
    [[nodiscard]] auto kicked_late() const noexcept -> std::uint64_t { return late_.load(std::memory_order_relaxed); }
    /// The most a frame late at a kick was behind it.
    [[nodiscard]] auto max_kicked_late() const noexcept -> Nanoseconds
    {
        return Nanoseconds{max_late_.load(std::memory_order_relaxed)};
    }
    /// Frames recorded past CAPACITY between two kicks.
    [[nodiscard]] auto overflowed() const noexcept -> std::uint64_t { return overflowed_.load(std::memory_order_relaxed); }

    /// Zero the counters, keeping the frames held. Any thread.
    auto reset() noexcept -> void
    {
        late_.store(0, std::memory_order_relaxed);
        max_late_.store(0, std::memory_order_relaxed);
        overflowed_.store(0, std::memory_order_relaxed);
    }

  private:
    /// What the last record() did with its frame, for withdraw().
    enum class Held : std::uint8_t
    {
        none,
        in_array,
        overflow,
    };

    auto hold(time_point const given) noexcept -> void
    {
        if (count_ == held_.size()) {
            hold_overflow(given);
            return;
        }
        held_[count_++] = given;
        last_ = Held::in_array;
    }

    /// Past CAPACITY: only the first and last times are kept, with the last's predecessor.
    auto hold_overflow(time_point const given) noexcept -> void
    {
        overflow_first_ = (overflow_count_++ == 0) ? given : overflow_first_;
        overflow_before_ = std::exchange(overflow_last_, given);
        last_ = Held::overflow;
    }

    /// How far @p time is behind @p now when that is late: zero for on time
    /// and for STEP or more behind (the clock stepped forward).
    [[nodiscard]] static auto late_by(time_point const time, time_point const now) noexcept -> Nanoseconds
    {
        Nanoseconds const behind = elapsed(time, now);
        bool const late = (behind > Nanoseconds{0}) && (behind < STEP);
        return late ? behind : Nanoseconds{0};
    }

    /// kicked()'s count: each held time on its own, so a clock step between
    /// the commit and the kick counts nothing.
    auto count_late(time_point const now) noexcept -> void
    {
        std::uint64_t late = 0;
        Nanoseconds most{0};
        for (time_point const time : std::span{held_}.first(count_)) {
            Nanoseconds const behind = late_by(time, now);
            late += (behind != Nanoseconds{0}) ? 1U : 0U;
            most = std::max(most, behind);
        }
        late += overflow_late(now, most);
        add_late(late, most);
    }

    /// The overflow's late frames: all when its first and last times are both
    /// late, none when neither is, and one when only one is (a lower bound:
    /// the times between are not kept). @p most rises to the larger lateness.
    [[nodiscard]] auto overflow_late(time_point const now, Nanoseconds& most) const noexcept -> std::uint64_t
    {
        if (overflow_count_ == 0) {
            return 0;
        }
        Nanoseconds const first = late_by(overflow_first_, now);
        Nanoseconds const last = late_by(overflow_last_, now);
        most = std::max({most, first, last});
        return late_in_range(first != Nanoseconds{0}, last != Nanoseconds{0});
    }

    /// The overflow's count when its first and last times are late as given.
    [[nodiscard]] auto late_in_range(bool const first_late, bool const last_late) const noexcept -> std::uint64_t
    {
        if (first_late && last_late) {
            return overflow_count_;
        }
        return (first_late || last_late) ? 1U : 0U;
    }

    auto add_late(std::uint64_t const late, Nanoseconds const most) noexcept -> void
    {
        if (late == 0) {
            return;
        }
        late_.fetch_add(late, std::memory_order_relaxed);
        raise(max_late_, most);
    }

    /// Real-time thread only: the frames held since the last kick, and the overflow's range.
    std::array<time_point, CAPACITY> held_{};
    std::size_t count_{0};
    std::uint64_t overflow_count_{0};
    time_point overflow_first_{};
    time_point overflow_last_{};
    time_point overflow_before_{};  ///< overflow_last_ before the last overflow, for withdraw()
    Held last_{Held::none};

    std::atomic<std::uint64_t> late_{0};
    std::atomic<std::int64_t> max_late_{0};
    std::atomic<std::uint64_t> overflowed_{0};
};

/// What a NIC's launch-time queue reads a launch time against, as the caller
/// knows it for its driver. The defaults, no horizon and every frame timed,
/// suit a FIFO that needs every frame timed.
struct Window
{
    /// How far past the reading a launch time may lie; none for no limit. A
    /// frame timed further ahead is withdrawn and counted
    /// (Stamper::out_of_window()); it goes untimed with send_untimed, and a
    /// caller without send_untimed drops it. Set, it is more than zero.
    std::optional<Nanoseconds> horizon{};
    /// The NIC sends an untimed frame at once, behind the frames before it: a
    /// frame with no departure or no reading, or late at its commit, goes
    /// untimed.
    bool send_untimed{false};
    /// Without send_untimed, a frame with no departure is stamped this far
    /// past the reading, so the NIC never fetches it behind its time; zero,
    /// the default: at the reading. Never negative.
    Nanoseconds untimed_lead{0};
    /// A frame with no reading is never timed by its departure: untimed with
    /// send_untimed, else stamped untimed_lead (more than zero) past the PHC
    /// reading its commit carries, else refused; the first of a run restarts
    /// the order and the kick check. Off, the default: held at the last time.
    bool restart_unclocked{false};

    /// Whether a frame with no reading is stamped past the PHC reading its
    /// commit carries: restart_unclocked, no send_untimed, a lead.
    [[nodiscard]] constexpr auto stamps_past_phc() const noexcept -> bool
    {
        bool const has_lead = untimed_lead > Nanoseconds{0};
        return restart_unclocked && (!send_untimed) && has_lead;
    }

    /// Whether the durations are ones a Stamper takes: a horizon, where set,
    /// more than zero, and a lead not negative.
    [[nodiscard]] constexpr auto valid() const noexcept -> bool
    {
        bool const horizon_ok = (!horizon) || (*horizon > Nanoseconds{0});
        return horizon_ok && (untimed_lead >= Nanoseconds{0});
    }

    auto operator==(Window const&) const noexcept -> bool = default;
};

/// Whether @p window sends the frame of @p commit at once, untimed and outside
/// the order: send_untimed, and the frame has no departure or no reading.
template <typename ClockT>
[[nodiscard]] constexpr auto sent_at_once(Window const& window, Commit<ClockT> const& commit) noexcept -> bool
{
    bool const unplaced = (!commit.wanted.value) || (!commit.now.value);
    return window.send_untimed && unplaced;
}

/// Whether the frame of @p commit is given a departure the untimed lead of
/// @p window past its reading: no departure, a reading, a lead.
template <typename ClockT>
[[nodiscard]] constexpr auto led(Window const& window, Commit<ClockT> const& commit) noexcept -> bool
{
    bool const has_lead = window.untimed_lead > Nanoseconds{0};
    return (!commit.wanted.value) && commit.now.value.has_value() && has_lead;
}

/// The launch time Stamper::stamp() gives a frame.
template <typename ClockT>
struct Stamp
{
    std::optional<typename ClockT::time_point> time{};  ///< none: untimed
    bool ordered{false};                                ///< in the order: withdraw() it if not committed
    bool outside{false};                                ///< refused by the window; not ordered
};

/// What a TX kick did with the frames committed before it (Stamper::kicked()).
enum class Kick : std::uint8_t
{
    accepted,     ///< the kernel accepted it: the frames are the NIC's
    refused,      ///< refused or skipped: the frames wait for the next kick
    busy_polled,  ///< none made: a zero-copy queue's NAPI thread sends them
};

/// One socket's launch times: its Order, the KickCheck beside it when late at
/// the kick is checked, and the NIC's Window. With neither (the defaults)
/// stamp() gives what Order::next() does. The setters before the real-time
/// thread runs.
template <typename ClockT>
class Stamper
{
  public:
    using time_point = typename ClockT::time_point;

    /// Frames on time at their commit are checked again at the kick when
    /// @p on; off by default. The frames held are forgotten.
    auto set_late_at_kick(bool const on) noexcept -> void
    {
        late_at_kick_ = on;
        kick_check_.forget();
    }
    /// Whether frames are checked at the kick.
    [[nodiscard]] auto late_at_kick() const noexcept -> bool { return late_at_kick_; }

    /// The NIC's window from the next stamp(). False, and the window in force
    /// kept, where @p window is not valid().
    [[nodiscard]] auto set_window(Window const& window) noexcept -> bool
    {
        if (!window.valid()) {
            return false;
        }
        window_ = window;
        return true;
    }
    /// The window in force.
    [[nodiscard]] auto window() const noexcept -> Window const& { return window_; }

    /// Order::next(@p commit), recorded for the kick when it is checked; no window.
    [[nodiscard]] auto next(Commit<ClockT> const& commit) noexcept -> std::optional<time_point>
    {
        auto const given = order_.next(commit);
        if (late_at_kick_) {
            kick_check_.record(given, commit);
        }
        withdrawable_ = true;
        return given;
    }

    /// next(@p commit) kept inside the window: untimed and unordered where
    /// send_untimed sends a frame with no departure or reading at once; else
    /// such a frame with a reading wanted the untimed lead past it; past the
    /// horizon withdrawn, counted and untimed (outside); late at the commit
    /// with send_untimed, ordered but untimed; with no reading under
    /// restart_unclocked, stamped over the commit's PHC reading or refused.
    [[nodiscard]] auto stamp(Commit<ClockT> const& commit) noexcept -> Stamp<ClockT>
    {
        if ((!commit.now.value) && window_.restart_unclocked) {
            return unclocked(commit.phc);
        }
        unclocked_run_ = false;
        if (sent_at_once(window_, commit)) {
            withdrawable_ = false;
            return {};
        }
        auto const given = next(in_window(commit));
        if ((!commit.now.value) || (!given)) {
            return {.time = given, .ordered = true};
        }
        return windowed(*given, *commit.now.value);
    }

    /// The frame last timed was never committed: removed from the order and
    /// the kick check. Nothing after a stamp that was not ordered; safe to
    /// call twice.
    auto withdraw() noexcept -> void
    {
        if (std::exchange(withdrawable_, false)) {
            order_.withdraw();
            kick_check_.withdraw();
        }
    }

    /// Whether kicked(@p kick, now) counts by its reading: the kick was
    /// accepted and a frame is held. Otherwise the caller need not read its
    /// clock for it.
    [[nodiscard]] auto wants_kick_time(Kick const kick) const noexcept -> bool
    {
        return (kick == Kick::accepted) && kick_check_.holding();
    }

    /// After a TX @p kick: accepted, with a frame held, the frames late by
    /// @p now (the launch clock read after the kick; none: the read failed or
    /// was not made) are counted; refused, the frames wait for the next;
    /// busy_polled, they are forgotten uncounted.
    auto kicked(Kick const kick, std::optional<time_point> const now) noexcept -> void
    {
        if (kick == Kick::busy_polled) {
            kick_check_.forget();
            return;
        }
        if (wants_kick_time(kick)) {
            kick_check_.kicked(now);
        }
    }

    /// Forget the frames held, uncounted: they were handed over by no kick
    /// this caller made.
    auto forget() noexcept -> void { kick_check_.forget(); }

    /// The ordering's counters.
    [[nodiscard]] auto order() const noexcept -> Order<ClockT> const& { return order_; }
    /// The kick check's counters (none unless late at the kick is checked).
    [[nodiscard]] auto kick_check() const noexcept -> KickCheck<ClockT> const& { return kick_check_; }
    /// Frames whose time lay past the window's horizon.
    [[nodiscard]] auto out_of_window() const noexcept -> std::uint64_t { return out_of_window_.load(std::memory_order_relaxed); }
    /// Frames refused for want of a reading (restart_unclocked without send_untimed).
    [[nodiscard]] auto refused_unclocked() const noexcept -> std::uint64_t
    {
        return refused_unclocked_.load(std::memory_order_relaxed);
    }
    /// Frames sent untimed for want of a reading (restart_unclocked with
    /// send_untimed, or stamped the untimed lead past the commit's PHC reading).
    [[nodiscard]] auto untimed_unclocked() const noexcept -> std::uint64_t
    {
        return untimed_unclocked_.load(std::memory_order_relaxed);
    }
    /// Runs of frames with no reading (restart_unclocked): each restarted the order and the kick check once.
    [[nodiscard]] auto unclocked_runs() const noexcept -> std::uint64_t { return unclocked_runs_.load(std::memory_order_relaxed); }
    /// How many times reset() ran, never zeroed: a reader of the counters tells a reset from a count that moved.
    [[nodiscard]] auto resets() const noexcept -> std::uint64_t { return resets_.load(std::memory_order_relaxed); }

    /// Zero every counter, keeping the ordering and the frames held. Any thread.
    auto reset() noexcept -> void
    {
        order_.reset();
        kick_check_.reset();
        out_of_window_.store(0, std::memory_order_relaxed);
        reset_unclocked();
        resets_.fetch_add(1, std::memory_order_relaxed);
    }

  private:
    /// The counts of frames with no reading, and of their runs, zeroed.
    auto reset_unclocked() noexcept -> void
    {
        refused_unclocked_.store(0, std::memory_order_relaxed);
        untimed_unclocked_.store(0, std::memory_order_relaxed);
        unclocked_runs_.store(0, std::memory_order_relaxed);
    }

    /// A frame with no reading under restart_unclocked: the ordering and the
    /// kick check started again at the first of a run, then the frame stamped
    /// past @p phc where the window does that and there is one, else untimed
    /// with send_untimed, else refused (outside); counted.
    [[nodiscard]] auto unclocked(std::optional<time_point> const phc) noexcept -> Stamp<ClockT>
    {
        if (!std::exchange(unclocked_run_, true)) {
            restart_run();
        }
        if (phc && window_.stamps_past_phc()) {
            return past_phc(*phc);
        }
        withdrawable_ = false;
        bool const untimed = window_.send_untimed;
        (untimed ? untimed_unclocked_ : refused_unclocked_).fetch_add(1, std::memory_order_relaxed);
        return {.outside = !untimed};
    }

    /// A frame with no reading stamped the untimed lead past @p phc: ordered,
    /// and inside the horizon or refused; counted. A lead that does not fit
    /// past @p phc stamps at it.
    [[nodiscard]] auto past_phc(time_point const phc) noexcept -> Stamp<ClockT>
    {
        time_point const wanted = moved(phc, window_.untimed_lead).value_or(phc);
        auto const given = next({.wanted = wanted, .now = phc});
        auto const stamp = windowed(given.value_or(phc), phc);
        (stamp.outside ? refused_unclocked_ : untimed_unclocked_).fetch_add(1, std::memory_order_relaxed);
        return stamp;
    }

    /// A run of frames with no reading begun: no time handed out or held for the kick before it counts after it.
    auto restart_run() noexcept -> void
    {
        order_.restart();
        kick_check_.forget();
        unclocked_runs_.fetch_add(1, std::memory_order_relaxed);
    }

    /// @p commit, its frame given a departure the window's untimed lead past
    /// its reading where led() says so. A lead that does not fit leaves it at
    /// the reading.
    [[nodiscard]] auto in_window(Commit<ClockT> const& commit) const noexcept -> Commit<ClockT>
    {
        if (!led(window_, commit)) {
            return commit;
        }
        time_point const now = *commit.now.value;
        return {.wanted = moved(now, window_.untimed_lead).value_or(now), .now = now, .phc = commit.phc};
    }

    /// @p given against the window at @p now.
    [[nodiscard]] auto windowed(time_point const given, time_point const now) noexcept -> Stamp<ClockT>
    {
        if (window_.horizon && (elapsed(now, given) > *window_.horizon)) {
            withdraw();  // its time holds back no later frame
            out_of_window_.fetch_add(1, std::memory_order_relaxed);
            return {.outside = true};
        }
        bool const late = (given < now) && window_.send_untimed;  // counted late by the order
        return {.time = late ? std::nullopt : std::optional{given}, .ordered = true};
    }

    Order<ClockT> order_;
    KickCheck<ClockT> kick_check_;
    Window window_{};
    bool late_at_kick_{false};
    bool withdrawable_{false};   ///< the last stamp is in the order: withdraw() removes it
    bool unclocked_run_{false};  ///< the last stamp had no reading (restart_unclocked): its run restarted the order
    std::atomic<std::uint64_t> out_of_window_{0};
    std::atomic<std::uint64_t> refused_unclocked_{0};
    std::atomic<std::uint64_t> untimed_unclocked_{0};
    std::atomic<std::uint64_t> unclocked_runs_{0};
    std::atomic<std::uint64_t> resets_{0};
};

}  // namespace statusbar::net::launch
