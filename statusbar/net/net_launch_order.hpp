#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// Launch times in commit order, and the TAI clock they are read against.
///
/// A NIC in launch-time mode (an offloaded `etf`, see net_tc_launch_time.hpp)
/// holds each frame until the time the frame carries. The queue behind it is
/// still a FIFO: the hardware does not reorder, it waits. So a frame handed in
/// with a time *earlier* than the frame before it does not go out early — it
/// goes out at its turn, and everything queued behind it waits for the earlier
/// time to pass. On igc a single frame with a stale time therefore stalls the
/// queue rather than being dropped or sent late on its own.
///
/// That makes "never hand out a time before the last one" a property the
/// talker must maintain, not something the driver will fix. `LaunchOrder` is
/// that one rule, plus the counters that say how often it had to intervene:
///
///   * a clamp of less than one packet is two senders committing in the same
///     tick, which is ordinary;
///   * a longer clamp is a frame that missed its slot, which is worth seeing;
///   * a jump backwards of a second or more is the *clock* moving, not a late
///     frame, so the ordering follows it instead of stalling the talker for
///     the length of the step;
///   * a frame whose wanted time had already passed when it was committed is
///     late: it keeps its time (the NIC sends it at once) and is counted, so
///     a talker that runs behind its own departures is visible as such.
///
/// A talker that commits a tick's frames and hands them to the NIC in one kick
/// after them also has a frame leave untimed when the kick, not the commit, is
/// after its time: `LaunchKickCheck`, beside the order, counts those.
/// `LaunchStamper` is the two together, kept inside a NIC's `LaunchWindow`.
///
/// `next()` and `withdraw()` run on the real-time thread and do no allocation,
/// no syscall and no locking. The counters are atomic because a soak test
/// reads them from another thread while it runs.

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <span>
#include <type_traits>
#include <utility>

namespace statusbar::net {

/// CLOCK_TAI now, in nanoseconds since the epoch.
///
/// TAI and not CLOCK_REALTIME: a launch time is compared against the clock the
/// NIC keeps, which gPTP drives, and TAI has no leap second to step over. A
/// host whose `CLOCK_TAI` offset was never set reads the same as
/// `CLOCK_REALTIME`, which is wrong by the current 37 seconds — that is a
/// configuration fault (`adjtimex`, or a PTP daemon that sets it), and it is
/// visible as every frame being refused by the NIC as too far in the past.
///
/// A host with no TAI clock at all - Darwin - answers CLOCK_REALTIME plus the
/// TAI-UTC offset, 37 s since 2017 and unchanged by any leap second since.
/// No NIC takes a launch time from such a host; the value is for the
/// LaunchOrder logic and its tests, which build everywhere.
[[nodiscard]] inline auto tai_now_ns() noexcept -> std::uint64_t
{
    timespec now{};
#if defined(CLOCK_TAI)
    if (::clock_gettime(CLOCK_TAI, &now) != 0) {
        return 0;
    }
#else
    constexpr std::int64_t TaiMinusUtcSeconds = 37;
    if (::clock_gettime(CLOCK_REALTIME, &now) != 0) {
        return 0;
    }
    now.tv_sec += TaiMinusUtcSeconds;
#endif
    return (static_cast<std::uint64_t>(now.tv_sec) * 1'000'000'000ULL) + static_cast<std::uint64_t>(now.tv_nsec);
}

/// The sending NIC's PHC read through @p phc, for a NIC that reads launch
/// times in its PHC's time rather than CLOCK_TAI's (AF_XDP TX metadata, the
/// kernel's xsk-tx-metadata.rst: the launch time is "in the NIC's PHC time").
/// @p phc is a nullable callable - a ClockFn, a std::function, a lambda - and
/// is read once; 0 without a clock or when the read is not a positive count,
/// which is what tai_now_ns() answers on a failed read, so LaunchOrder::next()
/// treats the commit as unclocked and the caller sends untimed.
template <typename Clock>
[[nodiscard]] auto phc_now_ns(Clock const& phc) noexcept -> std::uint64_t
{
    if constexpr (std::is_constructible_v<bool, Clock const&>) {
        if (!static_cast<bool>(phc)) {
            return 0;  // no clock: a lambda is always one, a ClockFn may be empty
        }
    }
    auto const now = phc();
    return now > 0 ? static_cast<std::uint64_t>(now) : 0;
}

/// Hands out launch times that never go backwards, and counts when it had to
/// hold one.
class LaunchOrder
{
  public:
    /// A clamp shorter than this is not counted. One packet time at 48 kHz
    /// with six samples to the packet: the shortest packet a talker in this tree
    /// sends, so a clamp below it means two senders in one tick rather than a
    /// frame that missed its slot.
    static constexpr std::uint64_t PACKET_NS = 125'000;

    /// The last time handed out standing this far ahead of `now` is the
    /// clock having stepped back under the ordering, not a late frame. One
    /// second is far longer than any queue this holds and far shorter than a
    /// PTP lock acquiring or a domain change. A wanted time that far behind
    /// with `now` where it was is a stale frame - a talker that stalled and
    /// then committed the departures it had queued - and is held like any
    /// other, or the FIFO would stall behind every one of them.
    static constexpr std::uint64_t STEP_NS = 1'000'000'000;

    /// The time to give a frame whose departure is @p wanted_ns, or @p now_ns
    /// when @p wanted_ns is 0 (the caller has no departure for it). Never
    /// before the time last handed out, unless the clock stepped back.
    ///
    /// @param now_ns The launch-time clock as the caller read it for this
    ///        commit: it is what tells a stale frame from a clock that
    ///        stepped. Told, not asked (see "told the time"): a nanosecond
    ///        count like @p wanted_ns, because the clock is whichever one
    ///        the NIC keeps - CLOCK_TAI, or a PHC - and no one clock tag
    ///        names both. 0 is a failed read (`tai_now_ns` and a PHC read
    ///        both answer 0 then), not a time: see unclocked().
    [[nodiscard]] auto next(std::uint64_t const wanted_ns, std::uint64_t const now_ns) noexcept -> std::uint64_t
    {
        before_ns_ = last_ns_;
        if (now_ns == 0) {
            return unclocked(wanted_ns);
        }
        note_lateness(wanted_ns, now_ns);
        last_ns_ = ordered(wanted_ns == 0 ? now_ns : wanted_ns, now_ns);
        return last_ns_;
    }

    /// The frame the last next() timed was never committed (the talker's ring
    /// refused it): the ordering goes back to where it stood before that call,
    /// so the refused time holds back no later frame. The counters keep what
    /// that call counted. Real-time thread, before the next next(); safe to
    /// call twice.
    auto withdraw() noexcept -> void { last_ns_ = before_ns_; }

    /// The ordering forgotten: no time handed out so far holds back a later
    /// frame (a clock that may have stepped, with no reading to tell by how
    /// much). The counters are kept: steps() counts only steps a reading
    /// showed. Real-time thread; safe to call twice.
    auto restart() noexcept -> void
    {
        last_ns_ = 0;
        before_ns_ = 0;
    }

    /// next(wanted_ns, now()) for a caller that holds a clock rather than a
    /// time, e.g. `tai_now_ns`; the clock is read once per call.
    template <typename Now>
        requires std::is_invocable_r_v<std::uint64_t, Now const&>
    [[nodiscard]] auto next(std::uint64_t const wanted_ns, Now const& now) noexcept -> std::uint64_t
    {
        return next(wanted_ns, now());
    }

    /// Frames held at the previous time by more than one packet.
    [[nodiscard]] auto clamped() const noexcept -> std::uint64_t { return clamped_.load(std::memory_order_relaxed); }

    /// The largest such hold, in nanoseconds.
    [[nodiscard]] auto max_clamp_ns() const noexcept -> std::uint64_t { return max_clamp_ns_.load(std::memory_order_relaxed); }

    /// Times the clock stepped backwards under us.
    [[nodiscard]] auto steps() const noexcept -> std::uint64_t { return steps_.load(std::memory_order_relaxed); }

    /// Frames whose wanted time had already passed when they were committed.
    /// Each keeps that time and is ordered like any other; the count is the
    /// talker running behind its own departures, which no clamp shows.
    [[nodiscard]] auto launched_late() const noexcept -> std::uint64_t { return late_.load(std::memory_order_relaxed); }

    /// The most a late frame's wanted time was behind `now`, in nanoseconds.
    [[nodiscard]] auto max_late_ns() const noexcept -> std::uint64_t { return max_late_ns_.load(std::memory_order_relaxed); }

    /// Zero the counters. The ordering itself is kept, so this is safe to call
    /// on a live socket.
    auto reset() noexcept -> void
    {
        clamped_.store(0, std::memory_order_relaxed);
        max_clamp_ns_.store(0, std::memory_order_relaxed);
        steps_.store(0, std::memory_order_relaxed);
        late_.store(0, std::memory_order_relaxed);
        max_late_ns_.store(0, std::memory_order_relaxed);
    }

  private:
    /// The commit whose clock read failed. Without a `now` nothing can tell
    /// a stale frame from a clock that stepped, so nothing is counted and no
    /// time is invented: an untimed frame stays untimed (0, which the NIC
    /// sends at once) and leaves the ordering alone; a timed frame is held at
    /// the last time handed out, so it cannot launch ahead of the frames
    /// already queued. (Before this a 0 `now` read as the clock having
    /// stepped back a whole epoch: any earlier time went through as asked,
    /// the ordering followed it down, and steps() counted a step that never
    /// happened.)
    [[nodiscard]] auto unclocked(std::uint64_t const wanted_ns) noexcept -> std::uint64_t
    {
        if (wanted_ns == 0) {
            return 0;
        }
        std::uint64_t const given = wanted_ns < last_ns_ ? last_ns_ : wanted_ns;
        last_ns_ = given;
        return given;
    }

    /// @p asked, held at the last time handed out where it must be, with the
    /// counters moved on.
    [[nodiscard]] auto ordered(std::uint64_t const asked, std::uint64_t const now_ns) noexcept -> std::uint64_t
    {
        if (asked >= last_ns_) {
            return asked;
        }
        if (last_ns_ >= (now_ns + STEP_NS)) {
            // The clock, not the frame, went back: follow it. Withdrawn, the
            // frame leaves no time on the new timescale to hold the next one at.
            steps_.fetch_add(1, std::memory_order_relaxed);
            before_ns_ = 0;
            return asked;
        }
        std::uint64_t const behind = last_ns_ - asked;
        if (behind > PACKET_NS) {
            count_clamp(behind);
        }
        return last_ns_;
    }

    auto count_clamp(std::uint64_t const behind) noexcept -> void
    {
        clamped_.fetch_add(1, std::memory_order_relaxed);
        if (behind > max_clamp_ns_.load(std::memory_order_relaxed)) {
            max_clamp_ns_.store(behind, std::memory_order_relaxed);
        }
    }

    /// A timed frame committed after its wanted time is late, and counted
    /// with how far behind it was. A second or more behind is the clock
    /// having stepped forward, not a frame that missed its slot, and is left
    /// to steps(); an untimed frame has no time to be late for. Only called
    /// with a real `now`: a failed clock read (0) counts nothing, see
    /// unclocked().
    auto note_lateness(std::uint64_t const wanted_ns, std::uint64_t const now_ns) noexcept -> void
    {
        if ((wanted_ns == 0) || (wanted_ns >= now_ns)) {
            return;
        }
        std::uint64_t const behind = now_ns - wanted_ns;
        if (behind >= STEP_NS) {
            return;
        }
        late_.fetch_add(1, std::memory_order_relaxed);
        if (behind > max_late_ns_.load(std::memory_order_relaxed)) {
            max_late_ns_.store(behind, std::memory_order_relaxed);
        }
    }

    /// Only next() and withdraw() touch these, and only from the real-time thread.
    std::uint64_t last_ns_{0};
    std::uint64_t before_ns_{0};  ///< last_ns_ before the last next(): what withdraw() restores

    std::atomic<std::uint64_t> clamped_{0};
    std::atomic<std::uint64_t> max_clamp_ns_{0};
    std::atomic<std::uint64_t> steps_{0};
    std::atomic<std::uint64_t> late_{0};
    std::atomic<std::uint64_t> max_late_ns_{0};
};

/// Counts the frames committed before their launch time but kicked to the NIC
/// after it (they leave untimed), for a talker that kicks once after a tick's
/// commits. Beside its LaunchOrder: record() after each next(), withdraw() with
/// it, kicked() after a kick that went through. Real-time thread; counters any.
class LaunchKickCheck
{
  public:
    /// Frames held between two kicks: a tick's on one socket. Past it a frame is
    /// counted by the first and last overflowing times alone (kicked()).
    static constexpr std::size_t CAPACITY = 64;

    /// A frame given @p given_ns by LaunchOrder::next(@p wanted_ns, @p now_ns) and
    /// committed: held for kicked() when it is timed, clocked and was on time at the
    /// commit (a frame late there is the order's to count, an unclocked one nobody's).
    auto record(std::uint64_t const given_ns, std::uint64_t const wanted_ns, std::uint64_t const now_ns) noexcept -> void
    {
        last_ = Held::none;
        if ((wanted_ns != 0) && (now_ns != 0) && (wanted_ns >= now_ns)) {
            hold(given_ns);
        }
    }

    /// The frame last record()ed was never committed (the talker's ring refused it):
    /// forgotten if it was held. Real-time thread, before the next record(); safe to call twice.
    auto withdraw() noexcept -> void
    {
        if (last_ == Held::in_array) {
            --count_;
        } else if (last_ == Held::overflow) {
            --overflow_count_;
            overflow_last_ns_ = overflow_before_ns_;
        }
        last_ = Held::none;
    }

    /// Whether a frame is held for kicked(); without one a caller need not read its clock.
    [[nodiscard]] auto holding() const noexcept -> bool { return (count_ != 0) || (overflow_count_ != 0); }

    /// The frames held were handed to the NIC by a kick, the launch clock read after it giving
    /// @p now_ns: a lower bound of when a zero-copy NIC has them (the driver posts them later,
    /// from NAPI); in copy mode the kick itself sent them, at most its own length earlier. Each
    /// whose time is before @p now_ns, by less than LaunchOrder::STEP_NS (more is a clock step,
    /// as at the commit), counts late; then all are forgotten. 0 (a failed read) forgets them
    /// uncounted. Not for a kick refused or skipped: its frames wait for the next.
    auto kicked(std::uint64_t const now_ns) noexcept -> void
    {
        if ((now_ns != 0) && holding()) {
            count_late(now_ns);
        }
        forget();
    }

    /// Forget the frames held, uncounted: for frames handed over by no kick this talker
    /// made (a busy-polled queue sends them itself, another thread kicks). Real-time thread.
    auto forget() noexcept -> void
    {
        overflowed_.fetch_add(overflow_count_, std::memory_order_relaxed);
        count_ = 0;
        overflow_count_ = 0;
        last_ = Held::none;
    }

    /// Frames counted late at a kick (none of them counted by the order at the commit).
    [[nodiscard]] auto kicked_late() const noexcept -> std::uint64_t { return late_.load(std::memory_order_relaxed); }

    /// The most a frame late at a kick was behind it, in nanoseconds.
    [[nodiscard]] auto max_kicked_late_ns() const noexcept -> std::uint64_t { return max_late_ns_.load(std::memory_order_relaxed); }

    /// Frames recorded past CAPACITY between two kicks, counted by their first and last times.
    [[nodiscard]] auto overflowed() const noexcept -> std::uint64_t { return overflowed_.load(std::memory_order_relaxed); }

    /// Zero the counters, keeping the frames held. Any thread.
    auto reset() noexcept -> void
    {
        late_.store(0, std::memory_order_relaxed);
        max_late_ns_.store(0, std::memory_order_relaxed);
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

    auto hold(std::uint64_t const given_ns) noexcept -> void
    {
        if (count_ == held_.size()) {
            hold_overflow(given_ns);
            return;
        }
        held_[count_++] = given_ns;
        last_ = Held::in_array;
    }

    /// Past CAPACITY: only the first and last times are kept, with the last's predecessor.
    auto hold_overflow(std::uint64_t const given_ns) noexcept -> void
    {
        overflow_first_ns_ = overflow_count_++ == 0 ? given_ns : overflow_first_ns_;
        overflow_before_ns_ = std::exchange(overflow_last_ns_, given_ns);
        last_ = Held::overflow;
    }

    /// How far @p time_ns is behind @p now_ns when that is late: 0 for on time (at or
    /// after now) and for a second or more behind (a clock step forward).
    [[nodiscard]] static auto late_by(std::uint64_t const time_ns, std::uint64_t const now_ns) noexcept -> std::uint64_t
    {
        std::uint64_t const behind = time_ns < now_ns ? now_ns - time_ns : 0;
        return behind < LaunchOrder::STEP_NS ? behind : 0;
    }

    /// kicked()'s count: each held time on its own, so a clock step between the commit and
    /// the kick counts nothing (back: the times are ahead of now; forward: a second behind).
    auto count_late(std::uint64_t const now_ns) noexcept -> void
    {
        std::uint64_t late = 0;
        std::uint64_t most = 0;
        for (std::uint64_t const time_ns : std::span{held_}.first(count_)) {
            std::uint64_t const behind = late_by(time_ns, now_ns);
            late += behind != 0 ? 1U : 0U;
            most = std::max(most, behind);
        }
        late += overflow_late(now_ns, most);
        add_late(late, most);
    }

    /// The overflow's late frames: all when its first and last times are both late, none
    /// when neither is, and one when only one is (a lower bound: the times between are not
    /// kept). @p most rises to the larger lateness of the two.
    [[nodiscard]] auto overflow_late(std::uint64_t const now_ns, std::uint64_t& most) const noexcept -> std::uint64_t
    {
        if (overflow_count_ == 0) {
            return 0;
        }
        std::uint64_t const first = late_by(overflow_first_ns_, now_ns);
        std::uint64_t const last = late_by(overflow_last_ns_, now_ns);
        most = std::max({most, first, last});
        if ((first != 0) && (last != 0)) {
            return overflow_count_;
        }
        return (first != 0) || (last != 0) ? 1 : 0;
    }

    auto add_late(std::uint64_t const late, std::uint64_t const most) noexcept -> void
    {
        if (late == 0) {
            return;
        }
        late_.fetch_add(late, std::memory_order_relaxed);
        if (most > max_late_ns_.load(std::memory_order_relaxed)) {
            max_late_ns_.store(most, std::memory_order_relaxed);
        }
    }

    /// Real-time thread only: the frames held since the last kick, and the overflow's range.
    std::array<std::uint64_t, CAPACITY> held_{};
    std::size_t count_{0};
    std::uint64_t overflow_count_{0};
    std::uint64_t overflow_first_ns_{0};
    std::uint64_t overflow_last_ns_{0};
    std::uint64_t overflow_before_ns_{0};  ///< overflow_last_ns_ before the last overflow, for withdraw()
    Held last_{Held::none};

    std::atomic<std::uint64_t> late_{0};
    std::atomic<std::uint64_t> max_late_ns_{0};
    std::atomic<std::uint64_t> overflowed_{0};
};

/// What a NIC's launch-time queue reads a launch time against, as the caller
/// knows it for its driver. The defaults, no horizon and every frame timed,
/// suit a FIFO that needs every frame timed (igc's).
struct LaunchWindow
{
    /// How far past now a launch time may lie, ns; 0 for no limit. A frame
    /// timed further ahead is withdrawn and counted
    /// (LaunchStamper::out_of_window()); it goes untimed with send_untimed,
    /// and a caller without send_untimed drops it.
    std::uint64_t horizon_ns{0};
    /// The NIC sends an untimed frame at once, behind the frames before it: a
    /// frame with no wanted time or no clock reading, or late at its commit,
    /// goes untimed rather than at a time the commit's reading may have left
    /// behind.
    bool send_untimed{false};
    /// Without send_untimed, a frame with no wanted time is stamped this far
    /// past now, so the NIC never fetches it behind its time (igc holds such a
    /// frame, and its queue, to the next cycle); 0, the default: at now.
    std::uint64_t untimed_lead_ns{0};
    /// A frame with no clock reading is never timed by its wanted time: untimed
    /// with send_untimed, else stamped untimed_lead_ns (not 0) past the PHC
    /// reading given to stamp(), else refused; the first of a run restarts the order
    /// and kick check. Off, the default: a timed frame is held at the last time.
    bool restart_unclocked{false};

    /// Whether a frame with no reading is stamped past a PHC reading given to
    /// LaunchStamper::stamp(): restart_unclocked, no send_untimed, a lead.
    [[nodiscard]] constexpr auto stamps_past_phc() const noexcept -> bool
    {
        return restart_unclocked && !send_untimed && untimed_lead_ns != 0;
    }

    auto operator==(LaunchWindow const&) const noexcept -> bool = default;
};

/// The launch time LaunchStamper::stamp() gives a frame.
struct LaunchStamp
{
    std::uint64_t time_ns{0};  ///< 0: untimed
    bool ordered{false};       ///< in the order: withdraw() it if not committed
    bool outside{false};       ///< refused by the window: past the horizon, or unclocked with no PHC given; not ordered
};

/// What a TX kick did with the frames committed before it
/// (LaunchStamper::kicked()).
enum class LaunchKick : std::uint8_t
{
    accepted,     ///< the kernel accepted it: the frames are the NIC's
    refused,      ///< refused or skipped: the frames wait for the next kick
    busy_polled,  ///< none made: a zero-copy queue's NAPI thread sends them
};

/// One socket's launch times: its LaunchOrder, the LaunchKickCheck beside it
/// when late at the kick is checked, and the NIC's LaunchWindow. With neither
/// (the defaults) stamp() gives what LaunchOrder::next() does. stamp(),
/// next(), withdraw() and kicked() on the real-time thread; the setters before
/// it runs; the counters any thread.
class LaunchStamper
{
  public:
    /// Frames on time at their commit are checked again at the kick
    /// (LaunchKickCheck) when @p on; off by default. The frames held are
    /// forgotten. Not while the real-time thread stamps.
    auto set_late_at_kick(bool const on) noexcept -> void
    {
        late_at_kick_ = on;
        kick_check_.forget();
    }
    /// Whether frames are checked at the kick.
    [[nodiscard]] auto late_at_kick() const noexcept -> bool { return late_at_kick_; }
    /// The NIC's window from the next stamp(). Not while the real-time thread
    /// stamps.
    auto set_window(LaunchWindow const& window) noexcept -> void { window_ = window; }
    /// The window in force.
    [[nodiscard]] auto window() const noexcept -> LaunchWindow const& { return window_; }

    /// LaunchOrder::next(@p wanted_ns, @p now_ns), recorded for the kick when
    /// it is checked; no window.
    [[nodiscard]] auto next(std::uint64_t const wanted_ns, std::uint64_t const now_ns) noexcept -> std::uint64_t
    {
        std::uint64_t const given = order_.next(wanted_ns, now_ns);
        if (late_at_kick_) {
            kick_check_.record(given, wanted_ns, now_ns);
        }
        withdrawable_ = true;
        return given;
    }

    /// next(@p wanted_ns, @p now_ns) kept inside the window: untimed and
    /// unordered where send_untimed sends a frame with no wanted time or
    /// reading at once; else such a frame with a reading wanted at the
    /// window's untimed lead past it; past the horizon withdrawn, counted and
    /// untimed (outside); late at the commit with send_untimed, ordered but
    /// untimed; with no reading under restart_unclocked, unclocked() over
    /// @p phc_ns, the NIC's PHC where the launch clock maps it (0: none).
    [[nodiscard]] auto stamp(std::uint64_t const wanted_ns, std::uint64_t const now_ns, std::uint64_t const phc_ns = 0) noexcept
        -> LaunchStamp
    {
        if (now_ns == 0 && window_.restart_unclocked) {
            return unclocked(phc_ns);
        }
        unclocked_run_ = false;
        if (window_.send_untimed && (wanted_ns == 0 || now_ns == 0)) {
            withdrawable_ = false;
            return {};
        }
        std::uint64_t const given = next(wanted_in_window(wanted_ns, now_ns), now_ns);
        if (now_ns == 0 || given == 0) {
            return {.time_ns = given, .ordered = true};
        }
        return windowed(given, now_ns);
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

    /// After a TX @p kick: accepted, with a frame held, @p clock (a nullable
    /// callable, see phc_now_ns()) is read once and the frames late by it
    /// counted (LaunchKickCheck::kicked()); refused, the frames wait for the
    /// next; busy_polled, they are forgotten uncounted.
    template <typename Clock>
    auto kicked(LaunchKick const kick, Clock const& clock) noexcept -> void
    {
        if (kick == LaunchKick::busy_polled) {
            kick_check_.forget();
            return;
        }
        if (kick == LaunchKick::accepted && kick_check_.holding()) {
            kick_check_.kicked(phc_now_ns(clock));
        }
    }

    /// Forget the frames held, uncounted: they were handed over by no kick
    /// this caller made.
    auto forget() noexcept -> void { kick_check_.forget(); }

    /// The ordering's counters.
    [[nodiscard]] auto order() const noexcept -> LaunchOrder const& { return order_; }
    /// The kick check's counters (none unless late at the kick is checked).
    [[nodiscard]] auto kick_check() const noexcept -> LaunchKickCheck const& { return kick_check_; }
    /// Frames whose time lay past the window's horizon.
    [[nodiscard]] auto out_of_window() const noexcept -> std::uint64_t { return out_of_window_.load(std::memory_order_relaxed); }
    /// Frames refused for want of a clock reading (restart_unclocked without send_untimed).
    [[nodiscard]] auto refused_unclocked() const noexcept -> std::uint64_t
    {
        return refused_unclocked_.load(std::memory_order_relaxed);
    }
    /// Frames sent untimed for want of a clock reading (restart_unclocked with send_untimed, or stamped the untimed
    /// lead past the PHC reading stamp() was given).
    [[nodiscard]] auto untimed_unclocked() const noexcept -> std::uint64_t
    {
        return untimed_unclocked_.load(std::memory_order_relaxed);
    }
    /// Runs of frames with no clock reading (restart_unclocked): each restarted the order and the kick check once.
    [[nodiscard]] auto unclocked_runs() const noexcept -> std::uint64_t { return unclocked_runs_.load(std::memory_order_relaxed); }
    /// How many times reset() ran, never zeroed: a reader of the counters tells a reset from a count that moved.
    [[nodiscard]] auto resets() const noexcept -> std::uint64_t { return resets_.load(std::memory_order_relaxed); }

    /// Zero every counter, keeping the ordering and the frames held. Any
    /// thread.
    auto reset() noexcept -> void
    {
        order_.reset();
        kick_check_.reset();
        out_of_window_.store(0, std::memory_order_relaxed);
        reset_unclocked();
        resets_.fetch_add(1, std::memory_order_relaxed);
    }

  private:
    /// The counts of frames with no clock reading, and of their runs, zeroed.
    auto reset_unclocked() noexcept -> void
    {
        refused_unclocked_.store(0, std::memory_order_relaxed);
        untimed_unclocked_.store(0, std::memory_order_relaxed);
        unclocked_runs_.store(0, std::memory_order_relaxed);
    }

    /// A frame with no reading under restart_unclocked: the ordering and the kick check started again at the first of a
    /// run, the frame untimed with send_untimed, else with an untimed lead stamped it past @p phc_ns (the NIC's PHC,
    /// ordered, inside the horizon), else refused (outside), and counted.
    [[nodiscard]] auto unclocked(std::uint64_t const phc_ns) noexcept -> LaunchStamp
    {
        if (!std::exchange(unclocked_run_, true)) {
            restart_run();
        }
        if (phc_ns != 0 && window_.stamps_past_phc()) {
            auto const stamp = windowed(next(phc_ns + window_.untimed_lead_ns, phc_ns), phc_ns);
            (stamp.outside ? refused_unclocked_ : untimed_unclocked_).fetch_add(1, std::memory_order_relaxed);
            return stamp;
        }
        withdrawable_ = false;
        bool const untimed = window_.send_untimed;
        (untimed ? untimed_unclocked_ : refused_unclocked_).fetch_add(1, std::memory_order_relaxed);
        return {.outside = !untimed};
    }

    /// A run of frames with no reading begun: no time handed out or held for the kick before it counts after it.
    auto restart_run() noexcept -> void
    {
        order_.restart();
        kick_check_.forget();
        unclocked_runs_.fetch_add(1, std::memory_order_relaxed);
    }

    /// @p wanted_ns, or for a frame with none and a reading the window's untimed lead past @p now_ns.
    [[nodiscard]] auto wanted_in_window(std::uint64_t const wanted_ns, std::uint64_t const now_ns) const noexcept -> std::uint64_t
    {
        bool const led = wanted_ns == 0 && now_ns != 0 && window_.untimed_lead_ns != 0;
        return led ? now_ns + window_.untimed_lead_ns : wanted_ns;
    }

    /// @p given against the window at @p now_ns.
    [[nodiscard]] auto windowed(std::uint64_t const given, std::uint64_t const now_ns) noexcept -> LaunchStamp
    {
        if (window_.horizon_ns != 0 && given > now_ns + window_.horizon_ns) {
            withdraw();  // its time holds back no later frame
            out_of_window_.fetch_add(1, std::memory_order_relaxed);
            return {.outside = true};
        }
        bool const late = given < now_ns && window_.send_untimed;  // counted late by the order
        return {.time_ns = late ? 0 : given, .ordered = true};
    }

    LaunchOrder order_;
    LaunchKickCheck kick_check_;
    LaunchWindow window_{};
    bool late_at_kick_{false};
    bool withdrawable_{false};   ///< the last stamp is in the order: withdraw() removes it
    bool unclocked_run_{false};  ///< the last stamp had no reading (restart_unclocked): its run restarted the order
    std::atomic<std::uint64_t> out_of_window_{0};
    std::atomic<std::uint64_t> refused_unclocked_{0};
    std::atomic<std::uint64_t> untimed_unclocked_{0};
    std::atomic<std::uint64_t> unclocked_runs_{0};
    std::atomic<std::uint64_t> resets_{0};
};

}  // namespace statusbar::net
