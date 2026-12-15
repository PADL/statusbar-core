// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/itc/itc_message_pipe.hpp"

#include "statusbar/test/test.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <thread>
#include <utility>

using namespace statusbar::itc;

namespace {

// A small trivially-copyable payload for the value-semantics tests.
struct Sample
{
    float value;
    auto operator==(Sample const&) const -> bool = default;
};

}  // namespace

TEST(sync_message_pipe, latest_returns_nullopt_before_first_publish)
{
    LatestPipe<int> pipe;
    EXPECT_FALSE(pipe.try_consume().has_value());
}

TEST(sync_message_pipe, latest_delivers_published_value)
{
    LatestPipe<Sample> pipe;
    Sample const sent{.value = 0.75F};
    pipe.publish(sent);

    auto out = pipe.try_consume();
    EXPECT_TRUE(out.has_value());
    EXPECT_TRUE(*out == sent);
}

TEST(sync_message_pipe, latest_drops_stale_publishes)
{
    LatestPipe<Sample> pipe;
    pipe.publish(Sample{.value = 0.1F});
    pipe.publish(Sample{.value = 0.5F});
    pipe.publish(Sample{.value = 0.9F});

    auto out = pipe.try_consume();
    EXPECT_TRUE(out.has_value());
    EXPECT_EQ(out->value, 0.9F);  // only the most recent survives
}

TEST(sync_message_pipe, latest_can_publish_is_always_true)
{
    LatestPipe<int> pipe;
    EXPECT_TRUE(pipe.can_publish());
    pipe.publish(1);
    EXPECT_TRUE(pipe.can_publish());
}

TEST(sync_message_pipe, latest_can_consume_tracks_freshness)
{
    LatestPipe<int> pipe;
    EXPECT_FALSE(pipe.can_consume());
    pipe.publish(42);
    EXPECT_TRUE(pipe.can_consume());
    EXPECT_EQ(pipe.consume(), 42);
    EXPECT_FALSE(pipe.can_consume());  // freshness watermark advanced
    pipe.publish(99);
    EXPECT_TRUE(pipe.can_consume());
}

namespace {

constexpr auto publish_fifo = [](QueuedPipe<int, 4>& pipe, int const v) { return pipe.try_publish(v); };
constexpr auto consume_fifo = [](QueuedPipe<int, 4>& pipe) { return pipe.try_consume(); };
/// Each value's activation time counts on with it, 1 us apart; consumed as due long after.
constexpr auto publish_timed = [](TimedPipe<int, 4>& pipe, int const v) {
    return pipe.try_publish(static_cast<uint64_t>(v) * 1000U, v);
};
constexpr auto consume_timed_due = [](TimedPipe<int, 4>& pipe) { return pipe.try_consume_due(UINT64_MAX); };
/// The in-place calls: the value written into a claimed slot, and read where it lies.
constexpr auto publish_in_place = [](QueuedPipe<int, 4>& pipe, int const v) {
    int* const slot = pipe.claim();
    if (slot == nullptr) {
        return false;
    }
    *slot = v;
    pipe.commit();
    return true;
};
constexpr auto consume_in_place = [](QueuedPipe<int, 4>& pipe) -> std::optional<int> {
    int const* const front = pipe.front();
    if (front == nullptr) {
        return std::nullopt;
    }
    int const v = *front;
    pipe.pop();
    return v;
};

/// How many of @p tries publishes of 0, 1, 2, ... @p pipe takes before it refuses one.
template <typename Pipe, typename Publish>
auto publishes_taken(Pipe& pipe, int const tries, Publish publish) -> int
{
    int taken = 0;
    while (taken < tries && publish(pipe, taken)) {
        ++taken;
    }
    return taken;
}

/// Stream 0, 1, 2, ... through @p pipe kept full: fill it to @p capacity, then take the oldest out
/// and put the next in until @p laps more laps of the ring have passed. Whether every value came
/// out in order, every publish was taken, and the ring is full at the end.
template <typename Pipe, typename Publish, typename Consume>
auto streams_in_order_while_full(Pipe& pipe, int const capacity, int const laps, Publish publish, Consume consume) -> bool
{
    int next_in = publishes_taken(pipe, capacity, publish);
    int next_out = 0;
    for (; next_in < capacity * (laps + 1); ++next_in, ++next_out) {
        if (consume(pipe) != std::optional<int>{next_out} || !publish(pipe, next_in)) {
            return false;
        }
    }
    return next_in - next_out == capacity && !pipe.can_publish();
}

}  // namespace

// Capacity N holds N entries, as the API contract says: N publishes succeed and the next fails.
TEST(sync_message_pipe, fifo_holds_exactly_its_capacity)
{
    QueuedPipe<int, 4> pipe;
    EXPECT_TRUE(pipe.empty());
    EXPECT_EQ(publishes_taken(pipe, 10, publish_fifo), 4);
    EXPECT_FALSE(pipe.can_publish());
    EXPECT_TRUE(pipe.try_consume() == std::optional<int>{0});
}

TEST(sync_message_pipe, timed_holds_exactly_its_capacity)
{
    TimedPipe<int, 4> pipe;
    EXPECT_EQ(publishes_taken(pipe, 10, publish_timed), 4);
    EXPECT_FALSE(pipe.can_publish());
    EXPECT_TRUE(pipe.try_consume_due(0U) == std::optional<int>{0});
}

// A full ring that gives up its oldest entry takes exactly one more.
TEST(sync_message_pipe, fifo_a_consume_from_full_frees_exactly_one_slot)
{
    QueuedPipe<int, 4> pipe;
    EXPECT_EQ(publishes_taken(pipe, 4, publish_fifo), 4);
    EXPECT_TRUE(pipe.can_consume());
    EXPECT_EQ(pipe.consume(), 0);
    EXPECT_EQ(publishes_taken(pipe, 10, publish_fifo), 1);
}

// Order holds over a hundred laps of a ring kept full, the counters far past the slot count.
TEST(sync_message_pipe, fifo_order_holds_across_many_laps_of_the_full_ring)
{
    QueuedPipe<int, 4> pipe;
    EXPECT_TRUE(streams_in_order_while_full(pipe, 4, 100, publish_fifo, consume_fifo));
    EXPECT_TRUE(consume_fifo(pipe) == std::optional<int>{400});
}

TEST(sync_message_pipe, timed_order_holds_across_many_laps_of_the_full_ring)
{
    TimedPipe<int, 4> pipe;
    EXPECT_TRUE(streams_in_order_while_full(pipe, 4, 100, publish_timed, consume_timed_due));
}

// After those laps the head of the full ring still waits for its activation time, 400 us.
TEST(sync_message_pipe, timed_a_full_ring_after_many_laps_still_holds_back_until_due)
{
    TimedPipe<int, 4> pipe;
    EXPECT_TRUE(streams_in_order_while_full(pipe, 4, 100, publish_timed, consume_timed_due));
    EXPECT_FALSE(pipe.try_consume_due(399'999U).has_value());
    EXPECT_TRUE(pipe.peek_activation_time() == std::optional<uint64_t>{400'000U});
    EXPECT_TRUE(pipe.try_consume_due(400'000U) == std::optional<int>{400});
}

// In place: capacity, order over many laps of a full ring, and either side's calls mixed.
TEST(sync_message_pipe, fifo_in_place_holds_exactly_its_capacity)
{
    QueuedPipe<int, 4> pipe;
    EXPECT_TRUE(pipe.front() == nullptr);
    EXPECT_EQ(publishes_taken(pipe, 10, publish_in_place), 4);
    EXPECT_TRUE(pipe.claim() == nullptr);
    EXPECT_TRUE(consume_in_place(pipe) == std::optional<int>{0});
    EXPECT_TRUE(pipe.claim() != nullptr);
}

TEST(sync_message_pipe, fifo_in_place_order_holds_across_many_laps_of_the_full_ring)
{
    QueuedPipe<int, 4> pipe;
    EXPECT_TRUE(streams_in_order_while_full(pipe, 4, 100, publish_in_place, consume_in_place));
    EXPECT_TRUE(consume_fifo(pipe) == std::optional<int>{400});
    QueuedPipe<int, 4> copied_in;
    EXPECT_TRUE(streams_in_order_while_full(copied_in, 4, 3, publish_fifo, consume_in_place));
    QueuedPipe<int, 4> copied_out;
    EXPECT_TRUE(streams_in_order_while_full(copied_out, 4, 3, publish_in_place, consume_fifo));
}

// A slot claimed and not committed is not the consumer's yet; claiming again before the commit
// gives the same slot.
TEST(sync_message_pipe, fifo_a_claim_is_seen_only_once_committed)
{
    QueuedPipe<int, 4> pipe;
    int* const slot = pipe.claim();
    *slot = 7;
    EXPECT_TRUE(pipe.front() == nullptr);
    EXPECT_TRUE(pipe.claim() == slot);
    pipe.commit();
    EXPECT_TRUE(pipe.front() != nullptr);
    EXPECT_EQ(*pipe.front(), 7);
}

TEST(sync_message_pipe, fifo_wraps_around_correctly)
{
    QueuedPipe<int, 4> pipe;
    for (int round = 0; round < 8; ++round) {
        EXPECT_TRUE(pipe.try_publish(round));
        auto v = pipe.try_consume();
        EXPECT_TRUE(v.has_value());
        EXPECT_EQ(*v, round);
    }
}

TEST(sync_message_pipe, fifo_alignment_avoids_false_sharing)
{
    // Sanity check: the struct layout must keep head_ and tail_ in
    // separate cache lines, otherwise producer/consumer cores will
    // bounce the line on every publish/consume.
    static_assert(alignof(QueuedPipe<int, 4>) >= cache_line_bytes);
    EXPECT_TRUE(sizeof(QueuedPipe<int, 4>) >= 2U * cache_line_bytes);
}

TEST(sync_message_pipe, timed_alignment_avoids_false_sharing)
{
    static_assert(alignof(TimedPipe<int, 4>) >= cache_line_bytes);
    EXPECT_TRUE(sizeof(TimedPipe<int, 4>) >= 2U * cache_line_bytes);
}

TEST(sync_message_pipe, timed_holds_back_until_due)
{
    TimedPipe<int, 4> pipe;

    EXPECT_TRUE(pipe.try_publish(/*activate_at_ns=*/1000U, 100));
    EXPECT_TRUE(pipe.try_publish(/*activate_at_ns=*/2000U, 200));

    EXPECT_FALSE(pipe.try_consume_due(/*now_ns=*/500U).has_value());
    auto a = pipe.try_consume_due(/*now_ns=*/1000U);
    EXPECT_TRUE(a.has_value());
    EXPECT_EQ(*a, 100);
    EXPECT_FALSE(pipe.try_consume_due(/*now_ns=*/1500U).has_value());
    auto b = pipe.try_consume_due(/*now_ns=*/9999U);
    EXPECT_TRUE(b.has_value());
    EXPECT_EQ(*b, 200);
    EXPECT_FALSE(pipe.try_consume_due(/*now_ns=*/9999U).has_value());
}

TEST(sync_message_pipe, timed_peek_activation_time)
{
    TimedPipe<int, 4> pipe;
    EXPECT_FALSE(pipe.peek_activation_time().has_value());

    EXPECT_TRUE(pipe.try_publish(/*activate_at_ns=*/12345U, 7));
    auto t = pipe.peek_activation_time();
    EXPECT_TRUE(t.has_value());
    EXPECT_EQ(*t, 12345U);
}

TEST(sync_message_pipe, timed_can_consume_due_separates_emptiness_from_due)
{
    TimedPipe<int, 4> pipe;
    EXPECT_FALSE(pipe.can_consume());
    EXPECT_FALSE(pipe.can_consume_due(0U));

    pipe.publish(/*activate_at_ns=*/1000U, 7);
    EXPECT_TRUE(pipe.can_consume());           // not empty
    EXPECT_FALSE(pipe.can_consume_due(500U));  // not yet due
    EXPECT_TRUE(pipe.can_consume_due(1000U));  // due now

    EXPECT_EQ(pipe.consume(), 7);  // unconditional pop
    EXPECT_FALSE(pipe.can_consume());
}

// ─────────────────────────────────────────────────────────────────────────────
// SPSC concurrent stress tests for the three MessagePipe policies.
//
// These exercise the wait-free contract across two real threads. Each test
// runs ~100k operations, with the producer pushing a monotonically-increasing
// counter and the consumer asserting per-policy invariants. Counts are kept
// modest enough to keep the test suite fast while still being long enough
// that any acquire/release-ordering bug would manifest under TSan or on
// weakly-ordered hardware (AArch64). Run via `make test-asan` for race
// detection coverage.
// ─────────────────────────────────────────────────────────────────────────────

namespace {

constexpr size_t spsc_iterations = 100'000;

// Payload picked so a torn read between the two halves would be obvious:
// .lo and .hi must always be equal in any committed value.
struct SpscMsg
{
    uint64_t lo;
    uint64_t hi;
};

}  // namespace

TEST(sync_message_pipe, latest_concurrent_publish_consume_no_torn_reads)
{
    // LatestPipe contract: each consumed value must be one the producer
    // actually published — no torn reads, no half-state. Consumed values must
    // also be monotonic non-decreasing: latest-wins may SKIP values (the
    // consumer can miss intermediate publishes), but it must never hand back an
    // already-superseded slot. A publish racing with the consumer's exchange
    // can hand the consumer a stale slot; the per-slot publish sequence gate
    // (slot_seq_ / last_delivered_seq_) rejects it, so a backwards snap
    // cannot happen.
    LatestPipe<SpscMsg> pipe;
    std::atomic<uint64_t> max_observed{0};
    std::atomic<bool> torn_read_seen{false};
    std::atomic<bool> backwards_seen{false};
    std::atomic<bool> producer_done{false};

    std::thread producer{[&] {
        for (uint64_t i = 1; i <= spsc_iterations; ++i) {
            pipe.publish(SpscMsg{.lo = i, .hi = i});
        }
        producer_done.store(true, std::memory_order_release);
    }};

    std::thread consumer{[&] {
        uint64_t last = 0;
        while (!producer_done.load(std::memory_order_acquire) || pipe.can_consume()) {
            if (auto m = pipe.try_consume()) {
                if (m->lo != m->hi) {
                    torn_read_seen.store(true, std::memory_order_relaxed);
                }
                if (m->lo < last) {
                    backwards_seen.store(true, std::memory_order_relaxed);
                }
                last = m->lo;
                max_observed.store(last, std::memory_order_relaxed);
            }
        }
    }};

    producer.join();
    consumer.join();

    EXPECT_FALSE(torn_read_seen.load(std::memory_order_relaxed));
    EXPECT_FALSE(backwards_seen.load(std::memory_order_relaxed));
    // The consumer must have observed something (producer publishes far
    // faster than we can plausibly all-miss).
    EXPECT_TRUE(max_observed.load(std::memory_order_relaxed) > 0U);
}

TEST(sync_message_pipe, latest_burst_final_value_never_stranded)
{
    // Regression: consume()/try_consume() recorded the generation watermark
    // AFTER the ready-slot exchange. A publish landing between the two was
    // absorbed into the watermark — can_consume() went false while the fresh
    // value sat in the ready slot, stranded until a later publish bumped the
    // generation. With bursty publishers ("publish, then go quiet") the
    // consumer froze one value behind indefinitely. Publish in bursts and
    // require the final value of every burst to become consumable while the
    // producer is quiet.
    LatestPipe<SpscMsg> pipe;
    std::atomic<uint64_t> acked{0};
    std::atomic<bool> stop{false};
    std::atomic<bool> timed_out{false};

    constexpr uint64_t bursts = 2'000;
    constexpr uint64_t burst_len = 50;

    std::thread consumer{[&] {
        while (!stop.load(std::memory_order_acquire)) {
            if (auto m = pipe.try_consume()) {
                acked.store(m->lo, std::memory_order_release);
            }
        }
    }};

    std::thread producer{[&] {
        for (uint64_t b = 0; b < bursts; ++b) {
            uint64_t const base = b * burst_len;
            for (uint64_t i = 1; i <= burst_len; ++i) {
                pipe.publish(SpscMsg{.lo = base + i, .hi = base + i});
            }
            // The producer is now quiet; the burst's final value must become
            // consumable without any further publish. Generous bound so slow
            // sanitizer runs don't flake — a stranded value never arrives at
            // all, so a genuine regression always exhausts it.
            auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
            while (acked.load(std::memory_order_acquire) != base + burst_len) {
                if (std::chrono::steady_clock::now() > deadline) {
                    timed_out.store(true, std::memory_order_relaxed);
                    stop.store(true, std::memory_order_release);
                    return;
                }
            }
        }
        stop.store(true, std::memory_order_release);
    }};

    producer.join();
    consumer.join();

    EXPECT_FALSE(timed_out.load(std::memory_order_relaxed));
    EXPECT_EQ(acked.load(std::memory_order_relaxed), bursts * burst_len);
}

TEST(sync_message_pipe, fifo_concurrent_preserves_every_value_in_order)
{
    QueuedPipe<SpscMsg, 64> pipe;
    std::atomic<bool> mismatch_seen{false};
    std::atomic<bool> torn_read_seen{false};

    std::thread producer{[&] {
        for (uint64_t i = 1; i <= spsc_iterations; ++i) {
            // Spin until there's room — FIFO drops nothing.
            while (!pipe.try_publish(SpscMsg{.lo = i, .hi = i})) {
                std::this_thread::yield();
            }
        }
    }};

    std::thread consumer{[&] {
        uint64_t expected = 1;
        while (expected <= spsc_iterations) {
            if (auto m = pipe.try_consume()) {
                if (m->lo != m->hi) {
                    torn_read_seen.store(true, std::memory_order_relaxed);
                }
                if (m->lo != expected) {
                    mismatch_seen.store(true, std::memory_order_relaxed);
                }
                ++expected;
            }
        }
    }};

    producer.join();
    consumer.join();

    EXPECT_FALSE(torn_read_seen.load(std::memory_order_relaxed));
    EXPECT_FALSE(mismatch_seen.load(std::memory_order_relaxed));
}

TEST(sync_message_pipe, timed_concurrent_preserves_every_value_in_order)
{
    TimedPipe<SpscMsg, 64> pipe;
    std::atomic<bool> mismatch_seen{false};
    std::atomic<bool> torn_read_seen{false};

    std::thread producer{[&] {
        for (uint64_t i = 1; i <= spsc_iterations; ++i) {
            while (!pipe.try_publish(/*activate_at_ns=*/i, SpscMsg{.lo = i, .hi = i})) {
                std::this_thread::yield();
            }
        }
    }};

    std::thread consumer{[&] {
        uint64_t expected = 1;
        // Use a "now" that's always >= every entry's activation time
        // so consumption isn't gated on time — this test is about the
        // FIFO+activation-time storage path, not the gating logic
        // (covered in timed_holds_back_until_due).
        uint64_t const now = spsc_iterations + 1;
        while (expected <= spsc_iterations) {
            if (auto m = pipe.try_consume_due(now)) {
                if (m->lo != m->hi) {
                    torn_read_seen.store(true, std::memory_order_relaxed);
                }
                if (m->lo != expected) {
                    mismatch_seen.store(true, std::memory_order_relaxed);
                }
                ++expected;
            }
        }
    }};

    producer.join();
    consumer.join();

    EXPECT_FALSE(torn_read_seen.load(std::memory_order_relaxed));
    EXPECT_FALSE(mismatch_seen.load(std::memory_order_relaxed));
}

// ------------------------------------------------------------ a message that owns

// A FIFO of plain messages keeps every call; one of messages that own
// something has only those that cannot lose or share what they own.
template <typename Pipe>
concept HasUncheckedCalls = requires(Pipe& pipe) { pipe.consume(); } || requires(Pipe& pipe) { pipe.claim(); } ||
    requires(Pipe& pipe) { pipe.commit(); } || requires(Pipe& pipe) { pipe.front(); } || requires(Pipe& pipe) { pipe.pop(); };
using Owned = std::unique_ptr<int>;
static_assert(HasUncheckedCalls<QueuedPipe<int, 4>>);
static_assert(!HasUncheckedCalls<QueuedPipe<Owned, 4>>);
static_assert(OwningMessage<Owned> && !PlainMessage<Owned>);
static_assert(!OwningMessage<std::shared_ptr<int>> && !PlainMessage<std::shared_ptr<int>>);  // it can be shared

TEST(sync_message_pipe, fifo_moves_an_owning_message_in_and_out_in_order)
{
    QueuedPipe<Owned, 2> pipe;
    for (int i = 0; i < 5; ++i) {  // past the end of the ring
        EXPECT_TRUE(pipe.try_publish(std::make_unique<int>(i)));
        EXPECT_TRUE(pipe.try_publish(std::make_unique<int>(i + 100)));
        auto const first = pipe.try_consume();
        auto const second = pipe.try_consume();
        EXPECT_TRUE(first && *first && **first == i);
        EXPECT_TRUE(second && *second && **second == i + 100);
        EXPECT_FALSE(pipe.try_consume().has_value());
    }
}

TEST(sync_message_pipe, a_full_fifo_takes_an_owning_message_and_destroys_it)
{
    QueuedPipe<Owned, 2> pipe;
    EXPECT_TRUE(pipe.try_publish(std::make_unique<int>(1)));
    EXPECT_TRUE(pipe.try_publish(std::make_unique<int>(2)));
    Owned third = std::make_unique<int>(3);
    EXPECT_FALSE(pipe.try_publish(std::move(third)));
    EXPECT_EQ(third, nullptr);  // NOLINT(bugprone-use-after-move): refused or not, it is the pipe's
    auto const first = pipe.try_consume();
    EXPECT_TRUE(first && *first && **first == 1);  // and what was queued is as it was
}

TEST_MAIN(statusbar_itc, itc_message_pipe_test)
