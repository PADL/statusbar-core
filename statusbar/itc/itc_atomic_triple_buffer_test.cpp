// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/itc/itc_atomic_triple_buffer.hpp"

#include "statusbar/test/test.hpp"

#include <atomic>
#include <cstdint>
#include <thread>

using statusbar::itc::AtomicTripleBuffer;

namespace {

struct Pod
{
    int64_t a;
    int64_t b;
};

/// Stops a test's producer thread and joins it as the test ends, whether at its last line or at a
/// failed expectation, so a failure is reported as one and the thread is never left running.
class StoppedAndJoined
{
  public:
    StoppedAndJoined(std::atomic<bool>& stop, std::thread& thread) noexcept
        : stop_{stop}
        , thread_{thread}
    {}
    StoppedAndJoined(StoppedAndJoined const&) = delete;
    auto operator=(StoppedAndJoined const&) -> StoppedAndJoined& = delete;
    ~StoppedAndJoined()
    {
        stop_.store(true, std::memory_order_relaxed);
        thread_.join();
    }

  private:
    std::atomic<bool>& stop_;
    std::thread& thread_;
};

}  // namespace

TEST(itc_atb_typed, publish_then_consume_returns_value)
{
    AtomicTripleBuffer<Pod> buf;
    EXPECT_FALSE(buf.can_consume());

    buf.publish(Pod{.a = 42, .b = -42});
    EXPECT_TRUE(buf.can_consume());

    Pod const v = buf.consume();
    EXPECT_EQ(v.a, int64_t{42});
    EXPECT_EQ(v.b, int64_t{-42});
    EXPECT_FALSE(buf.can_consume());
}

TEST(itc_atb_typed, initial_value_ctor_yields_initial_once)
{
    AtomicTripleBuffer<Pod> buf{Pod{.a = 7, .b = 11}};
    EXPECT_TRUE(buf.can_consume());

    Pod const v = buf.consume();
    EXPECT_EQ(v.a, int64_t{7});
    EXPECT_EQ(v.b, int64_t{11});
    EXPECT_FALSE(buf.can_consume());

    // Subsequent consume without a publish returns the same value.
    Pod const v2 = buf.consume();
    EXPECT_EQ(v2.a, int64_t{7});
    EXPECT_EQ(v2.b, int64_t{11});
}

TEST(itc_atb_typed, multiple_publishes_then_consume_returns_latest)
{
    AtomicTripleBuffer<Pod> buf;
    buf.publish(Pod{.a = 1, .b = -1});
    buf.publish(Pod{.a = 2, .b = -2});
    buf.publish(Pod{.a = 3, .b = -3});
    buf.publish(Pod{.a = 4, .b = -4});
    buf.publish(Pod{.a = 5, .b = -5});

    Pod const v = buf.consume();
    EXPECT_EQ(v.a, int64_t{5});
    EXPECT_EQ(v.b, int64_t{-5});
    EXPECT_EQ(buf.overruns(), uint64_t{4});
}

TEST(itc_atb_typed, spsc_stress_no_torn_reads_and_monotonic)
{
    struct Quad
    {
        int64_t a;  // sequence number
        int64_t b;  // ~a (bitwise complement of a)
        int64_t c;  // a + 1
        int64_t d;  // ~(a + 1)
    };

    AtomicTripleBuffer<Quad> buf;
    std::atomic<int64_t> observations{0};
    std::atomic<bool> done{false};
    std::atomic<bool> stop{false};

    // The producer publishes a strictly increasing sequence as fast as it can. Its work is counted
    // and no clock is read: ROUNDS bursts of publishes. After each burst it waits until the
    // consumer has observed one more state. The consumer observes at least ROUNDS states on a host
    // under any load, and far more where the two threads run at once.
    int64_t const rounds = 100;
    int64_t const publishes_per_round = 20'000;
    std::thread producer{[&]() noexcept {
        int64_t n = 0;
        for (int64_t round = 0; (round < rounds) && (!stop.load(std::memory_order_relaxed)); ++round) {
            int64_t const observed_before = observations.load(std::memory_order_relaxed);
            for (int64_t i = 0; i < publishes_per_round; ++i) {
                buf.publish(Quad{
                    .a = n,
                    .b = ~n,
                    .c = n + 1,
                    .d = ~(n + 1),
                });
                ++n;
            }
            while ((observations.load(std::memory_order_relaxed) == observed_before) && (!stop.load(std::memory_order_relaxed))) {
                std::this_thread::yield();
            }
        }
        done.store(true, std::memory_order_relaxed);
    }};
    StoppedAndJoined const joined{stop, producer};

    // The consumer picks up each visible state and checks both the field-redundancy invariants
    // and monotonicity.
    int64_t last_seen = -1;
    while (!done.load(std::memory_order_relaxed)) {
        if (!buf.can_consume()) {
            std::this_thread::yield();  // the producer may be waiting for this thread's CPU
            continue;
        }
        Quad const q = buf.consume();
        EXPECT_EQ(q.a + q.b, int64_t{-1});  // a == ~b
        EXPECT_EQ(q.c + q.d, int64_t{-1});  // c == ~d
        EXPECT_EQ(q.c, q.a + 1);            // c == a + 1
        EXPECT_TRUE(q.a > last_seen);       // strictly newer
        last_seen = q.a;
        observations.fetch_add(1, std::memory_order_relaxed);
    }

    EXPECT_TRUE(observations.load() >= rounds);
}

TEST_MAIN(statusbar_itc, itc_atomic_triple_buffer_test)
