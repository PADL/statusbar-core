// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/itc/itc_seqlock_value.hpp"

#include "statusbar/test/test.hpp"

#include <atomic>
#include <cstdint>
#include <thread>
#include <vector>

using namespace statusbar;

namespace {

// A two-field payload with a derived invariant (b == derive(a)) so a torn read --
// b from a different store than a -- is detectable with overwhelming probability.
struct Pair
{
    std::uint64_t a;
    std::uint64_t b;
};

[[nodiscard]] constexpr auto derive(std::uint64_t a) noexcept -> std::uint64_t
{
    return (a * 6364136223846793005ULL) + 1442695040888963407ULL;
}

}  // namespace

TEST(seqlock_value, round_trip_and_explicit_initial)
{
    itc::SeqlockValue<Pair> v{Pair{.a = 7, .b = derive(7)}};
    auto p = v.load();
    EXPECT_EQ(p.a, std::uint64_t{7});
    EXPECT_EQ(p.b, derive(7));

    v.store(Pair{.a = 99, .b = derive(99)});
    p = v.load();
    EXPECT_EQ(p.a, std::uint64_t{99});
    EXPECT_EQ(p.b, derive(99));
}

TEST(seqlock_value, default_constructs_to_zero)
{
    itc::SeqlockValue<Pair> v;
    auto const p = v.load();
    EXPECT_EQ(p.a, std::uint64_t{0});
    EXPECT_EQ(p.b, std::uint64_t{0});
}

// One writer, several concurrent readers: every observed snapshot must be a
// consistent whole value (b == derive(a)); a seqlock tear would break the invariant.
//
// The readers start once the writer has stored, and the writer stores until
// every reader has finished, so all the reads fall inside the writes however
// the threads are scheduled. With a fixed number of stores and no gate,
// either side could run its whole loop before the other started, and the
// test would then check nothing.
//
// A seqlock lets its writer starve its readers: a load that is overtaken by
// the next store every time never returns. A writer that stored as fast as
// it could did that to readers slowed by a sanitizer, and the test never
// ended. So the writer stores again only after some reader has finished a
// load. Each store still begins while the other readers are inside theirs,
// and the test ends however fast either side is.
TEST(seqlock_value, concurrent_readers_never_tear)
{
    itc::SeqlockValue<Pair> v{Pair{.a = 0, .b = derive(0)}};
    constexpr int k_readers = 3;
    constexpr std::uint64_t k_reads_each = 100000;
    std::atomic<int> readers_done{0};
    std::atomic<std::uint64_t> torn{0};
    std::atomic<std::uint64_t> reads{0};
    std::atomic<bool> writer_started{false};

    std::thread writer([&] {
        std::uint64_t i = 1;
        v.store(Pair{.a = i, .b = derive(i)});
        writer_started.store(true, std::memory_order_release);
        while (readers_done.load(std::memory_order_acquire) < k_readers) {
            std::uint64_t const seen = reads.load(std::memory_order_acquire);
            ++i;
            v.store(Pair{.a = i, .b = derive(i)});
            while ((reads.load(std::memory_order_acquire) == seen) && (readers_done.load(std::memory_order_acquire) < k_readers)) {
                std::this_thread::yield();
            }
        }
    });

    std::vector<std::thread> readers;
    readers.reserve(k_readers);
    for (int r = 0; r < k_readers; ++r) {
        readers.emplace_back([&] {
            while (!writer_started.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            for (std::uint64_t k = 0; k < k_reads_each; ++k) {
                auto const p = v.load();
                if (p.b != derive(p.a)) {
                    torn.fetch_add(1, std::memory_order_relaxed);
                }
                reads.fetch_add(1, std::memory_order_relaxed);
            }
            readers_done.fetch_add(1, std::memory_order_release);
        });
    }

    for (auto& t : readers) {
        t.join();
    }
    writer.join();

    EXPECT_EQ(torn.load(), std::uint64_t{0});
    EXPECT_EQ(reads.load(), std::uint64_t{k_readers} * k_reads_each);
}

TEST_MAIN(statusbar_itc, itc_seqlock_value_test)
