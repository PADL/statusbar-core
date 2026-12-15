[← back to module index](README.md)

# itc

Inter-thread communication primitives: small typed synchronization
wrappers, a wait-free triple buffer, a seqlock, the MessagePipe family,
a spin lock and a short critical section, and a cooperative stop
signal.

## Overview

`itc` is the home of named-API wrappers for common cross-thread
patterns. Bare `std::atomic` operations should only appear inside
one of these channels; call sites use the wrappers so the
publish/consume contract is documented in the type.

The module covers a deliberately small set of patterns: a latest-wins
scalar (`Published<T>`), a latest-wins struct snapshot for one reader
(`AtomicTripleBuffer<T>`) or for many (`SeqlockValue<T>`), a typed SPSC
message channel selectable as latest-wins / FIFO / timestamped FIFO
(`MessagePipe`), a monotone counter (`TelemetryCounter<T>`), a coherent
callback-pair installer (`RtCallbackSlot<Fn>`), a cooperative stop
signal (`StopToken`) with a signal-handler-safe variant for
SIGINT/SIGTERM, and two locks for a few instructions at a time
(`SpinLock`, `CriticalSectionGuard`). Every channel is strictly SPSC
except `Published<T>`, `SeqlockValue<T>` and `TelemetryCounter<T>`,
which are one-writer / many-reader.

How a `StopToken` wakes its waiters and what the critical section is
depend on the platform, and a build option picks the source file
(`STATUSBAR_STOP_TOKEN`, `STATUSBAR_CRITICAL_SECTION`; see
[PLATFORM_CHOICES.md](PLATFORM_CHOICES.md)). The headers are the same
everywhere.

## Key types

- `StopToken` — atomic-flag + condition-variable stop signal. `request_stop()` (regular thread), `signal_set()` (signal-handler-safe), `wait_for_stop(timeout)` (blocks).
- `install_stop_signal()` — installs SIGINT/SIGTERM handlers driving a process-static `StopToken`; ignores SIGPIPE; idempotent.
- `Published<T>` — one-writer/many-reader latest-value scalar; release/acquire. Requires `std::atomic<T>::is_always_lock_free`.
- `AtomicTripleBuffer<T>` — wait-free SPSC triple buffer for trivially-copyable `T`. `publish` / `can_consume` / `consume` / `overruns`.
- `SeqlockValue<T>` — one writer, any number of readers, for a trivially copyable `T` that changes rarely and that many threads read without consuming (a clock mapping, a calibration, a stats snapshot). `store(v)` from the one writer; `load()` from any thread. A load that overlaps a store retries until it sees a whole value, so reads are lock-free but not wait-free; with an infrequent writer a retry is rare. The payload is stored as relaxed atomic 64-bit words, so there is no data race on it.
- `MessagePipe<Msg, N, Policy>` — typed SPSC channel. Aliases `LatestPipe<Msg>` (2-slot latest-wins), `QueuedPipe<Msg, N>` (FIFO), `TimedPipe<Msg, N>` (timestamped FIFO). A FIFO or timestamped pipe holds all `N` entries: `N` publishes succeed and the next one fails until a consume. Uniform `can_publish` / `publish` / `try_publish` / `can_consume` / `consume` / `try_consume`; `TimedPipe` adds `can_consume_due` / `try_consume_due` / `peek_activation_time`. A FIFO's message may also own something (a type that moves and cannot be copied, such as a `mem::PoolBlock`): the pipe then owns what it holds, and has only `can_publish` / `try_publish` (by value; a full pipe destroys the message) and `can_consume` / `try_consume`.
- `RtCallbackSlot<Fn>` — control thread `publish(fn, ctx)` / `clear()`; RT thread `load()` returns the coherent `Callback` pair. Backed by `AtomicTripleBuffer<Callback>`.
- `TelemetryCounter<T>` — `add(n)` (release fetch_add), `load()` (acquire), `reset()` (release store, not concurrent).
- `SpinLock` — a test-and-set lock that meets the standard Lockable requirements, so it works with `std::scoped_lock` and `std::unique_lock`. For a critical section of a few instructions with rare contention, such as a realtime thread briefly excluding a reactor thread. Not fair and never sleeps, so never hold it across anything long or blocking. `try_lock()` lets a realtime thread give up on contention and keep its deadline.
- `CriticalSectionGuard` — holds the program's one short critical section for its scope (`enter_critical_section()` / `leave_critical_section(key)` underneath). A mutex with the `std` choice; with `zephyr`, a kernel spinlock that masks interrupts on one core, so an interrupt handler may enter it too. One section for the whole program: no blocking call, allocation or other lock inside it.

## Quick example

```cpp
#include "statusbar/itc/itc.hpp"

#include <cstdint>
#include <thread>

using statusbar::itc::TelemetryCounter;

int main()
{
    TelemetryCounter<uint64_t> counter;
    constexpr uint64_t k_iterations = 100000;
    std::thread producer{[&]() noexcept {
        for (uint64_t i = 0; i < k_iterations; ++i) {
            counter.add();
        }
    }};
    producer.join();
    // Reader sees release/acquire-ordered count.
    return counter.load() == k_iterations ? 0 : 1;
}
```

## Headers

- `statusbar/itc/itc.hpp` — module header pulling in every primitive below; consumers `#include` this.
- `itc_stop_token.hpp` — `StopToken`, `install_stop_signal()`.
- `itc_published.hpp` — `Published<T>`.
- `itc_atomic_triple_buffer.hpp` / `itc_atomic_triple_buffer_base.hpp` — `AtomicTripleBuffer<T>` template plus its non-template state-machine base.
- `itc_message_pipe.hpp` — `MessagePipe` plus `LatestPipe` / `QueuedPipe` / `TimedPipe` aliases.
- `itc_rt_callback_slot.hpp` — `RtCallbackSlot<Fn>`.
- `itc_telemetry_counter.hpp` — `TelemetryCounter<T>`.
- `itc_seqlock_value.hpp` — `SeqlockValue<T>`.
- `itc_spin_lock.hpp` — `SpinLock`.
- `itc_critical_section.hpp` — `CriticalSectionGuard`, `enter_critical_section()`, `leave_critical_section()`. Not included by `itc.hpp`; include it by name.
- `itc_atomic64_lock.hpp` — the lock form of 64-bit atomics (`atomic64_lock::load`, `store`, `exchange`, `compare_exchange`, `fetch_then`, `then_fetch`), compiled only with `STATUSBAR_ATOMIC64=lock`.

## Dependencies

- **Statusbar modules:** none — `itc` is a leaf module.
- **System / external:** the standard library — `<atomic>`, `<chrono>`, `<array>`, `<optional>`, `<type_traits>`, `<cstdint>`, `<cstddef>`; the `std` choices add `<condition_variable>`, `<mutex>` and `<csignal>`. The `zephyr` choices use the Zephyr kernel (`k_event`, `k_spinlock`) instead.

## Notes & caveats

- **SPSC is strict for `AtomicTripleBuffer`, `RtCallbackSlot`, and every `MessagePipe`.** A second reader races on the front-index swap / dirty-bit clear (triple buffer) or `head_` advancement (FIFO / timestamped). Fan out higher up.
- `Published<T>` and `TelemetryCounter<T>` are the only multi-reader primitives — release/acquire. `Published<T>` is NOT a triple buffer; multi-field structs need `AtomicTripleBuffer<T>`. `TelemetryCounter<T>::reset()` is a release store, not safe against a live reader — start-of-run only.
- `StopToken::request_stop()` does flag-set then *empty* lock-of-`mu_` then `notify_all()`. The empty lock-then-unlock is load-bearing: it serializes against a waiter that has released `mu_` but isn't yet registered on the cv, which would otherwise miss the wake until its next timeout.
- `StopToken::signal_set()` is the only call safe from a POSIX signal handler — it sets just the atomic flag, no cv touch (`notify_all` isn't async-signal-safe). Sleeping waiters won't wake until their next `wait_for_stop` timeout unless a regular thread then calls `request_stop()`.
- `MessagePipe<Msg, 2, Policy::LatestWins>::publish` does `exchange(acq_rel)` on the ready slot then `fetch_add(release)` on a generation counter; consumer's `can_consume` acquire-loads that generation. Stale messages between publishes are silently dropped — that's the contract.
- FIFO and `Timestamped` need `Capacity` a power of two ≥ 2 (static-asserted). `head_`/`tail_` are `alignas(cache_line_bytes)` to avoid producer/consumer false sharing; `cache_line_bytes` is a hard 64 (libc++'s `hardware_destructive_interference_size` is unreliable). `Timestamped` does not reorder — an early activation enqueued after a late one is held back until its predecessor is consumed; producer must enqueue in non-decreasing activation order.
- **FIFO capacity.** `head_` and `tail_` count freely and the slot is the counter masked by `N - 1`: equal counters mean empty, `tail - head == N` means full, so every slot holds an entry (a pipe of `N` once held `N - 1`). `N` being a power of two keeps the index continuous where `size_t` wraps.
- **StopToken on Zephyr.** `STATUSBAR_STOP_TOKEN=zephyr` wakes waiters with a kernel event, whose posted bit stays set, so no wake is lost between the flag check and the wait; Zephyr's standard library has no threads, so there is no `std::mutex` to use. `install_stop_signal()` there returns a process-static token and installs nothing, as Zephyr has no POSIX signals. The header keeps the waker in storage the chosen source file fills, so it names neither a mutex nor a kernel event.
- **64-bit atomics.** `STATUSBAR_ATOMIC64=native` (the default) leaves `std::atomic<uint64_t>` to the processor. `lock` compiles `itc_atomic64_lock.cpp`, which defines GCC's libatomic entry points for 8-byte operands (`__atomic_load_8` and the rest), each inside the critical section, for a processor with no 64-bit atomics, such as ARMv7-M (Cortex-M3, M4, M7), whose Zephyr SDK ships no libatomic. Every operation then has the strongest ordering. A Linux or macOS build can take `lock` too, and `local-build-alternatives.sh` tests it there; the functions keep names of their own (`atomic64_lock::...`) so the test reaches the lock even where the compiler expands `__atomic_load_8` in place.
- **Choosing a snapshot type.** `AtomicTripleBuffer<T>` hands one reader each new value once and never makes it retry; `SeqlockValue<T>` lets any number of readers read the latest value at any time, at the cost of a retry when a read overlaps a write. `Published<T>` is for a single lock-free scalar.
- `AtomicTripleBuffer<T>` needs trivially-copyable + default-constructible `T`. Default ctor is non-dirty; the initial-value ctor marks dirty so the consumer sees exactly one fresh value before any explicit `publish()`. `overruns()` is diagnostic — the publisher never blocks.
