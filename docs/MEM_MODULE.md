[← back to module index](README.md)

# mem

Memory helpers that keep allocation and residency under the caller's
control: an allocator-aware `make_unique`; fixed pools of blocks in size
classes, taken and given back from any thread without a lock; and a file
mapping (whole or a page-aligned region, read-only or writable) with
page-range locking for real-time readers.

## Overview

`pmr_make_unique<T>(resource, ...)` is `std::make_unique` with the
storage taken from a caller-supplied `std::pmr::memory_resource` and
returned to that same resource on destruction; the deleter carries the
resource, so the `PmrUniquePtr` it returns is self-contained.

`Pools` is a set of size classes over storage the caller hands in. Each
`PoolClass` cuts its storage into equal blocks and keeps one bit per
block. An allocation takes the smallest class whose blocks fit; when that
class is full it spills into the next class up, and when every class that
fits is full it fails and is counted. Nothing falls back to the heap. A
block goes back to the class whose storage holds its address, so blocks
carry no header. Taking a block is a compare-and-swap on a 32-bit bitmap
word (the free bit found with a count of trailing zeros), giving it back
an atomic AND, so any thread may take and any thread may give back at
once, and a bitmap has no ABA problem. A block given back twice, or an
address that is not a block's start, is refused and counted. Each class
counts what it gave, what spilled into it, what came back, and how many
of its blocks were taken at once at most.

`Pools` is a `std::pmr::memory_resource` too, so pmr containers can live
in it. `pool_make_unique<T>()` makes a `T` in a block and returns a
`PoolPtr<T>` that gives it back; `PoolBlock` owns a block of bytes, for a
frame, and its length.

A frame has one owner at a time, and the types keep it so. A `PoolBlock`
moves and cannot be copied; `allocate()` is the only way to one that owns
something; and no call gives up the block without giving it back. A
function that takes a frame takes a `PoolBlock` by value, so the caller's
handle is empty after the call whatever the function did. Between threads
the blocks themselves go through an `itc::MessagePipe` (`Policy::Fifo`):
no code handles a bare pointer, and a block the pipe refuses, or still
holds when it is destroyed, goes back to its pools.

The pools are a re-implementation of Jeff Koftinoff's 2014 `pools` C
library (size classes, spill-up, ownership by address range), lock-free
and without its heap fallback.

`MappedFile` maps a whole file read-only (`mmap` with `PROT_READ`,
`MAP_SHARED`), or with `MapOptions` a page-aligned region of it,
writable on request (`PROT_WRITE`, `writable_bytes()`), of a regular file
or of a device that maps (which has no size, so the length is given). It
lets a non-real-time thread keep a window of it
resident and locked while a real-time thread reads inside that window
without faulting. `lock_range()` locks and reads in the pages covering
a byte range, `unlock_range()` releases them, `advise()` tells the
kernel how the range will be read, and `page_span()` is the page
arithmetic the three share. Nothing is copied: `bytes()` is the file
as the kernel holds it. On Linux `advise()` is `madvise(2)`, not
`posix_madvise(3)`: glibc and musl answer `POSIX_MADV_DONTNEED` with 0
and no system call, so a window that advised `dont_need` behind itself
would keep every page it had passed; `MADV_DONTNEED` drops them. A
range still locked by `lock_range()` refuses `dont_need` (`EINVAL`).

Every `MappedFile` call is a system call and belongs on a non-real-time
thread. The real-time thread only reads `bytes()`, and only where a
`lock_range()` is in force; it may also write `writable_bytes()` of a
device's or shared memory's mapping (not of a file a disk filesystem
holds, whose first write after each writeback faults).

## Key types

- `MappedFile` — move-only; `map(fd, options)` and `open(dir_fd, path)` return
  `StatusValue<MappedFile>`; `bytes()`, `writable_bytes()`, `size()`, `valid()`, `writable()`;
  `lock_range()`, `unlock_range()`, `advise()`, `page_span()`;
  `page_size()`. Errors are the `errno` as `Status`. A zero-length file
  or region is a valid, empty mapping, its descriptor's access mode
  checked as `mmap` would.
- `MapOptions` — `offset` (page-aligned), `length` (none: to the end of a
  regular file), `writable`; the default maps the whole file read-only. A
  region past the end of a regular file is refused.
- `MappedFile::Advice` — `normal`, `sequential`, `random`, `will_need`,
  `dont_need`.
- `PmrDeleter<T>`, `PmrUniquePtr<T>`, `pmr_make_unique<T>()` — the
  allocator-aware `unique_ptr`.
- `PoolClass` — one size class over caller storage: `try_allocate()`,
  `release()`, `owns()`, `capacity()`, `in_use()`, `in_use_peak()`,
  `counters()` (`PoolClassCounters`: allocations, spills, frees,
  double frees, misplaced).
- `PoolClassStorage<BlockSize, Count, Alignment>` — the blocks and bitmap of
  one class, to place statically; `pool_class()` makes the class over them.
- `Pools` — the classes, smallest first, as one allocator and as a
  `std::pmr::memory_resource`: `try_allocate()`, `release()`, `class_of()`,
  `counters()` (`PoolsCounters`: failures, foreign).
- `PoolDeleter<T>`, `PoolPtr<T>`, `pool_make_unique<T>()` — a `T` in a block.
- `PoolBlock` — a frame's bytes in a block: `allocate()`, `bytes()`,
  `size()` (as asked for, not the block's own), `is_from()`. `allocate()`
  takes an optional `std::align_val_t`.

## Quick example

Frames in three size classes, handed from one thread to another:

```cpp
#include "statusbar/itc/itc_message_pipe.hpp"
#include "statusbar/mem/mem_pools.hpp"

using namespace statusbar;

mem::PoolClassStorage<128, 24> small_storage;
mem::PoolClassStorage<640, 4> medium_storage;
mem::PoolClassStorage<1522, 4> full_storage;
mem::PoolClass small = small_storage.pool_class();
mem::PoolClass medium = medium_storage.pool_class();
mem::PoolClass full = full_storage.pool_class();
std::array<mem::PoolClass*, 3> const classes{&small, &medium, &full};
mem::Pools frames{classes};

itc::QueuedPipe<mem::PoolBlock, 8> pipe;

// Receiving thread: one copy, into the smallest block that holds the frame.
auto block = mem::PoolBlock::allocate(frames, received.size());
if (block) {
    std::ranges::copy(received, block.bytes().begin());
    if (!pipe.try_publish(std::move(block))) {
        count_a_drop();  // the pipe was full; the block is back in its pools
    }
}

// Handling thread: the same bytes, given back when `frame` goes.
while (auto const frame = pipe.try_consume()) {
    handle(frame->bytes());
}
```

A file mapped and kept resident ahead of a real-time reader:

```cpp
#include "statusbar/mem/mem_mapped_file.hpp"

#include <fcntl.h>

using namespace statusbar;

// Control thread: map once, then keep a window locked ahead of the reader.
auto mapped = mem::MappedFile::open(AT_FDCWD, "capture.wav");
if (!mapped) {
    return 1;
}
size_t const window = mem::MappedFile::page_size() * 64;
if (auto st = mapped->lock_range(0, window); !st) {
    return 1;  // ENOMEM: RLIMIT_MEMLOCK is too small for the window
}
(void)mapped->advise(window, mapped->size() - window, mem::MappedFile::Advice::sequential);

// Real-time thread: read inside the locked window only.
std::span<uint8_t const> const bytes = mapped->bytes();
// ... bytes.subspan(offset, n) for offset + n <= window ...

// Control thread, as the reader advances: lock the next window, unlock the last.
(void)mapped->lock_range(window, window);
(void)mapped->unlock_range(0, window);
```

## Headers

- `mem_mapped_file.hpp` — `MappedFile`.
- `mem_pmr_unique.hpp` — `PmrDeleter`, `PmrUniquePtr`, `pmr_make_unique`.
- `mem_pools.hpp` — `PoolClass`, `PoolClassStorage`, `Pools`, `PoolPtr`,
  `pool_make_unique`, `PoolBlock`.

## Dependencies

- `statusbar::status` — `Status`, `StatusValue`.
- `statusbar::itc` — `TelemetryCounter`, the pools' counters.
- POSIX: `mmap`, `munmap`, `mlock`, `munlock`, `openat`, `fstat`,
  `fcntl` (`F_GETFL`), `sysconf`; `madvise(2)` on Linux, `posix_madvise` elsewhere.

## Notes & caveats

- **Pools never use the heap.** `try_allocate()`, `PoolBlock` and
  `pool_make_unique()` return empty when no class has a block. Only a pmr
  allocation goes to the upstream resource given at construction, by default
  `std::pmr::null_memory_resource()`, which throws (or, without exceptions,
  ends the program). A process that forbids allocation after start-up can
  use the pools freely.
- **Pools are as large as their storage.** Size the classes from the
  sizes seen and the most held at once (`in_use_peak()`); a class that runs
  out spills upwards, so the large classes are the reserve.
- **Order.** The classes are listed smallest first; `valid()` checks it.
  A pmr request for more alignment than a class has skips that class.
- **Alignment.** Each class has one alignment, the third argument of
  `PoolClassStorage` (by default `alignof(std::max_align_t)`), and every
  block of it starts on that boundary. Bytes for NEON or SSE need 16, AVX
  32, AVX-512 or a cache line 64: make a class with that alignment and ask
  for it, `PoolBlock::allocate(pools, size, std::align_val_t{64})`.
  `pool_make_unique<T>()` asks for `alignof(T)` by itself. A request skips
  the classes with less alignment, so it may take a larger block than its
  size needs, and it is empty when no class has that alignment. An
  alignment that is not a power of two is refused. A `PoolBlock` asked for
  without an alignment has whatever its class has.
- **One owner.** `Pools::try_allocate()` and `release()` are the raw
  allocator under the owning types. Code that passes frames or objects on
  uses `PoolBlock` and `PoolPtr`, which call them once each.

- **Timers lock everything.** A `realtime::Timer` calls
  `mlockall(MCL_CURRENT)` when its thread starts unless
  `TimerConfig::lock_memory` is false. That takes in the whole mapping
  and overrides the window; a process that uses `MappedFile` turns it
  off and locks once at startup with `realtime::lock_memory()`.
  `lock_memory(true)` locks later mappings as their pages fault in, so a
  `MappedFile` mapped after it is not read in whole either.
- **Limits.** `mlock` is bounded by `RLIMIT_MEMLOCK` (or needs
  `CAP_IPC_LOCK`); a window that does not fit fails with `ENOMEM`.
- **Ranges are pages.** Every range is widened to the pages that hold
  it and clipped to the mapping; `page_span()` shows the result. A range
  past the end, or an empty one, is a successful no-op.
- **MAP_SHARED, read-only by default.** The mapping sees the file as the
  kernel holds it, within the size at the time of the map. A regular file
  maps whole, or as a region within its size; a file that is not regular
  (a device) maps only as a region with a length, which the caller must get
  right: a read past what the device backs raises `SIGBUS`.
- **Writable.** `MapOptions::writable` adds `PROT_WRITE`; the descriptor must
  be open `O_RDWR` (`O_RDONLY` and `O_WRONLY` are refused with `EACCES`, a
  zero-length region included). Writing to a file a disk filesystem holds is
  not for a real-time thread: the first write after each writeback faults.
- **Descriptor.** Neither `map()` nor `open()` keeps the descriptor;
  `open()` closes its own, `map()` leaves the caller's for the caller.

## Further reading

- [REALTIME_MODULE.md](REALTIME_MODULE.md) — `TimerConfig::lock_memory`
  and process-wide locking.
