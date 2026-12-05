[← back to module index](README.md)

# container

Generic bounded, zero-heap containers used across protocol state machines
and other modules.

## Overview

`container` collects fixed-capacity data structures whose storage is fully
embedded in the object — no heap allocation after construction, no global
allocator dependency, and a compile-time ceiling on size. They are
intended for code paths where allocation is either forbidden (real-time,
interrupt-adjacent) or simply undesirable (small, bounded protocol state).

Three containers ship, all header-only templates. The first two are
parameterised on their element type and a compile-time capacity:

- `SlotTable<Entry, MaxN>` — an unordered bag for tracking a small set of
  outstanding work items that are added, searched by predicate, and
  removed in arbitrary order. Removal is O(1) swap-with-last. Backed by
  `statusbar::sg14::inplace_vector`.
- `PresentationSlotMap<Payload, Capacity>` — a time-keyed slot ring where
  each slot owns a quantized timestamp window and one payload.
  Stale-vs-live discrimination happens at read time by comparing the
  requested time's quantized boundary to the slot's stored timestamp;
  there is no sweep or retire step. Backed by `std::array`.

The third, `FlatTrie`, maps sequences of keys to a leaf value in memory
the caller provides, and can be written out as a pointer-free image and
read back, from a file or an `mmap`, with no parsing step. See
"FlatTrie" below.

All of them are single-threaded. None uses atomics or memory ordering;
if you need cross-thread access, copy out at the boundary. A
`FlatTrieView` is read-only, so several threads may read one image.

## Key types

- `SlotTable<Entry, MaxN>` — bounded bag. `add()` returns `bool` (false
  when full). `remove(index)` is O(1) swap-with-last. `find_if(pred)`
  returns `capacity()` as the not-found sentinel. `max_capacity` is the
  compile-time ceiling; the constructor optionally accepts a runtime
  soft cap in `[0, MaxN]` (primarily for tests that want to exercise
  full-slot behaviour at a smaller bound).
- `PresentationSlotMap<Payload, Capacity>` — time-keyed slot ring. The
  slot index for `time_ns` is `(time_ns / slot_width_ns) % Capacity`.
  `store()` overwrites unconditionally; `store_if_absent()` writes only
  if the slot's stored timestamp doesn't already match the requested
  time. `load()` returns `std::optional<Payload>`, populated only when
  the stored timestamp matches the requested time's quantized boundary.
  `empty_slot` (= `INT64_MIN`) is the never-written sentinel; `capacity`
  is the compile-time slot count.
- `FlatTrieBuilder<Key, Leaf>` — the mutable trie over a caller's byte
  span. `insert(keys, leaf)` answers `Insert::ok`, `exists` (that exact
  sequence already has a leaf; the first wins) or `full` (out of nodes or
  edges, the trie untouched); `find(keys)` returns `std::optional<Leaf>`;
  `match(pattern, visit)`; `image_size()` and `write_image(out)`.
- `FlatTrieView<Key, Leaf>` — the read-only trie over an image.
  `attach(image)` validates it once and returns `std::optional`; then
  `find(keys)` (a binary search per level) and `match(pattern, visit)`.
- `TrieMatcher<M, Key>` — the concept a `match()` pattern segment
  satisfies: `is_literal()`, `literal_key()`, `matches(key)`.

## Quick example

```cpp
#include "statusbar/container/container.hpp"
#include <cstdint>

using namespace statusbar;

int main()
{
    // 8 slots × 1 ms = 8 ms window before wraparound.
    constexpr int64_t kSlotNs = 1'000'000;
    container::PresentationSlotMap<uint32_t, 8> map{kSlotNs};

    map.store(3'000'000, 42);                          // primary
    map.store_if_absent(3'000'000, 99);                // rejected: primary wins
    auto p = map.load(3'500'000);                      // engaged, *p == 42

    map.store(11'000'000, 7);                          // wraps slot for T=3ms
    bool stale = map.has_payload_at(3'000'000);        // false
    (void)p; (void)stale;
    return 0;
}
```

## FlatTrie

A trie in two phases, with no heap in either.

**Build.** `FlatTrieBuilder<Key, Leaf>` carves its node and edge arrays
out of one byte span the caller provides (stack, static, heap or an
`mmap`), with the maximum node and edge counts fixed when it is made.
`storage_size(max_nodes, max_edges)` says how many bytes that takes;
the span must be 8-byte aligned (`storage_align`). Each node keeps its
children as a linked list, so an insert is O(children) with nothing
moved, and `find` and `match` on the builder walk those lists. To grow,
make a larger builder over new storage seeded from the old one (the
four-argument constructor copies it in).

**Freeze.** `write_image(out)` writes the canonical read-only image into
`image_size()` bytes, 8-byte aligned: a header, a per-node child range,
the keys sorted within each range, the leaves, and a bitmap of which
nodes have one. The image holds no pointers and no byte-order
translation; it is in the host's native order, and the header's magic,
version and the sizes and alignments of `Key` and `Leaf` let
`FlatTrieView::attach` refuse an image written by another trie type.
Persist it, map it back, attach.

**Read.** `FlatTrieView<Key, Leaf>::attach(image)` checks the structure
once (magic, version, geometry, child indices in bounds, keys strictly
sorted within each node) and returns `std::nullopt` for anything off, so
a view never serves a bad image. The view borrows the bytes: keep them
alive and unchanged (a mapped image should be a private or read-only
mapping). `find(keys)` is one binary search per key; `match(pattern,
visit)` calls `visit(leaf)` for every key sequence of exactly the
pattern's length that the pattern matches, where each segment is a
literal (one binary search) or a predicate over a node's child keys.

`Key` and `Leaf` must be trivially copyable with an alignment of at most
8, and `Key` needs `==` and `<`. Node 0 is the root; an empty trie is a
root with no leaf, and the empty key sequence maps to the root's leaf.

```cpp
#include "statusbar/container/container_flat_trie.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

using namespace statusbar::container;

int main()
{
    using Builder = FlatTrieBuilder<uint16_t, uint32_t>;
    alignas(8) std::array<std::byte, Builder::storage_size(16, 16)> storage{};
    Builder trie{storage, 16, 16};

    std::array<uint16_t, 3> const path{0x22f0, 2, 7};
    (void)trie.insert(path, 42);

    alignas(8) std::array<std::byte, 512> image{};
    if (trie.image_size() > image.size() || trie.write_image(image) == 0) {
        return 1;
    }
    auto const view = FlatTrieView<uint16_t, uint32_t>::attach(image);
    return view && view->find(path) == 42U ? 0 : 1;
}
```

## Headers

- `statusbar/container/container.hpp` — module header. Pulls in every
  container type in the module; this is what consumers should
  `#include`.
- `statusbar/container/container_slot_table.hpp` — `SlotTable`.
- `statusbar/container/container_presentation_slot_map.hpp` —
  `PresentationSlotMap`.
- `statusbar/container/container_flat_trie.hpp` — `FlatTrieBuilder`,
  `FlatTrieView`, `FlatTrieImageLayout`, `TrieMatcher`. Not included by
  `container.hpp`; include it by name.

There are no `.cpp` files; the module is header-only.

## Dependencies

- **Statusbar modules:** none. `container` is a leaf module — nothing
  inside it `#include`s another first-party statusbar module.
- **System / external:**
  - `statusbar::sg14::inplace_vector` from
    `statusbar/sg14/inplace_vector.h` — backing storage for `SlotTable`.
  - `<array>`, `<algorithm>`, `<bit>`, `<cassert>`, `<concepts>`,
    `<cstddef>`, `<cstdint>`, `<cstring>`, `<limits>`, `<optional>`,
    `<span>`, `<utility>` from the C++ standard library.

> **Convention:** `statusbar/sg14/` holds vendored third-party headers
> with their own [README](../statusbar/sg14/README.md); it is *not* a
> first-party statusbar module. The types there live in the
> `statusbar::sg14::` namespace only to avoid colliding with any other
> vendored copy of SG14 a downstream consumer might pull in. That is why
> `inplace_vector` appears under "System / external" rather than
> "Statusbar modules" — the same convention is followed in
> [`ARGS_MODULE.md`](ARGS_MODULE.md) for `inplace_function`.

## Notes & caveats

- `SlotTable` indices and pointers are **not stable** across `add` /
  `remove` / `clear`. Removal swaps the last entry into the removed
  slot, so both change identity. Don't cache an index across mutations.
- `SlotTable::find_if` returns `capacity()` (the runtime soft cap), not
  `size()`, as its not-found sentinel — so `index >= table.capacity()`
  is a uniform not-found check whether or not a soft cap was set.
- `SlotTable::operator[]` is unchecked; use `get(index)` for a nullable
  pointer if the index might be out of range.
- `PresentationSlotMap` is read-side stale-aware: there is no separate
  retire/sweep step. A slot holds whatever was last written until
  overwritten, and `load`/`has_payload_at` check the stored timestamp
  against the requested time's quantized boundary.
- `PresentationSlotMap` requires `slot_width_ns > 0` and non-negative
  `time_ns` (debug-asserted). Real presentation times in the codebase
  are gPTP / unix nanoseconds and always positive.
- The ring covers exactly `slot_width_ns * Capacity` ns before index
  reuse. Choose `Capacity` so the consumer's worst-case lag plus the
  producer's worst-case lead fit inside that window.
- `store()` is the canonical write; `store_if_absent()` is the
  fallback-source write that must not displace a primary that already
  arrived for the same quantized time.
- `live_count()` is a linear scan intended for tests and diagnostics —
  not the hot path.

## Further reading

- [`statusbar/sg14/README.md`](../statusbar/sg14/README.md) — vendored
  `inplace_vector` / `inplace_function` headers and import provenance.
