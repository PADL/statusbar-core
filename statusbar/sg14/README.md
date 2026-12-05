# statusbar/sg14

Vendored single-header libraries from the ISO C++ Study Group 14 (Low Latency)
collection, maintained by Arthur O'Dwyer at
[Quuxplusone/SG14](https://github.com/Quuxplusone/SG14).

These are to be used throughout the project in places that need a fixed-size
std::function replacement without heap allocation.

## Contents

| File | Upstream path | License |
|---|---|---|
| `inplace_vector.h` | `include/sg14/inplace_vector.h` | Boost Software License 1.0 |
| `inplace_function.h` | (SG14 repository, `inplace_function`) | Boost Software License 1.0 |

## Provenance

Both files were imported from `https://github.com/Quuxplusone/SG14` on
2026-04-05; in this repository they arrive with the commit that added
the `statusbar/sg14` directory (`git log -- statusbar/sg14` lists it).

## Local modifications

Three deliberate changes from upstream:

1. **Reformatted** to match the project's clang-format style.

2. **Namespace renamed** from `sg14::` to `statusbar::sg14::` so the types
   don't collide with any other vendored copy of SG14 that a downstream
   consumer might also pull in.

3. **Usable without exceptions.** `SG14_INPLACE_VECTOR_THROW` and
   `SG14_INPLACE_FUNCTION_THROW` (still overridable, as upstream intends)
   throw when `__cpp_exceptions` is set and call `std::terminate()`
   otherwise, and the three relocate-on-throw `try`/`catch` blocks in
   `inplace_vector` compile only with exceptions. With exceptions on, the
   behaviour is upstream's.

To take an upstream fix: re-fetch the file, apply clang-format, change
`namespace sg14` to `namespace statusbar::sg14`, and put back the
`__cpp_exceptions` guards from change 3. A diff of the vendored file
against upstream should then show only these three changes.
