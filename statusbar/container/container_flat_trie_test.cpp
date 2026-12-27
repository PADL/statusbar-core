// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/container/container_flat_trie.hpp"

#include "statusbar/test/test.hpp"

#include <array>
#include <cstring>
#include <vector>

using statusbar::container::FlatTrieBuilder;
using statusbar::container::FlatTrieImageLayout;
using statusbar::container::FlatTrieView;

namespace {

using Builder = FlatTrieBuilder<std::uint64_t, std::uint32_t>;
using View = FlatTrieView<std::uint64_t, std::uint32_t>;

/// A '#'-style matcher: literal key, any, or any-odd-key.
struct TestMatcher
{
    enum class Kind : std::uint8_t
    {
        literal,
        any,
        any_odd,
    };
    Kind kind = Kind::literal;
    std::uint64_t key = 0;

    [[nodiscard]] auto is_literal() const -> bool { return kind == Kind::literal; }
    [[nodiscard]] auto literal_key() const -> std::uint64_t { return key; }
    [[nodiscard]] auto matches(std::uint64_t k) const -> bool { return (kind == Kind::any) || ((k % 2) == 1); }
};

auto keys(std::initializer_list<std::uint64_t> ks) -> std::vector<std::uint64_t>
{
    return {ks};
}

using Image = std::array<std::byte, Builder::storage_size(8, 8)>;

/// Writes the image of a root with the children 1 and 2, a leaf on each:
/// three nodes and two edges. Returns the bytes written.
auto write_two_child_image(Image& image) -> size_t
{
    alignas(Builder::storage_align) std::array<std::byte, Builder::storage_size(8, 8)> storage;
    Builder t(storage, 8, 8);
    EXPECT_TRUE(t.insert(keys({2}), 20U) == Builder::Insert::ok);
    EXPECT_TRUE(t.insert(keys({1}), 10U) == Builder::Insert::ok);
    return t.write_image(image);
}

/// Whether a copy of the image attaches after `value` is written at
/// `offset`.
auto attaches_with(Image const& image, size_t written, size_t offset, auto value) -> bool
{
    alignas(View::image_align) Image changed = image;
    std::memcpy(changed.data() + offset, &value, sizeof value);
    return View::attach(std::span<std::byte const>(changed.data(), written)).has_value();
}

}  // namespace

TEST(container_flat_trie, builder_on_stack_storage)
{
    // Zero-heap: the whole trie lives in a stack buffer.
    alignas(Builder::storage_align) std::array<std::byte, Builder::storage_size(16, 16)> storage;
    Builder t(storage, 16, 16);
    EXPECT_EQ(t.node_count(), 1U);  // the root
    EXPECT_EQ(t.edge_count(), 0U);

    EXPECT_TRUE(t.insert(keys({1, 2, 3}), 100U) == Builder::Insert::ok);
    EXPECT_TRUE(t.insert(keys({1, 2, 4}), 101U) == Builder::Insert::ok);
    EXPECT_TRUE(t.insert(keys({1, 9}), 102U) == Builder::Insert::ok);
    EXPECT_EQ(t.node_count(), 6U);
    EXPECT_EQ(t.edge_count(), 5U);

    // First mapping wins.
    EXPECT_TRUE(t.insert(keys({1, 2, 3}), 999U) == Builder::Insert::exists);
    EXPECT_EQ(*t.find(keys({1, 2, 3})), 100U);
    EXPECT_EQ(*t.find(keys({1, 2, 4})), 101U);
    EXPECT_EQ(*t.find(keys({1, 9})), 102U);

    // Interior nodes and unknown paths resolve to nothing; a prefix node
    // can be mapped later.
    EXPECT_FALSE(t.find(keys({1, 2})).has_value());
    EXPECT_FALSE(t.find(keys({7})).has_value());
    EXPECT_TRUE(t.insert(keys({1, 2}), 103U) == Builder::Insert::ok);
    EXPECT_EQ(*t.find(keys({1, 2})), 103U);
}

TEST(container_flat_trie, capacity_full_leaves_trie_untouched)
{
    alignas(Builder::storage_align) std::array<std::byte, Builder::storage_size(3, 3)> storage;
    Builder t(storage, 3, 3);
    EXPECT_TRUE(t.insert(keys({1, 2}), 1U) == Builder::Insert::ok);  // uses nodes 1,2
    auto const nodes = t.node_count();
    auto const edges = t.edge_count();
    EXPECT_TRUE(t.insert(keys({1, 3, 4}), 2U) == Builder::Insert::full);
    EXPECT_EQ(t.node_count(), nodes);
    EXPECT_EQ(t.edge_count(), edges);
    EXPECT_FALSE(t.find(keys({1, 3, 4})).has_value());

    // Relocation into bigger storage carries everything across.
    alignas(Builder::storage_align) std::array<std::byte, Builder::storage_size(16, 16)> bigger;
    Builder grown(bigger, 16, 16, t);
    EXPECT_EQ(*grown.find(keys({1, 2})), 1U);
    EXPECT_TRUE(grown.insert(keys({1, 3, 4}), 2U) == Builder::Insert::ok);
    EXPECT_EQ(*grown.find(keys({1, 3, 4})), 2U);
}

TEST(container_flat_trie, image_round_trip_and_view)
{
    alignas(Builder::storage_align) std::array<std::byte, Builder::storage_size(32, 32)> storage;
    Builder t(storage, 32, 32);
    // Insert out of order so the image sort matters.
    EXPECT_TRUE(t.insert(keys({5, 7}), 57U) == Builder::Insert::ok);
    EXPECT_TRUE(t.insert(keys({5, 1}), 51U) == Builder::Insert::ok);
    EXPECT_TRUE(t.insert(keys({5, 4}), 54U) == Builder::Insert::ok);
    EXPECT_TRUE(t.insert(keys({2}), 20U) == Builder::Insert::ok);
    EXPECT_TRUE(t.insert(keys({9, 1}), 91U) == Builder::Insert::ok);

    alignas(View::image_align) std::array<std::byte, Builder::storage_size(32, 32)> image_bytes;
    auto const written = t.write_image(image_bytes);
    EXPECT_EQ(written, t.image_size());

    auto view = View::attach(std::span<std::byte const>(image_bytes.data(), written));
    EXPECT_TRUE(view.has_value());
    EXPECT_EQ(view->node_count(), t.node_count());
    EXPECT_EQ(view->edge_count(), t.edge_count());
    EXPECT_EQ(*view->find(keys({5, 7})), 57U);
    EXPECT_EQ(*view->find(keys({5, 1})), 51U);
    EXPECT_EQ(*view->find(keys({5, 4})), 54U);
    EXPECT_EQ(*view->find(keys({2})), 20U);
    EXPECT_EQ(*view->find(keys({9, 1})), 91U);
    EXPECT_FALSE(view->find(keys({5})).has_value());
    EXPECT_FALSE(view->find(keys({5, 2})).has_value());

    // match: literal, any, and predicate segments — on the view AND the
    // builder (same results either side of the freeze).
    auto run = [&](auto const& trie, std::vector<TestMatcher> const& pattern) {
        std::vector<std::uint32_t> hits;
        trie.match(std::span<TestMatcher const>(pattern), [&](std::uint32_t leaf) { hits.push_back(leaf); });
        std::sort(hits.begin(), hits.end());
        return hits;
    };
    std::vector<TestMatcher> any_under_5{{TestMatcher::Kind::literal, 5}, {TestMatcher::Kind::any, 0}};
    std::vector<TestMatcher> odd_under_5{{TestMatcher::Kind::literal, 5}, {TestMatcher::Kind::any_odd, 0}};
    std::vector<TestMatcher> top_any{{TestMatcher::Kind::any, 0}};
    EXPECT_TRUE(run(*view, any_under_5) == (std::vector<std::uint32_t>{51U, 54U, 57U}));
    EXPECT_TRUE(run(*view, odd_under_5) == (std::vector<std::uint32_t>{51U, 57U}));
    EXPECT_TRUE(run(*view, top_any) == (std::vector<std::uint32_t>{20U}));
    EXPECT_TRUE(run(t, any_under_5) == run(*view, any_under_5));
    EXPECT_TRUE(run(t, odd_under_5) == run(*view, odd_under_5));
}

TEST(container_flat_trie, attach_rejects_bad_images)
{
    alignas(Builder::storage_align) std::array<std::byte, Builder::storage_size(8, 8)> storage;
    Builder t(storage, 8, 8);
    EXPECT_TRUE(t.insert(keys({1}), 1U) == Builder::Insert::ok);
    alignas(View::image_align) std::array<std::byte, Builder::storage_size(8, 8)> image;
    auto const written = t.write_image(image);
    EXPECT_TRUE(written > 0);
    auto whole = std::span<std::byte const>(image.data(), written);

    EXPECT_TRUE(View::attach(whole).has_value());
    // Truncated: header alone, or the header promising more than the span.
    EXPECT_FALSE(View::attach(whole.first(8)).has_value());
    EXPECT_FALSE(View::attach(whole.first(written - 1)).has_value());
    // Corrupt magic.
    auto bad = image;
    bad[0] = std::byte{0};
    EXPECT_FALSE(View::attach(std::span<std::byte const>(bad.data(), written)).has_value());
    // A differently-typed trie's image is refused by geometry.
    auto narrow_view = FlatTrieView<std::uint32_t, std::uint32_t>::attach(whole);
    EXPECT_FALSE(narrow_view.has_value());
    // The default view is inert.
    View detached;
    EXPECT_FALSE(detached.valid());
    EXPECT_FALSE(detached.find(keys({1})).has_value());
}

TEST(container_flat_trie, attach_rejects_each_wrong_header_field)
{
    alignas(View::image_align) Image image;
    auto const written = write_two_child_image(image);
    EXPECT_TRUE(written > 0);

    // The fields as they were written attach.
    EXPECT_TRUE(attaches_with(image, written, 4, std::uint16_t{1}));
    // Magic, version, then no nodes at all.
    EXPECT_FALSE(attaches_with(image, written, 0, std::uint32_t{0}));
    EXPECT_FALSE(attaches_with(image, written, 4, std::uint16_t{2}));
    EXPECT_FALSE(attaches_with(image, written, 8, std::uint32_t{0}));
    // Key size, key alignment, leaf size, leaf alignment.
    EXPECT_FALSE(attaches_with(image, written, 16, std::uint8_t{4}));
    EXPECT_FALSE(attaches_with(image, written, 17, std::uint8_t{4}));
    EXPECT_FALSE(attaches_with(image, written, 18, std::uint8_t{8}));
    EXPECT_FALSE(attaches_with(image, written, 19, std::uint8_t{8}));
}

TEST(container_flat_trie, attach_rejects_a_broken_structure)
{
    alignas(View::image_align) Image image;
    auto const written = write_two_child_image(image);
    EXPECT_TRUE(written > 0);
    FlatTrieImageLayout<std::uint64_t, std::uint32_t> const at(3, 2);
    auto const kids_begin = [&](size_t node) { return at.kids_begin + (node * sizeof(std::uint32_t)); };

    // The values as they were written attach: the root's range is [0, 2)
    // and its keys are 1 and 2.
    EXPECT_TRUE(attaches_with(image, written, kids_begin(0), std::uint32_t{0}));
    EXPECT_TRUE(attaches_with(image, written, at.edge_key, std::uint64_t{1}));
    // The first range does not start at 0.
    EXPECT_FALSE(attaches_with(image, written, kids_begin(0), std::uint32_t{1}));
    // The last range does not end at the edge count.
    EXPECT_FALSE(attaches_with(image, written, kids_begin(3), std::uint32_t{1}));
    // A range runs backwards.
    EXPECT_FALSE(attaches_with(image, written, kids_begin(2), std::uint32_t{1}));
    // A range runs past the edge count: by one, and by far.
    EXPECT_FALSE(attaches_with(image, written, kids_begin(1), std::uint32_t{3}));
    EXPECT_FALSE(attaches_with(image, written, kids_begin(1), std::uint32_t{1'000'000}));
    EXPECT_FALSE(attaches_with(image, written, kids_begin(2), std::uint32_t{0xffffffffU}));
    // A child is the root, or past the last node.
    EXPECT_FALSE(attaches_with(image, written, at.edge_child, std::uint32_t{0}));
    EXPECT_FALSE(attaches_with(image, written, at.edge_child, std::uint32_t{3}));
    // A node's keys are not strictly sorted.
    EXPECT_FALSE(attaches_with(image, written, at.edge_key, std::uint64_t{2}));
    EXPECT_FALSE(attaches_with(image, written, at.edge_key, std::uint64_t{3}));
}

TEST(container_flat_trie, a_relocated_builder_writes_the_same_image)
{
    alignas(Builder::storage_align) std::array<std::byte, Builder::storage_size(8, 8)> storage;
    Builder t(storage, 8, 8);
    EXPECT_TRUE(t.insert(keys({5, 7}), 57U) == Builder::Insert::ok);
    EXPECT_TRUE(t.insert(keys({5, 1}), 51U) == Builder::Insert::ok);
    EXPECT_TRUE(t.insert(keys({2}), 20U) == Builder::Insert::ok);
    alignas(Builder::storage_align) std::array<std::byte, Builder::storage_size(16, 16)> bigger;
    Builder grown(bigger, 16, 16, t);

    alignas(View::image_align) Image first{};
    alignas(View::image_align) Image second{};
    auto const written = t.write_image(first);
    EXPECT_TRUE(written > 0);
    EXPECT_EQ(grown.write_image(second), written);
    EXPECT_TRUE(std::memcmp(first.data(), second.data(), written) == 0);

    // An image is refused by a span one byte short of it.
    EXPECT_EQ(t.write_image(std::span<std::byte>(first.data(), written - 1)), 0U);
}

TEST(container_flat_trie, empty_and_root_leaf)
{
    alignas(Builder::storage_align) std::array<std::byte, Builder::storage_size(2, 1)> storage;
    Builder t(storage, 2, 1);
    EXPECT_FALSE(t.find({}).has_value());
    EXPECT_TRUE(t.insert({}, 7U) == Builder::Insert::ok);  // the root itself
    EXPECT_EQ(*t.find({}), 7U);
    EXPECT_TRUE(t.insert({}, 8U) == Builder::Insert::exists);

    alignas(View::image_align) std::array<std::byte, 256> image;
    auto const written = t.write_image(image);
    auto view = View::attach(std::span<std::byte const>(image.data(), written));
    EXPECT_TRUE(view.has_value());
    EXPECT_EQ(*view->find({}), 7U);
}

TEST_MAIN(statusbar_container, container_flat_trie_test)
