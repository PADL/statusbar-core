// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/status/statusbar_deprecated.hpp"

#include "statusbar/test/test.hpp"

// A region of old forms with the mark in each place it can stand, one old
// form using another, and the uses a test of an old form needs. What the
// compiler says of a use outside an allowed region, and whether the build
// stops for it, is checked by cmake/tests/run-deprecation-tests.sh: a file
// that must not compile cannot be one of these.

namespace {

struct NewType
{
    int value{0};
};

constexpr auto new_function() noexcept -> int
{
    return 3;
}

#if STATUSBAR_HAS_DEPRECATED_API()
STATUSBAR_ALLOW_DEPRECATED_BEGIN

STATUSBAR_DEPRECATED("use new_function()") constexpr auto old_function() noexcept -> int
{
    return 3;
}

struct STATUSBAR_DEPRECATED("use NewType") OldType
{
    int value{7};
};

using OldName STATUSBAR_DEPRECATED("use NewType") = NewType;

enum class Kind
{
    kept,
    old STATUSBAR_DEPRECATED("use Kind::kept"),
};

STATUSBAR_DEPRECATED("use NEW_LIMIT") constexpr int OLD_LIMIT{11};

STATUSBAR_DEPRECATED("use new_function()") constexpr auto old_helper() noexcept -> int
{
    return old_function() + OldType{}.value;
}

static_assert(old_function() == new_function());
static_assert(OLD_LIMIT == 11);

STATUSBAR_ALLOW_DEPRECATED_END
#endif

}  // namespace

#if STATUSBAR_HAS_DEPRECATED_API()

TEST(statusbar_status, a_marked_declaration_still_works_where_its_use_is_allowed)
{
    STATUSBAR_ALLOW_DEPRECATED_BEGIN
    EXPECT_EQ(old_function(), 3);
    EXPECT_EQ(OldType{}.value, 7);
    EXPECT_EQ(OldName{.value = 5}.value, 5);
    EXPECT_TRUE(Kind::old != Kind::kept);
    EXPECT_EQ(OLD_LIMIT, 11);
    EXPECT_EQ(old_helper(), 10);
    STATUSBAR_ALLOW_DEPRECATED_END
}

#endif

TEST(statusbar_status, the_new_form_needs_nothing_of_the_old)
{
    EXPECT_EQ(new_function(), 3);
    EXPECT_EQ(NewType{}.value, 0);
}

TEST_MAIN(statusbar_status, statusbar_deprecated_test)
