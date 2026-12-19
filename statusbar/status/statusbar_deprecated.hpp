#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// What a declaration needs once a later release removes it. An old form
// stands in a region of its header, and every declaration in the region
// carries a mark that says what to use instead:
//
//     #if STATUSBAR_HAS_DEPRECATED_API()
//     STATUSBAR_ALLOW_DEPRECATED_BEGIN
//     STATUSBAR_DEPRECATED("use new_function()") auto old_function() -> int;
//     struct STATUSBAR_DEPRECATED("use NewType") OldType {};
//     using OldName STATUSBAR_DEPRECATED("use NewName") = NewName;
//     enum class OldKind STATUSBAR_DEPRECATED("use Kind") { a, b };
//     STATUSBAR_ALLOW_DEPRECATED_END
//     #endif
//
// A build has the old forms or it does not (ENABLE_DEPRECATED_API, ON unless
// a build says otherwise; OFF defines STATUSBAR_NO_DEPRECATED_API).
//
// With them, a use compiles and the compiler reports it with the text of the
// mark, as a warning of the group -Wdeprecated-declarations. The toolchain
// files keep that group a warning where every other warning is an error
// (ENABLE_DEPRECATIONS_AS_ERRORS), so the release that marks a declaration
// still builds what was written against the release before it.
//
// Without them, the regions are not compiled: the build is the one the next
// major release gives, and a use of an old form is a use of a name that is
// not declared. Nothing changes for what another library deprecates.

// 1 in a build that has the old forms, 0 in one that does not. It is called,
// with the parentheses, so a misspelt name or a file that has not included
// this header is an error of the preprocessor and never a region that is
// quietly left out.
#if defined(STATUSBAR_NO_DEPRECATED_API)
#    define STATUSBAR_HAS_DEPRECATED_API() 0
#else
#    define STATUSBAR_HAS_DEPRECATED_API() 1
#endif

// The mark. In a build without the old forms no mark is reached, since each
// stands in a region that is not compiled. One that is reached there stands
// outside a region, so its declaration would outlive the removal, and it
// stops the build.
#if STATUSBAR_HAS_DEPRECATED_API()
#    define STATUSBAR_DEPRECATED(use_instead) [[deprecated(use_instead)]]
#else
#    define STATUSBAR_DEPRECATED(use_instead)                                                                                      \
        _Pragma("GCC error \"STATUSBAR_DEPRECATED outside an #if STATUSBAR_HAS_DEPRECATED_API() region\"")
#endif

// Between these two a use of a deprecated declaration is not reported. They
// go in two places and nowhere else:
//
//   - around the declarations of a region, where one old form uses another
//     (a compiler may report that to every file that includes the header);
//   - around the uses in the tests of an old form, which stand in a region
//     of their own:
//
//         #if STATUSBAR_HAS_DEPRECATED_API()
//         TEST(module, old_function_still_answers)
//         {
//             STATUSBAR_ALLOW_DEPRECATED_BEGIN
//             EXPECT_EQ(old_function(), 3);
//             STATUSBAR_ALLOW_DEPRECATED_END
//         }
//         #endif
//
// Anywhere else the answer is to move to the new form.
#define STATUSBAR_ALLOW_DEPRECATED_BEGIN                                                                                           \
    _Pragma("GCC diagnostic push") _Pragma("GCC diagnostic ignored \"-Wdeprecated-declarations\"")
#define STATUSBAR_ALLOW_DEPRECATED_END _Pragma("GCC diagnostic pop")
