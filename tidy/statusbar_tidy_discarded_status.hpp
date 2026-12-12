#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// clang-tidy check: statusbar-discarded-status.
///
/// Reports an explicit cast to void of a Status or a StatusValue<T> that no
/// comment explains. A cast to void is how a caller says "I know this can
/// fail and I am not looking": true often enough, and wrong often enough
/// that the reason belongs beside it. The cast is silent when a comment sits
///
///  - on any line of the cast itself (to the end of its last line), or
///  - on the line above it, where that line holds nothing but the comment.
///
/// A trailing comment on the statement above does not count: it speaks of
/// that statement.
///
/// What a Status is. `statusbar::Status` is `std::expected<void,
/// std::error_code>` and `StatusValue<T>` is `std::expected<T,
/// std::error_code>` (statusbar/status/status.hpp). Both are alias
/// declarations, and an alias names no type of its own, so the check matches
/// the type the aliases stand for: after every alias and typedef is resolved
/// (the canonical type), a specialization of `std::expected` whose error
/// type is `std::error_code`. A cast spelled with the alias, with another
/// alias of it, or with `std::expected` written out is the same finding; an
/// `expected` with another error type, or any other class, is none.
///
/// All three spellings of the cast count: `(void)e`, `static_cast<void>(e)`
/// and `void(e)`. `std::ignore = e` is no cast and is not looked for.
///
/// Nodiscard (default false) widens the check to a cast to void of a call to
/// any function declared `[[nodiscard]]`, whatever it returns: a bool that
/// says whether the call did anything, a subscription id that is zero when
/// the table was full.
///
/// `*_test.cpp` and `*_fuzzer.cpp` are exempt, as for
/// statusbar-block-statements: a test discards results as a matter of course.

#include <algorithm>
#include <string>

#include <clang-tidy/ClangTidyCheck.h>
#include <clang/AST/ASTContext.h>
#include <clang/AST/Attr.h>
#include <clang/AST/Expr.h>
#include <clang/ASTMatchers/ASTMatchFinder.h>
#include <clang/ASTMatchers/ASTMatchers.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Lex/Lexer.h>
#include <llvm/ADT/StringRef.h>

namespace statusbar::tidy {

namespace discarded_status {

/// Where line @p line of @p file starts, as an offset into the file. A line
/// past the last one starts at the end of the file.
inline auto offset_of_line(clang::SourceManager const& sm, clang::FileID const file, unsigned const line) -> unsigned
{
    clang::SourceLocation const at = sm.translateLineCol(file, line, 1);
    return at.isValid() ? sm.getFileOffset(at) : 0;
}

/// A copy of @p file from the start of line @p first to the end of line
/// @p last, both counted from 1. A copy, since the lexer below needs its
/// text to end in a nul and a piece of a file does not.
inline auto text_of_lines(clang::SourceManager const& sm, clang::FileID const file, unsigned const first, unsigned const last)
    -> std::string
{
    bool invalid = false;
    llvm::StringRef const buffer = sm.getBufferData(file, &invalid);
    unsigned const begin = offset_of_line(sm, file, first);
    unsigned const end = std::max(begin, offset_of_line(sm, file, last + 1));
    return invalid ? std::string{} : buffer.substr(begin, end - begin).str();
}

/// Whether @p text, which starts at the start of a line, holds a comment.
/// Lexed, not searched: a "//" inside a string literal is no comment.
inline auto holds_a_comment(std::string const& text, clang::LangOptions const& lang) -> bool
{
    clang::Lexer lexer{clang::SourceLocation{}, lang, text.data(), text.data(), text.data() + text.size()};
    lexer.SetCommentRetentionState(true);
    clang::Token token;
    bool at_end = text.empty();
    while (!at_end) {
        // True once the text is used up; the token it lexed on the way is still one to look at.
        at_end = lexer.LexFromRawLexer(token);
        if (token.is(clang::tok::comment)) {
            return true;
        }
    }
    return false;
}

/// Whether @p line is a comment and nothing else: a `//` line, the start of
/// a `/* */` block, or the line that closes one opened on a line before it.
/// A block comment that trails a statement opens on the statement's own
/// line and is that statement's.
inline auto is_a_comment_line(llvm::StringRef const line) -> bool
{
    llvm::StringRef const text = line.trim();
    bool const closes_a_block = text.ends_with("*/") && !text.contains("/*");
    return text.starts_with("//") || text.starts_with("/*") || closes_a_block;
}

/// A file whose discarded results are its manner, not a finding.
inline auto is_exempt_file(llvm::StringRef const path) -> bool
{
    return path.ends_with("_test.cpp") || path.ends_with("_fuzzer.cpp");
}

}  // namespace discarded_status

class DiscardedStatusCheck : public clang::tidy::ClangTidyCheck
{
  public:
    DiscardedStatusCheck(llvm::StringRef name, clang::tidy::ClangTidyContext* context)
        : ClangTidyCheck(name, context)
        , nodiscard_{Options.get("Nodiscard", false)}
    {}

    void storeOptions(clang::tidy::ClangTidyOptions::OptionMap& opts) override { Options.store(opts, "Nodiscard", nodiscard_); }

    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override
    {
        using namespace clang::ast_matchers;
        // The type the Status aliases stand for, with every alias resolved.
        auto const error_code = hasCanonicalType(hasDeclaration(cxxRecordDecl(hasName("::std::error_code"))));
        auto const status = expr(hasType(qualType(hasCanonicalType(hasDeclaration(classTemplateSpecializationDecl(
            hasName("::std::expected"), hasTemplateArgument(1, refersToType(qualType(error_code)))))))));
        auto const to_void = hasDestinationType(voidType());
        finder->addMatcher(explicitCastExpr(to_void, hasSourceExpression(status)).bind("status"), this);
        if (nodiscard_) {
            auto const declared_nodiscard = callExpr(callee(functionDecl(hasAttr(clang::attr::WarnUnusedResult))));
            finder->addMatcher(
                explicitCastExpr(
                    to_void, hasSourceExpression(ignoringImplicit(declared_nodiscard)), unless(hasSourceExpression(status)))
                    .bind("nodiscard"),
                this);
        }
    }

    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override
    {
        auto const* const status = result.Nodes.getNodeAs<clang::ExplicitCastExpr>("status");
        auto const* const nodiscard = result.Nodes.getNodeAs<clang::ExplicitCastExpr>("nodiscard");
        auto const* const cast = status != nullptr ? status : nodiscard;
        if (cast == nullptr || result.SourceManager == nullptr || is_explained(*cast, *result.SourceManager)) {
            return;
        }
        diag(
            cast->getBeginLoc(),
            "%select{a Status|the result of a [[nodiscard]] call}0 is cast to void and no comment says why; handle it, or "
            "say on this line or the line above why it may be discarded")
            << (status != nullptr ? 0 : 1);
    }

  private:
    /// Whether the cast is in a file the check does not read, or has its
    /// comment (has_its_comment).
    [[nodiscard]] auto is_explained(clang::ExplicitCastExpr const& cast, clang::SourceManager const& sm) const -> bool
    {
        clang::SourceLocation const begin = sm.getExpansionLoc(cast.getBeginLoc());
        clang::SourceLocation const end = sm.getExpansionLoc(cast.getEndLoc());
        if (begin.isInvalid() || end.isInvalid() || discarded_status::is_exempt_file(sm.getFilename(begin))) {
            return true;
        }
        unsigned const first = sm.getExpansionLineNumber(begin);
        unsigned const last = std::max(first, sm.getExpansionLineNumber(end));
        return has_its_comment(sm, sm.getFileID(begin), first, last);
    }

    /// Whether the cast on lines @p first to @p last of @p file has a
    /// comment on one of those lines, or alone on the line above them.
    [[nodiscard]] auto has_its_comment(
        clang::SourceManager const& sm, clang::FileID const file, unsigned const first, unsigned const last) const -> bool
    {
        using namespace discarded_status;
        return holds_a_comment(text_of_lines(sm, file, first, last), getLangOpts()) ||
            (first > 1 && is_a_comment_line(text_of_lines(sm, file, first - 1, first - 1)));
    }

    bool nodiscard_;
};

}  // namespace statusbar::tidy
