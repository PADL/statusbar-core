// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// clang-tidy plugin: statusbar-block-statements.
///
/// Counts the statements written directly inside each `{ ... }` block and
/// reports a block holding more than MaxStatements (default 4). A nested
/// block counts as one statement of its parent, not as its contents, so the
/// measure is "how much is going on at this level" rather than total size —
/// `readability-function-size` already bounds the latter, per function.
///
/// The diagnostic is attached to the opening brace, which is what makes
/// `// NOLINT(statusbar-block-statements)` on the brace's line suppress it. A
/// note on the closing brace follows it, so a reader of the output -- the
/// check-block-statements.sh gate -- knows the block's whole extent and can
/// match a change against the lines inside it, not only the brace.
///
/// A `using` of any kind and a `static_assert` are not counted: they do
/// nothing when the block runs, and a short name should not cost a statement.
///
/// Three exemptions, each of which was a false positive before it was one:
///
///  - a `switch` body is a single block holding every case, so bounding it
///    would mean bounding the number of cases;
///  - an implicit or defaulted member (a compiler-written copy assignment, a
///    defaulted `operator==`) has a body of one statement per member, and
///    that body's location is the *struct's* declaration, so the finding
///    lands on code nobody wrote;
///  - `*_test.cpp` and `*_fuzzer.cpp` are lists of cases, where a long block
///    is the shape of the file rather than a problem in it.
///
/// Built by cmake/clang_tidy.cmake against the installed clang-tidy's own
/// headers, and loaded with `clang-tidy -load=`. It must be compiled against
/// the same LLVM generation as the clang-tidy binary that loads it.
///
/// This file also holds the module that registers the house checks: this
/// one, statusbar-discarded-status (statusbar_tidy_discarded_status.hpp),
/// statusbar-explicit-parentheses (statusbar_tidy_explicit_parentheses.hpp),
/// statusbar-condition-terms (statusbar_tidy_condition_terms.hpp) and
/// statusbar-unchecked-calls (statusbar_tidy_unchecked_calls.hpp). One
/// plugin carries all five, so whoever loads it for one has the others.

#include "statusbar_tidy_condition_terms.hpp"
#include "statusbar_tidy_discarded_status.hpp"
#include "statusbar_tidy_explicit_parentheses.hpp"
#include "statusbar_tidy_unchecked_calls.hpp"

#include <clang-tidy/ClangTidyCheck.h>
#include <clang-tidy/ClangTidyModule.h>
#include <llvm/Config/llvm-config.h>
#if LLVM_VERSION_MAJOR < 22
// Moved into ClangTidyModule.h in LLVM 22, where including this one warns.
#    include <clang-tidy/ClangTidyModuleRegistry.h>
#endif

#include <clang/AST/ASTContext.h>
#include <clang/AST/Decl.h>
#include <clang/AST/DeclCXX.h>
#include <clang/AST/Stmt.h>
#include <clang/ASTMatchers/ASTMatchFinder.h>
#include <clang/ASTMatchers/ASTMatchers.h>
#include <clang/Basic/SourceManager.h>
#include <llvm/ADT/STLExtras.h>
#include <llvm/ADT/StringRef.h>
#include <llvm/Support/Casting.h>

namespace statusbar::tidy {

namespace {

using namespace clang::ast_matchers;

/// A file whose long blocks are its shape, not a finding.
auto is_exempt_file(llvm::StringRef path) -> bool
{
    return path.ends_with("_test.cpp") || path.ends_with("_fuzzer.cpp");
}

/// A declaration that does nothing when its block runs.
auto is_compile_time_only(clang::Decl const* declaration) -> bool
{
    bool const is_using =
        llvm::isa<clang::TypeAliasDecl, clang::UsingDirectiveDecl, clang::UsingDecl, clang::UsingEnumDecl>(declaration);
    return is_using || llvm::isa<clang::StaticAssertDecl>(declaration);
}

/// Whether @p statement counts towards the limit.
auto is_counted(clang::Stmt const* statement) -> bool
{
    auto const* declarations = llvm::dyn_cast<clang::DeclStmt>(statement);
    return (declarations == nullptr) || (!llvm::all_of(declarations->decls(), is_compile_time_only));
}

/// The statements of @p block that count, its direct children only.
auto counted_statements(clang::CompoundStmt const& block) -> unsigned
{
    return static_cast<unsigned>(llvm::count_if(block.body(), is_counted));
}

}  // namespace

class BlockStatementsCheck : public clang::tidy::ClangTidyCheck
{
  public:
    BlockStatementsCheck(llvm::StringRef name, clang::tidy::ClangTidyContext* context)
        : ClangTidyCheck(name, context)
        , max_statements_{Options.get("MaxStatements", default_max_statements)}
    {}

    void storeOptions(clang::tidy::ClangTidyOptions::OptionMap& opts) override
    {
        Options.store(opts, "MaxStatements", max_statements_);
    }

    void registerMatchers(MatchFinder* finder) override
    {
        // The exemptions that the matcher language can state are stated
        // here, so the check() body only has to deal with the file name.
        finder->addMatcher(
            compoundStmt(unless(hasParent(switchStmt())), unless(hasAncestor(functionDecl(anyOf(isImplicit(), isDefaulted())))))
                .bind("block"),
            this);
    }

    void check(MatchFinder::MatchResult const& result) override
    {
        auto const* block = result.Nodes.getNodeAs<clang::CompoundStmt>("block");
        if (block == nullptr || !is_reportable(*block, result)) {
            return;
        }
        diag(block->getLBracLoc(), "block contains %0 statements; at most %1 belong at one level")
            << counted_statements(*block) << max_statements_;
        diag(block->getRBracLoc(), "the block ends here", clang::DiagnosticIDs::Note);
    }

  private:
    /// A block in a file this check reads, holding more than the bound.
    /// Direct children only: a nested block, a lambda body, an `if`'s own
    /// braces each count once, whatever they contain.
    [[nodiscard]] auto is_reportable(clang::CompoundStmt const& block, MatchFinder::MatchResult const& result) const -> bool
    {
        clang::SourceLocation const brace = block.getLBracLoc();
        if (brace.isInvalid() || result.SourceManager == nullptr) {
            return false;
        }
        if (is_exempt_file(result.SourceManager->getFilename(brace))) {
            return false;
        }
        return counted_statements(block) > max_statements_;
    }

    static constexpr unsigned default_max_statements = 4;

    unsigned max_statements_;
};

namespace {

class StatusbarTidyModule : public clang::tidy::ClangTidyModule
{
  public:
    void addCheckFactories(clang::tidy::ClangTidyCheckFactories& factories) override
    {
        factories.registerCheck<BlockStatementsCheck>("statusbar-block-statements");
        factories.registerCheck<DiscardedStatusCheck>("statusbar-discarded-status");
        factories.registerCheck<ExplicitParenthesesCheck>("statusbar-explicit-parentheses");
        factories.registerCheck<ConditionTermsCheck>("statusbar-condition-terms");
        factories.registerCheck<UncheckedCallsCheck>("statusbar-unchecked-calls");
    }
};

// Registered on load. The name is what `-checks=statusbar-*` selects.
// NOLINTNEXTLINE(cert-err58-cpp,fuchsia-statically-constructed-objects)
clang::tidy::ClangTidyModuleRegistry::Add<StatusbarTidyModule> const statusbar_module{"statusbar-module", "Statusbar house rules"};

}  // namespace

}  // namespace statusbar::tidy
