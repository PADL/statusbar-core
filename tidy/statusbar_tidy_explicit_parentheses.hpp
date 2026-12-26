#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// clang-tidy check: statusbar-explicit-parentheses.
///
/// Reports an operand of `&&`, of `||` or of a comparison (`<`, `>`, `<=`,
/// `>=`, `==`, `!=`, `<=>`) that is itself an operation and is written
/// without parentheses, and offers the parentheses as a fix:
///
///     return accuracy >= zero && accuracy != UNBOUNDED;
///     return (accuracy >= zero) && (accuracy != UNBOUNDED);
///
/// The reader is left nothing to recall from the precedence table, which is
/// what MISRA C++:2008 5-2-1 and MISRA C:2012 12.1 ask for.
///
/// An operand needs parentheses when it is
///
///  - a binary operation of any kind: `a + b < c` becomes `(a + b) < c`,
///    `a < b && c` becomes `(a < b) && c`, `a || b && c` becomes
///    `a || (b && c)`;
///  - a negation: `!a && b` becomes `(!a) && b`.
///
/// It needs none when it is
///
///  - a name, a literal, a call, a member, a subscript or a cast;
///  - a unary operation other than `!`: `-x`, `*p`, `&x`, `~x`, `++i`;
///  - the left operand of `&&` that is itself `&&`, and likewise for `||`:
///    `a && b && c` is a chain of one operator and reads left to right.
///
/// Built-in and overloaded operators count alike, and so does a comparison
/// the compiler rewrites from another (`!=` from `==`, `<` from `<=>`).
/// Mixed arithmetic (`a + b * c`) is readability-math-missing-parentheses'
/// business, not this check's.
///
/// Only code as it is written is read: a template is looked at once, not
/// once per instantiation, and an operator or an operand that comes out of
/// a macro's body is left alone, since the fix would belong in the macro. An
/// operation written whole as a macro's argument is read where it is written.

#include <array>
#include <optional>

#include <clang-tidy/ClangTidyCheck.h>
#include <clang/AST/ASTTypeTraits.h>
#include <clang/AST/Expr.h>
#include <clang/AST/ExprCXX.h>
#include <clang/ASTMatchers/ASTMatchFinder.h>
#include <clang/ASTMatchers/ASTMatchers.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Lex/Lexer.h>
#include <llvm/ADT/StringRef.h>
#include <llvm/Support/Casting.h>

namespace statusbar::tidy {

namespace explicit_parentheses {

/// What the compiler put around @p expr, taken off once: implicit casts and
/// temporaries, a converting constructor and a conversion function, each of
/// which covers the same text as what it wraps. Parentheses stay.
inline auto unwrapped_once(clang::Expr const& expr) -> clang::Expr const*
{
    clang::Expr const* const plain = expr.IgnoreImplicit();
    auto const* const construct = llvm::dyn_cast<clang::CXXConstructExpr>(plain);
    auto const* const conversion = llvm::dyn_cast<clang::CXXMemberCallExpr>(plain);
    if ((construct != nullptr) && (construct->getNumArgs() >= 1) &&
        (construct->getArg(0)->getSourceRange() == plain->getSourceRange())) {
        return construct->getArg(0);
    }
    clang::Expr const* const object = (conversion != nullptr) ? conversion->getImplicitObjectArgument() : nullptr;
    return ((object != nullptr) && (object->getSourceRange() == plain->getSourceRange())) ? object : plain;
}

/// @p expr as it is written, with nothing of the compiler's around it.
inline auto as_written(clang::Expr const& expr) -> clang::Expr const&
{
    clang::Expr const* at = &expr;
    clang::Expr const* before = nullptr;
    while (at != before) {
        before = at;
        at = unwrapped_once(*at);
    }
    return *at;
}

/// The binary operator @p expr applies, if it applies one: built in,
/// overloaded, or rewritten from another. `a++` on a class type is a call
/// with two arguments and no binary operator.
inline auto binary_operator_of(clang::Expr const& expr) -> std::optional<clang::BinaryOperatorKind>
{
    if (auto const* const binary = llvm::dyn_cast<clang::BinaryOperator>(&expr)) {
        return binary->getOpcode();
    }
    if (auto const* const rewritten = llvm::dyn_cast<clang::CXXRewrittenBinaryOperator>(&expr)) {
        return rewritten->getOperator();
    }
    auto const* const call = llvm::dyn_cast<clang::CXXOperatorCallExpr>(&expr);
    bool const infix = (call != nullptr) && call->isInfixBinaryOp() && (call->getOperator() != clang::OO_PlusPlus) &&
        (call->getOperator() != clang::OO_MinusMinus);
    return infix ? std::optional{clang::BinaryOperator::getOverloadedOpcode(call->getOperator())} : std::nullopt;
}

/// The two operands of @p expr, which binary_operator_of() has an operator
/// for, in the order they are written.
inline auto operands_of(clang::Expr const& expr) -> std::array<clang::Expr const*, 2>
{
    if (auto const* const binary = llvm::dyn_cast<clang::BinaryOperator>(&expr)) {
        return {binary->getLHS(), binary->getRHS()};
    }
    if (auto const* const rewritten = llvm::dyn_cast<clang::CXXRewrittenBinaryOperator>(&expr)) {
        return {rewritten->getLHS(), rewritten->getRHS()};
    }
    auto const* const call = llvm::cast<clang::CXXOperatorCallExpr>(&expr);
    return {call->getArg(0), call->getArg(1)};
}

/// Where the operator of @p expr, which binary_operator_of() has an operator
/// for, is written.
inline auto operator_location_of(clang::Expr const& expr) -> clang::SourceLocation
{
    if (auto const* const binary = llvm::dyn_cast<clang::BinaryOperator>(&expr)) {
        return binary->getOperatorLoc();
    }
    if (auto const* const rewritten = llvm::dyn_cast<clang::CXXRewrittenBinaryOperator>(&expr)) {
        return rewritten->getOperatorLoc();
    }
    return llvm::cast<clang::CXXOperatorCallExpr>(&expr)->getOperatorLoc();
}

/// Whether the operator of @p expr is written in a file or in a macro's
/// argument, and not in a macro's body.
inline auto operator_is_written_in_place(clang::Expr const& expr, clang::SourceManager const& sm) -> bool
{
    clang::SourceLocation const at = operator_location_of(expr);
    return at.isFileID() || sm.isMacroArgExpansion(at);
}

/// Whether @p expr is `!x`, built in or overloaded.
inline auto is_negation(clang::Expr const& expr) -> bool
{
    auto const* const unary = llvm::dyn_cast<clang::UnaryOperator>(&expr);
    auto const* const call = llvm::dyn_cast<clang::CXXOperatorCallExpr>(&expr);
    bool const built_in = (unary != nullptr) && (unary->getOpcode() == clang::UO_LNot);
    bool const overloaded = (call != nullptr) && (call->getNumArgs() == 1) && (call->getOperator() == clang::OO_Exclaim);
    return built_in || overloaded;
}

/// Whether the check reads the operands of @p op.
inline auto reads_operands_of(clang::BinaryOperatorKind const op) -> bool
{
    return clang::BinaryOperator::isLogicalOp(op) || clang::BinaryOperator::isComparisonOp(op);
}

/// Whether @p operand, as written, has to be in parentheses under @p outer.
/// @p is_left says which side of @p outer it is on: a chain of one logical
/// operator has its earlier links on the left.
inline auto needs_parentheses(clang::BinaryOperatorKind const outer, clang::Expr const& operand, bool const is_left) -> bool
{
    std::optional<clang::BinaryOperatorKind> const inner = binary_operator_of(operand);
    bool const chained = is_left && clang::BinaryOperator::isLogicalOp(outer) && (inner == outer);
    return (inner.has_value() && (!chained)) || is_negation(operand);
}

}  // namespace explicit_parentheses

class ExplicitParenthesesCheck : public clang::tidy::ClangTidyCheck
{
  public:
    ExplicitParenthesesCheck(llvm::StringRef name, clang::tidy::ClangTidyContext* context)
        : ClangTidyCheck(name, context)
    {}

    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override
    {
        using namespace clang::ast_matchers;
        auto const operation = expr(anyOf(binaryOperator(), cxxOperatorCallExpr(), cxxRewrittenBinaryOperator()));
        finder->addMatcher(traverse(clang::TK_IgnoreUnlessSpelledInSource, operation.bind("operation")), this);
    }

    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override
    {
        using namespace explicit_parentheses;
        auto const* const operation = result.Nodes.getNodeAs<clang::Expr>("operation");
        bool const usable = (operation != nullptr) && (result.SourceManager != nullptr);
        std::optional<clang::BinaryOperatorKind> const op = usable ? binary_operator_of(*operation) : std::nullopt;
        if (op.has_value() && reads_operands_of(*op) && operator_is_written_in_place(*operation, *result.SourceManager)) {
            std::array<clang::Expr const*, 2> const operands = operands_of(*operation);
            look_at(*op, *operands[0], true, *result.SourceManager);
            look_at(*op, *operands[1], false, *result.SourceManager);
        }
    }

  private:
    /// Reports @p operand of @p outer when it needs parentheses and has its
    /// whole text in a file, where the fix can be written.
    void look_at(
        clang::BinaryOperatorKind const outer, clang::Expr const& operand, bool const is_left, clang::SourceManager const& sm)
    {
        using namespace explicit_parentheses;
        clang::Expr const& written = as_written(operand);
        clang::CharSourceRange const range =
            clang::Lexer::makeFileCharRange(clang::CharSourceRange::getTokenRange(written.getSourceRange()), sm, getLangOpts());
        if (range.isInvalid() || (!needs_parentheses(outer, written, is_left))) {
            return;
        }
        diag(range.getBegin(), "this operand of '%0' is itself an operation and is not in parentheses")
            << clang::BinaryOperator::getOpcodeStr(outer) << clang::FixItHint::CreateInsertion(range.getBegin(), "(")
            << clang::FixItHint::CreateInsertion(range.getEnd(), ")");
    }
};

}  // namespace statusbar::tidy
