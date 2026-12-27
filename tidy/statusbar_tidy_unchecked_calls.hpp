#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// clang-tidy check: statusbar-unchecked-calls.
///
/// Reports a call to a function whose name ends in `_unchecked` when nothing
/// the check can read shows that the call's buffer holds the octets the call
/// takes. Such a function tests nothing: its caller promised. The check asks
/// each caller to show the promise kept, in one of five ways.
///
///  1. The caller is itself an `_unchecked` function. Its own caller made the
///     promise, and that caller is asked in turn.
///
///  2. The buffer's size is in its type: an array of octets, a std::array of
///     them, a std::span of a fixed extent, a ProvenSpan. Enough octets, and
///     the call is shown.
///
///  3. The buffer is a span variable, and a test of its size against a
///     constant stands between the call and every way to reach it:
///
///         if (buf.size() < Header::LENGTH) {      // leaves when too short
///             return failure(...);
///         }
///         (void)load_unchecked(buf, &header);     // shown
///
///         if (buf.size() >= Header::LENGTH) {     // or encloses the call
///             (void)load_unchecked(buf, &header);
///         }
///
///     A subspan(O), subspan(O, L) or first(L) of the variable is read with
///     its constants: the test has to cover the octets skipped as well.
///
///  4. The buffer is a span variable, and the library's own test for the call passed for the same
///     span and the same item, at the call or in a result that is not changed after it is made:
///
///         if (auto const status = can_load(buf, &header); !status) {
///             return status;
///         }
///         (void)load_unchecked(buf, &header);     // shown
///
///  5. A NOLINT(statusbar-unchecked-calls) with the reason, where the promise
///     is kept in a way the check does not read.
///
/// The check fails closed. A test it cannot read is no test: a bound that is
/// not a constant, a size kept in another variable, a helper that tests for
/// the caller, a test in the function that calls this one. A span that is
/// written to, or handed to something that may write to it, between its test
/// and the call is not the span that was tested. In a loop, a test made
/// before the loop is good only while nothing in the function writes to the
/// span after it, and the same holds for every test in a function that has
/// a goto. A test before a case, a default or a label does not count after
/// it, as control can arrive there another way.
///
/// How many octets a call takes is read from its value's type: the type's
/// `LENGTH` constant, sizeof for a number or an enum, sizeof for a type the
/// library's own generic load or store is called for, and sizeof for the
/// types named in the SizeofTypes option. A call for any other type is
/// reported, as the check cannot tell what it takes. In a template, where
/// the type is not known, a test against `sizeof(T)` for the same T is read.
///
/// A proof is read only for a call of a function the ValueCalls option names,
/// handed a buffer and a value. What another _unchecked function takes of
/// its arguments the check does not know, so its call is reported wherever
/// it is not in an _unchecked function itself.
///
/// Options:
///
///  - ValueCalls: names of the functions, separated by `;`, that take a
///    buffer and a value and read or write the value's octets at the start of
///    the buffer. Default `load_unchecked;store_unchecked`.
///  - SizeofTypes: names of types, separated by `;`, that take sizeof octets
///    on the wire. Default `IeeeOrderedUInt;Eui48;Eui64`.
///  - ReportAccepted: when true, each call that is shown is reported too,
///    with the way it is shown, and a note at the test when a test shows it.
///    For counting the calls the check has seen against a text search, and
///    for changing each test to see that the check then reports its call.
///    Default false.
///
/// Not reported: `*_test.cpp` and `*_fuzzer.cpp`, as for
/// statusbar-block-statements. A template is read once, as written.

#include "statusbar_tidy_discarded_status.hpp"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>

#include <clang-tidy/ClangTidyCheck.h>
#include <clang/AST/ASTContext.h>
#include <clang/AST/ASTTypeTraits.h>
#include <clang/AST/Decl.h>
#include <clang/AST/DeclCXX.h>
#include <clang/AST/DeclTemplate.h>
#include <clang/AST/Expr.h>
#include <clang/AST/ExprCXX.h>
#include <clang/AST/ParentMapContext.h>
#include <clang/AST/Stmt.h>
#include <clang/AST/StmtCXX.h>
#include <clang/ASTMatchers/ASTMatchFinder.h>
#include <clang/ASTMatchers/ASTMatchers.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Lex/Lexer.h>
#include <llvm/ADT/APSInt.h>
#include <llvm/ADT/ArrayRef.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/ADT/StringRef.h>
#include <llvm/ADT/StringSwitch.h>
#include <llvm/Support/Casting.h>

namespace statusbar::tidy {

namespace unchecked_calls {

/// A count of octets, when the check could work one out.
using Octets = std::optional<std::uint64_t>;

/// No constant the check reads is larger: sums of a few of them stay far from wrapping.
inline constexpr std::uint64_t most_octets = std::uint64_t{1} << 32U;

/// The name an unresolved call, as a template holds it, names its function by.
inline auto name_of_unresolved(clang::Expr const& callee) -> std::string
{
    if (auto const* const overloads = llvm::dyn_cast<clang::OverloadExpr>(&callee)) {
        return overloads->getName().getAsString();
    }
    if (auto const* const member = llvm::dyn_cast<clang::CXXDependentScopeMemberExpr>(&callee)) {
        return member->getMember().getAsString();
    }
    auto const* const scoped = llvm::dyn_cast<clang::DependentScopeDeclRefExpr>(&callee);
    return (scoped != nullptr) ? scoped->getDeclName().getAsString() : std::string{};
}

/// The name @p call names its function by; empty when it has none.
inline auto name_of_callee(clang::CallExpr const& call) -> std::string
{
    if (auto const* const function = call.getDirectCallee()) {
        return function->getDeclName().getAsString();
    }
    clang::Expr const* const callee = call.getCallee();
    return (callee != nullptr) ? name_of_unresolved(*callee->IgnoreParenImpCasts()) : std::string{};
}

/// Whether @p name is the name of a function that tests nothing.
inline auto promises_nothing(llvm::StringRef const name) -> bool
{
    return name.ends_with("_unchecked");
}

/// The value of @p expr when the compiler can work it out here and it is a count the check reads.
inline auto constant_of(clang::Expr const& expr, clang::ASTContext& ctx) -> Octets
{
    clang::Expr::EvalResult result;
    if (expr.isValueDependent() || (!expr.EvaluateAsInt(result, ctx))) {
        return std::nullopt;
    }
    llvm::APSInt const value = result.Val.getInt();
    bool const readable = value.isNonNegative() && (value.getActiveBits() <= 32U);
    return readable ? Octets{value.getZExtValue()} : std::nullopt;
}

/// Whether the first argument of a template that holds elements names a type of one octet, or names
/// no type at all (a ProvenSpan, whose elements are octets).
inline auto holds_octets(clang::TemplateArgument const& first, clang::ASTContext& ctx) -> bool
{
    if (first.getKind() != clang::TemplateArgument::Type) {
        return true;
    }
    clang::QualType const element = first.getAsType();
    bool const sized = (!element->isDependentType()) && (!element->isIncompleteType());
    return sized && ctx.getTypeSizeInChars(element).isOne();
}

/// Whether @p name is a span whose length was tested when it was made.
inline auto is_proven_template(llvm::StringRef const name) -> bool
{
    return (name == "ProvenSpan") || (name == "ProvenMutableSpan");
}

/// Whether @p name is a template whose last argument is how many elements it holds.
inline auto is_counted_template(llvm::StringRef const name) -> bool
{
    return llvm::StringSwitch<bool>(name).Case("array", true).Case("span", true).Default(is_proven_template(name));
}

/// The octets a specialization of a counted template holds; nothing for a span of no fixed extent.
inline auto counted_octets(clang::ClassTemplateSpecializationDecl const& spec, clang::ASTContext& ctx) -> Octets
{
    clang::TemplateArgumentList const& args = spec.getTemplateArgs();
    clang::TemplateArgument const& last = args[args.size() - 1U];
    if ((last.getKind() != clang::TemplateArgument::Integral) || (!holds_octets(args[0], ctx))) {
        return std::nullopt;
    }
    llvm::APSInt const count = last.getAsIntegral();
    bool const fixed = count.isNonNegative() && (count.getActiveBits() <= 32U);
    return fixed ? Octets{count.getZExtValue()} : std::nullopt;
}

/// The octets an array of @p count elements of @p element holds, when an element is one octet.
inline auto array_octets(clang::QualType const element, llvm::APInt const& count, clang::ASTContext& ctx) -> Octets
{
    bool const octets = (!element->isDependentType()) && ctx.getTypeSizeInChars(element).isOne();
    return (octets && (count.getActiveBits() <= 32U)) ? Octets{count.getZExtValue()} : std::nullopt;
}

/// The octets an object of @p type holds when its type says so.
inline auto octets_in_type(clang::QualType const type, clang::ASTContext& ctx) -> Octets
{
    clang::QualType const plain = type.getNonReferenceType().getCanonicalType();
    if (auto const* const array = ctx.getAsConstantArrayType(plain)) {
        return array_octets(array->getElementType(), array->getSize(), ctx);
    }
    auto const* const spec = llvm::dyn_cast_or_null<clang::ClassTemplateSpecializationDecl>(plain->getAsCXXRecordDecl());
    if ((spec == nullptr) || (!is_counted_template(spec->getName()))) {
        return std::nullopt;
    }
    return counted_octets(*spec, ctx);
}

/// What the buffer argument of a call is, as far as the check reads it: octets [skipped, skipped +
/// length) of a root, or all of the root after `skipped` when no length was written.
struct Buffer
{
    clang::ValueDecl const* variable{nullptr};  ///< the root, when it is a variable or a member
    Octets held{};                              ///< the octets the root holds, when its type says so
    std::uint64_t skipped{0};
    Octets length{};
};

/// The expression inside @p expr when @p expr only wraps one: a cast written as a call, a
/// construction from one argument, braces around one value.
inline auto wrapped_in(clang::Expr const& expr) -> clang::Expr const*
{
    if (auto const* const cast = llvm::dyn_cast<clang::CXXFunctionalCastExpr>(&expr)) {
        return cast->getSubExpr();
    }
    if (auto const* const made = llvm::dyn_cast<clang::CXXConstructExpr>(&expr)) {
        return (made->getNumArgs() == 1U) ? made->getArg(0) : nullptr;
    }
    auto const* const braces = llvm::dyn_cast<clang::InitListExpr>(&expr);
    return ((braces != nullptr) && (braces->getNumInits() == 1U)) ? braces->getInit(0) : nullptr;
}

/// The variable or the member of this object that @p expr names; nullptr for anything else.
inline auto named_by(clang::Expr const& expr) -> clang::ValueDecl const*
{
    if (auto const* const ref = llvm::dyn_cast<clang::DeclRefExpr>(&expr)) {
        return llvm::dyn_cast<clang::VarDecl>(ref->getDecl());
    }
    auto const* const member = llvm::dyn_cast<clang::MemberExpr>(&expr);
    bool const of_this = (member != nullptr) && llvm::isa<clang::CXXThisExpr>(member->getBase()->IgnoreParenImpCasts());
    return of_this ? llvm::dyn_cast<clang::FieldDecl>(member->getMemberDecl()) : nullptr;
}

inline auto buffer_of(clang::Expr const& expr, clang::ASTContext& ctx) -> std::optional<Buffer>;

/// @p buffer after its first @p offset octets.
inline auto without_first(Buffer buffer, std::uint64_t const offset) -> std::optional<Buffer>
{
    if (buffer.length && (offset > *buffer.length)) {
        return std::nullopt;
    }
    buffer.skipped += offset;
    buffer.length = buffer.length ? Octets{*buffer.length - offset} : std::nullopt;
    return buffer;
}

/// The first @p length octets of @p buffer.
inline auto first_of(Buffer buffer, std::uint64_t const length) -> std::optional<Buffer>
{
    if (buffer.length && (length > *buffer.length)) {
        return std::nullopt;
    }
    buffer.length = length;
    return buffer;
}

/// The part of @p whole that a call of subspan() or first() with constant arguments takes.
inline auto part_of(Buffer const& whole, llvm::StringRef const name, llvm::ArrayRef<std::uint64_t> const constants)
    -> std::optional<Buffer>
{
    if ((name == "first") && (constants.size() == 1U)) {
        return first_of(whole, constants[0]);
    }
    if ((name != "subspan") || constants.empty()) {
        return std::nullopt;
    }
    auto const rest = without_first(whole, constants[0]);
    return (rest && (constants.size() == 2U)) ? first_of(*rest, constants[1]) : rest;
}

/// The written arguments of @p call as constants; empty when one of them is not a constant.
inline auto constant_arguments(clang::CallExpr const& call, clang::ASTContext& ctx) -> llvm::SmallVector<std::uint64_t, 2>
{
    llvm::SmallVector<std::uint64_t, 2> constants;
    for (clang::Expr const* const argument : call.arguments()) {
        bool const written = !llvm::isa<clang::CXXDefaultArgExpr>(argument);
        auto const value = written ? constant_of(*argument, ctx) : Octets{};
        if (written && (!value)) {
            return {};
        }
        constants.append(value ? 1U : 0U, value.value_or(0U));
    }
    return constants;
}

/// Whether @p type is a span whose length was tested when it was made: its parts are checked by
/// the compiler.
inline auto is_proven(clang::QualType const type) -> bool
{
    auto const* const record = type.getNonReferenceType().getCanonicalType()->getAsCXXRecordDecl();
    auto const* const spec = llvm::dyn_cast_or_null<clang::ClassTemplateSpecializationDecl>(record);
    return (spec != nullptr) && is_proven_template(spec->getName());
}

/// Whether @p name is a member function that takes a part of a span.
inline auto takes_a_part(llvm::StringRef const name) -> bool
{
    return llvm::StringSwitch<bool>(name).Case("first", true).Case("last", true).Case("subspan", true).Default(false);
}

/// The buffer a call of first(), last() or subspan() makes of the buffer it is called on. A part of
/// a proven span is checked by the compiler, and its type says what it holds; a part of any other
/// span is read from the constants the call was given, and last() is not read.
inline auto part_taken_by(clang::CXXMemberCallExpr const& call, llvm::StringRef const name, clang::ASTContext& ctx)
    -> std::optional<Buffer>
{
    clang::Expr const* const object = call.getImplicitObjectArgument();
    if (object == nullptr) {
        return std::nullopt;
    }
    if (is_proven(object->IgnoreParenImpCasts()->getType())) {
        auto const held = octets_in_type(call.getType(), ctx);
        return held ? std::optional<Buffer>{Buffer{.held = held}} : std::nullopt;
    }
    auto const whole = buffer_of(*object, ctx);
    return whole ? part_of(*whole, name, constant_arguments(call, ctx)) : std::nullopt;
}

/// Whether @p expr is written as something made of other things: a cast written as a call, a
/// construction, braces.
inline auto is_made(clang::Expr const& expr) -> bool
{
    bool const constructed = llvm::isa<clang::CXXFunctionalCastExpr>(&expr) || llvm::isa<clang::CXXConstructExpr>(&expr);
    return constructed || llvm::isa<clang::InitListExpr>(&expr);
}

/// The name of the member function @p expr calls to take a part of a span; empty when it calls none.
inline auto part_named_by(clang::Expr const& expr) -> std::string
{
    auto const* const call = llvm::dyn_cast<clang::CXXMemberCallExpr>(&expr);
    clang::CXXMethodDecl const* const method = (call != nullptr) ? call->getMethodDecl() : nullptr;
    std::string const name = (method != nullptr) ? method->getDeclName().getAsString() : std::string{};
    return takes_a_part(name) ? name : std::string{};
}

/// A buffer that is neither made of another nor a part of one: what its type says it holds, or the
/// variable it names.
inline auto buffer_named(clang::Expr const& written, clang::ASTContext& ctx) -> std::optional<Buffer>
{
    if (auto const held = octets_in_type(written.getType(), ctx)) {
        return Buffer{.held = held};
    }
    clang::ValueDecl const* const variable = named_by(written);
    return (variable != nullptr) ? std::optional<Buffer>{Buffer{.variable = variable}} : std::nullopt;
}

/// @p expr read as a buffer: what it is rooted in and which of the root's octets it is. A span made
/// of something is read as what it is made of, so that a fixed extent written over a span of any
/// length shows nothing.
inline auto buffer_of(clang::Expr const& expr, clang::ASTContext& ctx) -> std::optional<Buffer>
{
    clang::Expr const& written = *expr.IgnoreUnlessSpelledInSource();
    if (is_made(written)) {
        clang::Expr const* const inner = wrapped_in(written);
        return (inner != nullptr) ? buffer_of(*inner, ctx) : std::nullopt;
    }
    std::string const part = part_named_by(written);
    if (!part.empty()) {
        return part_taken_by(*llvm::cast<clang::CXXMemberCallExpr>(&written), part, ctx);
    }
    return buffer_named(written, ctx);
}

/// Whether @p buffer is the whole of its root.
inline auto is_whole(Buffer const& buffer) -> bool
{
    return (buffer.skipped == 0U) && (!buffer.length);
}

/// How many octets of its root @p buffer needs the root to hold for a call that takes @p taken;
/// nothing when the buffer was written shorter than the call takes.
inline auto needed_of_root(Buffer const& buffer, std::uint64_t const taken) -> Octets
{
    if (buffer.length && (*buffer.length < taken)) {
        return std::nullopt;
    }
    return buffer.skipped + buffer.length.value_or(taken);
}

/// The type of what `&x` takes the address of; a null type when @p expr is not written that way.
/// In a template the type of `&x` itself is not yet known, and the type of x is.
inline auto addressed_type_of(clang::Expr const& expr) -> clang::QualType
{
    auto const* const unary = llvm::dyn_cast<clang::UnaryOperator>(&expr);
    bool const address = (unary != nullptr) && (unary->getOpcode() == clang::UO_AddrOf);
    return address ? unary->getSubExpr()->getType() : clang::QualType{};
}

/// The type of the value a call loads or stores: what its second argument is, or points to.
inline auto value_type_of(clang::Expr const& argument) -> clang::QualType
{
    clang::Expr const& written = *argument.IgnoreParenImpCasts();
    clang::QualType const addressed = addressed_type_of(written);
    if (!addressed.isNull()) {
        return addressed.getNonReferenceType().getUnqualifiedType();
    }
    clang::QualType const type = written.getType();
    clang::QualType const value = type->isPointerType() ? type->getPointeeType() : type.getNonReferenceType();
    return value.getUnqualifiedType();
}

/// The value of the constant named LENGTH in @p record, when it has one.
inline auto length_constant_of(clang::CXXRecordDecl const& record, clang::ASTContext& ctx) -> Octets
{
    for (clang::NamedDecl const* const found : record.lookup(&ctx.Idents.get("LENGTH"))) {
        auto const* const constant = llvm::dyn_cast<clang::VarDecl>(found);
        clang::APValue const* const value = (constant != nullptr) ? constant->evaluateValue() : nullptr;
        if ((value != nullptr) && value->isInt()) {
            return Octets{value->getInt().getLimitedValue(most_octets)};
        }
    }
    return std::nullopt;
}

/// Whether @p function is the library's generic load or store: a template whose value parameter is
/// its template parameter and nothing more, which takes sizeof octets.
inline auto is_generic(clang::FunctionDecl const* const function) -> bool
{
    clang::FunctionTemplateDecl const* const primary = (function != nullptr) ? function->getPrimaryTemplate() : nullptr;
    if ((primary == nullptr) || (primary->getTemplatedDecl()->getNumParams() != 2U)) {
        return false;
    }
    clang::QualType const written = primary->getTemplatedDecl()->getParamDecl(1)->getType();
    clang::QualType const value = written->isPointerType() ? written->getPointeeType() : written.getNonReferenceType();
    return value->getAs<clang::TemplateTypeParmType>() != nullptr;
}

/// Whether @p record has a member named size: a container, whose octets sizeof does not count.
inline auto has_a_size(clang::CXXRecordDecl const& record, clang::ASTContext& ctx) -> bool
{
    return !record.lookup(&ctx.Idents.get("size")).empty();
}

/// The octets sizeof gives for @p type.
inline auto sizeof_octets(clang::QualType const type, clang::ASTContext& ctx) -> Octets
{
    return type->isIncompleteType() ? std::nullopt : Octets{static_cast<std::uint64_t>(ctx.getTypeSizeInChars(type).getQuantity())};
}

/// Whether @p name is one of the names in @p names, which `;` separates.
inline auto is_named_in(llvm::StringRef const name, llvm::StringRef const names) -> bool
{
    llvm::SmallVector<llvm::StringRef, 8> listed;
    names.split(listed, ';', -1, false);
    return llvm::is_contained(listed, name);
}

/// What reading a call's value type needs to know about the call.
struct Taken
{
    clang::QualType value;
    bool generic{false};
    llvm::StringRef sizeof_types;
};

/// The octets the library's generic load or store takes for a value of a class type: sizeof, and
/// no fewer than its LENGTH. A container's octets are not in its sizeof.
inline auto generic_octets(clang::CXXRecordDecl const& record, Taken const& taken, Octets const length, clang::ASTContext& ctx)
    -> Octets
{
    if (has_a_size(record, ctx)) {
        return length;
    }
    auto const size = sizeof_octets(taken.value, ctx);
    return (size && length) ? Octets{std::max(*size, *length)} : size;
}

/// The octets a call takes for a value of a class type.
inline auto octets_of_record(clang::CXXRecordDecl const& record, Taken const& taken, clang::ASTContext& ctx) -> Octets
{
    auto const length = length_constant_of(record, ctx);
    if (taken.generic) {
        return generic_octets(record, taken, length, ctx);
    }
    bool const listed = (!length) && is_named_in(record.getName(), taken.sizeof_types);
    return listed ? sizeof_octets(taken.value, ctx) : length;
}

/// The octets a call takes for its value; nothing when the check cannot tell.
inline auto octets_taken(Taken const& taken, clang::ASTContext& ctx) -> Octets
{
    if (taken.value->isDependentType()) {
        return std::nullopt;
    }
    if (taken.value->isArithmeticType() || taken.value->isEnumeralType()) {
        return sizeof_octets(taken.value, ctx);
    }
    clang::CXXRecordDecl const* const record = taken.value->getAsCXXRecordDecl();
    bool const defined = (record != nullptr) && record->hasDefinition();
    return defined ? octets_of_record(*record->getDefinition(), taken, ctx) : std::nullopt;
}

/// Whether the member @p member is a function that does not change its object.
inline auto is_const_method(clang::MemberExpr const& member) -> bool
{
    auto const* const method = llvm::dyn_cast<clang::CXXMethodDecl>(member.getMemberDecl());
    return (method != nullptr) && method->isConst();
}

/// Whether the use @p parent makes of a variable only reads it: its value is taken, it is seen as
/// const, or a function that does not change it is called on it.
inline auto only_reads(clang::Stmt const& parent) -> bool
{
    if (auto const* const cast = llvm::dyn_cast<clang::ImplicitCastExpr>(&parent)) {
        return (cast->getCastKind() == clang::CK_LValueToRValue) || (cast->getCastKind() == clang::CK_NoOp);
    }
    auto const* const member = llvm::dyn_cast<clang::MemberExpr>(&parent);
    return (member != nullptr) && is_const_method(*member);
}

/// The statement that uses @p ref, seen through parentheses; nullptr when it has none.
inline auto user_of(clang::Expr const& ref, clang::ASTContext& ctx) -> clang::Stmt const*
{
    clang::DynTypedNode node = clang::DynTypedNode::create(ref);
    for (;;) {
        auto const parents = ctx.getParents(node);
        clang::Stmt const* const parent = parents.empty() ? nullptr : parents[0].get<clang::Stmt>();
        if ((parent == nullptr) || (!llvm::isa<clang::ParenExpr>(parent))) {
            return parent;
        }
        node = parents[0];
    }
}

/// The stretch of a function in which a span has to stay as it was tested.
struct Stretch
{
    clang::SourceLocation after;   ///< the end of the proof
    clang::SourceLocation before;  ///< the call, or invalid for the rest of the function
};

/// Whether @p at lies in @p stretch.
inline auto lies_in(clang::SourceLocation const at, Stretch const& stretch, clang::SourceManager const& sm) -> bool
{
    if (!sm.isBeforeInTranslationUnit(stretch.after, at)) {
        return false;
    }
    return stretch.before.isInvalid() || sm.isBeforeInTranslationUnit(at, stretch.before);
}

/// Whether a use of the variable in @p stretch may change it.
inline auto may_change(clang::DeclRefExpr const& ref, Stretch const& stretch, clang::ASTContext& ctx) -> bool
{
    clang::SourceManager const& sm = ctx.getSourceManager();
    if (!lies_in(sm.getExpansionLoc(ref.getBeginLoc()), stretch, sm)) {
        return false;
    }
    clang::Stmt const* const user = user_of(ref, ctx);
    return (user == nullptr) || (!only_reads(*user));
}

/// Whether nothing in @p body may change @p variable in @p stretch.
inline auto is_left_alone(clang::VarDecl const& variable, clang::Stmt const& body, Stretch const& stretch, clang::ASTContext& ctx)
    -> bool
{
    using namespace clang::ast_matchers;
    auto const uses = match(findAll(declRefExpr(to(varDecl(equalsNode(&variable)))).bind("use")), body, ctx);
    for (auto const& use : uses) {
        auto const* const ref = use.getNodeAs<clang::DeclRefExpr>("use");
        if ((ref != nullptr) && may_change(*ref, stretch, ctx)) {
            return false;
        }
    }
    return true;
}

/// Whether the type of @p variable lets nobody change it.
inline auto is_const(clang::ValueDecl const& variable) -> bool
{
    return variable.getType().getNonReferenceType().isConstQualified();
}

/// Whether @p node is where a function or a lambda begins.
inline auto is_an_edge(clang::DynTypedNode const& node) -> bool
{
    return (node.get<clang::FunctionDecl>() != nullptr) || (node.get<clang::LambdaExpr>() != nullptr);
}

/// The first parent of @p node; nothing when it has none.
inline auto parent_of(clang::DynTypedNode const& node, clang::ASTContext& ctx) -> std::optional<clang::DynTypedNode>
{
    auto const parents = ctx.getParents(node);
    return parents.empty() ? std::nullopt : std::optional<clang::DynTypedNode>{parents[0]};
}

/// What a test has to show: that @p variable holds @p needed octets, or, in a template where the
/// count is not known, sizeof octets of @p value. When the call takes the whole of the variable,
/// the library's own test for the call shows it too: @p checker handed the variable and @p item.
struct Target
{
    clang::ValueDecl const* variable{nullptr};
    Octets needed{};
    clang::QualType value{};
    std::string checker{};
    clang::ValueDecl const* item{nullptr};
    clang::Stmt const* body{nullptr};  ///< the function around the call, for following a test's result
};

/// Whether @p bound is sizeof of the type @p value.
inline auto is_sizeof(clang::Expr const& bound, clang::QualType const value, clang::ASTContext& ctx) -> bool
{
    auto const* const trait = llvm::dyn_cast<clang::UnaryExprOrTypeTraitExpr>(bound.IgnoreParenImpCasts());
    if ((trait == nullptr) || (trait->getKind() != clang::UETT_SizeOf)) {
        return false;
    }
    clang::QualType const measured = trait->isArgumentType() ? trait->getArgumentType() : trait->getArgumentExpr()->getType();
    return ctx.hasSameUnqualifiedType(measured.getNonReferenceType(), value);
}

/// Whether a size of at least @p bound + @p slack is enough for @p target.
inline auto is_enough(Target const& target, clang::Expr const& bound, unsigned const slack, clang::ASTContext& ctx) -> bool
{
    if (!target.needed) {
        return (!target.value.isNull()) && is_sizeof(bound, target.value, ctx);
    }
    auto const constant = constant_of(bound, ctx);
    return constant && ((*constant + slack) >= *target.needed);
}

/// The variable or member whose size @p expr asks for with size() or size_bytes(); nullptr otherwise.
inline auto sized_by(clang::Expr const& expr) -> clang::ValueDecl const*
{
    auto const* const call = llvm::dyn_cast<clang::CXXMemberCallExpr>(expr.IgnoreParenImpCasts());
    clang::CXXMethodDecl const* const method = (call != nullptr) ? call->getMethodDecl() : nullptr;
    if (method == nullptr) {
        return nullptr;
    }
    std::string const name = method->getDeclName().getAsString();
    bool const asks = (name == "size") || (name == "size_bytes");
    return asks ? named_by(*call->getImplicitObjectArgument()->IgnoreParenImpCasts()) : nullptr;
}

/// One comparison read as a bound: when it comes out as `when`, the variable holds at least `bound`
/// + `slack` octets.
struct Bound
{
    clang::ValueDecl const* variable{nullptr};
    clang::Expr const* bound{nullptr};
    unsigned slack{0};
    bool when{false};
};

/// The comparison `size op bound` as a bound; the variable is left for the caller to fill in.
inline auto bound_of(clang::BinaryOperatorKind const op, clang::Expr const& bound) -> std::optional<Bound>
{
    switch (op) {
        case clang::BO_LT:
            return Bound{.bound = &bound, .slack = 0U, .when = false};
        case clang::BO_LE:
            return Bound{.bound = &bound, .slack = 1U, .when = false};
        case clang::BO_GE:
        case clang::BO_EQ:
            return Bound{.bound = &bound, .slack = 0U, .when = true};
        case clang::BO_GT:
            return Bound{.bound = &bound, .slack = 1U, .when = true};
        case clang::BO_NE:
            return Bound{.bound = &bound, .slack = 0U, .when = false};
        default:
            return std::nullopt;
    }
}

/// The comparison `size op bound` of the size of @p variable, read as a bound.
inline auto bound_on(clang::ValueDecl const& variable, clang::BinaryOperatorKind const op, clang::Expr const& bound)
    -> std::optional<Bound>
{
    auto read = bound_of(op, bound);
    if (read) {
        read->variable = &variable;
    }
    return read;
}

/// @p comparison read as a bound on the size of a variable, with the size on either side.
inline auto bound_in(clang::BinaryOperator const& comparison) -> std::optional<Bound>
{
    if (clang::ValueDecl const* const left = sized_by(*comparison.getLHS())) {
        return bound_on(*left, comparison.getOpcode(), *comparison.getRHS());
    }
    clang::ValueDecl const* const right = sized_by(*comparison.getRHS());
    auto const reversed = clang::BinaryOperator::reverseComparisonOp(comparison.getOpcode());
    return (right != nullptr) ? bound_on(*right, reversed, *comparison.getLHS()) : std::nullopt;
}

/// Whether @p comparison coming out as @p truth shows the target.
inline auto comparison_shows(
    clang::BinaryOperator const& comparison, bool const truth, Target const& target, clang::ASTContext& ctx) -> bool
{
    auto const bound = bound_in(comparison);
    if ((!bound) || (bound->when != truth)) {
        return false;
    }
    bool const same = bound->variable->getCanonicalDecl() == target.variable->getCanonicalDecl();
    return same && is_enough(target, *bound->bound, bound->slack, ctx);
}

/// A condition that shows the target says from where the span has to stay as it was tested: from
/// the condition itself, which is no place given, or from an earlier place where the test was made.
using Since = std::optional<clang::SourceLocation>;

inline auto shows(clang::Expr const& condition, bool truth, Target const& target, clang::ASTContext& ctx) -> Since;

/// Either side of @p joined that shows the target when each comes out as @p truth.
inline auto either_side_shows(clang::BinaryOperator const& joined, bool const truth, Target const& target, clang::ASTContext& ctx)
    -> Since
{
    Since const left = shows(*joined.getLHS(), truth, target, ctx);
    return left ? left : shows(*joined.getRHS(), truth, target, ctx);
}

/// Whether @p binary coming out as @p truth shows the target: `a && b` true makes both true, and
/// `a || b` false makes both false.
inline auto binary_shows(clang::BinaryOperator const& binary, bool const truth, Target const& target, clang::ASTContext& ctx)
    -> Since
{
    if (binary.isRelationalOp() || binary.isEqualityOp()) {
        return comparison_shows(binary, truth, target, ctx) ? Since{clang::SourceLocation{}} : std::nullopt;
    }
    clang::BinaryOperatorKind const both = truth ? clang::BO_LAnd : clang::BO_LOr;
    return (binary.getOpcode() == both) ? either_side_shows(binary, truth, target, ctx) : std::nullopt;
}

/// The object @p expr converts when @p expr is a call of a conversion function; nullptr otherwise.
inline auto converted_by(clang::Expr const& expr) -> clang::Expr const*
{
    auto const* const call = llvm::dyn_cast<clang::CXXMemberCallExpr>(&expr);
    clang::CXXMethodDecl const* const method = (call != nullptr) ? call->getMethodDecl() : nullptr;
    bool const conversion = (method != nullptr) && llvm::isa<clang::CXXConversionDecl>(method);
    return conversion ? call->getImplicitObjectArgument() : nullptr;
}

/// @p expr as it is written in a condition: without parentheses, the casts the compiler put in,
/// and the conversion to bool of a result.
inline auto as_tested(clang::Expr const& expr) -> clang::Expr const&
{
    clang::Expr const* current = expr.IgnoreParenImpCasts();
    for (clang::Expr const* inner = converted_by(*current); inner != nullptr; inner = converted_by(*current)) {
        current = inner->IgnoreParenImpCasts();
    }
    return *current;
}

/// What @p expr negates when it is written `!x`; nullptr otherwise.
inline auto negated_in(clang::Expr const& expr) -> clang::Expr const*
{
    if (auto const* const unary = llvm::dyn_cast<clang::UnaryOperator>(&expr)) {
        return (unary->getOpcode() == clang::UO_LNot) ? unary->getSubExpr() : nullptr;
    }
    auto const* const call = llvm::dyn_cast<clang::CXXOperatorCallExpr>(&expr);
    bool const exclaim = (call != nullptr) && (call->getOperator() == clang::OO_Exclaim);
    return exclaim ? call->getArg(0) : nullptr;
}

/// The variable or member a call's value argument names: behind `&x`, `x`, or a cast of either.
inline auto item_of(clang::Expr const& argument) -> clang::ValueDecl const*
{
    clang::Expr const* current = argument.IgnoreParenCasts();
    auto const* const unary = llvm::dyn_cast<clang::UnaryOperator>(current);
    bool const address = (unary != nullptr) && (unary->getOpcode() == clang::UO_AddrOf);
    current = address ? unary->getSubExpr()->IgnoreParenCasts() : current;
    return named_by(*current);
}

/// Whether @p left and @p right are one declaration.
inline auto is_same(clang::ValueDecl const* const left, clang::ValueDecl const* const right) -> bool
{
    bool const both = (left != nullptr) && (right != nullptr);
    return both && (left->getCanonicalDecl() == right->getCanonicalDecl());
}

/// Whether @p call is the library's own test for the target's call, handed the same span and the
/// same item: `can_load(buf, &x)` for a `load_unchecked(buf, &x)`.
inline auto is_the_checker(clang::CallExpr const& call, Target const& target) -> bool
{
    bool const named = (!target.checker.empty()) && (name_of_callee(call) == target.checker);
    if ((!named) || (call.getNumArgs() != 2U)) {
        return false;
    }
    clang::ValueDecl const* const span = named_by(*call.getArg(0)->IgnoreUnlessSpelledInSource());
    return is_same(span, target.variable) && is_same(item_of(*call.getArg(1)), target.item);
}

/// A test's result and the place it was made: a call read where it stands has no place.
struct Checked
{
    clang::CallExpr const* call{nullptr};
    clang::SourceLocation made{};
};

/// Whether the local @p result still holds, where @p read reads it, what it was made with.
inline auto holds_what_it_was_made_with(
    clang::VarDecl const& result, clang::Expr const& read, Target const& target, clang::ASTContext& ctx) -> bool
{
    if (!result.isLocalVarDecl()) {
        return false;
    }
    Stretch const stretch{.after = result.getBeginLoc(), .before = read.getBeginLoc()};
    return is_const(result) || ((target.body != nullptr) && is_left_alone(result, *target.body, stretch, ctx));
}

/// The call that made the local @p result, when it is made with one.
inline auto call_that_made(clang::VarDecl const& result) -> clang::CallExpr const*
{
    clang::Expr const* const made_with = result.getInit();
    return (made_with != nullptr) ? llvm::dyn_cast<clang::CallExpr>(made_with->IgnoreUnlessSpelledInSource()) : nullptr;
}

/// The test whose result @p expr is: a call, or a local made with a call and not changed since.
inline auto checked_by(clang::Expr const& expr, Target const& target, clang::ASTContext& ctx) -> Checked
{
    if (auto const* const call = llvm::dyn_cast<clang::CallExpr>(&expr)) {
        return Checked{.call = call};
    }
    auto const* const ref = llvm::dyn_cast<clang::DeclRefExpr>(&expr);
    auto const* const result = (ref != nullptr) ? llvm::dyn_cast<clang::VarDecl>(ref->getDecl()) : nullptr;
    if ((result == nullptr) || (!holds_what_it_was_made_with(*result, expr, target, ctx))) {
        return Checked{};
    }
    return Checked{.call = call_that_made(*result), .made = result->getBeginLoc()};
}

/// Whether the result @p expr, when it comes out true, shows the target by the library's own test.
inline auto checker_shows(clang::Expr const& expr, Target const& target, clang::ASTContext& ctx) -> Since
{
    Checked const checked = checked_by(expr, target, ctx);
    bool const shown = (checked.call != nullptr) && is_the_checker(*checked.call, target);
    return shown ? Since{checked.made} : std::nullopt;
}

/// Whether @p condition coming out as @p truth shows that the target's variable holds what is needed.
inline auto shows(clang::Expr const& condition, bool const truth, Target const& target, clang::ASTContext& ctx) -> Since
{
    clang::Expr const& written = as_tested(condition);
    if (auto const* const binary = llvm::dyn_cast<clang::BinaryOperator>(&written)) {
        return binary_shows(*binary, truth, target, ctx);
    }
    if (clang::Expr const* const negated = negated_in(written)) {
        return shows(*negated, !truth, target, ctx);
    }
    return truth ? checker_shows(written, target, ctx) : std::nullopt;
}

inline auto leaves(clang::Stmt const* stmt) -> bool;

/// Whether @p call calls a function that does not return.
inline auto calls_no_return(clang::CallExpr const& call) -> bool
{
    clang::FunctionDecl const* const function = call.getDirectCallee();
    return (function != nullptr) && function->isNoReturn();
}

/// Whether @p stmt is itself a statement that leaves: a return, break, continue, goto or throw, or a
/// call of a function that does not return.
inline auto is_a_leave(clang::Stmt const& stmt) -> bool
{
    if (auto const* const call = llvm::dyn_cast<clang::CallExpr>(&stmt)) {
        return calls_no_return(*call);
    }
    switch (stmt.getStmtClass()) {
        case clang::Stmt::ReturnStmtClass:
        case clang::Stmt::BreakStmtClass:
        case clang::Stmt::ContinueStmtClass:
        case clang::Stmt::GotoStmtClass:
        case clang::Stmt::CXXThrowExprClass:
        case clang::Stmt::CoreturnStmtClass:
            return true;
        default:
            return false;
    }
}

/// Whether control never runs off the end of @p stmt.
inline auto leaves(clang::Stmt const* const stmt) -> bool
{
    if (stmt == nullptr) {
        return false;
    }
    if (auto const* const block = llvm::dyn_cast<clang::CompoundStmt>(stmt)) {
        return (!block->body_empty()) && leaves(block->body_back());
    }
    if (auto const* const cleanups = llvm::dyn_cast<clang::ExprWithCleanups>(stmt)) {
        return leaves(cleanups->getSubExpr());
    }
    auto const* const attributed = llvm::dyn_cast<clang::AttributedStmt>(stmt);
    return (attributed != nullptr) ? leaves(attributed->getSubStmt()) : is_a_leave(*stmt);
}

/// A proof: the test that shows the target, how the test came out, and where the proof ends. After
/// its end the span has to stay as it was tested.
struct Proof
{
    clang::SourceLocation end;
    clang::Expr const* test{nullptr};
    bool came_out{false};
};

/// A proof, when there is one.
using ProofEnd = std::optional<Proof>;

/// @p proof when @p since shows the target, ending at the place @p since gives when it gives one.
inline auto proof_from(Since const since, Proof proof) -> ProofEnd
{
    if (!since) {
        return std::nullopt;
    }
    proof.end = since->isValid() ? *since : proof.end;
    return proof;
}

/// The proof @p guard gives what follows it, when it is an if that lets control past it only with
/// the target shown: its then branch leaves when the span is too short, or its else branch leaves
/// when it is not long enough.
inline auto guards(clang::IfStmt const& guard, Target const& target, clang::ASTContext& ctx) -> ProofEnd
{
    clang::Expr const* const condition = guard.getCond();
    if (condition == nullptr) {
        return std::nullopt;
    }
    Since const by_then = leaves(guard.getThen()) ? shows(*condition, false, target, ctx) : Since{};
    Since const by_else = ((!by_then) && leaves(guard.getElse())) ? shows(*condition, true, target, ctx) : Since{};
    Proof const proof{.end = guard.getEndLoc(), .test = condition, .came_out = !by_then};
    return proof_from(by_then ? by_then : by_else, proof);
}

/// The statement @p stmt labels when it is a case, a default or a label; nullptr otherwise.
inline auto labelled_by(clang::Stmt const& stmt) -> clang::Stmt const*
{
    if (auto const* const in_switch = llvm::dyn_cast<clang::SwitchCase>(&stmt)) {
        return in_switch->getSubStmt();
    }
    auto const* const label = llvm::dyn_cast<clang::LabelStmt>(&stmt);
    return (label != nullptr) ? label->getSubStmt() : nullptr;
}

/// @p stmt without the labels in front of it.
inline auto under_labels(clang::Stmt const& stmt) -> clang::Stmt const&
{
    clang::Stmt const* current = &stmt;
    for (clang::Stmt const* inner = labelled_by(*current); inner != nullptr; inner = labelled_by(*current)) {
        current = inner;
    }
    return *current;
}

/// The proof the statement @p earlier gives what follows it in its block.
inline auto proof_after(clang::Stmt const& earlier, Target const& target, clang::ASTContext& ctx) -> ProofEnd
{
    auto const* const guard = llvm::dyn_cast<clang::IfStmt>(&under_labels(earlier));
    return (guard != nullptr) ? guards(*guard, target, ctx) : std::nullopt;
}

/// The proof the statements of @p block before @p child give it. A label is a place control can
/// jump to: no guard before one counts after it.
inline auto guard_before(clang::CompoundStmt const& block, clang::Stmt const& child, Target const& target, clang::ASTContext& ctx)
    -> ProofEnd
{
    ProofEnd proof;
    for (clang::Stmt const* const earlier : block.body()) {
        proof = (labelled_by(*earlier) != nullptr) ? std::nullopt : proof;
        if (earlier == &child) {
            return proof;
        }
        ProofEnd const found = proof_after(*earlier, target, ctx);
        proof = found ? found : proof;
    }
    return std::nullopt;
}

/// The end of the proof @p condition gives when its coming out as @p truth shows the target.
inline auto shown_by(clang::Expr const* const condition, bool const truth, Target const& target, clang::ASTContext& ctx) -> ProofEnd
{
    if (condition == nullptr) {
        return std::nullopt;
    }
    Proof const proof{.end = condition->getEndLoc(), .test = condition, .came_out = truth};
    return proof_from(shows(*condition, truth, target, ctx), proof);
}

/// The proof an if gives the branch @p child of it.
inline auto proof_of_if(clang::IfStmt const& parent, clang::Stmt const& child, Target const& target, clang::ASTContext& ctx)
    -> ProofEnd
{
    if (&child == parent.getThen()) {
        return shown_by(parent.getCond(), true, target, ctx);
    }
    return (&child == parent.getElse()) ? shown_by(parent.getCond(), false, target, ctx) : std::nullopt;
}

/// The proof `a && b` gives its b, and `a || b` its b: b runs only when a came out one way.
inline auto proof_of_logic(
    clang::BinaryOperator const& parent, clang::Stmt const& child, Target const& target, clang::ASTContext& ctx) -> ProofEnd
{
    if ((!parent.isLogicalOp()) || (&child != parent.getRHS())) {
        return std::nullopt;
    }
    return shown_by(parent.getLHS(), parent.getOpcode() == clang::BO_LAnd, target, ctx);
}

/// The proof `c ? a : b` gives its a and its b.
inline auto proof_of_choice(
    clang::ConditionalOperator const& parent, clang::Stmt const& child, Target const& target, clang::ASTContext& ctx) -> ProofEnd
{
    if (&child == parent.getTrueExpr()) {
        return shown_by(parent.getCond(), true, target, ctx);
    }
    return (&child == parent.getFalseExpr()) ? shown_by(parent.getCond(), false, target, ctx) : std::nullopt;
}

/// The proof a while or a for gives its body: the body runs only after the condition came out true.
inline auto proof_of_loop(clang::Stmt const& parent, clang::Stmt const& child, Target const& target, clang::ASTContext& ctx)
    -> ProofEnd
{
    if (auto const* const loop = llvm::dyn_cast<clang::WhileStmt>(&parent)) {
        return (&child == loop->getBody()) ? shown_by(loop->getCond(), true, target, ctx) : std::nullopt;
    }
    auto const* const loop = llvm::dyn_cast<clang::ForStmt>(&parent);
    bool const body = (loop != nullptr) && (&child == loop->getBody());
    return body ? shown_by(loop->getCond(), true, target, ctx) : std::nullopt;
}

/// The proof an expression that chooses gives the part @p child of it.
inline auto proof_of_expression(clang::Stmt const& parent, clang::Stmt const& child, Target const& target, clang::ASTContext& ctx)
    -> ProofEnd
{
    if (auto const* const logic = llvm::dyn_cast<clang::BinaryOperator>(&parent)) {
        return proof_of_logic(*logic, child, target, ctx);
    }
    auto const* const choice = llvm::dyn_cast<clang::ConditionalOperator>(&parent);
    return (choice != nullptr) ? proof_of_choice(*choice, child, target, ctx) : std::nullopt;
}

/// The proof the statement @p parent gives its direct part @p child, when it gives one.
inline auto proof_given(clang::Stmt const& parent, clang::Stmt const& child, Target const& target, clang::ASTContext& ctx)
    -> ProofEnd
{
    if (auto const* const block = llvm::dyn_cast<clang::CompoundStmt>(&parent)) {
        return guard_before(*block, child, target, ctx);
    }
    if (auto const* const branch = llvm::dyn_cast<clang::IfStmt>(&parent)) {
        return proof_of_if(*branch, child, target, ctx);
    }
    auto const of_loop = proof_of_loop(parent, child, target, ctx);
    return of_loop ? of_loop : proof_of_expression(parent, child, target, ctx);
}

/// Whether @p stmt is a loop.
inline auto is_loop(clang::Stmt const& stmt) -> bool
{
    switch (stmt.getStmtClass()) {
        case clang::Stmt::WhileStmtClass:
        case clang::Stmt::ForStmtClass:
        case clang::Stmt::DoStmtClass:
        case clang::Stmt::CXXForRangeStmtClass:
            return true;
        default:
            return false;
    }
}

/// The function a call is in, as far as keeping a span unchanged goes.
struct Around
{
    clang::Stmt const* body{nullptr};              ///< the body of the function or the lambda
    clang::FunctionDecl const* function{nullptr};  ///< the function, nullptr in a lambda
};

/// Whether the function around a call is a member function that changes no member.
inline auto is_const_member(Around const& around) -> bool
{
    auto const* const method = llvm::dyn_cast_or_null<clang::CXXMethodDecl>(around.function);
    return (method != nullptr) && method->isConst();
}

/// Whether @p variable stays as it was tested through @p stretch.
inline auto stays_as_tested(clang::ValueDecl const& variable, Around const& around, Stretch const& stretch, clang::ASTContext& ctx)
    -> bool
{
    if (is_const(variable)) {
        return true;
    }
    auto const* const local = llvm::dyn_cast<clang::VarDecl>(&variable);
    if (local == nullptr) {
        return is_const_member(around);
    }
    return (around.body != nullptr) && is_left_alone(*local, *around.body, stretch, ctx);
}

/// The function or the lambda around @p call.
inline auto around_of(clang::CallExpr const& call, clang::ASTContext& ctx) -> Around
{
    clang::Stmt const* outermost = &call;
    auto node = parent_of(clang::DynTypedNode::create(call), ctx);
    while (node && (!is_an_edge(*node))) {
        clang::Stmt const* const stmt = node->get<clang::Stmt>();
        outermost = (stmt != nullptr) ? stmt : outermost;
        node = parent_of(*node, ctx);
    }
    clang::FunctionDecl const* const function = node ? node->get<clang::FunctionDecl>() : nullptr;
    return Around{.body = outermost, .function = function};
}

/// What a search for a proof knows of the call it is for.
struct Search
{
    clang::CallExpr const* call{nullptr};
    Target target{};
    Around around{};
};

/// Whether a proof that ends at @p end holds for the call: the span stays as it was tested, up to
/// the call, or to the end of the function when the walk from the call has left a loop or the
/// function has a goto.
inline auto holds(Search const& search, clang::SourceLocation const end, bool const left_a_loop, clang::ASTContext& ctx) -> bool
{
    clang::SourceManager const& sm = ctx.getSourceManager();
    clang::SourceLocation const call_at = sm.getExpansionLoc(search.call->getBeginLoc());
    Stretch const stretch{.after = sm.getExpansionLoc(end), .before = left_a_loop ? clang::SourceLocation{} : call_at};
    return stays_as_tested(*search.target.variable, search.around, stretch, ctx);
}

/// Whether the function around a call has a goto: a jump the walk from the call does not follow.
inline auto has_a_goto(Around const& around, clang::ASTContext& ctx) -> bool
{
    using namespace clang::ast_matchers;
    return (around.body != nullptr) && (!match(findAll(gotoStmt()), *around.body, ctx).empty());
}

/// The test that shows the target of @p search on every way to its call. The walk goes from
/// the call out to its function, and asks each statement on the way what it gives the part walked
/// through.
inline auto proof_of(Search const& search, clang::ASTContext& ctx) -> ProofEnd
{
    clang::Stmt const* child = search.call;
    bool left_a_loop = has_a_goto(search.around, ctx);
    auto node = parent_of(clang::DynTypedNode::create(*search.call), ctx);
    while (node && (!is_an_edge(*node))) {
        clang::Stmt const* const stmt = node->get<clang::Stmt>();
        auto const proof = (stmt != nullptr) ? proof_given(*stmt, *child, search.target, ctx) : std::nullopt;
        if (proof && holds(search, proof->end, left_a_loop, ctx)) {
            return proof;
        }
        left_a_loop = left_a_loop || ((stmt != nullptr) && is_loop(*stmt));
        child = (stmt != nullptr) ? stmt : child;
        node = parent_of(*node, ctx);
    }
    return std::nullopt;
}

/// Whether @p call hands a buffer and a value to a function that is not a member, the form the
/// check can read a proof for.
inline auto has_a_buffer_and_a_value(clang::CallExpr const& call) -> bool
{
    bool const plain = (!llvm::isa<clang::CXXMemberCallExpr>(&call)) && (!llvm::isa<clang::CXXOperatorCallExpr>(&call));
    return plain && (call.getNumArgs() == 2U);
}

/// Whether the octets the type of the buffer's root holds are enough for a call that takes @p taken.
inline auto is_held(Buffer const& buffer, Octets const taken) -> bool
{
    if ((!buffer.held) || (!taken)) {
        return false;
    }
    auto const needed = needed_of_root(buffer, *taken);
    return needed && (*needed <= *buffer.held);
}

/// What a test has to show for @p buffer and a call that takes @p taken octets of a value of type
/// @p value; nothing when the buffer is rooted in no variable.
inline auto target_of(Buffer const& buffer, Octets const taken, clang::QualType const value) -> std::optional<Target>
{
    if (buffer.variable == nullptr) {
        return std::nullopt;
    }
    Target target{.variable = buffer.variable};
    target.needed = taken ? needed_of_root(buffer, *taken) : std::nullopt;
    bool const unknown_in_a_template = (!taken) && value->isDependentType();
    target.value = (unknown_in_a_template && is_whole(buffer)) ? value : clang::QualType{};
    return target;
}

/// The name of the library's own test for the call @p name: `can_load` for `load_unchecked`.
inline auto checker_of(llvm::StringRef const name) -> std::string
{
    return "can_" + name.drop_back(llvm::StringRef{"_unchecked"}.size()).str();
}

/// @p target with what the library's own test for @p call would be handed, when the call takes
/// the whole of its buffer.
inline auto with_its_checker(Target target, Buffer const& buffer, clang::CallExpr const& call, llvm::StringRef const name) -> Target
{
    if (is_whole(buffer)) {
        target.checker = checker_of(name);
        target.item = item_of(*call.getArg(1));
    }
    return target;
}

}  // namespace unchecked_calls

class UncheckedCallsCheck : public clang::tidy::ClangTidyCheck
{
  public:
    UncheckedCallsCheck(llvm::StringRef name, clang::tidy::ClangTidyContext* context)
        : ClangTidyCheck(name, context)
        , value_calls_{Options.get("ValueCalls", "load_unchecked;store_unchecked").str()}
        , sizeof_types_{Options.get("SizeofTypes", "IeeeOrderedUInt;Eui48;Eui64").str()}
        , report_accepted_{Options.get("ReportAccepted", false)}
    {}

    void storeOptions(clang::tidy::ClangTidyOptions::OptionMap& opts) override
    {
        Options.store(opts, "ValueCalls", value_calls_);
        Options.store(opts, "SizeofTypes", sizeof_types_);
        Options.store(opts, "ReportAccepted", report_accepted_);
    }

    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override
    {
        using namespace clang::ast_matchers;
        finder->addMatcher(traverse(clang::TK_IgnoreUnlessSpelledInSource, callExpr().bind("call")), this);
    }

    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override
    {
        auto const* const call = result.Nodes.getNodeAs<clang::CallExpr>("call");
        if ((call == nullptr) || (result.Context == nullptr)) {
            return;
        }
        std::string const name = unchecked_calls::name_of_callee(*call);
        if (unchecked_calls::promises_nothing(name) && is_looked_at(*call, *result.Context)) {
            look_at(*call, name, *result.Context);
        }
    }

  private:
    /// Whether @p call is in a file the check reads.
    [[nodiscard]] static auto is_looked_at(clang::CallExpr const& call, clang::ASTContext& ctx) -> bool
    {
        clang::SourceManager const& sm = ctx.getSourceManager();
        clang::SourceLocation const at = sm.getExpansionLoc(call.getBeginLoc());
        return at.isValid() && (!discarded_status::is_exempt_file(sm.getFilename(at)));
    }

    /// A call, the name it calls by, and the function around it.
    struct Site
    {
        clang::CallExpr const* call{nullptr};
        llvm::StringRef name;
        unchecked_calls::Around around{};
    };

    /// How a call is shown: the way in words, empty when it is not shown, and the test when a test
    /// shows it.
    struct Shown
    {
        llvm::StringRef way;
        unchecked_calls::ProofEnd proof{};
    };

    /// How the buffer of the call at @p site is shown to hold what the call takes.
    [[nodiscard]] auto shown_by(Site const& site, clang::ASTContext& ctx) const -> Shown
    {
        bool const read = unchecked_calls::is_named_in(site.name, value_calls_);
        if ((!read) || (!unchecked_calls::has_a_buffer_and_a_value(*site.call))) {
            return {};
        }
        auto const buffer = unchecked_calls::buffer_of(*site.call->getArg(0), ctx);
        clang::QualType const value = unchecked_calls::value_type_of(*site.call->getArg(1));
        unchecked_calls::Taken const taken{
            .value = value, .generic = unchecked_calls::is_generic(site.call->getDirectCallee()), .sizeof_types = sizeof_types_};
        return buffer ? shown_for(site, *buffer, taken, ctx) : Shown{};
    }

    /// As shown_by(), for a buffer the check could read.
    [[nodiscard]] static auto shown_for(
        Site const& site, unchecked_calls::Buffer const& buffer, unchecked_calls::Taken const& taken, clang::ASTContext& ctx)
        -> Shown
    {
        auto const octets = unchecked_calls::octets_taken(taken, ctx);
        if (unchecked_calls::is_held(buffer, octets)) {
            return Shown{.way = "the buffer's type holds enough"};
        }
        auto const target = unchecked_calls::target_of(buffer, octets, taken.value);
        auto const proof = target ? test_for(site, buffer, *target, ctx) : std::nullopt;
        return proof ? Shown{.way = "its size is tested", .proof = proof} : Shown{};
    }

    /// The test in the function around the call at @p site that shows @p target.
    [[nodiscard]] static auto test_for(
        Site const& site, unchecked_calls::Buffer const& buffer, unchecked_calls::Target const& target, clang::ASTContext& ctx)
        -> unchecked_calls::ProofEnd
    {
        unchecked_calls::Target whole = unchecked_calls::with_its_checker(target, buffer, *site.call, site.name);
        whole.body = site.around.body;
        unchecked_calls::Search const search{.call = site.call, .target = whole, .around = site.around};
        return unchecked_calls::proof_of(search, ctx);
    }

    /// Reports @p call unless its buffer is shown to hold what it takes.
    void look_at(clang::CallExpr const& call, llvm::StringRef const name, clang::ASTContext& ctx)
    {
        auto const around = unchecked_calls::around_of(call, ctx);
        bool const passes_on =
            (around.function != nullptr) && unchecked_calls::promises_nothing(around.function->getDeclName().getAsString());
        Site const site{.call = &call, .name = name, .around = around};
        Shown const shown = passes_on ? Shown{.way = "its caller is asked"} : shown_by(site, ctx);
        clang::SourceLocation const at = ctx.getSourceManager().getExpansionLoc(call.getBeginLoc());
        if (shown.way.empty()) {
            report(at, name);
        } else if (report_accepted_) {
            say_shown(at, name, shown, ctx);
        }
    }

    /// Says that the call at @p at is shown and how, and points at the test when a test shows it.
    void say_shown(clang::SourceLocation const at, llvm::StringRef const name, Shown const& shown, clang::ASTContext& ctx)
    {
        diag(at, "%0 is shown: %1") << name << shown.way;
        if (!shown.proof) {
            return;
        }
        clang::SourceManager const& sm = ctx.getSourceManager();
        clang::SourceRange const test = shown.proof->test->getSourceRange();
        clang::SourceLocation const end =
            clang::Lexer::getLocForEndOfToken(sm.getExpansionLoc(test.getEnd()), 0, sm, ctx.getLangOpts());
        diag(
            sm.getExpansionLoc(test.getBegin()),
            "by this test, which ends at %0:%1, coming out %select{false|true}2",
            clang::DiagnosticIDs::Note)
            << sm.getSpellingLineNumber(end) << sm.getSpellingColumnNumber(end) << shown.proof->came_out;
    }

    void report(clang::SourceLocation const at, llvm::StringRef const name)
    {
        diag(
            at,
            "nothing here shows that the buffer of this %0 call holds the octets the call takes; test the span's size "
            "against a constant before the call in this function, or hand a span of a proven length to the checked "
            "form, or say in a NOLINT how it is known to hold them")
            << name;
    }

    std::string value_calls_;
    std::string sizeof_types_;
    bool report_accepted_;
};

}  // namespace statusbar::tidy
