// Fixtures for statusbar-discarded-status. Run by tidy/run-tidy-tests.sh,
// which asserts the exact set of lines the check reports -- so a change in
// behaviour fails rather than drifting. Line numbers are asserted: an edit
// here moves the expectations there.
//
// A .cc, as its header is a .hh: every finding here is a cast the gate would
// refuse in a change, and the gate reads *.cpp, *.hpp and *.h. These files
// are the rule's test data and run-tidy-tests.sh is what reads them.
//
// The standard library is stood in for, so the fixture needs no headers and
// reads the same under any clang-tidy. The inline namespace is how libc++
// declares its own (std::__1::expected), and the check has to see through it.
namespace std {
inline namespace __1 {
class error_code {};
template <class T, class E> class expected {};
}  // namespace __1
}  // namespace std

using Status = std::expected<void, std::error_code>;
template <class T> using StatusValue = std::expected<T, std::error_code>;
using Outcome = Status;  // an alias of the alias
enum class OtherError { failed };

auto do_it() -> Status;
auto do_it_again() -> Outcome;
auto count_it() -> StatusValue<int>;
auto spelled_out() -> std::expected<int, std::error_code>;
auto other_error() -> std::expected<int, OtherError>;
auto plain_int() -> int;
auto fetch(char const* url, int tries) -> Status;
[[nodiscard]] auto did_anything() -> bool;

// Every spelling of the cast and of the type: each line is a finding.
void spellings(Status const& held)
{
    (void)do_it();
    static_cast<void>(do_it());
    (void)do_it_again();
    (void)count_it();
    (void)spelled_out();
    (void)held;
}

// What is near a cast and is not its comment: the casts of a Status here are
// findings all the same.
void not_its_comment()
{
    (void)plain_int();  // a comment on the statement above is not this cast's
    (void)do_it();
    (void)fetch("http://example.invalid//path", 1);
    (void)fetch(
        "a",
        2);
    (void)plain_int(); /* nor is a block comment that trails it */
    (void)do_it();
}

void functional()
{
    return void(do_it());
}

// A comment on the cast's line, or alone on the line above: silent.
void commented()
{
    (void)do_it();  // nothing to undo if it fails
    // It only fails before start(), and this runs after.
    (void)do_it();
    /* Told twice on purpose:
     * the second call is a no-op. */
    (void)do_it();
    /* It cannot fail here:
       the table was sized for it. */
    (void)do_it();
    /* It is told again at the next tick. */
    (void)do_it();
}

// The rest that must stay silent: a comment on the last line of a cast of
// several, what is no Status, and a NOLINT that carries its reason.
void silent()
{
    (void)fetch(
        "a",
        2);  // the retry is the caller's
    (void)plain_int();
    (void)other_error();
    (void)did_anything();
    (void)do_it();  // NOLINT(statusbar-discarded-status) the reason is here
}
