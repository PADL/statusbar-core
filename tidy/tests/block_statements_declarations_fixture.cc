// Fixtures for the declarations statusbar-block-statements does not count.
// Run by tidy/run-tidy-tests.sh, which asserts the exact set of lines the
// check reports with its default limit of 4.
int sink(int v);

namespace names {
enum class Color { red, green };
int twice(int v);
}  // namespace names

// 4 statements and one of each kind that is not counted: not reported.
int every_kind()
{
    using Count = int;
    using namespace names;
    using names::twice;
    using enum names::Color;
    static_assert(sizeof(Count) >= 2);
    Count a = 1;
    Count b = twice(a);
    a = sink(b);
    return (green == Color::green) ? a : b;
}

// 5 statements beside the using: reported, at the opening brace.
int still_long()
{
    using Count = int;
    Count a = 1;
    Count b = 2;
    Count c = a + b;
    Count d = c + 1;
    return d;
}

// Other declarations count, the type and the namespace alias too: reported.
int other_declarations()
{
    struct Local
    {
        int v;
    };
    namespace n = names;
    int a;
    a = n::twice(1);
    return Local{a}.v;
}
