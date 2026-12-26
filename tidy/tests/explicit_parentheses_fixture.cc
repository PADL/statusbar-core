// Fixture for statusbar-explicit-parentheses. run-tidy-tests.sh asserts the
// exact lines reported here, and that the fixes turn this file into
// explicit_parentheses_fixed.cc. Named .cc so the gate, which reads *.cpp,
// *.hpp and *.h of a change, does not refuse what this file exists to hold.

struct Span
{
    long ns;
    friend auto operator-(Span a, Span b) -> Span { return Span{a.ns - b.ns}; }
    friend auto operator<(Span a, Span b) -> bool { return a.ns < b.ns; }
    friend auto operator<=(Span a, Span b) -> bool { return a.ns <= b.ns; }
    friend auto operator==(Span a, Span b) -> bool = default;
};

struct Flag
{
    bool on;
    auto operator!() const -> bool { return !on; }
    explicit operator bool() const { return on; }
};

struct Counter
{
    int n;
    auto operator++(int) -> Counter { return Counter{n++}; }
    friend auto operator==(Counter a, Counter b) -> bool = default;
};

auto call(int x) -> int;

// The && is the macro's: a fix belongs in its body, which the check leaves alone.
#define BOTH(a, b) a&& b
#define CHECKED(x) (x)

// Each line of reported() holds operands that need parentheses.
auto reported(int a, int b, int c, bool p, bool q, Span s, Span t, Span limit, Flag f) -> bool
{
    bool r = a < b && p;
    r = p && a < b;
    r = a < b && b < c;
    r = !p && q;
    r = p || !q;
    r = p || q && r;
    r = p && q || r;
    r = a + b < c;
    r = a < b + c;
    r = a < b == p;
    r = s - t <= limit;
    r = s - t != limit;
    r = s < t && t < limit;
    r = !f && p;
    r = a < b && !p || q;
    r = CHECKED(a < b && p);
    r = a << 1 < b;
    r = a < b &&
        b < c;
    return r;
}

// Nothing in silent() is reported.
auto silent(int a, int b, int c, bool p, bool q, Span s, Span t, Span limit, Flag f, int* at, Counter k) -> bool
{
    bool r = (a < b) && p;
    r = p && q && r;
    r = p || q || r;
    r = (!p) && q;
    r = (a + b) < c;
    r = a < call(b);
    r = call(a) == call(b);
    r = -a < b;
    r = *at < b;
    r = static_cast<long>(a) < s.ns;
    r = (s - t) <= limit;
    r = s < t;
    r = f && p;
    r = BOTH(a < b, p);
    r = k++ == k;
    r = a < b ? p : q;
    r = (a < b) && (b < c) && p;
    r = a + b * c;  // NOLINT: mixed arithmetic is another check's
    r = !p && q;    // NOLINT(statusbar-explicit-parentheses): shows that a mark silences it
    return r;
}

template <typename T>
auto in_a_template(T a, T b, T c) -> bool
{
    return a < b && b < c;
}

auto uses_the_template() -> bool
{
    return in_a_template(1, 2, 3) && in_a_template(1.0, 2.0, 3.0);
}
