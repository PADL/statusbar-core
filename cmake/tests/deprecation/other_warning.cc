// Fixture for run-deprecation-tests.sh: a warning of another group. A build
// in which warnings are errors stops for it, whatever it does for a
// deprecation.
auto caller(int unused_parameter) -> int
{
    return 0;
}
