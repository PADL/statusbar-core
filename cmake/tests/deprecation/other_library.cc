// Fixture for run-deprecation-tests.sh: a use of what another library has
// deprecated. Having or not having our old forms changes nothing for it; it
// follows the build's choice for the compiler's deprecation group alone.
[[deprecated("the other library's advice")]] auto other_library_old() -> int;

auto caller() -> int
{
    return other_library_old();
}
