// Fixture for run-deprecation-tests.sh: a file that has moved to the new
// forms and still includes the header that carries the old ones. Nothing is
// reported, whichever way the build is set.
#include "old_library.hh"

auto caller() -> int
{
    return new_function() + NewType{}.value;
}
