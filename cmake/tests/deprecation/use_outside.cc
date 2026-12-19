// Fixture for run-deprecation-tests.sh: a use of an old form where nothing
// allows it. In a build that has the old forms the compiler reports it with
// the mark's text. In one that does not, the name is not declared.
#include "old_library.hh"

auto caller() -> int
{
    return old_helper();
}
