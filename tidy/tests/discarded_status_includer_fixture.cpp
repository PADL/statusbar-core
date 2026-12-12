// Fixture for run-tidy-tests.sh: a file with no cast of its own that includes
// a header holding one. The gate lints a whole translation unit and reports
// what it finds in the file under test alone, so this file passes: the
// header's cast is the header's, reported when the header is what changed.
#include "discarded_status_header_fixture.hh"

inline void casts_nothing()
{
    discards_in_a_header();
}
