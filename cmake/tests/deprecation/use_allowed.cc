// Fixture for run-deprecation-tests.sh: the test of an old form, in a region
// of its own with its use allowed. Nothing is reported in a build that stops
// for a deprecation, and nothing is compiled in one without the old forms.
#include "old_library.hh"

#if STATUSBAR_HAS_DEPRECATED_API()
STATUSBAR_ALLOW_DEPRECATED_BEGIN
auto caller() -> int
{
    return old_helper();
}
STATUSBAR_ALLOW_DEPRECATED_END
#endif
