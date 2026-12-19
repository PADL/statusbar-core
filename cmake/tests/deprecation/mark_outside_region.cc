// Fixture for run-deprecation-tests.sh: a mark that stands in no region. Its
// declaration would outlive the removal, so a build without the old forms
// stops at the mark.
#include "statusbar/status/statusbar_deprecated.hpp"

STATUSBAR_DEPRECATED("use new_function()") auto old_function() -> int;
