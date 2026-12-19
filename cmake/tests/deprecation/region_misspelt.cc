// Fixture for run-deprecation-tests.sh: a region whose test is misspelt. The
// preprocessor stops.
#include "statusbar/status/statusbar_deprecated.hpp"

#if STATUSBAR_HAS_DEPRECATED_APY()
auto old_function() -> int;
#endif
