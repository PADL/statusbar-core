// Fixture for run-deprecation-tests.sh: a header that still carries its old
// forms, written as one of ours is. One old form uses two others.
#include "statusbar/status/statusbar_deprecated.hpp"

struct NewType
{
    int value;
};
auto new_function() -> int;

#if STATUSBAR_HAS_DEPRECATED_API()
STATUSBAR_ALLOW_DEPRECATED_BEGIN
STATUSBAR_DEPRECATED("use new_function()") auto old_function() -> int;
struct STATUSBAR_DEPRECATED("use NewType") OldType
{
    int value;
};
STATUSBAR_DEPRECATED("use new_function()") inline auto old_helper() -> int
{
    return old_function() + OldType{}.value;
}
STATUSBAR_ALLOW_DEPRECATED_END
#endif
