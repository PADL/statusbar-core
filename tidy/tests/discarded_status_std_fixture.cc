// Fixture for statusbar-discarded-status against the real standard library,
// where discarded_status_fixture.cc stands one in: the aliases are written
// as statusbar/status/status.hpp writes them. Run by tidy/run-tidy-tests.sh
// when the clang-tidy under test finds <expected>; line numbers are asserted.
#include <expected>
#include <system_error>

namespace statusbar {
using Status = std::expected<void, std::error_code>;
template <typename ValueT> using StatusValue = std::expected<ValueT, std::error_code>;
}  // namespace statusbar

auto do_it() -> statusbar::Status;
auto count_it() -> statusbar::StatusValue<int>;
auto other_error() -> std::expected<int, std::errc>;

void caller()
{
    (void)do_it();
    (void)count_it();
    (void)other_error();
    (void)do_it();  // the caller has nothing to do about it
}
