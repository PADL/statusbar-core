// Fixture for run-deprecation-tests.sh: a region in a file that never
// included the header. The preprocessor stops; the region is not quietly
// left out.
#if STATUSBAR_HAS_DEPRECATED_API()
auto old_function() -> int;
#endif
