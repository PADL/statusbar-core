# Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
# SPDX-License-Identifier: MIT

statusbar_add_module(
  NAME
  seeded_random
  INTERFACE
  TESTS
  seeded_random_global_test.cpp
  seeded_random_test.cpp
  FUNCTIONAL_TESTS
  seeded_random_global_functional_test.cpp)
