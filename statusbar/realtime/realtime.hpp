#pragma once

// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// Realtime Utilities Module
// Provides utilities for realtime programming: memory locking, scheduling, timing statistics

#include "statusbar/realtime/realtime_accuracy_limit.hpp"
#include "statusbar/realtime/realtime_anytimer.hpp"
#include "statusbar/realtime/realtime_base.hpp"
#include "statusbar/realtime/realtime_bounded_delta.hpp"
#include "statusbar/realtime/realtime_clock.hpp"
#include "statusbar/realtime/realtime_clock_line.hpp"
#include "statusbar/realtime/realtime_clock_quality_tracker.hpp"
#include "statusbar/realtime/realtime_clock_sample.hpp"
#include "statusbar/realtime/realtime_cpu_idle.hpp"
#include "statusbar/realtime/realtime_monotonic_raw_line.hpp"
#include "statusbar/realtime/realtime_scaled_rate.hpp"
#include "statusbar/realtime/realtime_timer.hpp"
#include "statusbar/realtime/realtime_timer_base.hpp"
#include "statusbar/realtime/realtime_timer_config.hpp"
#include "statusbar/realtime/realtime_timer_event.hpp"
#include "statusbar/realtime/realtime_timer_event_tripwire.hpp"
#include "statusbar/realtime/realtime_timer_schedule.hpp"
#include "statusbar/realtime/realtime_timing_sample_window.hpp"
#include "statusbar/realtime/realtime_tripwire.hpp"
