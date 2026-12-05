[← back to module index](README.md)

# sm

A C++23 compile-time finite state machine framework with zero-overhead
transitions, optional unconditional-transition (UCT) chains, per-state
entry and exit hooks, pluggable observers, a text DSL for transition
tables, and constexpr DOT/Markdown documentation generation.

## Overview

The shape of the machine — states, events, transition table — is fixed
at compile time; runtime overhead is an array lookup and an indirect
function call. You describe the machine with a `Def` struct naming a
`Context` type and `State` / `Event` enums (each ending in `Count`). A
`constexpr` `TransitionTable<Def>` holds the edges, populated through
`Transitions<Def>` so each action function pointer is paired with its
compile-time-reflected name. `StateMachine<Def, table>` instances carry
only the current state byte plus an optional observer.

`handle_event()` looks up the `(state, event)` slot, calls the action,
advances the state, and notifies the observer when the transition does
something — the state changed or an action ran. If `Event::UCT` is
present the machine also auto-fires that event in a chain before and
after each external event — a state can declare "as soon as you arrive,
immediately move on with this action."

Because the table and enum names are compile-time data,
`generate_dot()` and `generate_markdown_table()` render documentation as
constexpr `FixedString` blobs. The `:registry` and `:tool` layers
type-erase a heterogeneous set of machines so a single binary can dump
DOT or Markdown for every machine in a project.

## Key types

The module header `sm.hpp` partitions the module into seven layers; the
types below are grouped to match.

- **:base** — `HasUct` / `HasCount` concepts and `enum_uct` /
  `enum_count` traits; `enum_name<V>` / `type_name<T>` /
  `function_name<F>` constexpr reflections on `std::source_location`;
  `EnumNamesFor<E, Count>`; `FixedString<Capacity>`.
- **:core** — `Clock` / `TimePoint` (`std::chrono::steady_clock`, the
  control-plane clock, deliberately not `CLOCK_MONOTONIC_RAW`: a machine
  is told its `TimePoint` and never reads the clock itself); `Transition<Context, StateEnum>`
  (next state + action pointer + reflected name + valid flag);
  `Transitions<Def>` helper exposing `action<Fn>()` and `transition()`;
  `TransitionTable<Def>` indexed by `[state][event]`, with optional
  per-state hooks (`on_entry(state)` / `on_exit(state)`, each a
  `StateHook<Context>` made by `Transitions<Def>::hook<Fn>()`);
  `NullObserver`;
  `StateMachine<Def, Table, Observer>` with `handle_event()`,
  `current_state()`, and `reset()`.
- **:dsl** — `parse_transition_table<Def, Actions>(text)` builds a
  `TransitionTable<Def>` from arrow-grammar text at compile time;
  `DslActions<Def, fns...>` lists the actions and hooks it may name. See
  "The transition-table DSL" below.
- **:dot** — `generate_dot<Machine, Capacity>()` returns Graphviz source
  as a `FixedString`.
- **:markdown** — `generate_markdown_table<Machine, Capacity>()` returns
  a state-vs-event table.
- **:registry** — `OutputFormat` enum, `StateMachineInfo` type-erased
  descriptor, and the `make_sm_info<Machine>(symbol, human)` consteval
  factory.
- **:tool** — `SmToolConfig` and `sm_tool(argc, argv, machines)` (span
  and `std::array` overloads) wire the registry into `args` to produce
  a documentation binary.

## Quick example

```cpp
#include "statusbar/sm/sm.hpp"
using namespace statusbar::sm;

struct Light {
    struct Context { int toggles{0}; };
    enum class State : uint8_t { Off = 0, On, Count };
    enum class Event : uint8_t { Flip = 0, Count };
};
inline void on_flip(Light::Context& ctx, TimePoint) { ++ctx.toggles; }

inline constexpr auto light_table = [] {
    using T = Transitions<Light>;
    TransitionTable<Light> t{};
    t.at(Light::State::Off, Light::Event::Flip) = T::action<on_flip>(Light::State::On);
    t.at(Light::State::On,  Light::Event::Flip) = T::action<on_flip>(Light::State::Off);
    return t;
}();

int main() {
    StateMachine<Light, light_table> sm;
    Light::Context ctx;
    sm.handle_event(ctx, Light::Event::Flip);  // Off -> On
    sm.handle_event(ctx, Light::Event::Flip);  // On  -> Off
    return ctx.toggles == 2 ? 0 : 1;
}
```

## The transition-table DSL

`sm_dsl.hpp` writes a transition table as text that reads like the
transition list in a standard, or like the DOT the library generates. A
`consteval` parser turns it into the same `TransitionTable<Def>` the
builder lambda above produces, so the engine, the observers and the
documentation generators are unchanged.

```cpp
#include "statusbar/sm/sm.hpp"
using namespace statusbar::sm;

struct Stream {
    struct Context { int starts{0}; };
    enum class State : uint8_t { Start = 0, Idle, Running, Count };
    enum class Event : uint8_t { UCT = 0, Go, Stop, Kick, Count };
};
inline void init(Stream::Context&, TimePoint) {}
inline void log_go(Stream::Context&, TimePoint) {}
inline void start_stream(Stream::Context& ctx, TimePoint) { ++ctx.starts; }
inline void stop_stream(Stream::Context&, TimePoint) {}

using Actions = DslActions<Stream, init, log_go, start_stream, stop_stream>;

inline constexpr auto stream_table = parse_transition_table<Stream, Actions>(R"(
    # comments run to the end of the line; blank lines are ignored
    state Running { entry: start_stream, exit: stop_stream }

    Start   -> Idle    : UCT   / init
    Idle    -> Running : Go    / log_go
    Running -> Idle    : Stop
    Running -> Running : Kick          # self-loop: the hooks run again
)");

StateMachine<Stream, stream_table> machine;
```

Two line forms:

- `FROM -> TO : EVENT [/ ACTION]` — one transition.
- `state NAME { entry: FN [, exit: FN] }` — a state's hooks, either or
  both, in either order, on one line.

State and event names resolve through the enum reflection in
`sm_base.hpp` (`EnumNamesFor`), so they are the enumerator names.
Action and hook names resolve through the `DslActions` list: name each
function once there, in any order, and its name is taken with
`function_name<Fn>`. No C++26 reflection is needed.

A mistake fails the build at the `parse_transition_table` call: an
unknown state, event or action, a syntax error, or a transition or hook
given twice. The parser calls a non-`constexpr` function whose name is
the diagnostic, so the compiler's error reads, for example,
"call to non-constexpr function
'statusbar::sm::detail::dsl_unknown_event_name'".

Hooks follow UML order: a transition runs `exit(old)`, then its action,
then `entry(new)`, and a self-transition runs both hooks again.
`reset()` runs no hook. `start(ctx, now)` runs the initial state's entry
hook and then the UCT chain; a machine that uses a `Start` state and a
UCT transition gets its real initial state's entry hook from that first
transition and need not call it. A table with no hooks compiles the hook
paths out.

## Headers

- `statusbar/sm/sm.hpp` — module header; consumers usually `#include` only this.
- `statusbar/sm/sm_base.hpp` — enum traits, source-location reflection, `FixedString`.
- `statusbar/sm/sm_core.hpp` — `Transition`, `Transitions`, `TransitionTable`, `NullObserver`, `StateMachine`.
- `statusbar/sm/sm_dsl.hpp` — `parse_transition_table()`, `DslActions`, `DslActionEntry`.
- `statusbar/sm/sm_dot.hpp` — `generate_dot()`.
- `statusbar/sm/sm_markdown.hpp` — `generate_markdown_table()`.
- `statusbar/sm/sm_registry.hpp` — `OutputFormat`, `StateMachineInfo`, `make_sm_info()`.
- `statusbar/sm/sm_tool.hpp` — `SmToolConfig` and `sm_tool()`.
- `statusbar/sm/sm_test_support.hpp` — test-only helpers (namespace `statusbar::sm::test`): `RecordingObserver` (full transition log), `ActionRecorder` (most recent action name), and the `Observed<Def, Table>` machine+recorder fixture.

## Dependencies

- **Statusbar modules:** [`args`](ARGS_MODULE.md) — used by `sm_tool.hpp` to build its CLI.
- **System / external:** `<source_location>` drives the compile-time name reflection; `<chrono>` provides `Clock` / `TimePoint`; the registry/tool layers also use `<filesystem>`, `<fstream>`, `<print>`, `<span>`, `<expected>`, `<vector>`, `<string>`.

## Notes & caveats

- `State` and `Event` enums must end with a `Count` member; `enum_count`
  reads dimensions from it, so don't leave gaps below `Count`.
- Naming `UCT` opts in to automatic chains. `handle_event()` fires UCT
  before and after every external event and keeps firing until the
  state stops changing — don't build UCT cycles.
- Slots default to `valid == false`; an unmatched event is silently
  ignored — no "unhandled event" callback.
- Observers fire when a transition does something: the state changed or
  an action ran. A self-transition that runs an action still notifies
  (the observer sees `old_state == new_state`); only a no-op self-loop
  (same state, no action) is invisible to the observer.
- A machine is **told the time**: `handle_event(ctx, event, now)` and
  `start(ctx, now)` take the `TimePoint` of the frame or tick being
  handled, and every action receives it. The defaulted `Clock::now()`
  argument is for setup and edge calls that own no tick; production
  drivers (reactor handlers, timers) always pass the time they were
  told. See core's [TIME_POLICY.md](TIME_POLICY.md).
- Actions have signature `void(Context&, TimePoint)`. The name shown in
  DOT/Markdown comes from `function_name<Fn>`, which parses
  `std::source_location::current().function_name()` for both Clang and
  GCC mangling.
- `generate_dot()` and `generate_markdown_table()` write into a
  `FixedString<Capacity>`; overflow is silently truncated. Bump
  `Capacity` (defaults 8192 / 16384) for large machines.
- `generate_dot()` renders state index 0 as a Graphviz `point` (entry
  marker) — order the `State` enum with the start state at 0.
- `StateMachine` stores `[[no_unique_address]] Observer`, so
  `NullObserver` costs zero bytes. The `Table` non-type parameter is a
  reference; declare the table at namespace scope so it has linkage.

## Further reading

- [`args`](ARGS_MODULE.md) — CLI argument layer used by `sm_tool`.
