# Direct Tor engine migration, 2026-12-01

## Current direct-only repository

The direct engine is now the sole runtime Tor backend. The `arti-client` crate,
its vendored source, the legacy adapter, and both backend-selection features
(`legacy-tor` and `direct-tor`) are removed. Plain Cargo builds, builds without
default features, and all-feature builds all use the direct engine. The explicit
`test-support` feature still enables in-memory fixtures and is not needed in
production builds.

This removes the orchestration façade, not Tor. Tor cells, circuits, directory
validation, guards, vanguards, hidden-service protocols, relay TLS, and
application TLS retain the pinned Arti 0.48.0 implementations. The service
nickname, state/cache paths, native keystore, and onion-only application
endpoints are preserved. Provenance references to the removed upstream source
below and in the engine remain attribution, not compiled dependencies.

Current local validation commands are:

```sh
python3 scripts/checks/check_tor_network.py
python3 scripts/checks/check_tor_dependencies.py
cargo check --workspace --all-targets --locked --offline
cargo check -p runtime --no-default-features --all-targets --locked --offline
cargo check -p runtime --all-features --all-targets --locked --offline
cargo test -p runtime --lib tor:: --locked --offline
```

### Verified removal results

The default, no-default, all-feature, default-test, and all-feature-test native
graphs each resolve 477 unique packages and contain no `arti-client` package.
The lockfile decreased from 583 to 582 packages: Cargo removed only the
`arti-client` record and the runtime's edge to it. No other locked package record
changed, and all-target Cargo metadata contains no client façade. The vendored
package and legacy source adapter are absent. The dependency guard rejects
reintroducing either source tree, the package, or backend-selection features.

The following checks passed at the direct-only façade-removal stage:

- Workspace all-target compilation, plus runtime all-target compilation with
  no default features and with all features, using the locked offline graph.
- All 52 Tor unit tests, including persistent identity/key bytes, corrupted
  state preservation, exclusive state locks, task teardown, readiness,
  configuration defaults, admission, isolation, and TLS.
- Six local integration tests across `connections`, `api_v1_consumers`, and
  `wallet_api_stdio`.
- The Python helper suite: 148 passed, seven skipped, 155 total.
- Tor-only source policy, isolated crate boundaries, formatting, and scoped
  whitespace checks.

The restricted Tor unit run initially passed 37 tests and failed 15 because
filesystem ownership was presented as `Bad owner (UID 65534)` on `/`. An
approved rerun outside that filesystem sandbox used the identical locked,
offline command and passed all 52 tests. No filesystem mistrust check or test
was weakened. These results are local validation, not public-relay evidence.

### Readiness and service-startup follow-up

The current supervisor treats an unsupported required Tor protocol as terminal
even before its first ready state. Both the client monitor and onion-service
loop check terminal state after subscribing to bootstrap updates; a rejection
that occurs during that handoff cannot be lost while waiting for another event.
The service loop also checks before creating its service. Four local regressions
exercise rejection before initial readiness and rejection already present when
each loop starts, using the production protocol monitor with a fake directory
provider and no relay connections.

The directory monitor subscribes before checking cached protocol requirements
and wakes readiness subscribers every second, so directory validity can expire
without another network event. Separate regressions cover cached and later
unsupported requirements and the event-free timer; the timer test verifies the
wakeup path, not a fabricated usable directory's complete expiry lifecycle.

The default onion-service startup watchdog is twenty minutes. The pinned Arti
publisher allows five minutes across descriptor-upload attempts to one HSDir,
and its introduction-point manager allows fifteen minutes before treating an
introduction point as persistently faulty. The outer watchdog now gives those
recovery paths time to run before restarting the service. It does not shorten
Tor paths, alter protocol parameters, or claim a twenty-minute success bound.

### Public-network validation

Removing the reference backend does not establish public-network equivalence or
release readiness. Public Tor tests remain ignored by default and require real
relay connectivity, fresh temporary state, and time for onion publication:

```sh
cargo test -p runtime --locked --offline --test onion_transport -- --ignored --nocapture
cargo test -p runtime --locked --offline --test tor_embedded -- --ignored --nocapture
cargo test -p runtime --locked --offline --test rpc_real_tor -- --ignored --nocapture
```

These tests exercise the sole direct backend; no legacy comparison selection
remains. Cargo's `--offline` controls dependency fetching, not the tests' relay
connections.

The subsequent public-network run passed all three explicitly enabled tests
with fresh temporary state. The original commands used `--test-threads=1` in
addition to the arguments above. Their retained result files and logs give:

| Test target | Observed result | Test body | Whole command |
| --- | --- | ---: | ---: |
| `onion_transport` | Secured framed Ping/Pong between independent onion services | 328.02 s | 331.476 s |
| `tor_embedded` | Two nodes completed their application handshake through `addnode` | 41.98 s | 44.040 s |
| `rpc_real_tor` | API v1 reads, full/light wallet sync, close/reopen, and reconnect after server idle closure | 96.43 s | 98.400 s |

Each command exited zero with one test passed and no failures. The
`tor_embedded` invocation filtered out the separate local mining test. The
Ping/Pong log also contains two circuit-manager state-flush errors after its
successful exchange. That run establishes successful message exchange; its
exit status does not establish clean persistent-state teardown.

The [public-network evidence](measurements/2026-12-01-tor-direct-public-network.json)
retains exact commands, original result/log SHA-256 values, durations, and a
source snapshot captured while reconstructing this record. The original result
files did not capture invocation-time source or binary hashes or wall-clock
start/end timestamps. The later snapshot identifies the observed source bytes;
it is not a contemporaneous attestation of those earlier executions. Raw logs
remain local rather than copying relay addresses or onion identities into the
repository.

### Test teardown follow-up, 2026-12-02

The two public tests using `#[tokio::test]` now create their Tokio runtime in a
synchronous test wrapper after creating both temporary directories. The async
helpers borrow those directories. Runtime shutdown therefore finishes before
directory removal on success, a returned error, or assertion unwind. This
preserves storage while cancelled Tor tasks release their managers and flush
state. The RPC test already used that ownership order. Application assertions,
timeouts, and worker counts are preserved.

An approved rerun outside the filesystem sandbox passed all 56 current Tor unit
tests, including the four terminal-protocol regressions described above. The
restricted invocation had passed 37 and failed 19 because `/` appeared to have
owner UID 65534. The filesystem trust policy and tests were kept intact. The
three public test binaries compiled in the unit command but their names did not
match its `tor::` filter, so their zero-test summaries are not counted as public
passes.

Both changed tests then passed again over public Tor, with zero
state-flush-error markers in either log:

| Test target | Passed / failed / filtered | Test body | Whole command |
| --- | --- | ---: | ---: |
| `onion_transport` | 1 / 0 / 0 | 175.69 s | 176.231 s |
| `tor_embedded` | 1 / 0 / 1 | 467.35 s | 467.891 s |

The [same evidence record](measurements/2026-12-01-tor-direct-public-network.json)
stores these reruns separately from the original results, with the runner's
source hashes written before invocation and its UTC start times. The unit run
began at 06:00 on 2 December in Asia/Jakarta
(`2026-12-01T23:00:16.385612+00:00`). These durations describe individual runs;
network and publication variability prevents treating their differences as a
performance comparison. Zero error markers do not establish persistent-state
integrity or crash-recovery behavior. The unchanged RPC test retains its
original successful result; no additional RPC execution is claimed here.

These successful direct-engine runs do not establish equivalence with the
removed backend, sustained network reliability, timing or
anonymity properties, or public release readiness. Independent cryptographic
review and validation across intended targets remain separate work.

### Outbound readiness follow-up, 2026-12-02

Outbound P2P establishment now monitors Tor readiness through its TLS handshake
as well as its raw onion dial. Losing readiness cancels the pending handshake
and drops its stream. The shared cancellation helper also checks the current
snapshot before polling work: a readiness loss before watch subscription must
not wait for another event. Readiness still takes priority over simultaneous
successful completion. The raw dial and TLS retain independent connection and
handshake deadlines.

Two new local regressions failed against the prior code and passed after the
fix. They cover a readiness loss before subscription and a stalled outbound TLS
handshake, including remote EOF after cancellation and a successful retry after
readiness returns. A third regression checks the TLS deadline using paused time
and an immediate poll at the deadline, so automatic time advancement cannot
hide an extended timeout. Existing tests cover simultaneous completion and
readiness loss, plus rendezvous-listener leases through TLS and framing.

Validation for this follow-up:

- `cargo test -p runtime --lib tor:: --locked --offline`: 59 passed. The run used
  the real filesystem ownership outside the restricted filesystem sandbox;
  the baseline restricted run had the same root-owner mismatch documented above.
- `cargo test -p runtime --test connections --test api_v1_consumers --test wallet_api_stdio --locked --offline`:
  six local integration tests passed.
- `cargo check --workspace --all-targets --locked --offline`, workspace formatting,
  Tor-only networking policy, direct-Tor dependency policy, and isolated crate
  boundaries passed.
- `cargo clippy -p runtime --lib --tests --locked --offline` completed with
  warnings in existing code; none point to the new cancellation logic or tests.

The portability CI matrix now schedules these Tor library regressions on Linux
x86_64/aarch64, macOS Intel/Apple Silicon, and Windows MSVC. This change has been
validated locally on Linux; the other matrix runs are pending CI. Public-relay
tests were not rerun for this follow-up, and the earlier public-network results
do not attest to this updated source.

For every Arti upgrade, re-audit configuration defaults, manager/task ownership,
readiness and directory expiry, protocol policy, hidden-service key lookup, and
stream parameters. Preserve upstream license/provenance notices. Rollback now
requires a previous reviewed binary or source revision, after stopping the node
and allowing its tasks and state lock to be released; there is no legacy Cargo
feature to select. Preserve the existing Tor state/keystore when rolling back.

## Historical staged-migration record

The following sections retain the original staged design, measurements, and
comparison procedure. Their backend feature commands and legacy-default gate
describe the earlier stage and are no longer supported by this checkout. The
old package counts are historical measurements, not counts of the current
lockfile or production graph.

The first implementation staged the replacement of the `arti-client`
orchestration façade inside `runtime::tor`. It retained the legacy default and
required public-Tor comparison before that stage's proposed cutover. The current
repository instead contains only the direct engine, with the public-network
validation limits stated above.

### Baseline and working-tree preservation

The working tree already contained extensive application and vendored
dependency changes, including an untracked `runtime/src/tor` implementation.
Those files, their pinned Arti 0.48.0 sources, and their existing behavior were
the baseline. There were no applicable repository `AGENTS.md` files in the
application tree or its ancestor directories. The vendor-only instruction file
for curve25519-dalek does not govern the runtime integration.

Only `runtime` directly depends on `arti-client`. `TorClient` ownership and
configuration are in `crates/runtime/src/tor/network.rs`. P2P receives opaque
streams; `session.rs` owns application TLS. The source network guard passed
before implementation.

Measured on the baseline with Cargo 1.100.0, vendored sources, and `--locked
--offline`:

| Scope | Unique packages | Contains `arti-client` |
| --- | ---: | --- |
| `cargo tree -p runtime --edges normal,build` | 478 | Yes |
| `cargo tree -p runtime --edges normal,build,dev` | 478 | Yes |
| `cargo metadata` all-target package list | 583 | Yes |
| `Cargo.lock` package list | 583 | Yes |

Package IDs are counted once after stripping Cargo's duplicate/proc-macro
annotations. The test graph above is Cargo's dependency-edge union; it does
not imply identical compiler features, test binaries, or build times. The lock
file and metadata include target-specific packages absent from the native
production graph. No binary size or clean-build-time saving was measured.

### Effective façade behavior to preserve

`TorClientConfigBuilder::from_directories` places state at `datadir/tor/state`,
cache at `datadir/tor/cache`, and the native keystore at
`datadir/tor/state/keystore`. File mistrust ignores environment overrides.
`kryptos` remains the service nickname, and one `KeyMgr` supplies both service
identity and the TLS signing key.

The settings translation overrides directory-bootstrap initial retry delay,
circuit request deadline/retries, introduction/rendezvous retries, circuit
dirtiness, disused-circuit timeout, and stream connect timeout. The application
retains the outer bootstrap, dial, service-publication, handshake, message,
idle, and retry deadlines. All other defaults must continue to come from the
pinned lower-level configuration builders: network authorities/fallbacks,
directory schedule/tolerance, circuit path policy, channel policy, memory
quota, service policy, and keystore policy. Full vanguards are explicit.
`preemptive_circuits.disable_at_threshold = 0` disables speculative exit/DNS
prediction while retaining onion pools, timeout probes, and maintenance.

The old supervisor, service readiness predicate, admission rules, queue and
rendezvous limits, capacity reservation before stream acceptance, listener
leases, framing handoff, and application TLS are the compatibility boundary.
`State::DegradedReachable` is reachable. The initial service `Shutdown` state
is not a startup failure. No alternative backend may be selected as a fallback
after a failed connection.

### Upstream API and lifecycle audit

The audit used the vendored Arti 0.48.0 sources, especially
`arti-client/src/{client,config,status,protostatus,lib,release_date}.rs`,
`tor-circmgr/src/{lib,hspool}.rs`, and
`tor-rtcompat/src/{compound,scheduler,traits}.rs`.

The public manager APIs support the required construction order: state,
native keystore, directory store, then channel, guard, circuit, directory,
onion circuit pool, and onion connector. `CircMgr::launch_background_tasks`
already installs the guard directory provider, starts full-vanguard
maintenance, updates consensus/network parameters, persists circuit/guard
state, and runs timeout probes. The connector receives `NewConsensus`
housekeeping prompts. Starting separate replacements for those upstream
tasks would duplicate their work.

`TaskHandle::cancel()` clears a pending scheduler timer; it does not terminate
a task or manager. Scheduler handles must be retained and eventually dropped.
Some upstream tasks hold strong manager references, including connector
housekeeping, so relying on weak references or scheduler handles alone is
insufficient to prove prompt shutdown. `engine/tasks.rs` uses the public
`CompoundRuntime` adapter with an engine-owned spawning registry. The engine
owns `TaskOwner`; runtime clones do not. Dropping the owner rejects future
spawns and aborts all detached async tasks, allowing their manager references
and state locks to be released when Tokio processes cancellation. Tests cover
shutdown with surviving runtime clones and a constructor failure before a
task's first poll.

Blocking operations and join sets retain the upstream `PreferredRuntime`
implementation. A running blocking closure cannot be forcibly interrupted by
Tokio; its upstream bounded work must finish. Join sets remain scoped to their
owning manager tasks and are dropped when those tasks are cancelled. This
limitation must not be described as synchronous completion of every task at
the instant `TaskOwner` is dropped.

`CircMgrInner::drop` flushes persistent state. Manager shutdown therefore
precedes releasing its state lock. Construction failures and terminal shutdown
cancel the engine's tasks and relinquish its manager/store/state owners; tests
wait for the state lock to become available. Retryable bootstrap failure or
cancellation keeps exclusive ownership while the same managers remain alive,
so a second backend cannot enter a shared state directory between retries.
This deliberately strengthens the façade's read-only fallback: lock contention
is rejected, and no fallback directory, guard state, identity, or keystore is
created. This ownership choice changes lock-release timing during retries and
must be retained in the public-network comparison review.
`DirProvider` is implemented for `Arc<DirMgr<R>>`, rather than `DirMgr<R>`;
its download scheduler handle is available through that public trait.

Readiness combines channel usability and directory usability at the current
time. Event payloads are wakeups, and an additional timer must notice expiry
without a new event. A timely directory is required again for every outgoing
onion dial. Protocol enforcement uses the supported protocol union from the
pinned façade and the pinned release date `2026-11-04`, with the upstream
age guard against stale recommendations. Required protocol failure is
terminal for the direct supervisor.

Security glue derived from upstream must retain source attribution and the
upstream MIT/Apache-2.0 license notice. The application does not copy Tor's
protocol implementation or change the 0.48.0 version pin.

### Validation and cutover gate

Baseline validation completed:

```sh
python3 scripts/checks/check_tor_network.py
cargo tree -p runtime --locked --offline --edges normal,build --prefix none --format '{p}'
cargo tree -p runtime --locked --offline --edges normal,build,dev --prefix none --format '{p}'
cargo metadata --locked --offline --format-version 1
```

Measured after the dependency and feature changes:

| Scope | Unique packages | Contains `arti-client` |
| --- | ---: | --- |
| Default legacy production (`normal,build`) | 478 | Yes |
| Direct production (`normal,build`) | 477 | No |
| Direct test graph (`normal,build,dev`) | 477 | No |
| `Cargo.lock` package list | 583 | Yes |

The direct graph removes exactly `arti-client` 0.48.0 and adds no package to
the resolved native production graph. This is a one-package saving; it does
not demonstrate a large dependency, size, or performance reduction.

Backend selection is explicit at build time:

| Cargo selection | Active engine | Purpose |
| --- | --- | --- |
| Default features or `--features legacy-tor` | Legacy | Existing production default |
| `--no-default-features --features direct-tor` | Direct | Façade-free production/test graph |
| `--features direct-tor` or `--all-features` | Direct | Includes legacy API for migration/configuration comparison tests |
| `--no-default-features` alone | Compile error | No implicit backend |

When both features are present, `direct-tor` selects the engine. The included
legacy dependency supports comparison tests and is never a connection-failure
fallback. The self dev-dependency disables default features so it cannot
silently add the façade to a pure direct test graph.

CI checks the pure direct all-target build and runs the local Tor regressions
with both features, including state/configuration comparisons. The existing
workspace tests continue to cover the legacy default. Local commands:

```sh
python3 scripts/checks/check_tor_dependencies.py
cargo check -p runtime --no-default-features --features direct-tor --all-targets --locked --offline
cargo test -p runtime --features direct-tor --lib tor:: --locked --offline
```

Implementation test results are recorded after the implementation is built.
Public tests are deliberately ignored by default;
they use fresh temporary state, two independent Tor clients, and up to 15–20
minutes for service publication. Running them requires public relay
connectivity. Run each backend explicitly, never two backends concurrently on
the same state directory:

```sh
cargo test -p runtime --locked --offline --test tor_embedded -- --ignored --nocapture
cargo test -p runtime --locked --offline --test rpc_real_tor -- --ignored --nocapture
```

Repeat these commands for the direct engine:

```sh
cargo test -p runtime --no-default-features --features direct-tor --locked --offline --test tor_embedded -- --ignored --nocapture
cargo test -p runtime --no-default-features --features direct-tor --locked --offline --test rpc_real_tor -- --ignored --nocapture
```

Until both public comparisons pass, production continues
to use the legacy backend and its production graph still includes
`arti-client`. Keeping the façade in `Cargo.lock` or a legacy/test graph is
compatible with removing it from a separately selected direct graph; those
claims must always be reported separately.

### Maintenance and rollback

For every Arti upgrade, re-audit default configuration, manager construction,
background tasks and spawn ownership, directory expiry, supported protocols,
publication date and recommendation-age policy, hidden-service key lookup,
and stream parameters against the newly pinned sources. Keep the protocol
glue's upstream license and provenance current.

Rollback uses the explicit legacy build selection after stopping the direct
engine and waiting for its tasks/state lock to be released. The on-disk paths,
nickname, native keystore, and upstream state format are shared deliberately;
rollback does not regenerate identity or migrate user data. Public comparison
failures block changing the production default, even if offline unit tests
and compilation succeed.
