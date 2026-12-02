# Repository scripts

These helpers prepare dependencies, check repository rules, and analyze relay
measurements. They use Python 3.11 or newer and the Python standard library.
Run the commands below from the repository root.

## Layout

| Location | Purpose |
| --- | --- |
| [setup_dependencies.py](setup_dependencies.py) | Prepare or verify the pinned sibling dependency checkout. |
| [checks/check_seed_vectors.py](checks/check_seed_vectors.py) | Verify public BIP39 and Kryptos derivation vectors independently of Rust. |
| [checks/check_tor_network.py](checks/check_tor_network.py) | Check Rust source and manifests for forbidden direct networking and DNS use. |
| [checks/check_tor_dependencies.py](checks/check_tor_dependencies.py) | Check Tor production/test graphs, the Arti version pin, and exclusion of the removed `arti-client` crate. |
| [checks/check_crate_boundaries.py](checks/check_crate_boundaries.py) | Check isolated normal crate graphs so protocol/P2P cannot acquire the proof engine or chain database. |
| [checks/rsa-migration-regressions/](checks/rsa-migration-regressions/README.md) | Exercise Tor/SSH RSA parsing, signing, entropy and key persistence offline. |
| [checks/check_production_proof.py](checks/check_production_proof.py) | Check Linux memory readiness and guard the exact production two-action proof test. |
| [benchmarks/evaluate_block_interval.py](benchmarks/evaluate_block_interval.py) | Summarize recorded relay timings and compare candidate block intervals. |
| [benchmarks/halo2-buffer-validation/](benchmarks/halo2-buffer-validation/README.md) | Compare real synthetic proofs and measure isolated baseline/borrowed Halo2 backends offline. |
| [tests/test_setup_dependencies.py](tests/test_setup_dependencies.py) | Test dependency setup using temporary local Git repositories. |

## Dependency maintenance

Normal builds and routine CI use the checked-in `vendor/` tree and do not run
this setup. For upstream source maintenance or the isolated Halo2 comparison,
prepare the sibling checkout pinned by `DEPENDENCY_REV`:

```sh
python3 scripts/setup_dependencies.py
```

This can clone the sibling `../dependency/` repository or organize a legacy
checkout. Verify an existing checkout offline without making changes:

```sh
python3 scripts/setup_dependencies.py --check
```

After intentionally changing `DEPENDENCY_REV`, use `--update` to switch a clean
dependency checkout to the new pin. These commands operate on the sibling
checkout, not Kryptos's checked-in vendor tree. See
[dependency maintenance](../docs/development/dependency-maintenance.md) for
source refreshes and [the build guide](../BUILD.md) for normal builds.

The Halo2 comparison workflow checks out `zkmagnus/kryptos-dependency` at the
revision in `DEPENDENCY_REV`. If that repository is private, configure the
`KRYPTOS_DEPENDENCY_READ_TOKEN` Actions secret with a fine-grained token scoped
to that repository and **Contents: read** permission. The workflow does not
persist the checkout credential.

## Source checks

```sh
python3 scripts/checks/check_seed_vectors.py
python3 scripts/checks/check_tor_network.py
```

The seed check uses public test vectors and accepts no wallet input. The Tor
check reads workspace source and manifests; it allows local RPC binds only in
`rpc::bind_local`. It is a source-policy guard rather than a Rust parser or an
audit of Arti internals. These checks require no live Tor connection.

Production proof readiness and guarded execution are separate from the
lightweight source checks. See the
[production validation procedure](../docs/development/production-proof-validation.md)
for memory requirements, command exit codes and pin handling.

## Relay measurement analysis

Analyze a recorded report and print the evaluation as JSON:

```sh
python3 scripts/benchmarks/evaluate_block_interval.py docs/reports/measurements/2026-11-16-memory-relay.json
```

The input must use the `source_submission_to_follower_tip` measurement format.
Input and optional `--out` paths are relative to the calling directory; `--out`
writes or overwrites the selected output file. The script analyzes existing
measurements. Its Poisson calculation does not establish an orphan rate or
approve a consensus interval change. See the
[block propagation report](../docs/reports/block-propagation.md) for collection
commands and measurement limits.

## Script tests

Run the dependency setup and proof-comparison helper tests without creating
Python bytecode caches:

```sh
python3 -B -m unittest discover -s scripts/tests -p "test_*.py"
```
