# Kryptos dependency snapshot

This directory stores the Rust dependency sources vendored by the Kryptos blockchain project. Cargo resolves registry crates from `vendor/registry/` so builds can run reproducibly without network access. `DEPENDENCY_REV` records the reviewed source commit used by the dependency setup script.

## Layout

| Location | Contents |
|---|---|
| [`registry/`](registry/) | Registry package sources used by the checked-in Cargo lockfile, including target-specific dependencies. |
| [`patches/randomx-bindings-sys/`](patches/randomx-bindings-sys/) | The local RandomX path patch selected by Kryptos `[patch.crates-io]`. |
| [`INVENTORY.md`](INVENTORY.md) | All 578 listed packages, their versions, source repositories, checksums, and directory links. |

Kryptos points its Cargo directory source at `vendor/registry/` and its
RandomX path patch at `vendor/patches/randomx-bindings-sys/`. Registry
packages stay in a flat directory so Cargo can discover every version. Version
suffixes distinguish packages with multiple locked versions.

Keep each package directory intact, including Cargo metadata, license files,
build scripts, tests, fixtures, and platform sources. The RandomX sys crate
declares its small C ABI manually, so bindgen and libclang are not build
dependencies.

## Why versions are pinned

Kryptos uses `--locked --offline`. Keeping these exact source snapshots makes builds reproducible and allows Cargo to resolve dependencies without contacting crates.io. Update dependency versions through the Kryptos lockfile and review the vendored source diff before advancing this repository or Kryptos `DEPENDENCY_REV`.

## Updating

1. Update the dependency declarations and `Cargo.lock` in Kryptos intentionally.
2. Refresh registry sources in `registry/` from the reviewed lockfile; preserve package license and notice files and the RandomX FFI path patch in `patches/`.
3. Update `INVENTORY.md` to match the package manifests and lockfile.
4. Compare the resulting tree and run the Kryptos build, tests, and lint checks with `--locked --offline`.
5. Commit and publish the dependency snapshot here, then update Kryptos `DEPENDENCY_REV` to that commit together with any manifest, lockfile, or Cargo path changes.

The repositories have independent Git histories: committing in Kryptos does
not commit files here. Run Git commands in this directory when saving dependency
changes. Do not update this tree independently of a reviewed Kryptos lockfile
during a routine refresh.

From the Kryptos checkout, `python3 scripts/setup_dependencies.py --check`
validates the prepared snapshot offline. The default setup command clones the
pinned revision when needed; `--update` explicitly switches a clean checkout to a
new pin. For older published flat snapshots, setup moves complete crate
directories into `registry/` and `patches/` without editing their contents. Those
layout moves remain local Git changes until committed in this repository.

## Local security modifications

`registry/ml-kem` contains local sampling and modular-reduction hardening on top
of upstream version 0.2.3. Its Cargo file checksums are updated; the package
archive checksum retains upstream provenance. Preserve this tracked source diff
when refreshing dependencies, rebuild affected cached artifacts, and rerun the
compatibility checks described in the [hardening report](../docs/reports/side-channel-hardening.md).
This local patch does not replace an independent audit of the package.

## Licensing

This repository contains third-party packages with different licenses. Each package's original `LICENSE`, `COPYING`, `NOTICE`, and related attribution files are retained in that package directory. The applicable license is the one shipped by each dependency; this repository does not replace or relicense those terms.
