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

Kryptos uses `--locked --offline`. Keeping these exact source snapshots makes builds reproducible and allows Cargo to resolve dependencies without contacting crates.io. Update dependency versions through the Kryptos lockfile and review the vendored source diff together with the application changes.

## Updating

1. Update the dependency declarations and `Cargo.lock` in Kryptos intentionally.
2. Refresh registry sources in `registry/` from the reviewed lockfile; preserve package license and notice files and the RandomX FFI path patch in `patches/`.
3. Update `INVENTORY.md` to match the package manifests and lockfile.
4. Compare the resulting tree and run the Kryptos build, tests, and lint checks with `--locked --offline`.
5. Commit the reviewed vendor changes together with Kryptos manifests,
   `Cargo.lock`, and inventory updates in the Kryptos repository. When selecting
   a new published upstream base snapshot, update `DEPENDENCY_REV` and review
   any supplementary package manifests and source overlays as well.

This directory is part of Kryptos's Git history. Normal builds use it directly.
The separate `../dependency/` checkout is a maintenance input and Halo2 comparison
fixture; `python3 scripts/setup_dependencies.py` prepares that checkout, and
`--check` verifies it offline. Those commands do not refresh or validate the
checked-in `vendor/` tree. Review any source imported from the maintenance
checkout before committing it here.

## Licensing

This directory contains third-party packages with different licenses. Each package's original `LICENSE`, `COPYING`, `NOTICE`, and related attribution files are retained in that package directory. The applicable license is the one shipped by each dependency; this repository does not replace or relicense those terms.
