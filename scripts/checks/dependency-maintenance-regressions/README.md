# Dependency maintenance regressions

Run from the repository root:

```sh
CARGO_BUILD_JOBS=2 cargo test \
  --manifest-path scripts/checks/dependency-maintenance-regressions/Cargo.toml \
  --locked --offline --target-dir target/dependency-maintenance-regressions
```

This isolated consumer enables all three optional SSH NIST curves after the
RustCrypto migration. It parses historical OpenSSH keys, checks identity and
private-key serialization across reopen, and exercises key generation, signing,
verification, and rejection of changed messages and namespaces. Typed index
collections retain the optional binary encoding integration using bincode-next;
fixed Bincode 2 wire bytes, truncation rejection, owned/borrowed and boxed
roundtrips are tested. The separate time and paste tests cover active Arti
configuration/persistence and macro integration. These are functional checks,
not timing measurements or an independent cryptographic review.
