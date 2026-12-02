# Arti/SSH RSA migration regressions

This isolated harness exercises the checked-in RSA 0.10.0 sources and reviewed
Arti/SSH compatibility changes using the repository's offline Cargo source
replacement. Run from the repository root:

```sh
CARGO_BUILD_JOBS=2 cargo test \
  --manifest-path scripts/checks/rsa-migration-regressions/Cargo.toml \
  --locked --offline --target-dir target/rsa-migration-regressions
```

The seven tests cover:

- The existing Tor 1024-bit test vector's exact DER, identity fingerprint, and
  historical signature; signing still produces the same wire bytes.
- PKCS#1 DER parsing and unprefixed signatures with a public 2048-bit test key;
  truncated DER and damaged signatures are rejected.
- Tor 1024-bit key generation, OpenSSH serialization, two disk reopens, and
  conversion through `tor-key-forge::SshKeyData`, preserving the identity.
- SSH RSA SHA-256/SHA-512 verification and signing across the retained SSH
  `signature` 2 API and RSA's `signature` 3 API, including a pre-migration 3072-bit
  OpenSSH fixture and private keys whose
  optional CRT precomputation has been cleared.
- Default signing's blinding-entropy dispatch and failure of explicitly supplied
  entropy sources, including the retained SSH `rand_core` 0.6 keygen interface.
- Rejection of inconsistent private components and negative SSH integers.

The keys are public, non-production test fixtures from the vendored RustCrypto
RSA and SSH packages and `tor-llcrypto/tests/testvec.rs`. These functional regressions do
not measure timing leakage or replace an independent cryptographic review.
