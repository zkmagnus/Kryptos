# Kryptos documentation

Documentation is grouped by topic. Reports retain their original dates,
measurement conditions, and validation limits. Design documents retain their
stated proposal or implementation status.

Run shell examples from the repository root unless an example says otherwise.

## Start here

- [Build from source](../BUILD.md)
- [Run and check a node](guides/operations.md)
- [Use the control API](api/api-data.md)
- [Contribute changes](../CONTRIBUTING.md)
- [Security policy](../SECURITY.md)

## Operating guides

- [Running and checking Kryptos](guides/operations.md)
- [Mining readiness](guides/mining-readiness.md)
- [RandomX mining modes and memory](guides/randomx-mining.md)

## API and RPC

- [API data reference](api/api-data.md)
- [JSON command catalog](api/api-data.json)
- [Version 1 JSON Schema](api/api-v1.schema.json)
- [Local wallet API](api/wallet-api.md)
- [RPC resource limits and reorganization recovery](api/rpc-and-reorg-recovery.md)

## Protocol and cryptography

- [Canonical block size limit](protocol/block-size-limit.md)
- [Validated work and fork choice](protocol/chainwork.md)
- [Circuit constants and generator domains](protocol/circuit.md)
- [Merkle commitments](protocol/merkle-commitments.md)
- [Public transaction fees and size-based minimum](protocol/public-transaction-fees.md)
- [Transaction admission prechecks](protocol/transaction-precheck.md)

## Wallet

- [Receive and change address rotation](wallet/address-rotation.md)
- [Diversified Pallas addresses and separate encryption keys](wallet/diversified-addresses.md)
- [Seed derivation compatibility](wallet/seed-derivation-compatibility.md)
- [Wallet backup and restoration](wallet/wallet-backup.md)
- [Password-encrypted wallet storage](wallet/wallet-encryption.md)

## Networking

- [Embedded Tor networking](networking/tor-only-networking.md)
- [Tor transport settings](networking/tor-settings.md)
- [TLS P2P sessions over Tor](networking/tls-over-tor.md)
- [Dandelion++ relay and stem privacy](networking/dandelion-relay.md)

## Development and maintenance

- [Repository scripts and checks](../scripts/README.md)
- [Dependency maintenance](development/dependency-maintenance.md)
- [Production Pallas proof validation](development/production-proof-validation.md)
- [Soundness invariants and test coverage](development/soundness-invariants.md)
- [Independent protocol and cryptography review handoff](development/independent-cryptography-review.md)
- [Implementation notes](development/implementation-notes.md)
- [Reorganization policy and release hardening](development/release-hardening.md)

## Designs and proposals

- [OpenVM cross-chain bridge prototype](design/openvm-bridge-prototype.md)
- [Pallas note encryption](design/note-encryption.md)
- [Generic private object model](design/private-object-model.md)
- [Wallet recovery design](design/wallet-recovery-design.md)

## Reports and evidence

### Performance measurements

- [Block propagation](reports/block-propagation.md)
- [Build and performance](reports/build-performance.md)
- [Prepared mining work](reports/mining-efficiency.md)
- [Header reads and side-chain admission](reports/storage-efficiency.md)

### Reviews and validation

- [Testnet genesis checkpoint validation](reports/checkpoint-validation.md)
- [Cryptography audit fixes](reports/crypto-audit-fixes.md)
- [Crypto build vector corrections](reports/crypto-build-vector.md)
- [Dependency audit](reports/dependency-audit.md)
- [Fresh dependency audit, December 1, 2026](reports/dependency-audit-2026-12-01.md)
- [Final dependency maintenance remediation, December 1, 2026](reports/dependency-maintenance-2026-12-01.md)
- [SQLite and RSA remediation, December 1, 2026](reports/sqlite-rsa-remediation-2026-12-01.md)
- [Embedded Arti migration preflight](reports/embedded-arti-preflight.md)
- [Pallas ownership restoration](reports/pallas-ownership-restoration.md)
- [Halo2 borrowed-evaluator validation](reports/halo2-borrowed-evaluator-validation.md)
- [Historical production K18 runner readiness](reports/k18-runner-readiness.md)
- [PoW, synchronization, and storage review](reports/pow-sync-storage-review.md)
- [Vendor usage audit](reports/vendor-usage-audit.md)

### Raw propagation data

These JSON files accompany the [block propagation report](reports/block-propagation.md).

- [Memory relay, November 16, 2026](reports/measurements/2026-11-16-memory-relay.json)
- [Memory interval evaluation, November 16, 2026](reports/measurements/2026-11-16-memory-interval-evaluation.json)
- [Public-Tor relay, November 16, 2026](reports/measurements/2026-11-16-public-tor-relay.json)
- [Public-Tor interval evaluation, November 16, 2026](reports/measurements/2026-11-16-public-tor-interval-evaluation.json)

### Backend validation data

- [Halo2 borrowed-evaluator resources and proof manifests, November 27, 2026](reports/measurements/2026-11-27-halo2-borrowed-evaluator.json)
- [Production K18 readiness preflight, November 27, 2026](reports/measurements/2026-11-27-k18-preflight.json)

- [Restored Pallas K12 guarded production proof, November 27, 2026](reports/measurements/2026-11-27-pallas-k12-proof.json)
