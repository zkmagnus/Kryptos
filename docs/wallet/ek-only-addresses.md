# Encapsulation-key-only payment addresses — reverted experiment

Status: reverted on 2026-11-27. This document records the withdrawn ek-only
working-tree design. It is not the active address, ownership, scanning or backup
specification, and its K18 proof validation was not completed on the local host.

The active design uses wire-version-1 composite `version || d || pk_d || ek`
addresses and the restored Pallas diversified ownership relation. ML-KEM
protects encrypted payloads only;
its key generation is outside the spend circuit. A full viewing key derives the
incoming Pallas key and the per-diversifier ML-KEM receiving keys for a bounded
scan range. See the [current address design](diversified-ml-kem-addresses.md) and
[ML-KEM encryption rules](../design/ml-kem-capsule-encryption.md).

## Historical design

The experiment replaced the composite address with the canonical 1,184-byte
ML-KEM-768 encapsulation key `ek`, wrapped in the existing network prefix,
hexadecimal text encoding and network-bound checksum. It removed `d` and `pk_d`
from the address and committed to the Poseidon digest of all encapsulation-key
bytes instead of the diversified Pallas recipient coordinates.

Each address had a separate hardened child spending root:

```text
child_sk = PRF_expand(master_sk, 0xa0 || genesis_hash || index_le88)[0..32]
ek       = ReceivingKey::derive(child_sk).ek
```

The intended spending relation required proving the child's derivation of
`ask`, `nk` and the complete deterministic ML-KEM key pair. A wallet-only or
witness-generator check could not establish that relation for consensus. The
experiment therefore introduced in-circuit hash and ML-KEM derivation work and
a larger proving relation. Its local K18 runner preflight refused production
proof execution because available memory was insufficient. Historical reports
retain those constraints and validation limits; synthetic proofs are not
production proof evidence.

Receiving bundles derived from the master spending root contained each child's
ML-KEM decapsulation capability and nullifier key. They were incompatible with
FVK-only derivation, since the full viewing key could not derive those hardened
child roots. This scan API and address-root scheme have been withdrawn.

## Experimental encodings and compatibility

The withdrawn plaintext was `version(1) || value(8 LE) || rseed(32)`, with
version byte 2, and reconstructed the recipient from the successful scan
candidate. It used encrypted-capsule version 2, transaction version 2, the
`RHA2` action-proof envelope, wallet address scheme marker 3 and plaintext JSON
backup version 2.

The restored implementation rejects those encodings and scheme markers. It
uses the composite recipient fields, version-1 protocol encodings, wallet scheme
marker 1 and version-1 plaintext backups. Capsule is retained as the Rust/API
name; the naming change does not make the two layouts interchangeable.

There is no automatic migration from an ek-only database or export. Preserve any
such experimental state together with the binary that wrote it. Do not edit
markers or relabel records to force them through the current decoder. See
[wallet backup and restoration](wallet-backup.md) for the supported format.
