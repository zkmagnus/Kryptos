# Diversified Pallas addresses

Status: active development design. The chain has not launched and no public
network activation or independent external audit is implied.

## Address and ownership relation

Wire address version 1 contains `version(1) || d || pk_d || ek_d`: an 11-byte
diversifier, a 32-byte compressed Pallas ownership key and a 32-byte compressed
Pallas encryption key (76 bytes including the version). The network text prefix
wraps the raw bytes and the checksum covers the version.
The ownership relation is:

```text
sk -> ask, nk, rivk             (separate PRF tags)
ak   = [ask] G_spend
ivk  = Poseidon(ak.x, nk, rivk) mod r
g_d  = HashToCurve(d)
pk_d = [ivk] g_d
```

The note commitment hashes both recipient points, value, rho, psi and rcm.
The proof circuit checks the diversified ownership relation. Payload encryption
uses the separate Pallas encryption key and is outside the ownership proof.

The full viewing key derives one receiving encryption key per diversifier with a
dedicated domain-separated BLAKE2b derivation. It can scan without `ask` or the
spending root. Derived secret scalars and temporary buffers are zeroized. The
address exposes no stable wallet identifier or scan hint.

## Compatibility and persisted state

Address, action, encrypted-note and transaction encodings are versioned.
Software must reject old encodings and unsupported wallet metadata before
interpreting note records. Existing experimental databases and backups are
not relabeled or automatically converted; retain them with the software that
created them. A protocol upgrade that changes serialized bytes requires explicit
network activation and a fresh compatibility review.

The wallet stores address reservations, labels and its current receive
selection. A versioned JSON backup preserves that state. Seed recovery requires
`--restore-through` with the inclusive highest previously reserved index,
including unpaid receive addresses and change reservations. Keep the original
database or allocation records when the historical range is unknown.

## Scanning and recovery

The scanner prepares each configured per-diversifier encryption key and Pallas
incoming viewing key once. For each action it tests every candidate, including
after an ownership match. Full scanning authenticates the complete ciphertext
and rebuilds the note commitment; compact scanning decrypts the fixed lead
and confirms the same commitment. The recovered diversifier and ownership key
must match the candidate before wallet state is updated.

The wallet issues indices through its configured bound and rejects oversized
ranges instead of silently omitting keys. CPU cost grows with addresses times
outputs. Candidate-loop parity and commitment checks reduce skip-dependent work
but do not establish a whole-scanner constant-time guarantee. Final result
release and database writes remain ownership-dependent and need separate review.
