# Canonical block size limit

## Rule and motivation

Blocks are limited to **5 MiB (5,242,880 bytes)** in their canonical serialized
form. The limit covers the 305-byte v1 header, four-byte transaction count, and
every transaction byte, including encrypted outputs, proofs, and signatures.
Transport tags and frame-length prefixes are excluded. The complete body limit
is therefore `MAX_BLOCK_SIZE - HEADER_LEN`, or 5,242,575 bytes.

Previously, block parsing, body serialization, and validation enforced a maximum
of 512 transactions, without this 5 MiB limit. Transaction action classes bounded
each transaction separately. The new rule bounds aggregate block bytes and the
work associated with receiving, retaining, and validating a block. A transaction
count below 512 does not make an oversized block valid.

The smallest current transaction has two actions and occupies 11,545 bytes.
Consequently, at most 454 transactions fit in a block under the new rule. The
independent transaction-count limit is removed. `MAX_BLOCK_SIZE` is the sole
aggregate block-size policy. Auxiliary transaction/id/index lists and Merkle
paths derive their maximum lengths from the byte budget and the smallest
canonical transaction. A compact block subtracts its actual coinbase encoding
before bounding the remaining transaction IDs. Compact action and nullifier
lists use a conservative bound derived from the bytes required by each full
action; their parsers also check that advertised items fit the received bytes.
These are allocation safeguards derived from the byte rule, not separately
configured consensus limits.

## Encoding and state effects

The header and transaction encodings, versions, txids, signature hashes, proof
format, verifier, and public inputs are unchanged. This change introduces no
private witnesses or public state fields. Fees, state tax, emission, nullifier
rules, and per-transaction action classes retain their existing definitions.
Per-block transaction capacity changes; transaction authorization and state
validation still run before a block is applied. The rule exposes no additional
recipient or spending data; existing ciphertexts and public transaction fields
retain their formats.

## Admission, construction, and rejection

- Full-block decoding rejects an input larger than 5 MiB before parsing its
  transactions. A claimed transaction count must fit the available bytes at the
  minimum transaction size before allocating transaction-list storage.
- Body commitments, downloaded-body reconstruction, and proof splitting and
  restoration enforce the corresponding body-byte limit. Thus blocks assembled
  in memory also encounter the size rule through body-root validation.
- Mining selection reserves space for the header, count, and two-action
  coinbase, then includes transfers only while the complete block fits.
- P2P frame admission bounds full-block payloads by the same canonical limit
  before receiving their complete contents. Per-message length/count checks and
  the shared receive-memory budget also apply. Staging downloaded blocks checks
  canonical size before storing them in the disk quarantine.

The size comparison permits equality and rejects one byte above the limit.
Passing that comparison alone does not make arbitrary bytes valid: truncated
data, impossible transaction counts, invalid action classes, malformed proof
envelopes, trailing bytes, and failed authorization or state rules remain
rejection cases. The count-only empty body remains encodable for genesis;
ordinary blocks still require their coinbase.

## Removing the independent transaction-count guard

This cleanup retains the current 5 MiB validity rule, encodings and versions.
Every valid block already fits the derived allocation bounds, so removing the
512-entry guard changes no accepted full-block transaction set or state effect.
Malformed auxiliary messages with counts that cannot fit any current block are
rejected before allocation, including truncated lists and impossible compact
coinbase/ID combinations. Resource limits for other message types remain
independent transport safeguards. Transaction-root inclusion paths continue to
bind their count and index; their maximum count is now derived from block bytes.

The chain has not launched. No migration, activation height, old-format parsing
or wallet conversion is added. The existing rules digest continues to bind
`MAX_BLOCK_SIZE`; deleting a redundant parser constant does not change it.

## Compatibility and activation

The implementation applies this constant on every network and height. It adds
no activation height, branch-ID change, negotiation, or legacy validation path.
There is no deployed upgrade schedule specified by this change.

This is a consensus restriction: an older node can accept a block with at most
512 transactions that exceeds 5 MiB, while an upgraded node rejects it. An
existing chain containing such blocks is incompatible with the new validation
rule. Reorganizations and historical validation use the same rule without a
height exception.

The consensus rules digest binds `MAX_BLOCK_SIZE`. Databases stamped with the
previous rules profile are rejected with `RulesMismatch`, even if their stored
blocks happen to fit the new limit. Snapshot profiles from that implementation
also fail the rules-digest check. Adopting the new profile requires a fresh store
and resynchronization of compatible chain history, or a snapshot produced under
the new profile. The implementation does not automatically rewrite existing
rules metadata or grandfather oversized historical blocks.

Any activation on an existing public network requires a separately reviewed
compatibility and activation plan, including historical data and reorg behavior,
under [CONTRIBUTING.md](../../CONTRIBUTING.md). Publishing this implementation does
not establish that such an activation has occurred.

## Regression checks

The following existing tests cover oversized serialized blocks, body limits,
P2P admission bounds, and storage proof reconstruction:

```sh
cargo test -p protocol --locked --offline serialized_blocks_over_five_mib_are_rejected_before_transaction_parsing
cargo test -p protocol --locked --offline body_byte_limit_is_derived_from_the_five_mib_block_limit
cargo test -p p2p --locked --offline frame_admission_preserves_maximum_valid_lists_blocks_and_snapshots
cargo test -p p2p --locked --offline frame_admission_rejects_count_and_length_mismatches_before_payloads
cargo test -p storage --locked --offline pruned_body::tests
cargo test -p chain --locked --offline rules_digest
cargo test --workspace --locked --offline
```

These commands describe reproducible checks; test results belong in the change's
validation record. The framing tests admit bounded prefixes, so they do not by
themselves demonstrate a fully authorized block exactly at the byte limit.

The optional storage measurement derives its transaction count from the block
byte budget, including the header and count prefix. It should still decode its
near-limit dummy block and read its header successfully; its timing output is
not a consensus-validation or throughput result:

```sh
cargo test -p storage --locked --offline measure_header_reads_against_full_block_decoding -- --ignored --nocapture
```
