# OpenVM bridge prototype

Status: design draft for a one-way Kryptos-to-EVM testnet prototype. This is
not a consensus change or a production bridge specification.

## Goal and boundary

Use OpenVM to prove that a Kryptos bridge message was authorized by an
authenticated Kryptos chain history, then let an EVM contract verify the proof
and mint a mapped test asset. Keep Kryptos's existing Halo2 shielded-transfer
proof unchanged for the first prototype. The bridge proof is a separate layer.

The prototype is one-way and testnet-only. It does not attempt to bridge
arbitrary shielded transfers, provide bidirectional asset transfers, or claim
that a relayer is unnecessary. A relayer can transport headers, receipts, and
proofs; it must not be able to forge a claim.

## Proposed public bridge statement

An ordinary Kryptos action does not reveal an amount or recipient. A bridge
withdrawal therefore needs an explicit, versioned public statement committed
by the transaction ID and proven by the Kryptos action circuit. The initial
candidate is one bridge withdrawal per transaction:

```text
BridgeOutV1 {
    source_genesis_hash: 32 bytes,
    destination_evm_chain_id: 32-byte big-endian integer,
    asset_id: 32 bytes,
    amount: u64 little-endian base units,
    recipient: 20-byte EVM address,
}
```

The transaction ID plus source genesis hash, destination chain ID, and a
domain tag form the unique claim ID. The destination contract records each
claim ID and rejects repeats. The schema is public, so amount and recipient
are public for bridge withdrawals.

Before adopting this format, the protocol must choose the source-side value
semantics (burn or escrow) and add a proof constraint that links `amount` to
the value removed from the shielded pool. Merely including the statement in a
transaction would let a prover claim an arbitrary amount. The statement must
be part of effecting transaction bytes so it is covered by the tx ID, spend
signature, and transaction Merkle root.

## Proof statement

The OpenVM guest should accept a bridge statement, its transaction inclusion
receipt, the containing block header, a header-history path to a selected tip,
and the necessary intervening headers. It should expose only the canonical
bridge statement (or its domain-separated hash), the source tip height/hash,
and a proof that the tip is sufficiently confirmed under the configured
Kryptos rules.

The guest must verify the source chain from a pinned genesis/checkpoint,
including header encoding, RandomX proof of work, difficulty adjustment,
cumulative work/fork choice, and the confirmation policy. The EVM verifier must
bind the proof to the reviewed guest executable and VM configuration. The
bridge contract must check the EVM destination chain ID and consume the claim
ID atomically with minting.

## Existing-code constraints

- `PaymentReceipt` already proves transaction inclusion and header-history
  membership, but its `verify()` method does not validate RandomX, difficulty,
  or cumulative work. It is a witness format, not a trustless light client.
- Kryptos transaction IDs commit to effecting bytes; current action bodies do
  not expose amount or recipient. A bridge statement must be added to the
  committed transaction format and linked to the value proof.
- Kryptos's current RandomX verifier uses a native binding. OpenVM guests cannot
  directly reuse that FFI path. A pure-Rust guest implementation or a custom
  OpenVM extension would be required.
- OpenVM documents a maximum guest memory address of `2^29` bytes; Kryptos's
  RandomX light verifier uses a 256 MiB cache. This makes a single-hash proof
  the first feasibility gate, before implementing full header-chain checks.

## Staged work and decision gates

1. **RandomX single-hash spike.** Pin a public test vector (key, input, expected
   hash), implement the smallest pure-Rust OpenVM guest, and measure build/run,
   proving time, peak memory, proof size, and verification time. Stop the zkVM
   route if this primitive cannot be proved within practical resources.
2. **Kryptos light-client guest.** If the spike passes, prove one header and
   then a short header chain from a pinned checkpoint. Test invalid work,
   changed difficulty, wrong chain, insufficient confirmations, and competing
   branches/reorgs.
3. **BridgeOut protocol.** Add a versioned transaction statement on an isolated
   test network. Prove the amount is actually burned/escrowed and bind it to
   the public recipient and destination chain. Test amount tampering and
   unauthorized claims.
4. **EVM verifier and replay protection.** Verify only the expected OpenVM
   program/configuration commitments, validate all public fields, and consume
   the claim ID in the same transaction that mints the mapped test asset.
5. **Relayer and adversarial tests.** Test delayed, duplicated, malformed,
   stale, and reorged claims before considering any public deployment.

## Immediate next action

The OpenVM v2.1.0 CLI was built from the local source into `/tmp`. A temporary
Fibonacci guest built and ran successfully, and app key generation completed.
The app proof did not complete during the smoke test, so OpenVM proof-generation
performance is not yet measured. No RandomX guest or bridge proof has been
implemented. The next engineering step is to establish a short, optimized,
repeatable OpenVM proving baseline, then decide whether a pure-Rust RandomX
guest is practical before adding bridge-specific code.
