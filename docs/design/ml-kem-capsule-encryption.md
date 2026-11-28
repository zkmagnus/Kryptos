# ML-KEM capsule encryption proposal

Status: active composite-address implementation draft, restored on 2026-11-27;
not activated on a public network. The [ek-only experiment](../wallet/ek-only-addresses.md)
was reverted. ML-KEM key generation remains outside the ownership circuit.

## Motivation

Add post-quantum key establishment for encrypted capsule payloads while keeping
the current spend authorization, diversified Pallas transmission key, capsule
commitment, nullifier, and proof circuit unchanged. This is a hybrid protocol:
ML-KEM protects capsule encryption key establishment; it does not make the
shielded pool or spend authorization post-quantum.

## Rules and encoding

- The wire-version-1 composite address is `version(1) || d || pk_d || ek`.
  Derive an ML-KEM-768 receiver key pair deterministically from the full viewing
  key material and the address diversifier. The existing `ak`, `nk`, `rivk`,
  `ivk`, `pk_d`, and diversifier derivations remain unchanged. The FVK derives
  both the Pallas incoming viewing
  key and the per-diversifier ML-KEM receiving keys without spending authority.
- Each new payment address carries its own ML-KEM encapsulation key. Legacy
  addresses used one shared key for all diversifiers of a full viewing key;
  those existing addresses remain linkable. The current wallet does not recover
  or scan that shared-key scheme. See the
  [diversified-key proposal](../wallet/diversified-ml-kem-addresses.md) for derivation,
  wallet migration, scanning bounds and seed recovery.
- Each encrypted capsule carries a fixed-size ML-KEM-768 ciphertext. The sender
  derives the capsule AEAD key from the KEM shared secret, ciphertext, and capsule
  commitment. ChaCha20-Poly1305 authenticates the plaintext
  `version(1) || d(11) || value(8 LE) || rseed(32)`, with version byte 1.
- The action carries only the ML-KEM ciphertext and recipient-encrypted capsule
  payload. There is no generic sender recovery key or outgoing ciphertext;
  wallets still detect their own change through normal incoming scanning, while
  payment details to other addresses must be retained locally at send time.
- Compact actions carry the KEM ciphertext plus the existing encrypted-capsule
  lead. Light-wallet scans decapsulate, decrypt the lead, and confirm the
  existing capsule commitment.
- The encrypted capsule, transaction, block, and action proof envelope each use
  version `1` on the restored composite chain. Ek-only version-2 encodings
  are rejected; wallet format compatibility is documented separately.

## Compatibility and activation

The original ML-KEM introduction changed address and action bytes and compact
blocks; removing the outgoing ciphertext further changed full action and
transaction bytes, IDs and size-based fees. That reset started at consensus
revision `1` with a new genesis for each network and a new rules digest. A node rejects earlier chain
databases and peers announcing an earlier genesis hash. Use a fresh data
directory and recreate the wallet from its seed if you want to keep the same
keys. This does not restore balances from the earlier chain. Compact action
encoding is unchanged by removing the outgoing ciphertext.

The later change from shared to diversified ML-KEM address keys did not alter
this encryption format or transaction validity. Senders already encrypt to the
key supplied in an address. It requires an updated receiving wallet and an
explicit address range for seed-only recovery, not a chain reset. Old wallet
software cannot discover payments to diversified ML-KEM keys. The current
restoration returns to the pre-ek-only composite relation; it does not convert
ek-only wallets or exports. Current wallets use scheme marker 1 and plaintext
JSON backup version 1.

## Privacy and resource impact

Distinct new addresses no longer carry a shared encapsulation key. Already
issued legacy addresses retain that link, and reuse of any identical address
remains recognizable. Each action gains a 1,088-byte KEM ciphertext. Compact
blocks gain the same per-action KEM ciphertext. Diversified-address scanning
tries every address key in the wallet's configured range on every action whose
birthday has been reached, including actions not owned by the wallet. Its cost
grows with the number of addresses and actions. No public key identifier or classical
routing hint is added. The implementation must enforce the existing
action-count and block-size limits and should benchmark scan and bandwidth
costs before activation.

Removing sender recovery removes 1,264 bytes from each full action, but it does
not reduce compact-action bytes because they did not include that field.

## Failure behavior

ML-KEM decapsulation uses implicit rejection: malformed-but-correctly-sized
ciphertexts produce a pseudorandom shared secret. Receiving software recognizes
a capsule by the AEAD tag, then by parsing and matching the capsule commitment.
Spending authority is established by the Pallas diversified-key relation in the
proof circuit, not by successful ML-KEM decapsulation. Wrong-sized encodings are
rejected by the decoder. Recipient ciphertext is authenticated and binds the
capsule commitment and KEM ciphertext.

## Review and open requirements

Before activation, obtain independent protocol and cryptography reviews, add
canonical address/action/compact encoding vectors, check maximum serialized
block resource bounds, and benchmark node and wallet scan costs. The current
proposal leaves spend signatures, curve-based commitments, nullifiers, and the
proof system unchanged; a fully post-quantum shielded pool is out of scope.
