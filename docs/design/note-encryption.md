# Pallas note encryption

Status: active development design; the chain has not launched and no public
network activation or independent external audit is implied.

## Design

Shielded notes use the diversified Pallas ownership relation for spending
and a separate Pallas key agreement for payload confidentiality. The receiving
full viewing key derives both capabilities without exposing the spending root.
The two capabilities are domain-separated and a successful payload decryption
does not establish ownership in the proof circuit.

A version-1 receiving address contains the diversifier, diversified Pallas
ownership key and a per-address Pallas encryption key. Both public keys are
compressed Pallas points. A sender creates an ephemeral Pallas key,
performs a cofactor-cleared Diffie-Hellman exchange with the address encryption
key, and derives a ChaCha20-Poly1305 key with BLAKE2b. The KDF binds the
protocol domain, the ephemeral and recipient public keys, and the note
commitment. The version-1 encrypted-note record carries the ephemeral public point and
all bytes required by the AEAD nonce and ciphertext.

The encrypted plaintext is the fixed 52-byte note record
`version(1) || diversifier(11) || value(8 LE) || random-seed(32)`. The version-1
encrypted-note record is `version(1) || ephemeral-point(32) || ciphertext(68)`,
where the 68-byte ciphertext includes the 16-byte Poly1305 tag. The AEAD uses a
fixed zero nonce under a one-use derived key. Its authenticated encoding is
validated before the commitment is rebuilt. Compact scanning decrypts only the
fixed lead and then performs the same commitment checks as full scanning.
Wrong keys, malformed points, changed commitments, wrong versions and invalid
AEAD tags are rejected. The sender does not receive a recovery ciphertext;
wallets retain outgoing payment details locally and discover change through
normal incoming scanning.

## Key derivation and scanning

Encryption keys are derived independently for each diversifier from the full
viewing key with a dedicated domain. The scanner derives the configured range
once per scan context and tests every candidate for every eligible output.
Authentication and commitment checks happen before a result is released. The
wallet applies its existing finite range and resource limits; phrase-only
recovery still needs the highest previously reserved index.

The ownership circuit constrains `pk_d = [ivk] g_d` and does not consume the
payload-encryption key or ciphertext. Note commitments bind the recipient
points, value, rho, psi and rcm. The proof system, Pallas key agreement and
AEAD are classical cryptography; this design makes no post-quantum claim.

## Compatibility and review

Changing from the former encapsulation format changes address, action, compact
and fee bytes. Old databases, addresses and backups must be handled by the
software that created them; a versioned decoder must reject an old encoding
rather than silently interpreting it with the new key agreement. Network
operators must use a fresh network revision/genesis when activating incompatible
consensus bytes.

Before activation, add canonical vectors for key derivation, point encoding,
KDF inputs, nonce handling and full/compact action encoding. Review malformed
point handling, subgroup checks, nonce uniqueness, key erasure, scan timing,
maximum block resource bounds and interoperability. The design does not claim
that Tor anonymity, Halo2 proofs, Pallas commitments or spending authorization
are post-quantum.
