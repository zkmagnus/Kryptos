# Security policy

Kryptos is experimental consensus and wallet software. There is no supported
production release or guarantee of compatibility between development revisions.
Use the exact revision agreed by your test-network operators. Passing CI is not
an independent security audit.

## Reporting a vulnerability

For this repository, use GitHub's private vulnerability report form:

<https://github.com/zkmagnus/Kryptos/security/advisories/new>

The form works only after repository maintainers enable **Private vulnerability
reporting** in GitHub's security settings. That hosting setting is separate from
this file. If the form is unavailable, contact a maintainer through a private
contact method published on their GitHub profile. If none is published, open an
issue asking only for a private security contact; do not include the finding,
exploit, affected accounts, or sensitive logs in that issue. No dedicated
security email or response-time commitment has been established yet.

Include the affected commit and platform, the expected and observed behavior,
a minimal reproduction using generated test keys, the estimated impact, and
any suggested fix. Report consensus disagreements, unauthorized spending,
inflation, privacy leaks, wallet/key exposure, and remotely induced resource
exhaustion through this private process. Never submit real seed phrases,
spending keys, viewing keys, wallet files, RPC tokens, or private witnesses.

Maintainers should reproduce the issue privately, assess affected versions and
network rules, arrange independent review, and coordinate a fix and disclosure
with the reporter. Consensus changes also need an explicit activation plan;
do not deploy incompatible rules under an existing revision.

## Current security boundaries

- Note payloads use separate Pallas key agreement and ChaCha20-Poly1305.
  The proof system and spending authorization use the diversified Pallas
  ownership relation; none of these layers is claimed to be post-quantum.
- Wire address version 1 separates the Pallas ownership and payload-encryption
  keys. The full viewing key derives receiving keys for a bounded diversifier
  range without granting the spend-authorizing key. Old address and note
  encodings are rejected and are not automatically migrated.
- Note ownership is proved through the Pallas diversified transmission-key
  relation. Successful payload decryption does not establish spending authority.
  Scanning cost grows with address keys times outputs; the wallet applies a local
  bound and requires an explicit recovery range.
- Wallet database files use password-based Argon2id key derivation and
  XChaCha20-Poly1305 authenticated encryption. Exported JSON backups contain
  plaintext secrets; the wallet password does not protect those exports.
  Unix owner-only permissions reduce exposure but do not encrypt backup copies.
- The node control token grants privileged access. Protect `rpc.token`; local
  control binds only to loopback, and remote clients connect through the node's
  onion service. The node does not expose an HTTP/JSON-RPC endpoint.
- Network transport encryption and transaction relay do not guarantee anonymity
  against all traffic analysis. Review the documented scan-timing limitations
  in [the audit-fix notes](docs/reports/crypto-audit-fixes.md).

See [operations and release readiness](docs/guides/operations.md) for deployment
boundaries, current verification blockers, and review requirements.
