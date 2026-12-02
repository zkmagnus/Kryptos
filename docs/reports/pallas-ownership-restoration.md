# Pallas ownership restoration

Restoration date: 2026-11-27.

The encoding and test results below describe the restoration snapshot.
On 2026-11-30 the selected action-proof envelope marker changed from `RHA1`
to `KRYP`; see the [current protocol rule](../protocol/circuit.md#proof-envelope-marker-2026-11-30).

## Active design

Notes again commit to diversified Pallas recipient keys (`g_d`, `pk_d`).
The action circuit proves `pk_d = [ivk] g_d`, with the incoming viewing key
bound to `ak`, `nk` and `rivk`. Separate Pallas key agreement remains the key-establishment
mechanism for encrypted note payloads; its key generation is outside the
ownership circuit. Payload decryption capability does not grant Pallas
spending authority. The full system is not claimed to be post-quantum.

The current implementation uses the Note and KryptosHd names and retains
secret-zeroization improvements, the borrowed-evaluator backend, and the separate
RPC/application API and admission-worker changes. It does not revert the repository as a whole.

## Encodings and stored data

- Address wire version 1 contains `version || d || pk_d || ek`
  (1 + 11 + 32 + 32 = 76 bytes).
- Note commitments have eight Poseidon inputs: both recipient point
  coordinates, value, rho, psi and rcm.
- Transactions and plaintexts retain their existing versions. Encrypted notes use
  version 1 and contain a 32-byte ephemeral Pallas point plus a 68-byte AEAD
  ciphertext (101 bytes including the version). Action proofs use `RHA1`.
- Wallet address scheme 2 and backup version 1 are restored, including the
  original persisted table names and JSON `tables.coins` key.
- Wallet scheme 3 is rejected before owned rows are interpreted or the nullifier
  index is rebuilt. A regression supplies a malformed ek-only row and confirms
  rejection leaves both its bytes and scheme marker unchanged.
- Chain database schema 2 is preserved. The additive schema-1 migration is
  checked through close/reopen; storage schema and proof format are separate.

Existing experimental databases and backups are not relabeled or automatically
converted. Retain those files with the software that created them.

## Circuit and production evidence

The active layout is K12, degree 9, 22 advice columns, 25 fixed columns, one
instance column, 25 permutation columns, and one lookup. Its maximum assigned
row count is 2,456, as reported by CircuitCost.

| Actions | Proof bytes, excluding the RHA1 envelope |
| --- | ---: |
| 2 | 8,736 |
| 4 | 14,496 |
| 8 | 26,016 |
| 16 | 49,056 |

The restored verifying-key pin passed:

```text
c6c4a8a4fec27ed24f3ad709f2a9a1c4f118ce37efdfdafa98e3195fb00fe4b0
```

The real two-action proof passed valid and invalid batch checks, wrong-input
and ordering checks, modified/truncated-proof rejection, and its existing pin:

```text
12f8934b1853e45986335ca546262da261ac856e2cae7497f93e82d183e17e8d
```

The separate real payment proof, valid transfer verification and wrong-branch
rejection passed with the unchanged transaction pin:

```text
7ab9ffa67cc1774fb346c455859474db783362a33c07b67ba42602e465abd22e
```

No cryptographic pin was changed to obtain these results. A layout regression
checks K12 and all four calculated size constants. Malicious ownership witnesses
must synthesize before their constraints are checked; identity-point rejection
has its own synthesis test. The foreign-recipient test rebuilds a consistent
tree and public inputs so only Pallas ownership is false. A protocol regression
also checks that successful payload decryption with a different Pallas viewing
key cannot establish ownership in either full or compact scans.

## Resource model

The existing retained-polynomial count now uses the reviewed K12 shape: 223
base and 113 extended polynomials, or 140.875 MiB before parameters, witness,
allocator overhead and temporary buffers. This is not a measured peak or upper
bound. The guard defaults to a 4 GiB address-space cap plus a separate 2 GiB
host reserve and binds the complete circuit/crypto sources, manifests and test.

A fresh isolated, offline guarded run passed on the development host with two
Rayon threads. Its proof process, including key generation and all semantic and
pin assertions, completed in 14.021 seconds. The sampled peak RSS was
159,137,792 bytes (151.766 MiB); one-second sampling can miss a brief higher
peak. Compilation is excluded. This is a single observation on a shared Linux
host, not a performance guarantee or a capacity result for larger action classes.
The [raw guarded report](measurements/2026-11-27-pallas-k12-proof.json) records
source/model/runner hashes, policy limits, memory counters and candidate digests.

The historical [K18 readiness report](k18-runner-readiness.md) and its 35.52 GiB
retained-buffer lower bound apply to the reverted ek-only experiment. Its raw
data and the synthetic K13 comparison are retained as historical evidence.

See the [production validation procedure](../development/production-proof-validation.md)
for exact commands, source checks, isolation and exit-code interpretation.

## Completed checks

| Check | Result |
| --- | --- |
| Crypto unit/integration/doc tests | 107 + 1 + 3 passed; one measurement ignored |
| Circuit library, fixed bases and real-proof integration | 33 + 3 + 2 passed; two measurements ignored |
| Protocol library, including payment/coinbase/four-action proofs | 141 passed |
| Chain library, chain integration and mempool integration | 55 + 31 + 9 passed; one measurement ignored |
| P2P library and decoder integration | 106 + 2 passed; public Tor test ignored |
| Runtime library after the parameter-parser fix | 140 passed |
| Runtime binaries and integration after the fixture fix | 44 passed; four public Tor tests ignored |
| Storage library | 35 passed; two measurements ignored |
| Wallet library, including marker rejection and full/compact recovery | 62 passed |
| Repository Python helper suite | 75 passed |
| Rust formatting and whitespace checks | Passed |
| Workspace Clippy and subsequent runtime checks | Passed; warnings remain |
| Chain, protocol and storage Clippy with arithmetic side effects denied | Passed |
| Fresh isolated guarded two-action production proof | Passed, including unchanged VK/proof pins |
| Independent seed vectors, Tor source policy and dependency overlay | Passed |

## Workspace follow-up

The broader workspace run reached all unit, integration and documentation test
targets and reported two failures. Both were investigated and their complete
targets were rerun successfully after these fixes:

- The shared API parameter decoder now explicitly requires a JSON object.
  Serde can otherwise deserialize positional arrays into structs, including
  an empty array into the `info` parameter struct. A new regression covers
  every advertised API method. The RPC request envelope already enforced the
  object requirement; the fix also enforces the public parser's own contract.
- The oversized-inventory synchronization fixture now accepts an I/O
  `BrokenPipe` during its deliberately invalid write. Header preflight can
  reject the frame and close the bounded memory stream before the complete
  payload has been written. Other write errors and timeouts still fail, and
  the test still requires disconnection, no partial block/not-found response,
  a responsive actor and removal from the peer table. Production message
  limits and the generic test sender remain unchanged.

The successful target reruns used:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p runtime --lib --locked --offline -- --test-threads=2
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p runtime --test sync_adversarial --locked --offline -- --test-threads=2
```

These reruns passed 140 library tests and all 10 adversarial synchronization
tests. A separate focused run passed all 20 API, RPC API and wallet API tests.
Runtime Clippy, Rust formatting and whitespace checks passed after the fixes.

Combined coverage is **774 passed and 13 ignored**, including the new API
regression. This total combines the completed workspace run with the two
successful target reruns; the original full invocation reported two failing
targets, and only those targets were rerun after their fixes. The ignored
cases include measurements, generator regeneration and public Tor checks.

Ignored measurements and public-network Tor tests are not evidence of successful
execution. This restoration does not claim external cryptographic review or
public-network activation.
