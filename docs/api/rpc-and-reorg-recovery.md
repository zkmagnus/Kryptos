# RPC resource limits and reorganization recovery

The authenticated control server accepts at most 32 simultaneous local sessions
and 16 simultaneous onion RPC sessions. Before successful authentication, a line is
limited to 256 bytes including its newline;
authenticated lines are limited to 32 MiB. Each line read has a 30-second deadline;
response writes and client reply reads allow 120 seconds for onion latency and
large block replies. Oversized, incomplete, or timed-out lines close the session.

The CLI and wallet use the version 1 structured node API through
`runtime::rpc::api::ApiClient<C>` on this control stream. After authentication,
node operations require `api <JSON>`. The original text operation commands and
bare JSON are rejected with a structured `invalid_request` reply using ID `0`
before node-queue admission; the CLI and wallet use no text fallback.

The transport client retains its embedded Tor instance and authentication token
for its connection. If a known read-only request, such as `status`, `header`,
`block`, `compact_range`, `scan_checkpoint`, `transaction_status`, or `spent`,
loses its stream, the client discards any partial reply, opens a fresh isolated
onion stream, authenticates, and retries that request once. The initial
dial/authentication also permits one retry on a transport failure. Opening a
session is bounded by 240 seconds per attempt; request writes and reply reads
each have their own 120-second limit. A bad token,
node error, malformed reply, or explicitly closed session is not replayed.

Submissions and unknown methods are never automatically replayed. If their
connection fails after sending, the error reports that the outcome is unknown;
check the transaction id with `transaction_status` before deciding to submit
again. Once a submit enters the node queue, either a reply deadline or a dropped
node response produces nonretryable `outcome_unknown`. A closed queue before
admission returns retryable `unavailable`, because no request was enqueued.
Failure messages distinguish Tor readiness, onion dialing, authentication,
request
writing, reply reading, and session closure without echoing tokens or request
arguments. Closing a fully downloaded session is idempotent, including when the
peer has already disconnected. Closing ends that download session before private
wallet scanning; a later command must open a new session. The `send` command
reuses the same embedded Tor instance for download and submission, but opens a
fresh authenticated stream after proof generation. This avoids holding two Arti
instances on the same client state directory.

Light-wallet downloads use `compact_range` pages pinned to a captured canonical
`tip_hash`, following the returned `next_start` continuation. Full downloads use
structured `block` requests. The client checks heights and hashes and rejects a
changed or inconsistent snapshot before private scanning. Full downloads also
link every block's parent hash to the preceding downloaded block, starting from
the wallet's saved scan or birthday checkpoint (or the zero parent at genesis).
This rejects mixed forks even if the canonical tip switches back before the
final recheck. Birthday bootstrap
uses the typed `scan_checkpoint` header and commitment-tree frontier. If the
checkpoint is absent or no longer retained (`not_found` or `data_unavailable`),
the wallet replays from genesis through version 1 when the required blocks are
available. Other checkpoint errors are reported.

The CLI durably records each signed payment, its locally computed transaction
id and its reserved input positions in the wallet before submission. It prints
the operation id and transaction id before opening the submission session.
Connection failures, ambiguous replies and node rejection retain this recovery
record and its input reservations. Recovery checks `transaction_status` first:
a pooled or confirmed transaction is reported using its original id; an unknown
transaction
can only be resubmitted using the exact saved bytes. An unknown status is not
evidence that a different transaction is safe, and recovery never automatically
rebuilds an expired payment. The status lookup reads the canonical transaction
location index without loading transaction bytes, so indexed confirmed payments
remain queryable after their bodies are pruned.

Repeating `send` with the same recipient and amount resumes the latest matching
saved payment, including a confirmed payment. Use `send --new-payment` only when
intentionally making an additional payment to the same recipient for that amount.
After an uncertain result, use recovery rather than repeating `--new-payment`.
To recover a particular operation without re-entering the payment details, run:

```sh
kryptos retry-send --wallet wallet.redb --operation 1 \
  --rpc "$KRYPTOS_ONION_A:18444" --datadir local-test/wallet-client \
  --rpc-token-file local-test/node-a/rpc.token
```

Use the operation id printed by the original command. Keep the wallet database
or a full wallet backup: a seed-only restore cannot recover the local operation
journal. Input reservations remain attached to saved transactions so a confirmed
payment can be reopened safely after a reorganization.
Legacy proving records without safely recorded bytes, or multiple older attempts
whose statuses are all unknown, require manual reconciliation; recovery refuses
to guess which payment is safe to broadcast.

When a winning fork replaces blocks, the node first reconciles its mempool with
the new canonical chain, then retries non-coinbase transactions from the removed
blocks. Transactions with a still-valid consensus branch, anchor, and unspent
nullifiers return to the pool and are announced to peers; conflicts, stale
anchors, and transactions that no longer fit are skipped. The reorganization
log reports how many transactions returned to the pool.

The wallet learns about the fork on its next `balance`, `send`, or wallet API
sync. A payment operation whose confirmation was rolled back returns to local
`submitted` state, which the CLI reports as pending. This means it is
unconfirmed; query the node's `transaction_status` method with the saved txid to
confirm whether the node currently has it in the mempool.

The embedded transport samples current bootstrap status when an Arti event wakes
it, instead of treating a queued earlier event as a new readiness loss. An onion
rendezvous request listener remains present while any accepted application stream
is alive. The 60-second idle listener expiry applies only after all such streams
have been dropped; circuit tasks, incoming streams, and concurrent handshakes
remain bounded. This avoids closing a reused circuit because its request listener
was retired during a long RPC download. It does not identify the cause of every
`Stream not connected` report; real network failures can still occur.

Deterministic tests cover partial replies, authentication interruption, bounded
read retries, mutation non-replay, and explicit closure. Public Tor coverage is
opt-in: `cargo test -p runtime --test rpc_real_tor -- --ignored --nocapture` checks
structured status/header/compact-range reads, a fresh wallet's balance snapshot
download/scan/close, the already-synchronized light path, recovery after the
server's idle timeout, and a fresh session. The pre-migration text-RPC version
of this test passed over public Tor on November 16, 2026, in 112.40 seconds
including bootstrap, using a fresh genesis-only test node and an empty wallet.
That historical result does not validate the structured version 1 path over
public Tor. The test keeps its temporary Tor directories alive until runtime
shutdown so background-task teardown can flush state. It is not a throughput or
multi-location propagation benchmark.

Before a reorganization changes the canonical chain, storage commits the
original tip and fork hashes together in the metadata table. Commitment-tree
frontiers are not pruned while this journal exists. Completing a reorganization
clears the journal before normal pruning resumes.

On startup, after checking the network and rules digest, an unfinished
reorganization is rolled back to the original chain. Recovery also runs before
subsequent imports, covering interrupted operations within the same process.
It reverts to the recorded fork and replays the previously validated original
blocks, rebuilding tree frontiers, transaction indexes, and nullifiers. Recovery
checks the reconstructed commitment roots. Every step is durable, and the
journal is cleared only after the original chain has been restored, so another
interruption can safely restart recovery.

Stored noncanonical blocks are reconsidered when explicitly imported; only
blocks already on the canonical chain immediately return `AlreadyKnown`.
No transaction-validity rule, wire encoding, or consensus digest changes.
Existing databases can be opened without a resync. Use the updated binary to
recover a database with an unfinished journal; older binaries do not implement
this recovery procedure.
