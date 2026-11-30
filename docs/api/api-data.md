# Kryptos API Data

The control API uses authenticated UTF-8 lines: one request and one response per
line, terminated by `\n`. It supports the original text commands and a versioned
JSON API carried by the `api` command. Block and transaction bytes use the
protocol's binary encoding, represented as hex.

The [command catalog](api-data.json) describes both interfaces. The
[version 1 JSON Schema](api-v1.schema.json) defines the structured request and
response envelopes. Wallet access is provided separately by the
[local wallet API](wallet-api.md).

The original text-command catalog was reviewed against source on November 26,
2026. The structured interface was added on November 27, 2026. Examples below
are format illustrations, not observations of a live chain.

## Connection and authentication

- Enable the listener with `kryptos run --rpc 127.0.0.1:<port>`.
  RPC is disabled by default; the operator must choose a port.
- The local listener can bind only to `127.0.0.1`. Remote access uses
  `<hostname-v3>.onion:<port>` through embedded Tor.
- Start a session with `auth <token>\n`; a successful response is `ok\n`.
  The generated token is stored in `<datadir>/rpc.token` as 64 hex characters
  representing 32 random bytes. Explicit tokens accept 1–128 bytes without whitespace.
- An incorrect token or a command sent before authentication receives
  `err unauthorized`. Three refusals close the session.
- The standalone CLI accepts onion endpoints. Use a separate client data
  directory from the node's Tor data directory.

CLI example, with placeholders to replace with your node's details:

```sh
target/debug/kryptos status \
  --rpc '<hostname-v3>.onion:18444' \
  --datadir local-test/api-client \
  --rpc-token-file '<node-datadir>/rpc.token'
```

## Commands and data

The original text commands below remain available and require an authenticated session.
`height` is a `u32` integer ranging from 0 to 4,294,967,295, with genesis at 0.
Hashes and transaction IDs use 32 bytes, displayed as 64 hex characters without
a `0x` prefix. Commands are case-sensitive. Missing or extra arguments are
rejected; send exactly the listed parameters.

| Request | Returned data | Successful response |
| --- | --- | --- |
| `status` | Chain tip and peer, transaction, and mined block counts | `ok height=<h> hash=<hex> peers=<n> mempool=<n> mined=<n> in_chain=<n> syncing=<bool>` |
| `block <height>` | Full block on the canonical chain | `ok <hex Block>` |
| `compact <height>` | Compact block for wallet scanning | `ok <hex CompactBlock>` |
| `hash <height>` | Canonical block hash | `ok <64 hex>` |
| `scancheckpoint <height>` | Canonical header and retained commitment tree frontier | `ok <hex header followed by frontier>` |
| `coinbase <height>` | First transaction in the canonical block | `ok <hex Transaction>` |
| `txstatus <txid>` | Transaction status on the node | `ok unknown`, `ok pooled`, or `ok confirmed <height> <index>` |
| `spent <nullifier>` | Whether the nullifier is already stored on the chain | `ok true` or `ok false` |
| `submit <hex transaction>` | Submit a complete transaction to the node | `ok <64 hex txid>` |

`spent` requires a 32-byte nullifier encoded as a canonical Pallas base field element.
`submit` changes node state; a successful response means the transaction is in
the mempool after acceptance and does not guarantee block confirmation. The Rust
client does not automatically retry `submit` after a disconnect. Check `txstatus`
to assess an uncertain submission outcome.

`status` fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `height` | `u32` | Canonical chain tip height |
| `hash` | 32-byte hex | Tip hash |
| `peers` | Nonnegative integer | Peers that have completed the handshake |
| `mempool` | Nonnegative integer | Number of transactions in the mempool |
| `mined` | Nonnegative integer | Records of blocks mined by the node during this process session; at most 100,000 records, with the oldest discarded first |
| `in_chain` | Nonnegative integer | Those mining records whose blocks remain canonical |
| `syncing` | Boolean | Node synchronization status |

`mined` and `in_chain` are not persistent historical mining totals.
`spent` does not check pending spends in the mempool. `txstatus` checks the
mempool first, then the canonical chain's transaction index. An `unknown` status
means this node did not find the transaction in either place.

## Response examples

The following examples **illustrate the format**; they are not results from a
live node query. The zero hash is a placeholder. The `> ` and `< ` prefixes
indicate message direction and are not transmitted.

```text
> auth <node-token>
< ok
> status
< ok height=1 hash=0000000000000000000000000000000000000000000000000000000000000000 peers=2 mempool=3 mined=5 in_chain=4 syncing=false
> txstatus 0000000000000000000000000000000000000000000000000000000000000000
< ok unknown
> hash 4294967295
< err not found
```

Applications can use the structured API below to receive named JSON fields.
Legacy clients can continue decoding the text replies and binary payloads.

## Version 1 structured API

Authenticate with `auth <node-token>` first, using the same connection and token
as the text commands. Then send `api ` followed by one JSON object. This is
JSON carried over the existing control stream; no HTTP listener or JSON-RPC 2.0
endpoint is introduced. Remote connections continue to use embedded Tor.

```text
> api {"version":1,"id":1,"method":"info","params":{}}
< ok {"version":1,"id":1,"result":{...}}
> api {"version":1,"id":2,"method":"block","params":{"height":4294967295}}
< ok {"version":1,"id":2,"error":{"code":"not_found","message":"...","retryable":false}}
```

The abbreviated `result` and `message` values illustrate framing. Each actual
response is valid JSON. The outer `ok ` means a structured response was returned;
inspect its `result` or `error` before treating the operation as successful.

Requests contain `version`, `id`, `method`, and an optional `params` object
(default `{}`). Version is currently `1`. IDs are JSON integers from `0` through
`9,007,199,254,740,991`; replies echo the request ID. Unknown request fields,
unknown parameter fields, wrong types, and unsupported versions are rejected.
Every reply contains exactly one of `result` or `error`.

| Method | Parameters | Result |
| --- | --- | --- |
| `info` | `{}` | API/node versions, network, genesis hash, capabilities, and limits |
| `status` | `{}` | Named tip, peer, mempool, mining-record, and synchronization fields |
| `metrics` | `{}` | Aggregate node and mining telemetry |
| `readiness` | `{}` | `ready` and nullable machine-readable waiting reason |
| `block` | `height` | Serialized block plus hash, height, and canonical-chain flag |
| `block_by_hash` | `hash` | A stored block, including a side-branch block when available |
| `header` | `height` | Canonical header bytes and decoded commitment/header fields |
| `transaction` | `txid` | Pooled or confirmed transaction, raw fee, and canonical confirmation context |
| `mempool` | Optional `offset` and `limit` | Bounded transaction summaries and continuation offset |
| `compact_range` | `start`, `count`, `tip_hash` | Bounded compact blocks tied to the requested canonical tip |
| `submit` | `hex` | Accepted transaction identity/status or a stable rejection error |

`height` and `start` are `u32`. Hashes and IDs are 64-character hex strings.
Mempool pages default to offset `0` and limit `50`, with a maximum limit of
`100` and maximum offset of `10,000`. Compact ranges contain at most `32` blocks
and an `8 MiB` serialized-result budget (the outer envelope is additional). Transaction submissions are limited to
`5 MiB` of decoded bytes. Use `info` and the schema for the exact published
limits and response fields.

Raw monetary values, timestamps, and counters that can exceed JavaScript's safe
integer range are decimal strings. Heights and bounded counts remain JSON
integers. Do not convert raw amounts through floating-point monetary values.

### Range consistency and pagination

Read `status.hash` before requesting a compact range and pass it as `tip_hash`.
The node rejects a request whose pinned hash no longer matches its canonical
tip. Continue using `next_start` until it is `null`. Honor the returned block
count and byte budget; a response can end before the requested count. The
`bytes` field is the sum of decoded compact-block byte lengths, not JSON size. If the
chain changes, restart against a fresh tip and reconcile the wallet's existing
checkpoints before applying data. A new tip or reorganization is reported as
`chain_changed`, rather than silently mixing ranges from different snapshots.

Mempool pages are live views, not a snapshot across calls: additions and removals
can change offsets. Clients needing an index should reconcile by transaction ID.

### Structured errors and retry rules

Errors contain stable `code`, safe explanatory `message`, and `retryable` fields.
Clients should branch on `code`, not English message text. Important codes include
`invalid_request`, `invalid_params`, `method_not_found`, `unsupported_version`, `not_found`,
`busy`, `timeout`, `outcome_unknown`, `chain_changed`, `data_unavailable`,
`too_large`, and transaction-admission rejection codes.

Queue admission waits at most two seconds. Waiting for a node reply has a
30-second deadline, in addition to the existing socket read/write limits.
A full or delayed queue returns `busy`; a timed-out read returns `timeout`.
Queued requests whose reply receiver has closed are discarded before execution.

Once a submit has entered the node queue, a lost reply or deadline can leave its
outcome unknown. `outcome_unknown` is not automatically retryable. Query the
locally computed txid with `txstatus` or `transaction` before deciding whether
to resubmit the exact same signed transaction. A timeout does not roll back work
that has already started. Other admission failures retain stable reason codes,
so clients can distinguish a full pool, stale anchor, or conflicting nullifier.

### Typed Rust client

`runtime::rpc::api::ApiClient<C>` wraps the existing `Control` transport and
provides typed version 1 requests. It checks response IDs, version, and success/
error framing. The underlying Rust transport retries known read methods once
after a recoverable disconnect; it does not automatically replay `submit`.
Keep the API's unknown-outcome handling when building another language client.

## Decoding binary payloads

Use the `protocol::bytes::Encodable` trait after decoding hex into bytes:

| Request | Rust decoder | Main contents |
| --- | --- | --- |
| `block` | `protocol::block::Block::from_slice` | Header, transaction count as `u32 LE`, then transactions |
| `compact` | `protocol::compact::CompactBlock::from_slice` | Height as `u32 LE`, 32-byte hash, action count as `u32 LE`, then actions |
| `coinbase` | `protocol::transaction::Transaction::from_slice` | Complete transaction; not a reward amount or mining template |
| `scancheckpoint` | `BlockHeader::from_slice` and `storage::tree::CommitmentTree::from_slice` | Header of length `protocol::block::HEADER_LEN`, followed by the frontier |

The current header is 305 bytes long. Its field order is `version`, `prev_hash`, `height`,
`timestamp`, `commitment_root`, `nullifier_root`, `state_root`, `tx_root`,
`body_root`, `history_root`, `target`, `nonce`, `solution`. Use the `HEADER_LEN`
constant from the same source version when implementing a decoder.
A checkpoint request can return `err not found` if the frontier is no longer
retained, even when the block exists. Verify the height, header hash, and
frontier root against the canonical chain when using a checkpoint.

A compact action carries `nullifier`, `cmx`, `encryption_ciphertext`, and `enc_lead`.
A full transaction carries a public fee, actions, signatures, and a proof. Monetary
amounts use 9 decimal places: 1,000,000,000 raw units = 1 coin. Output values and
recipient addresses are protected within encrypted payloads. The wallet computes
balances and received payments using its scanning keys; this RPC parser exposes
no external `balance` or `address` command, or public history of received payments.

## Errors and session limits

| Condition | Response |
| --- | --- |
| Not authenticated or incorrect token | `err unauthorized` |
| Block, hash, coinbase transaction, or checkpoint unavailable | `err not found` |
| Missing or invalid height | `err invalid argument: height` |
| Unknown command | `err invalid argument: unknown command` |
| Invalid hex | `err invalid hexadecimal` |
| Incorrect transaction ID length | `err invalid argument: transaction id` |
| Incorrect nullifier length | `err invalid argument: nullifier` |
| Transaction rejected | `err transaction not accepted` |

Other decoding, chain, and storage errors are sent as `err <reason>`.
Oversized or incomplete lines, invalid UTF-8, or an expired read deadline can
close the connection without an error response.

- Maximum concurrent sessions: 32 on the local listener; 16 on the onion RPC service.
- Maximum request line size, including newline: 256 bytes before auth, 32 MiB after auth.
- Server deadline for reading one line: 30 seconds; writing a response: 120 seconds.
- Node-queue admission deadline: 2 seconds; node-reply deadline: 30 seconds.
- The Rust client limits responses to 128 MiB; writes and reads each allow
  120 seconds, and connection/authentication allows 240 seconds per attempt.
- The Rust client can retry read commands once after a recoverable transport
  failure, including `scancheckpoint`.

## Verification results

The November 26 catalog review checked `rpc::parse`, `rpc::format`, and the node
handlers and successfully ran `target/debug/kryptos status --help`. That review
did not query a live node or run network integration tests. Version 1 schema and
method descriptions document the November 27 implementation; they make no new
claim about public-Tor availability or current chain state.

The structured API exposes selected read queries through `Request::Api`.
Internal `Peers`, `Stop`, and `SubmitBlock` requests remain unavailable through
this public interface. Peer identities and administrative controls are not
included in the aggregate metrics endpoint.

Implementation sources:

- [RPC parser and formatter](../../crates/runtime/src/rpc.rs)
- [Structured contract and query validation](../../crates/runtime/src/api.rs)
- [Structured transport and typed client](../../crates/runtime/src/rpc/api.rs)
- [Node handlers, status, and onion service limits](../../crates/runtime/src/node.rs)
- [CLI arguments and checkpoint decoder](../../crates/runtime/src/cli.rs)
- [Block and header encoding](../../crates/protocol/src/block.rs)
- [Compact block encoding](../../crates/protocol/src/compact.rs)
- [Transaction encoding](../../crates/protocol/src/transaction.rs)
- [Frontier encoding](../../crates/storage/src/tree.rs)
- [RPC retries and recovery](rpc-and-reorg-recovery.md)
