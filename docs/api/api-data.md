# Kryptos API Data

The control API uses authenticated UTF-8 lines: one request and one response per
line, terminated by `\n`. After authentication, node operations use the version 1
JSON API carried by the `api` prefix. The CLI and wallet use this same interface.
Block and transaction bytes use the protocol's binary encoding, represented as
hex.

The [command catalog](api-data.json) describes authentication and the JSON API. The
[version 1 JSON Schema](api-v1.schema.json) defines the structured request and
response envelopes. Wallet access is provided separately by the
[local wallet API](wallet-api.md).

The original text-command catalog was reviewed against source on November 26,
2026. The structured interface was added on November 27, 2026, and extended on
December 1, 2026 with wallet-migration read methods. The original text operation
commands were removed on December 1, 2026. The November review is historical
provenance, not a description of the current server. Examples below are format
illustrations, not observations of a live chain.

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

## Version 1 structured API

Authenticate with `auth <node-token>` first. Then send `api ` followed by one
JSON request object on the same connection. This is JSON carried over the
existing control stream; no HTTP listener or JSON-RPC 2.0 endpoint is introduced.
Remote connections continue to use embedded Tor.

The following examples illustrate the format and do not query a live chain.
The zero hash is a placeholder; `> ` and `< ` indicate direction and are not
transmitted.

```text
> auth <node-token>
< ok
> api {"version":1,"id":1,"method":"status","params":{}}
< ok {"version":1,"id":1,"result":{"height":1,"hash":"0000000000000000000000000000000000000000000000000000000000000000","peers":2,"mempool":3,"mined":5,"in_chain":4,"syncing":false}}
> api {"version":1,"id":2,"method":"transaction_status","params":{"txid":"0000000000000000000000000000000000000000000000000000000000000000"}}
< ok {"version":1,"id":2,"result":{"txid":"0000000000000000000000000000000000000000000000000000000000000000","status":"unknown","block_hash":null,"height":null,"index":null,"confirmations":0}}
> api {"version":1,"id":3,"method":"block","params":{"height":4294967295}}
< ok {"version":1,"id":3,"error":{"code":"not_found","message":"block height is not present","retryable":false}}
```

The outer `ok ` means a structured response was returned; inspect its `result`
or `error` before treating the operation as successful.

Authenticated operation lines that omit the `api ` prefix, including bare JSON,
removed text commands, and other text, receive this response without entering
the node request queue:

```text
ok {"version":1,"id":0,"error":{"code":"invalid_request","message":"requests must use the api prefix","retryable":false}}
```

Before authentication, these lines receive `err unauthorized` instead.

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
| `scan_checkpoint` | `height` | Canonical `header`, retained `frontier_hex`, and decimal-string `tree_size` |
| `transaction` | `txid` | Pooled or confirmed transaction, raw fee, and canonical confirmation context |
| `transaction_status` | `txid` | `unknown`, `pooled`, or `confirmed` status and canonical confirmation context, without transaction bytes |
| `spent` | `nullifier` | Normalized nullifier and its canonical-chain spent state, excluding pending mempool spends |
| `mempool` | Optional `offset` and `limit` | Bounded transaction summaries and continuation offset |
| `compact_range` | `start`, `count`, `tip_hash` | Bounded compact blocks tied to the requested canonical tip |
| `submit` | `hex` | Accepted transaction identity/status or a stable rejection error |

The `status` result contains these named JSON fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `height` | `u32` JSON integer | Canonical chain tip height |
| `hash` | 32-byte hex string | Tip hash |
| `peers` | Nonnegative JSON integer | Peers that have completed the handshake |
| `mempool` | Nonnegative JSON integer | Number of transactions in the mempool |
| `mined` | Nonnegative JSON integer | Records of blocks mined during this process; at most 100,000 records, with the oldest discarded first |
| `in_chain` | Nonnegative JSON integer | Those mining records whose blocks remain canonical |
| `syncing` | JSON Boolean | Node synchronization status |

`mined` and `in_chain` are not persistent historical mining totals.

`height` and `start` are `u32`. Hashes and IDs are 64-character hex strings.
Mempool pages default to offset `0` and limit `50`, with a maximum limit of
`100` and maximum offset of `10,000`. Compact ranges contain at most `32` blocks
and an `8 MiB` serialized-result budget (the outer envelope is additional).
Transaction submissions are limited to `5 MiB` of decoded bytes. Use `info` and the schema for the exact published
limits and response fields.

Raw monetary values, timestamps, and counters that can exceed JavaScript's safe
integer range are decimal strings, including `scan_checkpoint.tree_size`.
Heights and bounded counts remain JSON integers. Do not convert raw amounts
through floating-point monetary values.

### Removed text commands

The original nine text operation commands are no longer accepted. External
clients must use their version 1 equivalents below. `auth` remains the session
handshake, and `api` carries every node operation. The CLI and wallet use
`runtime::rpc::api::ApiClient<C>` for these requests:

| Removed text operation | Version 1 equivalent |
| --- | --- |
| `status` | `status` |
| `block` | `block` |
| `compact` | `compact_range`, with a pinned `tip_hash` and pagination |
| `hash` | `header`, using its `hash` field |
| `scancheckpoint` | `scan_checkpoint` |
| `coinbase` | Decode the first transaction in `block.hex` |
| `txstatus` | `transaction_status` |
| `spent` | `spent` |
| `submit` | `submit` |

`scan_checkpoint` returns a `header` with the same shape as the `header` method,
`frontier_hex` containing a serialized `storage::tree::CommitmentTree`, and
`tree_size` containing its leaf count as a canonical decimal string. The node
checks that the header height and hash are canonical and that the frontier root
matches the header commitment root. The typed client checks the returned height,
header identity, frontier root, and leaf count before returning the checkpoint.
A missing height returns `not_found`; an unavailable retained header or frontier
returns `data_unavailable`. Inconsistent stored checkpoint data returns `internal`.
Checkpoints describe the canonical chain at the time of the request. Reconcile
their hashes against the canonical chain and the pinned scan tip before applying
a wallet snapshot; separate calls do not form an atomic snapshot.

`transaction_status` returns `txid`, `status`, `block_hash`, `height`, `index`, and
`confirmations`. For `unknown` and `pooled`, all three block-location fields are
`null` and confirmations are zero. A confirmed result has a canonical block hash,
height, transaction index, and a positive confirmation count. The lookup uses the
canonical transaction-location index without reading the transaction body, so it
can report confirmed transactions whose bodies have been pruned. `unknown` is a
successful result and means only that this node did not find the transaction in
its mempool or canonical index. The `transaction` method still returns
`not_found` for an unknown transaction and requires retained transaction bytes.

`spent` accepts a 32-byte nullifier encoded as a canonical Pallas base field
element. Its result contains the normalized lowercase `nullifier` and a Boolean
`spent`. The result covers the canonical chain only; it does not report pending
mempool spends.

The three added methods are read-only and eligible for the existing transport
read retry. During wallet bootstrap, an absent or unavailable birthday frontier
(`not_found` or `data_unavailable`) causes replay from genesis using version 1
reads when the required blocks are retained. Other checkpoint errors are
reported. Existing CLI options, printed status format, and session
authentication are preserved. The CLI formats its text output locally from
typed JSON results; this does not reintroduce text operation requests.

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
locally computed txid with `transaction_status` before deciding whether to
resubmit the exact same signed transaction. This status lookup does not require
retained transaction bytes; `transaction` can also provide status when its body
is available. A timeout does not roll back work that has already started.
Other admission failures retain stable reason codes, so clients can distinguish
a full pool, stale anchor, or conflicting nullifier.

### Typed Rust client

`runtime::rpc::api::ApiClient<C>` wraps the existing `Control` transport and
provides typed version 1 requests. It checks response IDs, version, and success/
error framing. CLI status, wallet synchronization, payment submission, and
payment recovery use this client, including node access from the local wallet
API. The CLI formats status text locally from the typed result. The underlying
Rust transport retries known read methods once after a recoverable disconnect;
it does not automatically replay `submit`. Keep the API's unknown-outcome
handling when building another language client.

## Decoding binary payloads

Use the `protocol::bytes::Encodable` trait after decoding hex into bytes:

| Version 1 result field | Rust decoder | Main contents |
| --- | --- | --- |
| `block.hex`, `block_by_hash.hex` | `protocol::block::Block::from_slice` | Header, transaction count as `u32 LE`, then transactions |
| `header.hex`, `scan_checkpoint.header.hex` | `protocol::block::BlockHeader::from_slice` | Canonical block header |
| `compact_range.blocks[].hex` | `protocol::compact::CompactBlock::from_slice` | Height as `u32 LE`, 32-byte hash, action count as `u32 LE`, then actions |
| `transaction.hex` | `protocol::transaction::Transaction::from_slice` | Complete retained transaction |
| `scan_checkpoint.frontier_hex` | `storage::tree::CommitmentTree::from_slice` | Append frontier, encoded separately from the header |

To obtain a coinbase transaction, decode `block.hex` and read its first
transaction. There is no separate `coinbase` method or text command.

The current header is 305 bytes long. Its field order is `version`, `prev_hash`,
`height`, `timestamp`, `commitment_root`, `nullifier_root`, `state_root`, `tx_root`,
`body_root`, `history_root`, `target`, `nonce`, `solution`. Use the `HEADER_LEN`
constant from the same source version when implementing a decoder. A retained
checkpoint returns its header and frontier in separate DTO fields; version 1
does not concatenate them into a single legacy payload. An unavailable frontier
returns structured `data_unavailable`, even when the block exists. Verify the
height, header hash, frontier root, and decimal tree size before using it.

A compact action carries `nullifier`, `cmx`, `encryption_ciphertext`, and `enc_lead`.
A full transaction carries a public fee, actions, signatures, and a proof. Monetary
amounts use 9 decimal places: 1,000,000,000 raw units = 1 coin. Output values and
recipient addresses are protected within encrypted payloads. The wallet computes
balances and received payments using its scanning keys; the node API exposes
no `balance` or `address` method, or public history of received payments.

## Errors and session limits

| Condition | Response |
| --- | --- |
| Not authenticated or incorrect token | `err unauthorized` |
| Authenticated operation without `api `, including bare JSON or a removed text command | Structured `invalid_request`, ID `0`; no queue admission |
| Malformed JSON or invalid request envelope | Structured `invalid_request` |
| Unsupported API version | Structured `unsupported_version` |
| Unknown API method | Structured `method_not_found` |
| Missing, invalid, or unexpected method parameters | Structured `invalid_params` |
| Requested canonical object is absent | Structured `not_found` |
| Required retained block/transaction bytes or frontier are unavailable | Structured `data_unavailable` |
| Submitted transaction is rejected | Structured transaction-admission error code |

Operation errors are carried in `ApiReply.error` inside an `ok ` JSON reply;
raw chain and storage errors are not returned as text replies. Correlatable
request IDs are echoed; invalid or unrecoverable IDs use `0`. Oversized or
incomplete lines, invalid UTF-8, or an expired read deadline can close the
connection without an error response.

- Maximum concurrent sessions: 32 on the local listener; 16 on the onion RPC service.
- Maximum request line size, including newline: 256 bytes before auth, 32 MiB after auth.
- Server deadline for reading one line: 30 seconds; writing a response: 120 seconds.
- Node-queue admission deadline: 2 seconds; node-reply deadline: 30 seconds.
- The Rust client limits responses to 128 MiB; writes and reads each allow
  120 seconds, and connection/authentication allows 240 seconds per attempt.
- The Rust client can retry known structured read methods once after a
  recoverable transport failure, including `scan_checkpoint`,
  `transaction_status`, and `spent`. Unrecognized requests and `submit` are
  never automatically replayed.

## Verification results

The historical November 26 catalog review checked the then-existing text
parser, formatter, and node handlers and ran `target/debug/kryptos status --help`.
It did not query a live node or run network integration tests. The text parser
and formatter have since been removed. Current method descriptions cover the
November 27 version 1 interface, the December 1 wallet-migration methods, and the
December 1 removal of text operations. They make no new claim about public-Tor
availability or current chain state.

The structured API exposes selected read queries through `Request::Api`.
Internal `Peers`, `Stop`, and `SubmitBlock` requests remain unavailable through
this public interface. Peer identities and administrative controls are not
included in the aggregate metrics endpoint.

Implementation sources:

- [Authenticated control framing and dispatch](../../crates/runtime/src/rpc.rs)
- [Structured contract and query validation](../../crates/runtime/src/api.rs)
- [Structured transport and typed client](../../crates/runtime/src/rpc/api.rs)
- [Node handlers, status, and onion service limits](../../crates/runtime/src/node.rs)
- [CLI arguments and checkpoint decoder](../../crates/runtime/src/cli.rs)
- [Block and header encoding](../../crates/protocol/src/block.rs)
- [Compact block encoding](../../crates/protocol/src/compact.rs)
- [Transaction encoding](../../crates/protocol/src/transaction.rs)
- [Frontier encoding](../../crates/storage/src/tree.rs)
- [RPC retries and recovery](rpc-and-reorg-recovery.md)
