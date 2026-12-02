# Local wallet API

`kryptos wallet-api` provides authenticated wallet operations over standard input
and standard output. A GUI can launch it as a child process and keep the wallet
database and keys inside that process. It opens no network listener. Its node
connection uses `runtime::rpc::api::ApiClient<C>` and the version 1 structured
API over the existing authenticated Tor control stream. After node
authentication, it sends `api <JSON>` requests; the node no longer accepts the
original text operation commands.

This is a wallet-scoped interface, separate from the [node API](api-data.md).
Public node queries do not reveal an address's balance or received-payment
history. The wallet obtains those values by scanning with its private keys.

## Start the service

Build the binary through the Cargo workspace, then start it with an existing
wallet and two existing token files:

```sh
cargo build --locked --offline --bin kryptos
target/debug/kryptos wallet-api \
  --wallet '<existing-wallet.redb>' \
  --network test \
  --token-file '<wallet-api.token>' \
  --rpc '<hostname-v3>.onion:18444' \
  --rpc-token-file '<node-datadir>/rpc.token' \
  --datadir '<wallet-client-tor-state>'
```

Replace every placeholder before running the command. `--network` defaults to
`main`; `--datadir` is optional. The wallet must belong to that network, and the
service checks the remote node's genesis before scanning or submitting a
payment. Use a separate Tor client directory from the node's own data directory.

The service does not create or restore a wallet or generate its authentication
token. Prepare an independent, random wallet-service token in an owner-only
file before launch. The wallet token and node RPC token must have different
values; startup rejects token reuse. Token contents belong in their files,
not command-line arguments, logs, or application telemetry.

Only one process should open the wallet at a time. Stop this service before
using another wallet command or making a stopped-file backup. Use the existing
[backup and restoration procedure](../wallet/wallet-backup.md) for recovery.
The service starts with the wallet locked. Unlock it over the child's private
input pipe after authentication; it never reads a terminal password prompt.

## Session and framing

Send the wallet-service token over the child's private input pipe first:

```text
> auth <wallet-token>
< ok
> unlock "<wallet-password>"
< ok
> api {"version":1,"id":1,"method":"operations","params":{"limit":50}}
< ok {"version":1,"id":1,"result":{"operations":[],"next_cursor":null}}
```

The example shows formatting and an illustrative empty result, not a queried
wallet. Direction markers `> ` and `< ` are not transmitted. Each actual
request/reply occupies one UTF-8 line terminated by a newline. Standard output
contains protocol replies; startup diagnostics go to standard error.

Before authentication, invalid credentials or other commands receive
`err unauthorized`. Three refusals end the session. After authentication, send
`unlock <JSON string>` with the wallet password. Use a JSON serializer to encode
quotes, backslashes, and other characters in the password. An empty password,
malformed JSON, wrong password, or unusable wallet returns
`err cannot unlock wallet`; three failed unlock attempts end the session.
Successful unlocking returns `ok`. API calls before unlocking return
`err wallet is locked`, and another unlock after success returns
`err wallet already unlocked`. Keep passwords and authentication frames out of
logs and telemetry, and send them only through the private parent/child pipe.

Once unlocked, send `api <JSON>` lines. The JSON envelope is shared with the node API:
`version` is `1`, `id` is an integer from `0` through `9,007,199,254,740,991`,
`method` is case-sensitive, and omitted `params` defaults to `{}`. Unknown
fields and invalid method parameter types are rejected.

The outer `ok ` acknowledges a structured reply; inspect exactly one of
`result` or `error` inside it. A structured error contains stable `code`,
human-readable `message`, and Boolean `retryable`. Use
[`WalletRequest` and `ApiReply` in the schema](api-v1.schema.json) for envelope
and parameter definitions. A malformed envelope whose ID cannot be recovered
uses response ID `0`.

Input is limited to `256` bytes per line before authentication, `4096` bytes
while authenticated but locked, and `1 MiB` after unlocking, including the
newline. Invalid UTF-8, incomplete lines,
or an oversized line produce `err invalid request framing` and end the session.
The local pipe processes calls sequentially; scanning and proving can take
longer than simple address or operation queries.

## Methods

| Method | Parameters | Result |
| --- | --- | --- |
| `address` | `{}` | Current receiving `address`, decimal-string `address_index`, and `auto_rotate_receive` |
| `balance` | Optional `light` Boolean, default `false` | Synchronize, then return the wallet's scoped balance summary |
| `sync` | Optional `light` Boolean, default `false` | Same synchronization and summary as `balance` |
| `operations` | Optional decimal-string `cursor`; `limit` defaults to `50`, maximum `100` | Operation summaries and nullable `next_cursor` |
| `operation` | Decimal-string `operation_id` | One operation summary |
| `send` | `to`, positive decimal-string `amount_raw`; optional `new_payment` and `light`, both default `false` | Recorded payment identity, txid, raw fee, and operation status |
| `retry_send` | Decimal-string `operation_id` | Reconcile/retry the saved signed payment and return its identity/status |

The service uses raw smallest units: `1,000,000,000` raw units equal one coin.
Amounts, fees, timestamps, operation IDs, address indices, and pagination
cursors are canonical unsigned decimal strings. Leading zeroes, signs,
fractional values, and values above `u64` are rejected where parsed as inputs.
Heights, page limits, and bounded counts are JSON integers.

A balance/sync result contains `network`, `scanned_height`, nullable
`scanned_hash`, `balance_raw`, `unspent_notes`, `locked_notes`, and
`balance_scope`. The scope is
`chain_unspent_including_pending_reservations`: a chain balance can include
notes reserved for pending operations. It is not a quote of immediately
spendable funds. A failed synchronization returns an error instead of a stale
balance result.

Node synchronization uses structured status and header reads. Light scans use
`compact_range` pages pinned to a captured canonical `tip_hash`, following
`next_start` until the snapshot is complete; full scans read `block` results.
A retained `scan_checkpoint` can initialize the birthday frontier. An absent or
unavailable checkpoint (`not_found` or `data_unavailable`) causes replay from
genesis through version 1 if the node retains the necessary blocks. The service
reports other checkpoint errors. Downloads finish and the node session closes
before private wallet scanning begins.

An operation summary contains `operation_id`, `created_at`, `status`, nullable
`txid`, nullable `built_at` and `confirmed_height`, `attempts`, `recipients`,
`locked_notes`, and `previous_attempts`. Each recipient has `address` and
`amount_raw`. Summaries intentionally include private payment information for
the authenticated local application; do not send them to a public explorer or
untrusted logs. Keys, retained signed transaction bytes, and raw stored failure
messages are not returned.

`operations` selects IDs strictly greater than the supplied cursor. Continue
with `next_cursor` until it is `null`. Operation status is local persisted wallet
state; use `balance` or `sync` to refresh the wallet against the node before
displaying a synchronized chain view.

## Payment recovery

`send` shares the CLI's durable payment journal. It synchronizes first, records
the prepared signed payment, then submits on a fresh node connection. The
default `new_payment:false` preserves duplicate-payment checks. Set it to `true`
only when the operator intentionally requests another payment.

An error after payment preparation can mean that a signed transaction remains
pending even when no successful submit reply arrived. The `payment_pending`
error identifies the retained operation and is not automatically retryable.
Inspect `operations`/`operation`, then use `retry_send` with the same operation
ID. Do not call a fresh `send` to resolve an uncertain outcome.

`retry_send` validates the saved signed record and reconciles retained txids
with the node's `transaction_status` method before resubmitting exact bytes.
This lookup uses the canonical location index without downloading transaction
bodies, including when confirmed bodies have been pruned. It does not invoke
the prover or build a new payment. An operation without a recoverable recorded payment returns
`payment_not_ready`. Retain the wallet database across process restarts so its
journal and pending reservations survive.

Other stable wallet error codes include `invalid_request`, `invalid_params`,
`unsupported_version`, `method_not_found`, `not_found`, `wallet_error`,
`node_unavailable`, `network_mismatch`, `sync_failed`, `address_exhausted`, and
`payment_not_prepared`. Messages are safe explanations rather than raw wallet,
key, or storage errors; clients should branch on codes.

Implementation: [wallet service](../../crates/runtime/src/wallet_api.rs),
[process entry point](../../crates/runtime/src/main.rs), and
[shared CLI recovery flow](../../crates/runtime/src/cli.rs).
