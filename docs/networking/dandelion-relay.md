# Dandelion++ transaction relay

The routing state lives in
[`runtime::dandelion`](../../crates/runtime/src/dandelion.rs), alongside the
node's mempool relay integration. `p2p` supplies wire messages, peer state and
Tor transport.

The node routes an admitted local transaction to one ready outbound peer as
`StemTx`, then announces it publicly with `Inv(Tx)` in the fluff phase. Relayed
stems continue with 90% probability and fluff with 10% probability at each hop.
The current policy uses a ten-minute epoch, one stable successor per source,
and a separate successor for local submissions. Late sources receive their own
stable mapping from that epoch's outbound candidates. A source is never its own
successor. These are the implementation's routing choices; this document does
not claim a formal anonymity bound or complete fidelity to every Dandelion++
paper parameter.

## Epochs and fail-safe propagation

The first ready outbound peer initializes the epoch immediately. Exhausting all
epoch candidates allows initialization when an outbound peer becomes available
again. Additional peers and partial disconnections do not reshuffle surviving
routes mid-epoch. A disconnected successor invalidates the affected mapping;
transactions already forwarded retain their original embargo deadlines.

Each forwarded transaction samples an embargo offset of 10 through 29 whole
seconds. Clock values have one-second resolution; expiry runs on a node tick.
Runtime epochs and embargoes use a monotonic clock, independent of system
date/time adjustments. Local retries preserve the original successor
and deadline. A repeated stem passed directly to the router breaks the loop by
fluffing; the node suppresses already pooled duplicate stems without resetting
their timer, so repeated peer messages cannot force that transition.

At expiry, a transaction still present in the mempool is announced publicly.
A missing or synchronously rejected forwarding queue triggers immediate fluff.
An asynchronous connection failure retains the deadline as the fail-safe. With
no usable successor, new transactions fluff. At most 10,000 embargoes are held;
new entries fluff when that limit is reached. Newly ready peers receive a
bounded announcement of public mempool entries, allowing transactions admitted
during a complete outage to resume propagation.

## Keeping stems private on the wire

Until a transaction is fluffed, every public P2P lookup treats it as absent:

- `GetData(Tx)` returns `NotFound`, including requests from the stem successor.
- `Inv(Tx)` requests the body with `GetData`, just as for an unknown transaction.
  Suppressing that request would reveal private mempool membership.
- Compact-block reconstruction requests private transaction indices from the
  sender instead of substituting mempool entries. Its missing-index list must
  not reveal which stems the node holds.
- Peer-ready announcements omit private mempool entries.

A bare inventory claim never cancels an embargo. Receiving a public `Tx` whose
entire payload equals the previously authorized mempool entry promotes that
entry and announces it to other ready peers. The txid excludes proofs and
signatures, so a same-id payload with changed authorization requires signature
and proof validation first. Invalid variants leave the canonical entry and its
deadline intact and receive the usual invalid-transaction penalty, for both
`Tx` and `StemTx`. Silently accepting them only when the transaction is held
privately would let peers probe possession through connection penalties.
A valid public variant promotes the previously authorized canonical entry.

Knowing a transaction as a stem source does not mark that source as already
knowing its public announcement. The source can receive a later fluff
announcement, including when an embargo expires. Repeated local submissions
and duplicate stems do not extend the original fail-safe.

## Scope and verification

This is a gossip privacy policy layered over the
[authenticated Tor transport](onion-transport.md). It does not change consensus,
transaction encoding or the wire message types. Transactions remain eligible
for local mining while embargoed; inclusion in a validated block makes them
public. Authenticated operator RPC can inspect the mempool, and is outside the
untrusted P2P privacy boundary.

The policy does not promise anonymity against an observer controlling every
successor or correlating traffic across the network. Nodes with no outbound
successor use public fluff. Exhausted memory budgets also choose propagation
over retaining another private entry.

Router regressions cover deadlines, duplicate routing, sender exclusion,
stable mappings, peer churn, capacity and overflow. Memory-network integration
regressions use a consensus-valid payment to exercise startup routing, P2P
membership probes, authorization variants and fail-safe propagation:

```sh
cargo test -p runtime --lib dandelion --locked
cargo test -p runtime --test dandelion --locked -- --test-threads=1
```

These fixtures exercise the node actor and application framing without public
Tor latency. They are not a public-network anonymity measurement.

After moving the router to `runtime`, all-target workspace compilation, 14
runtime router tests and four Dandelion integration tests passed. Formatting,
whitespace checks, the Tor-only source guard and runtime library Clippy with
`--no-deps` also passed; Clippy retains existing library warnings.

Before the router moved to `runtime`, validation on 2026-11-30 passed 134 P2P
library tests (including 14 router tests), 18 node tests, four Dandelion
integration tests and ten adversarial sync tests.
Formatting, whitespace checks and the Tor-only source guard passed. Targeted
Clippy with `--no-deps` passed with existing library warnings. Clippy including
dependencies remains blocked by two existing denied arithmetic lints in
`protocol/src/block.rs`, in the block transaction-count helpers; this is not a
claim that the full workspace lint suite is green.
