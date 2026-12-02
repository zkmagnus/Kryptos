# Onion P2P transport

P2P frames run directly on streams provided by the embedded Arti onion service.
Tor v3 supplies destination authentication, end-to-end encryption, and integrity
between the client and onion service. Arti's internal relay TLS remains enabled;
Kryptos does not add an application TLS handshake or TLS record layer inside the
onion stream.

`runtime::tor::TorNetwork::connect` opens an isolated onion stream. The runtime
dispatches accepted P2P virtual-port streams directly to `p2p::transport`, which
owns bounded framing without depending on Arti engine types. The engine and
onion-service lifecycle live in `crates/runtime/src/tor/engine.rs`,
`tor/engine/`, and `tor/network.rs`.

Note encryption and Halo2 proofs remain separate application layers. Remote RPC
uses the onion stream with token-authenticated control framing and version 1
`api <JSON>` node operations.

## Identity and application handshake

Only valid v3 onion destinations are accepted. Arti authenticates the service
identity encoded in the destination onion address while establishing the
connection. The service's persistent identity remains in the Arti keystore at
`<datadir>/tor/state`; wallet and note keys are not network-session keys.

After the onion stream opens, the version 2 application handshake checks the
shared protocol number, genesis/network identity, and anti-self nonce. The
listener queues its Version reply and first application messages in the same
flight. There is no TLS ClientHello or ALPN exchange before Version.

Destination authentication does not authenticate an incoming caller's claimed
onion endpoint. An inbound claim remains unverified until a successful outgoing
connection to that address. Reverse-link nonce checks bind duplicate streams;
an address claim alone cannot evict an authenticated maintained peer or earn
verified-address status.

## Bounds and readiness

The onion dial uses `connect_timeout`; the subsequent Version exchange and
incoming rendezvous acceptance use `handshake_timeout`. The node limits pending
inbound application handshakes to eight and enforces its configured inbound-peer
limit. Rendezvous admission, stream-opening rate limits, frame-size checks, and
weighted receive budgets remain active.

An outbound dial requires current Tor client and service readiness and is
cancelled when readiness is lost. The node also removes active peers when its
service becomes unavailable. Accepted streams retain their rendezvous-listener
lease through split framing until the last stream half is dropped. Application
byte counters measure framed bytes and exclude Tor overhead; outbound
`connect_millis` measures onion connection establishment before the Version
exchange.

## Compatibility and verification

This transport is incompatible with builds that require the former application
TLS session. Upgrade both sides together. Application encoding and
the message schema are unchanged; `PROTOCOL_VERSION` is now 2 to mark the
incompatible transport. Onion identity, chain data, wallet data, and RPC
framing are preserved.

From the repository root:

```sh
cargo test -p runtime --lib tor:: --locked --offline
cargo test -p runtime --test connections --test mining_policy --locked --offline
```

Local memory-stream tests exercise framing, readiness, and peer-verification
rules. They do not establish public-Tor reachability, latency, or throughput.
Removing the application TLS layer does not bypass Tor bootstrap, onion
publication, or connection retry delays.
