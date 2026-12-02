# TLS sessions over Tor

P2P connections use an application TLS session inside the existing Arti onion
stream. Note encryption and Halo2 proofs are separate application layers;
remote RPC uses its Tor stream and token-authenticated control framing, with
node operations carried only as version 1 `api <JSON>` requests.
The runtime owns this session layer in `crates/runtime/src/tor/session.rs` and
the embedded engine in `tor/network.rs`. P2P framing operates on the resulting
boxed asynchronous stream without depending on Arti or Rustls engine types.

## Required session policy

`runtime::tor::TorNetwork::connect_p2p` opens an isolated onion stream and completes TLS before
returning it. The P2P virtual-port dispatcher calls `accept_p2p` before admitting
a peer or reading Version. `connect` remains the raw stream API used by RPC.

Both endpoints require TLS 1.3 with X25519, AES-256-GCM or ChaCha20-Poly1305,
and ALPN `kryptos-p2p/1`. Tickets, resumption and 0-RTT are disabled. Plaintext
fallback is rejected. Application encoding and `PROTOCOL_VERSION = 1` remain
unchanged, but peers must upgrade together when this transport policy changes.

## Identity and key separation

The client pins an RFC 7250 Ed25519 raw public key to the identity encoded in its
destination onion address. TLS CertificateVerify proves possession of that key.
No CA, accept-any certificate callback or TOFU database is used.

The server obtains its fixed onion identity through Arti's key-manager API,
without parsing private-key files. Its Rustls signer accepts only the RFC 8446
server CertificateVerify context and supported transcript-hash lengths. Replacing
the onion key requires restarting the node. Wallet and note keys are never
used for network sessions.

Only the destination service is authenticated. Incoming callers remain
anonymous; an advertised onion address still needs outbound verification and
reverse-link checks. An inbound claim cannot evict an authenticated outbound
peer or become a verified address-book entry by itself.

## Bounds and validation

At most eight inbound TLS handshakes run per network instance. Excess attempts
are refused before key loading; permits are released on completion, error or
cancellation. The configured handshake timeout independently bounds TLS and the
subsequent Version exchange. Frame-size and receive-budget checks continue after
decoding. Application byte counters exclude TLS and Tor overhead. Outbound
`connect_millis` includes Tor connection establishment and the TLS handshake.

Outbound connections check current Tor readiness before polling each phase and
monitor readiness throughout both the onion dial and TLS handshake. Losing
readiness cancels the pending phase and releases its stream. A simultaneous
successful completion is rejected if readiness has been lost. The onion dial
uses `connect_timeout`; TLS retains its separate `handshake_timeout` budget.

Memory fixtures exercise the same TLS policy with fixture signing keys. Their
private routing registry maps synthetic onion addresses to TLS keys and is absent
from production. The layer uses pinned Rustls/tokio-rustls with AWS-LC and its
standard TLS record protection; it does not define a custom key combiner, record
format, nonce schedule or rekey protocol.

From the repository root:

```sh
cargo test -p runtime --features test-support --lib tor::session::tests --locked --offline
cargo test -p runtime --features test-support --lib pending_tls_is_bounded --locked --offline
cargo test -p runtime --test connections --locked --offline
```

Local tests do not establish public-Tor reachability or production throughput.
Protocol references are RFC 8446, RFC 7250 and RFC 8410.
