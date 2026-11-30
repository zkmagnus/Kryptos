# TLS sessions over Tor

P2P connections use an application TLS session inside the existing Arti onion
stream. Note encryption and Halo2 proofs are separate application layers;
remote RPC retains its existing Tor stream and token-authenticated protocol.

## Required session policy

`TorNetwork::connect_p2p` opens an isolated onion stream and completes TLS before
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

Memory fixtures exercise the same TLS policy with fixture signing keys. Their
private routing registry maps synthetic onion addresses to TLS keys and is absent
from production. The layer uses pinned Rustls/tokio-rustls with AWS-LC and its
standard TLS record protection; it does not define a custom key combiner, record
format, nonce schedule or rekey protocol.

From the repository root:

```sh
cargo test -p p2p --features test-support --lib session::tests --offline
cargo test -p p2p --features test-support --lib pending_tls_is_bounded --offline
cargo test -p runtime --test connections --offline
```

Local tests do not establish public-Tor reachability or production throughput.
Protocol references are RFC 8446, RFC 7250 and RFC 8410.
