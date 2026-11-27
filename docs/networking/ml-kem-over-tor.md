# ML-KEM sessions over Tor

P2P connections use an application TLS session inside the existing Arti onion
stream. Wallet/capsule ML-KEM encryption and Halo2 proofs are unchanged. Remote
RPC retains its existing Tor stream and token-authenticated protocol.

## Required session policy

`TorNetwork::connect_p2p` opens an isolated onion stream and completes TLS before
returning it. The P2P virtual-port dispatcher calls `accept_p2p` before admitting
a peer or reading Version. `connect` remains the raw stream API used by RPC.

Both endpoints require TLS 1.3, X25519MLKEM768 hybrid key exchange, AES-256-GCM or
ChaCha20-Poly1305, and ALPN `kryptos-p2p/1`. Tickets, resumption and 0-RTT are
disabled. There is no plaintext or classical-only fallback.

Application encoding and `PROTOCOL_VERSION = 1` remain unchanged. This is still
a **P2P transport compatibility break**: connected peers must be upgraded together.
It does not require changing stored chain state or wallet formats.

## Identity and key separation

The client pins an RFC 7250 Ed25519 raw public key to the identity encoded in its
destination onion address. TLS CertificateVerify proves possession of that key.
No CA, accept-any certificate callback or TOFU database is used.

The server obtains its fixed `kryptos` onion identity through Arti's key-manager
API (`onion-service-cli-extra`), without parsing private-key files. Its Rustls
signer accepts only the RFC 8446 server CertificateVerify context and supported
transcript-hash lengths, not arbitrary application data. The server configuration
caches that identity; replacing the onion key requires restarting the node.
Wallet and capsule keys are never used for network sessions.

Only the destination service is authenticated. Incoming callers remain anonymous;
an advertised onion address still needs the existing outbound verification and
reverse-link rules. An inbound claim cannot evict an authenticated outbound peer
or gain verified address-book status by itself.

ML-KEM provides the post-quantum component of key establishment. Ed25519
identity authentication remains classical. This layer does not make Tor anonymity,
Halo2 proofs or the entire blockchain post-quantum secure, and a receiving peer
can still read the application data sent to it.

## Bounds and validation

At most eight inbound TLS handshakes run per network instance. Excess attempts
are refused before key loading; permits are released on completion, error or
cancellation. Existing connection and Version-handshake limits remain separate.
The configured handshake timeout independently bounds TLS and the subsequent
Version exchange. Frame-size and receive-budget checks continue after decoding.
Application byte counters exclude TLS and Tor overhead. Outbound `connect_millis`
includes both Tor connection establishment and the required TLS handshake.

Explicit memory fixtures exercise the same TLS policy with fixture signing keys.
Their private routing registry binds synthetic onion addresses to actual TLS
keys. This registry and mapping are absent from production builds. The delayed
propagation fixture now delays opaque encrypted wire chunks, including handshake
traffic; historical per-application-frame-delay measurements are not comparable.

The layer uses pinned Rustls/tokio-rustls with AWS-LC, not a custom KEM combiner,
AEAD record format, nonce counter or rekey schedule. From the repository root:

```sh
cargo test -p p2p --features test-support --lib session::tests --offline
cargo test -p p2p --features test-support --lib pending_tls_is_bounded --offline
cargo test -p runtime --test connections --offline
```

Local tests do not establish public-Tor reachability or production throughput.
Optional ignored real-Tor tests require an accessible Tor network and run
separately. Protocol references are RFC 8446 (TLS 1.3), RFC 7250 (raw public keys),
RFC 8410 (Ed25519 public-key encoding), and Rustls's X25519MLKEM768 implementation.
