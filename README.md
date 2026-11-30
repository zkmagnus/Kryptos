Kryptos implements shielded note transfers with Halo2 proofs and Pallas
ephemeral key agreement for ChaCha20-Poly1305 note encryption. The proof
system, encryption and spending authorization use classical cryptography. Network parameters are provisional and no
public bootstrap peers are built in.

Networking is Tor-only, with Arti 0.48.0 embedded in the binary. Peer and remote
control endpoints must be valid v3 `.onion` services. The application has no direct
transport, local DNS fallback, SOCKS dependency, or external Tor daemon. Local
RPC uses the explicitly restricted `127.0.0.1` binder; P2P streams are accepted
directly by the onion service. Preserve `<datadir>/tor/state` when backing up the
node because it contains the service identity. See the
[networking design](docs/networking/tor-only-networking.md) for isolation and service limits.

Online mining waits for Tor, at least one authenticated outbound peer, completed
initial synchronization, and five seconds of stable readiness. Every online
mining node must establish a valid peer before it can mine.
See [mining readiness](docs/guides/mining-readiness.md) for configuration and
[block propagation measurements](docs/reports/block-propagation.md) for measured results
and the limits of the 120-second mainnet target.

## Build from source

See [BUILD.md](BUILD.md) for step-by-step prerequisites, offline builds,
portable binaries, tests, Docker packaging, and troubleshooting.

`Cargo.lock` is committed, and Rust dependency sources are checked in under `vendor/`.
Cargo uses these local sources offline; a normal build needs only this checkout,
the pinned Rust toolchain, and the native prerequisites below.

```sh
git clone https://github.com/zkmagnus/Kryptos.git
cd Kryptos
```

`DEPENDENCY_REV` records the reviewed upstream snapshot used for dependency
maintenance and the Halo2 backend comparison. Preparing a sibling dependency
checkout is a maintenance task; see
[dependency maintenance](docs/development/dependency-maintenance.md).

Install Rust through rustup; `rust-toolchain.toml` pins Rust 1.100.0, the
workspace's minimum version. Native build prerequisites are:

| Platform | Prerequisites |
| --- | --- |
| Linux x86_64 / aarch64 | C/C++ compiler, CMake, pkg-config, OpenSSL/SQLite/compression development packages |
| macOS Intel / Apple Silicon | Xcode Command Line Tools, CMake, pkg-config, SQLite |
| Windows x86_64 MSVC | MSVC Build Tools with Desktop C++, CMake, native SQLite libraries |

```sh
cargo build --release --locked --offline
```

The `runtime` package in `crates/runtime/` produces one binary, `kryptos`.
Local wallet scanning uses `kryptos scan`; the authenticated stdin/stdout wallet
service uses `kryptos wallet-api`. The package is the default workspace member,
so root-level Cargo commands build the executable.

Local builds target the current CPU by default. For a generic or cross-target
artifact, override the local flags explicitly, for example
`RUSTFLAGS="" cargo build --release --locked` on POSIX shells. PowerShell:
`$env:RUSTFLAGS = "-C target-cpu=x86-64"` before building for Windows x86_64.
`CARGO_ENCODED_RUSTFLAGS` takes precedence over these settings; clear it first.
See [Build From Source](docs/guides/operations.md#build-from-source) for installation
details, cross-builds, and the release profile trade-offs. The lockfile is
committed and Cargo uses the checked-in `vendor/` sources offline.

Follow the [operations guide](docs/guides/operations.md) for a two-node test network
over Tor, wallet recovery, and public-network readiness requirements.

Each receiving address uses wire format `version(1) || d || pk_d || ek_d`: a
diversifier, its Pallas ownership key, and a separate Pallas encryption
key. The ownership and payload-encryption keys serve separate purposes. See the
[diversified address design](docs/wallet/diversified-addresses.md). Scanning
a payment to the active address atomically selects the next address by default;
automatic receipt rotation can be disabled per wallet, and previously issued
diversified addresses remain scannable. A full wallet export can be recovered
with `restorewallet`, preserving address reservations and local state; see
[backup and restoration](docs/wallet/wallet-backup.md).
Wallet exports currently contain plaintext secrets. The selected reorganization
limit is 50 blocks on both networks; [compatibility notes](docs/development/release-hardening.md)
explain why chain databases built with previous limits require a fresh sync.

Repository [CI](.github/workflows/ci.yml) checks formatting, builds, tests, and
dependency advisories. Validation limits and public-release requirements are
listed in the operations guide. See [CONTRIBUTING.md](CONTRIBUTING.md) for protocol review
requirements and [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## Node control

The node exposes one authenticated, line-oriented control endpoint. The CLI
uses it for status, wallet synchronization, and transaction submission; local
connections bind to `127.0.0.1`, while remote connections use the node's onion
service. The token is stored in `rpc.token`.

See the [API data reference](docs/api/api-data.md) and its
[JSON command catalog](docs/api/api-data.json) for requests, response fields,
payload decoding, and connection limits.

Address activity is shielded: public block data does not reveal which address
received a note or its value. Use the corresponding full viewing key and
its explicitly configured address range to derive receiving keys and scan
activity. Full viewing keys do not grant spending authority.

## Documentation

Browse the [documentation index](docs/README.md) for operating guides, API
references, protocol notes, designs, and validation reports.
