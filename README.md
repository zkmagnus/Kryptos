Kryptos implements shielded capsule transfers with Halo2 proofs and ML-KEM capsule
payload encryption. ML-KEM does not make the proof system or spending
authorization fully post-quantum. Network parameters are provisional and no
public bootstrap peers are built in.

Networking is Tor-only, with Arti 0.48.0 embedded in the binary. Peer and remote
control endpoints must be valid v3 `.onion` services. The application has no direct
transport, local DNS fallback, SOCKS dependency, or external Tor daemon. Local
RPC uses the explicitly restricted `127.0.0.1` binder; P2P streams are accepted
directly by the onion service. Preserve `<datadir>/tor/state` when backing up the
node because it contains the service identity. See the
[networking design](docs/networking/tor-only-networking.md) for isolation and service limits.

Online mining waits for Tor, at least one authenticated outbound peer, completed
initial synchronization, and five seconds of stable readiness. The first node
of a new chain must explicitly use `--bootstrap-mining` to mine without peers.
See [mining readiness](docs/guides/mining-readiness.md) for configuration and
[block propagation measurements](docs/reports/block-propagation.md) for measured results
and the limits of the 120-second mainnet target.

## Build from source

See [BUILD.md](BUILD.md) for step-by-step prerequisites, offline builds,
portable binaries, tests, Docker packaging, and troubleshooting.

Cargo sources come from the independent
[kryptos-dependency](https://github.com/zkmagnus/kryptos-dependency) repository,
checked out as `../dependency/` next to Kryptos. `DEPENDENCY_REV` records the
reviewed source commit. For a fresh checkout:

```sh
git clone https://github.com/zkmagnus/Kryptos.git
cd Kryptos
python3 scripts/setup_dependencies.py
```

The setup script clones the pinned snapshot when needed and prepares registry
packages under `../dependency/registry/` and the local RandomX path patch under
`../dependency/patches/randomx-bindings-sys/`. It also normalizes older flat
snapshots into this layout without changing package source contents. For an
existing prepared checkout, verify the revision and layout without network
access:

```sh
python3 scripts/setup_dependencies.py --check
```

Use `python3 scripts/setup_dependencies.py --update` to explicitly update a
clean dependency checkout after changing `DEPENDENCY_REV`. Node, dependency,
and optional GUI repositories have separate Git histories and commits; see
[contribution workflow](CONTRIBUTING.md#working-with-the-separate-repositories).

Install Rust through rustup; `rust-toolchain.toml` pins Rust 1.100.0, the
workspace's minimum version. Native build prerequisites are:

| Platform | Prerequisites |
| --- | --- |
| Linux x86_64 / aarch64 | C/C++ compiler, CMake, Clang/libclang, pkg-config, OpenSSL/SQLite/compression development packages |
| macOS Intel / Apple Silicon | Xcode Command Line Tools, CMake, LLVM/libclang, pkg-config, SQLite |
| Windows x86_64 MSVC | MSVC Build Tools with Desktop C++, CMake, LLVM/libclang, native SQLite libraries |

```sh
cargo build --release --locked
```

Local builds target the current CPU by default. For a generic or cross-target
artifact, override the local flags explicitly, for example
`RUSTFLAGS="" cargo build --release --locked` on POSIX shells. PowerShell:
`$env:RUSTFLAGS = "-C target-cpu=x86-64"` before building for Windows x86_64.
`CARGO_ENCODED_RUSTFLAGS` takes precedence over these settings; clear it first.
See [Build From Source](docs/guides/operations.md#build-from-source) for installation
details, cross-builds, and the release profile trade-offs. The lockfile is
committed and Cargo uses the prepared `../dependency/` sources offline.

Follow the [operations guide](docs/guides/operations.md) for a two-node test network
over Tor, wallet recovery, and public-network readiness requirements.

Each receiving address contains a diversifier, its Pallas transmission key,
and a separate ML-KEM-768 encapsulation key (`d || pk_d || ek`). Pallas keys
establish capsule ownership; ML-KEM protects the encrypted payload. See the
[diversified address design](docs/wallet/diversified-ml-kem-addresses.md). Scanning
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
received a capsule or its value. Use the corresponding full viewing key and
its explicitly configured address range to derive receiving keys and scan
activity. Full viewing keys do not grant spending authority.

## Documentation

Browse the [documentation index](docs/README.md) for operating guides, API
references, protocol notes, designs, and validation reports.
