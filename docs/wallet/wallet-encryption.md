# Wallet database encryption

New wallets and wallets restored from current JSON backups require a nonempty
password. The CLI asks for it without echo and confirms a new password before
creation or restoration. Other wallet CLI commands and mining with a wallet
prompt for its existing password. The [wallet API](../api/wallet-api.md) receives
an `unlock` control frame on its private input pipe after token authentication;
it does not prompt on the terminal. Passwords are not command arguments,
configuration values or JSON-RPC parameters. Losing the password
requires recovery from a seed with its address range, or a trusted JSON backup.
No password-change command is implemented yet.

## Full viewing keys and watch-only wallets

An encrypted spending wallet stores its spending key; the full viewing key is
derived when it opens. `export-view-key` writes a separate plaintext bundle
containing the full viewing key, network identity, allocated address range and
current receive index. It does not export the spending key:

```sh
target/release/kryptos export-view-key --wallet wallet.dat --out wallet.view.json
target/release/kryptos import-view-key --view-key wallet.view.json \
  --wallet wallet-watch.redb
```

The imported wallet is encrypted with its own password, can scan and show
activity, and cannot send or retry payments. It scans from genesis for the
exported address range. Re-export the key after allocating additional addresses
if the watch-only copy must include those addresses. A full viewing key is
privacy-sensitive: anyone with it can derive the wallet's addresses and inspect
its incoming activity, even though it cannot authorize a spend. Protect the
plaintext bundle like private wallet data.

The chain has not launched. Only the current encrypted database format is
accepted: there is no plaintext wallet conversion command, automatic schema
migration or support for older development wallets. Create a fresh wallet for
this format. Current logical JSON backups remain an explicit restoration path,
not a conversion utility for old database files.

## Storage format

The complete redb byte stream is encrypted, including spending keys, capsules,
labels, operation history, witness data and metadata. No plaintext database is
staged on disk. The backend uses Argon2id version 0x13 to derive a 32-byte key
from the password and a fresh 16-byte salt. KDF profile 1 fixes the production
parameters at 65,536 KiB memory, three iterations and four lanes; files cannot
select unbounded KDF costs. XChaCha20-Poly1305 encrypts each record with a fresh
random 24-byte nonce and a 16-byte authentication tag. Integer fields use little
endian encoding.

The file starts with a 12,288-byte header in three aligned 4,096-byte blocks.
The immutable format fields and the two mutable length slots each occupy their
own block:

| Offset | Bytes | Content |
| --- | --- | --- |
| 0 | 8 | Magic `KRYWAL01` |
| 8 | 4 | Format version 1 |
| 12 | 4 | KDF profile 1 |
| 16 | 16 | Random salt |
| 32 | 24 | Password verifier nonce |
| 56 | 32 | Encrypted 16-byte verifier and tag |
| 88 | 4,008 | Reserved zero bytes |
| 4,096 | 56 | Logical-length slot 0 |
| 4,152 | 4,040 | Reserved zero bytes |
| 8,192 | 56 | Logical-length slot 1 |
| 8,248 | 4,040 | Reserved zero bytes |

The verifier plaintext is `kw-wallet-key-v1`; its associated data is the first
32 header bytes followed by `Kryptos wallet password verifier v1`. Wrong
passwords and a damaged verifier fail before opening the database. Unknown
versions, profiles or nonzero reserved bytes are rejected.

Each logical-length slot contains a generation (8 bytes), nonce (24 bytes), and
encrypted logical length (8 bytes plus tag). Associated data includes the first
32 header bytes, `lengthv1`, the slot number (1 byte), and generation (8 bytes).
Opening selects the authenticated slot with the greatest generation. Length
updates alternate slots and synchronize their writes. A length that references
physically missing records is rejected; after a completed shrink, damaging the
newest length slot can therefore make the file unreadable rather than recover
the older, longer length.

Each 4,048-byte logical page has two physical 4,096-byte records. A record
contains a generation (8 bytes), nonce (24 bytes), and encrypted page plus tag
(4,064 bytes). Associated data is the first 32 header bytes followed by the page
index (8 bytes), slot number (1 byte), and generation (8 bytes). Reads select the
valid record with the greatest generation. Writes preserve the previous durable
record while writing its alternate, so an interrupted record write can fall
back to a complete copy. Record boundaries and header-block separation prevent
the alternative copies from sharing a 4,096-byte disk sector.
Pages are authenticated on access: a damaged newest record falls back to the
surviving authenticated copy, while two invalid copies fail the read. redb
retains responsibility for transaction validation and recovery above this
byte-storage layer.

Unit tests use a separate profile `0x80000001` with reduced KDF costs; production
builds reject that profile. Test fixtures are incompatible with installed
wallets.

## Scope and failure behavior

Encryption protects stored contents against disclosure and authenticates stored
records, with recovery from a surviving previous copy as described above. It
does not hide the approximate database size or disk write patterns, prevent
replacement with an older valid snapshot, protect an unlocked
process's memory, or provide secure deletion of previously written files.
Password buffers and temporary decrypted pages use zeroization; redb still
caches decrypted data while the wallet is unlocked. Dual page records use
approximately twice the space of the logical database. Its 4,048-byte logical
pages can overlap redb writes and require additional synchronization, trading
write throughput for retention of a durable page copy. An exclusive file lock
is acquired before reading or creating the header and held for the database
lifetime, preventing concurrent updates by other processes. Unix wallet files are
restricted to owner read/write; other systems retain their filesystem ACLs.

The [JSON backup](wallet-backup.md) is deliberately plaintext and contains the
spending key. The installed wallet password does not protect exported JSON.
Restoration builds and validates a new encrypted database privately, then
publishes it without overwriting an existing destination. Exported backups
must still be protected and checked by restoring and comparing their identity
and local state. Neither local authentication nor restore consistency checks
establish that a backup's chain history is canonical; synchronize before
spending.
