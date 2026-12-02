# Public constant usage audit

Audit date: 2026-11-27. Scope: every explicit `pub const` and `pub(crate) const`
declaration in the eight workspace crates, including associated constants, wire
tags and fixed circuit tables. `const fn`, private constants, and constants
generated inside dependency macros are outside this inventory.

The current tree contains **226 declarations: 218 with production consumers,
6 used only by tests, and 2 with no source consumer**. Seven declarations use
`pub(crate)`; the other 219 use `pub`. Public visibility alone does not establish
an external consumer or make the compiler report unused exports.

The audit starts from source references, excludes declarations, imports,
comments and strings, separates test modules/integration tests from production,
and resolves symbols with shared names by module/type. The table gives one
representative consumer per declaration, rather than a raw name-match count.
Compile-time array lengths, type arguments, aliases, defaults and rules-digest
inputs count as production uses. This establishes references in the inspected
source tree; it does not prove which paths execute on a running network or that
an unknown external crate does not use an exported API.

## Requested transaction and block constants

| Constant | Result | Role |
| --- | --- | --- |
| `protocol::consensus::TX_VERSION` | Keep | Written by transaction constructors and checked by canonical parsing and transaction validation; included in the consensus rules digest. |
| `protocol::consensus::TRANSFER_KIND` | Keep | Identifies transfer construction/validation and excludes coinbase rules; included in the rules digest. |
| `protocol::consensus::COINBASE_KIND` | Keep | Identifies coinbase construction and enforces its position at block index zero; included in the rules digest. |
| `protocol::consensus::BLOCK_VERSION` | Keep | Chooses/validates the only supported header layout, mining headers, history commitments and receipts; included in the rules digest. |
| `protocol::consensus::MAX_BLOCK_SIZE` | Keep | The single configured canonical block budget: 5 MiB including header and body. |
| `protocol::consensus::MAX_BLOCK_TRANSACTIONS` | Removed | Former independent 512-entry parser/auxiliary-list cap. Parser, proof, relay and mining bounds now derive from `MAX_BLOCK_SIZE` and the canonical transaction/action sizes via `max_block_transactions()` and `max_block_actions()`. |

These version and kind constants constrain accepted bytes and transaction
meaning. A value of `0` or `1` does not make them unused or interchangeable.
Removing their declarations without replacing all validation and encoding uses
would break the implementation.

## Declarations with no source consumer

| Constant | Declaration | Finding |
| --- | --- | --- |
| `crypto::hash::ENCRYPTION_SEED` | [hash.rs:49](../../crates/crypto/src/hash.rs#L49) | Unreferenced hash-domain declaration. The implemented per-address derivations use `ENCRYPTION_ADDRESS_SEED` and `ENCRYPTION_ADDRESS_SEED_V2`. |
| `protocol::header_tree::HEADER_FRONTIER_MAX_LEN` | [header_tree.rs:21](../../crates/protocol/src/header_tree.rs#L21) | Unused encoded-length formula. Frontier parsing is bounded through validated count/capacity and fixed-depth peak storage instead. |

These two remain cleanup candidates. The two unused adapter `API_VERSION`
constants and the unused `BACKEND` constant were removed when the circuit/proof
facades were consolidated into `circuit`. The actively checked JSON API version
remains `runtime::api::API_VERSION`.

## Constants used only by tests

| Constant | Purpose |
| --- | --- |
| `circuit::action::rows::COUNT` | Checks the ten public-input rows; synthesis uses the named row indices and the instance vector's length. |
| `protocol::header_tree::HEADER_MERKLE_PATH_MAX_LEN` | Checks an encoded path's maximum size; production decoding derives bounds from tree depth and peak structure. |
| `crypto::poseidon::MERKLE_INPUTS` | Tests distinct hash input lengths; production `merkle_node` infers its two-element input array length. |
| `protocol::amount::RawCoin::MAX` | Exercises amount, fee and issuance overflow boundaries. |
| `chain::target::ChainWork::MAX` | Exercises cumulative-work overflow, including an integration test. |
| `chain::target::Target::MAX` | Exercises target/work boundaries and the initial PoW-limit ratio. |

Tests-only use is still a real use. These helpers support explicit boundary
checks; retain them or deliberately narrow their API in a later cleanup.

## Complete current inventory

`Production` includes direct runtime logic and compile-time/digest consumers.
`Tests only` and `Declaration only` have the meanings above. Names are qualified
to distinguish associated `MAX`/`ZERO`, the snapshot wire
tag from its hash domain, and aliases for the Poseidon parameters.

### protocol (39)

| Declaration | Status | Representative consumer / test evidence |
| --- | --- | --- |
| [protocol::action::ACTION_BODY_LEN](../../crates/protocol/src/action.rs#L20) | Production | [pruned_body.rs:58](../../crates/storage/src/pruned_body.rs#L58) |
| [protocol::action::ACTION_LEN](../../crates/protocol/src/action.rs#L22) | Production | [block.rs:141](../../crates/protocol/src/block.rs#L141) |
| [protocol::address::ADDRESS_LEN](../../crates/protocol/src/address.rs#L45) | Production | [address.rs:120](../../crates/protocol/src/address.rs#L120) |
| [protocol::amount::DECIMAL](../../crates/protocol/src/amount.rs#L9) | Production | [chain.rs:642](../../crates/chain/src/chain.rs#L642) |
| [protocol::amount::RAWCOIN](../../crates/protocol/src/amount.rs#L11) | Production | [consensus.rs:46](../../crates/protocol/src/consensus.rs#L46) |
| [protocol::amount::RawCoin::ZERO](../../crates/protocol/src/amount.rs#L19) | Production | [consensus.rs:58](../../crates/protocol/src/consensus.rs#L58) |
| [protocol::amount::RawCoin::MAX](../../crates/protocol/src/amount.rs#L21) | Tests only | [amount.rs:175](../../crates/protocol/src/amount.rs#L175) |
| [protocol::amount::ValueSum::ZERO](../../crates/protocol/src/amount.rs#L94) | Production | [amount.rs:111](../../crates/protocol/src/amount.rs#L111) |
| [protocol::block::BlockHash::ZERO](../../crates/protocol/src/block.rs#L32) | Production | [genesis.rs:19](../../crates/chain/src/genesis.rs#L19) |
| [protocol::block::HEADER_LEN_V1](../../crates/protocol/src/block.rs#L116) | Production | [block.rs:119](../../crates/protocol/src/block.rs#L119) |
| [protocol::block::HEADER_LEN](../../crates/protocol/src/block.rs#L119) | Production | [message.rs:314](../../crates/p2p/src/message.rs#L314) |
| [protocol::body_tree::BODY_CHUNK_SIZE](../../crates/protocol/src/body_tree.rs#L16) | Production | [block.rs:315](../../crates/protocol/src/block.rs#L315) |
| [protocol::body_tree::BODY_TREE_VERSION](../../crates/protocol/src/body_tree.rs#L18) | Production | [chain.rs:615](../../crates/chain/src/chain.rs#L615) |
| [protocol::note::RANDOM_SEED_LEN](../../crates/protocol/src/note.rs#L38) | Production | [encryption.rs:28](../../crates/protocol/src/encryption.rs#L28) |
| [protocol::consensus::TX_VERSION](../../crates/protocol/src/consensus.rs#L9) | Production | [transaction.rs:123](../../crates/protocol/src/transaction.rs#L123) |
| [protocol::consensus::TRANSFER_KIND](../../crates/protocol/src/consensus.rs#L11) | Production | [validate.rs:38](../../crates/protocol/src/validate.rs#L38) |
| [protocol::consensus::COINBASE_KIND](../../crates/protocol/src/consensus.rs#L13) | Production | [validate.rs:465](../../crates/chain/src/validate.rs#L465) |
| [protocol::consensus::BLOCK_VERSION](../../crates/protocol/src/consensus.rs#L16) | Production | [block.rs:308](../../crates/protocol/src/block.rs#L308) |
| [protocol::consensus::POW_SOLUTION_LEN](../../crates/protocol/src/consensus.rs#L40) | Production | [block.rs:59](../../crates/protocol/src/block.rs#L59) |
| [protocol::consensus::MAX_BLOCK_SIZE](../../crates/protocol/src/consensus.rs#L43) | Production | [block.rs:372](../../crates/protocol/src/block.rs#L372) |
| [protocol::consensus::INITIAL_EMISSION](../../crates/protocol/src/consensus.rs#L46) | Production | [consensus.rs:63](../../crates/protocol/src/consensus.rs#L63) |
| [protocol::consensus::TAIL_EMISSION](../../crates/protocol/src/consensus.rs#L48) | Production | [consensus.rs:61](../../crates/protocol/src/consensus.rs#L61) |
| [protocol::consensus::TAIL_HEIGHT](../../crates/protocol/src/consensus.rs#L50) | Production | [fee.rs:35](../../crates/protocol/src/fee.rs#L35) |
| [protocol::consensus::TARGET_MINED](../../crates/protocol/src/consensus.rs#L52) | Production | [chain.rs:647](../../crates/chain/src/chain.rs#L647) |
| [protocol::consensus::ACTION_CLASSES](../../crates/protocol/src/consensus.rs#L80) | Production | [message.rs:487](../../crates/p2p/src/message.rs#L487) |
| [protocol::consensus::MAX_ACTIONS](../../crates/protocol/src/consensus.rs#L83) | Production | [message.rs:329](../../crates/p2p/src/message.rs#L329) |
| [protocol::encryption::ENCRYPTED_NOTE_VERSION](../../crates/protocol/src/encryption.rs#L25) | Production | [encryption.rs:69](../../crates/protocol/src/encryption.rs#L69) |
| [protocol::encryption::NOTE_PLAINTEXT_LEN](../../crates/protocol/src/encryption.rs#L28) | Production | [encryption.rs:30](../../crates/protocol/src/encryption.rs#L30) |
| [protocol::encryption::NOTE_CIPHERTEXT_LEN](../../crates/protocol/src/encryption.rs#L30) | Production | [encryption.rs:32](../../crates/protocol/src/encryption.rs#L32) |
| [protocol::encryption::ENCRYPTED_NOTE_LEN](../../crates/protocol/src/encryption.rs#L32) | Production | [action.rs:20](../../crates/protocol/src/action.rs#L20) |
| [protocol::encryption::COMPACT_NOTE_LEAD](../../crates/protocol/src/encryption.rs#L35) | Production | [compact.rs:31](../../crates/protocol/src/compact.rs#L31) |
| [protocol::fee::FEE_PER_BYTE](../../crates/protocol/src/fee.rs#L8) | Production | [fee.rs:13](../../crates/protocol/src/fee.rs#L13) |
| [protocol::header_tree::HEADER_TREE_DEPTH](../../crates/protocol/src/header_tree.rs#L15) | Production | [header_tree.rs:19](../../crates/protocol/src/header_tree.rs#L19) |
| [protocol::header_tree::HEADER_TREE_COMMITMENT_VERSION](../../crates/protocol/src/header_tree.rs#L17) | Production | [chain.rs:616](../../crates/chain/src/chain.rs#L616) |
| [protocol::header_tree::HEADER_TREE_CAPACITY](../../crates/protocol/src/header_tree.rs#L19) | Production | [header_tree.rs:51](../../crates/protocol/src/header_tree.rs#L51) |
| [protocol::header_tree::HEADER_FRONTIER_MAX_LEN](../../crates/protocol/src/header_tree.rs#L21) | Declaration only | No source consumer found. |
| [protocol::header_tree::HEADER_MERKLE_PATH_MAX_LEN](../../crates/protocol/src/header_tree.rs#L23) | Tests only | [header_tree.rs:611](../../crates/protocol/src/header_tree.rs#L611) |
| [protocol::state::STATE_COMMITMENT_VERSION](../../crates/protocol/src/state.rs#L8) | Production | [state.rs:31](../../crates/protocol/src/state.rs#L31) |
| [protocol::transaction::TRANSACTION_HEADER_LEN](../../crates/protocol/src/transaction.rs#L36) | Production | [message.rs:314](../../crates/p2p/src/message.rs#L314) |

### crypto (51)

| Declaration | Status | Representative consumer / test evidence |
| --- | --- | --- |
| [crypto::curve::Generator::ALL](../../crates/crypto/src/curve.rs#L44) | Production | [curve.rs:61](../../crates/crypto/src/curve.rs#L61) |
| [crypto::diversifier::DIVERSIFIER_KEY_LEN](../../crates/crypto/src/diversifier.rs#L18) | Production | [diversifier.rs:69](../../crates/crypto/src/diversifier.rs#L69) |
| [crypto::diversifier::DiversifierIndex::ZERO](../../crates/crypto/src/diversifier.rs#L29) | Production | [keys.rs:195](../../crates/wallet/src/keys.rs#L195) |
| [crypto::encoding::ENCODED_LEN](../../crates/crypto/src/encoding.rs#L14) | Production | [compact.rs:118](../../crates/protocol/src/compact.rs#L118) |
| [crypto::encryption::ENCRYPTION_KEY_LEN](../../crates/crypto/src/encryption.rs#L36) | Production | [address.rs:45](../../crates/protocol/src/address.rs#L45) |
| [crypto::encryption::ENCRYPTION_SEED_LEN](../../crates/crypto/src/encryption.rs#L38) | Production | [keys.rs:62](../../crates/crypto/src/keys.rs#L62) |
| [crypto::encryption::ENCRYPTION_CIPHERTEXT_LEN](../../crates/crypto/src/encryption.rs#L40) | Production | [compact.rs:45](../../crates/protocol/src/compact.rs#L45) |
| [crypto::encryption::ENCRYPTION_SHARED_SECRET_LEN](../../crates/crypto/src/encryption.rs#L42) | Production | [encryption.rs:59](../../crates/crypto/src/encryption.rs#L59) |
| [crypto::encryption::TAG_LEN](../../crates/crypto/src/encryption.rs#L389) | Production | [encryption.rs:223](../../crates/crypto/src/encryption.rs#L223) |
| [crypto::encryption::SYMMETRIC_KEY_LEN](../../crates/crypto/src/encryption.rs#L391) | Production | [encryption.rs:485](../../crates/crypto/src/encryption.rs#L485) |
| [crypto::hash::PERSONALIZATION_LEN](../../crates/crypto/src/hash.rs#L11) | Production | [hash.rs:24](../../crates/crypto/src/hash.rs#L24) |
| [crypto::hash::WIDE_OUTPUT_LEN](../../crates/crypto/src/hash.rs#L14) | Production | [note.rs:67](../../crates/protocol/src/note.rs#L67) |
| [crypto::hash::SHORT_OUTPUT_LEN](../../crates/crypto/src/hash.rs#L17) | Production | [block.rs:28](../../crates/protocol/src/block.rs#L28) |
| [crypto::hash::PRF_EXPAND](../../crates/crypto/src/hash.rs#L34) | Production | [hash.rs:126](../../crates/crypto/src/hash.rs#L126) |
| [crypto::hash::NOTE_COMMITMENT_KDF](../../crates/crypto/src/hash.rs#L37) | Production | [encryption.rs:193](../../crates/crypto/src/encryption.rs#L193) |
| [crypto::hash::NOTE_KDF](../../crates/crypto/src/hash.rs#L40) | Production | [encryption.rs:200](../../crates/crypto/src/encryption.rs#L200) |
| [crypto::hash::DK](../../crates/crypto/src/hash.rs#L43) | Production | [keys.rs:481](../../crates/crypto/src/keys.rs#L481) |
| [crypto::hash::DK_V2](../../crates/crypto/src/hash.rs#L46) | Production | [keys.rs:490](../../crates/crypto/src/keys.rs#L490) |
| [crypto::hash::ENCRYPTION_SEED](../../crates/crypto/src/hash.rs#L49) | Declaration only | No source consumer found. |
| [crypto::hash::ENCRYPTION_ADDRESS_SEED](../../crates/crypto/src/hash.rs#L52) | Production | [keys.rs:436](../../crates/crypto/src/keys.rs#L436) |
| [crypto::hash::ENCRYPTION_ADDRESS_SEED_V2](../../crates/crypto/src/hash.rs#L55) | Production | [keys.rs:42](../../crates/crypto/src/keys.rs#L42) |
| [crypto::hash::KRYPTOS_HD_MASTER](../../crates/crypto/src/hash.rs#L58) | Production | [kryptos_hd.rs:79](../../crates/crypto/src/kryptos_hd.rs#L79) |
| [crypto::hash::TXID](../../crates/crypto/src/hash.rs#L61) | Production | [transaction.rs:339](../../crates/protocol/src/transaction.rs#L339) |
| [crypto::hash::SIGHASH](../../crates/crypto/src/hash.rs#L64) | Production | [transaction.rs:345](../../crates/protocol/src/transaction.rs#L345) |
| [crypto::hash::PIN](../../crates/crypto/src/hash.rs#L67) | Production | [keys.rs:158](../../crates/wallet/src/keys.rs#L158) |
| [crypto::hash::BLOCK_HASH](../../crates/crypto/src/hash.rs#L70) | Production | [block.rs:160](../../crates/protocol/src/block.rs#L160) |
| [crypto::hash::BLOCK_TRANSITION](../../crates/crypto/src/hash.rs#L73) | Production | [block.rs:172](../../crates/protocol/src/block.rs#L172) |
| [crypto::hash::TX_ROOT](../../crates/crypto/src/hash.rs#L76) | Production | [tx_tree.rs:54](../../crates/protocol/src/tx_tree.rs#L54) |
| [crypto::hash::BLOCK_BODY](../../crates/crypto/src/hash.rs#L79) | Production | [body_tree.rs:300](../../crates/protocol/src/body_tree.rs#L300) |
| [crypto::hash::HEADER_TREE](../../crates/crypto/src/hash.rs#L82) | Production | [header_tree.rs:38](../../crates/protocol/src/header_tree.rs#L38) |
| [crypto::hash::SNAPSHOT_CHUNK](../../crates/crypto/src/hash.rs#L85) | Production | [snapshot.rs:13](../../crates/p2p/src/snapshot.rs#L13) |
| [crypto::hash::SNAPSHOT_PAYLOAD](../../crates/crypto/src/hash.rs#L88) | Production | [snapshot.rs:25](../../crates/p2p/src/snapshot.rs#L25) |
| [crypto::hash::SNAPSHOT_ID](../../crates/crypto/src/hash.rs#L91) | Production | [node.rs:2167](../../crates/runtime/src/node.rs#L2167) |
| [crypto::hash::RULES](../../crates/crypto/src/hash.rs#L94) | Production | [chain.rs:688](../../crates/chain/src/chain.rs#L688) |
| [crypto::hash::ADDRESS_CHECKSUM](../../crates/crypto/src/hash.rs#L97) | Production | [address.rs:150](../../crates/protocol/src/address.rs#L150) |
| [crypto::keys::SPENDING_KEY_LEN](../../crates/crypto/src/keys.rs#L49) | Production | [kryptos_hd.rs:93](../../crates/crypto/src/kryptos_hd.rs#L93) |
| [crypto::keys::DIVERSIFIER_LEN](../../crates/crypto/src/keys.rs#L51) | Production | [encryption.rs:28](../../crates/protocol/src/encryption.rs#L28) |
| [crypto::keys::FULL_VIEWING_KEY_LEN](../../crates/crypto/src/keys.rs#L351) | Production | [keys.rs:381](../../crates/crypto/src/keys.rs#L381) |
| [crypto::kryptos_hd::MIN_SEED_LEN](../../crates/crypto/src/kryptos_hd.rs#L20) | Production | [kryptos_hd.rs:75](../../crates/crypto/src/kryptos_hd.rs#L75) |
| [crypto::kryptos_hd::MAX_SEED_LEN](../../crates/crypto/src/kryptos_hd.rs#L22) | Production | [kryptos_hd.rs:75](../../crates/crypto/src/kryptos_hd.rs#L75) |
| [crypto::kryptos_hd::PURPOSE](../../crates/crypto/src/kryptos_hd.rs#L24) | Production | [kryptos_hd.rs:118](../../crates/crypto/src/kryptos_hd.rs#L118) |
| [crypto::kryptos_hd::COIN_TYPE](../../crates/crypto/src/kryptos_hd.rs#L26) | Production | [kryptos_hd.rs:119](../../crates/crypto/src/kryptos_hd.rs#L119) |
| [crypto::merkle::MERKLE_DEPTH](../../crates/crypto/src/merkle.rs#L21) | Production | [tree.rs:16](../../crates/storage/src/tree.rs#L16) |
| [crypto::merkle::EMPTY_LEAF](../../crates/crypto/src/merkle.rs#L24) | Production | [tree.rs:459](../../crates/wallet/src/tree.rs#L459) |
| [crypto::poseidon::WIDTH](../../crates/crypto/src/poseidon.rs#L15) | Production | [poseidon.rs:30](../../crates/crypto/src/poseidon.rs#L30) |
| [crypto::poseidon::RATE](../../crates/crypto/src/poseidon.rs#L17) | Production | [poseidon.rs:30](../../crates/crypto/src/poseidon.rs#L30) |
| [crypto::poseidon::MERKLE_INPUTS](../../crates/crypto/src/poseidon.rs#L20) | Tests only | [poseidon.rs:102](../../crates/crypto/src/poseidon.rs#L102) |
| [crypto::poseidon::IVK_INPUTS](../../crates/crypto/src/poseidon.rs#L22) | Production | [gadgets/note.rs:218](../../crates/circuit/src/gadgets/note.rs#L218) |
| [crypto::poseidon::NULLIFIER_INPUTS](../../crates/crypto/src/poseidon.rs#L24) | Production | [gadgets/note.rs:195](../../crates/circuit/src/gadgets/note.rs#L195) |
| [crypto::poseidon::NOTE_COMMIT_INPUTS](../../crates/crypto/src/poseidon.rs#L26) | Production | [gadgets/note.rs:163](../../crates/circuit/src/gadgets/note.rs#L163) |
| [crypto::signature::SIGNATURE_LEN](../../crates/crypto/src/signature.rs#L32) | Production | [pruned_body.rs:61](../../crates/storage/src/pruned_body.rs#L61) |

### circuit (26)

| Declaration | Status | Representative consumer / test evidence |
| --- | --- | --- |
| [circuit::action::rows::ANCHOR](../../crates/circuit/src/action.rs#L31) | Production | [action.rs:385](../../crates/circuit/src/action.rs#L385) |
| [circuit::action::rows::NULLIFIER](../../crates/circuit/src/action.rs#L33) | Production | [action.rs:423](../../crates/circuit/src/action.rs#L423) |
| [circuit::action::rows::RK_X](../../crates/circuit/src/action.rs#L35) | Production | [action.rs:448](../../crates/circuit/src/action.rs#L448) |
| [circuit::action::rows::RK_Y](../../crates/circuit/src/action.rs#L37) | Production | [action.rs:448](../../crates/circuit/src/action.rs#L448) |
| [circuit::action::rows::CMX](../../crates/circuit/src/action.rs#L39) | Production | [action.rs:474](../../crates/circuit/src/action.rs#L474) |
| [circuit::action::rows::CV_X](../../crates/circuit/src/action.rs#L41) | Production | [action.rs:512](../../crates/circuit/src/action.rs#L512) |
| [circuit::action::rows::CV_Y](../../crates/circuit/src/action.rs#L43) | Production | [action.rs:512](../../crates/circuit/src/action.rs#L512) |
| [circuit::action::rows::NET_TOTAL_X](../../crates/circuit/src/action.rs#L45) | Production | [action.rs:556](../../crates/circuit/src/action.rs#L556) |
| [circuit::action::rows::NET_TOTAL_Y](../../crates/circuit/src/action.rs#L47) | Production | [action.rs:557](../../crates/circuit/src/action.rs#L557) |
| [circuit::action::rows::NET_SIGN](../../crates/circuit/src/action.rs#L49) | Production | [action.rs:525](../../crates/circuit/src/action.rs#L525) |
| [circuit::action::rows::COUNT](../../crates/circuit/src/action.rs#L51) | Tests only | [action.rs:668](../../crates/circuit/src/action.rs#L668) |
| [circuit::action::K](../../crates/circuit/src/action.rs#L55) | Production | [proof.rs:21](../../crates/circuit/src/proof.rs#L21) |
| [circuit::constants::SPEND_AUTH_Z](../../crates/circuit/src/constants/tables.rs#L7) | Production | [gadgets/ecc.rs:67](../../crates/circuit/src/gadgets/ecc.rs#L67) |
| [circuit::constants::SPEND_AUTH_U](../../crates/circuit/src/constants/tables.rs#L18) | Production | [gadgets/ecc.rs:60](../../crates/circuit/src/gadgets/ecc.rs#L60) |
| [circuit::constants::VALUE_COMMIT_R_Z](../../crates/circuit/src/constants/tables.rs#L3592) | Production | [gadgets/ecc.rs:68](../../crates/circuit/src/gadgets/ecc.rs#L68) |
| [circuit::constants::VALUE_COMMIT_R_U](../../crates/circuit/src/constants/tables.rs#L3603) | Production | [gadgets/ecc.rs:61](../../crates/circuit/src/gadgets/ecc.rs#L61) |
| [circuit::constants::VALUE_COMMIT_V_Z](../../crates/circuit/src/constants/tables.rs#L7177) | Production | [gadgets/ecc.rs:89](../../crates/circuit/src/gadgets/ecc.rs#L89) |
| [circuit::constants::VALUE_COMMIT_V_U](../../crates/circuit/src/constants/tables.rs#L7183) | Production | [gadgets/ecc.rs:85](../../crates/circuit/src/gadgets/ecc.rs#L85) |
| [circuit::gadgets::note::NOTE_ADVICES](../../crates/circuit/src/gadgets/note.rs#L17) | Production | [action.rs:298](../../crates/circuit/src/action.rs#L298) |
| [circuit::gadgets::ecc::ECC_ADVICES](../../crates/circuit/src/gadgets/ecc.rs#L28) | Production | [action.rs:305](../../crates/circuit/src/action.rs#L305) |
| [circuit::gadgets::ecc::ECC_LAGRANGE](../../crates/circuit/src/gadgets/ecc.rs#L30) | Production | [action.rs:307](../../crates/circuit/src/action.rs#L307) |
| [circuit::gadgets::ecc::LOOKUP_BITS](../../crates/circuit/src/gadgets/ecc.rs#L32) | Production | [gadgets/range.rs:18](../../crates/circuit/src/gadgets/range.rs#L18) |
| [circuit::gadgets::poseidon::WIDTH](../../crates/circuit/src/gadgets/poseidon.rs#L13) | Production | [gadgets/poseidon.rs:18](../../crates/circuit/src/gadgets/poseidon.rs#L18) |
| [circuit::gadgets::poseidon::RATE](../../crates/circuit/src/gadgets/poseidon.rs#L15) | Production | [gadgets/poseidon.rs:18](../../crates/circuit/src/gadgets/poseidon.rs#L18) |
| [circuit::gadgets::range::VALUE_BITS](../../crates/circuit/src/gadgets/range.rs#L16) | Production | [gadgets/range.rs:18](../../crates/circuit/src/gadgets/range.rs#L18) |
| [circuit::proof::ACTION_PROOF_MAGIC](../../crates/circuit/src/proof.rs#L25) | Production | [pruned_body.rs:71](../../crates/storage/src/pruned_body.rs#L71) |

### chain (6)

| Declaration | Status | Representative consumer / test evidence |
| --- | --- | --- |
| [chain::chain::CONSENSUS_REVISION](../../crates/chain/src/chain.rs#L576) | Production | [chain.rs:583](../../crates/chain/src/chain.rs#L583) |
| [chain::snapshot::SNAPSHOT_ENCODING_VERSION](../../crates/chain/src/snapshot.rs#L17) | Production | [snapshot.rs:180](../../crates/chain/src/snapshot.rs#L180) |
| [chain::target::ChainWork::ZERO](../../crates/chain/src/target.rs#L32) | Production | [sync.rs:23](../../crates/p2p/src/sync.rs#L23) |
| [chain::target::ChainWork::MAX](../../crates/chain/src/target.rs#L34) | Tests only | [target.rs:188](../../crates/chain/src/target.rs#L188) |
| [chain::target::Target::MAX](../../crates/chain/src/target.rs#L81) | Tests only | [target.rs:174](../../crates/chain/src/target.rs#L174) |
| [chain::validate::MEDIAN_TIME_SPAN](../../crates/chain/src/validate.rs#L39) | Production | [validate.rs:50](../../crates/chain/src/validate.rs#L50) |

### storage (2)

| Declaration | Status | Representative consumer / test evidence |
| --- | --- | --- |
| [storage::nullifier::NULLIFIER_TREE_DEPTH](../../crates/storage/src/nullifier.rs#L20) | Production | [nullifier.rs:137](../../crates/storage/src/nullifier.rs#L137) |
| [storage::store::SCHEMA_VERSION](../../crates/storage/src/store.rs#L77) | Production | [store.rs:210](../../crates/storage/src/store.rs#L210) |

### p2p (59)

| Declaration | Status | Representative consumer / test evidence |
| --- | --- | --- |
| [p2p::addrbook::MAX_KNOWN](../../crates/p2p/src/addrbook.rs#L13) | Production | [addrbook.rs:41](../../crates/p2p/src/addrbook.rs#L41) |
| [p2p::addrbook::MAX_FUTURE](../../crates/p2p/src/addrbook.rs#L15) | Production | [addrbook.rs:98](../../crates/p2p/src/addrbook.rs#L98) |
| [p2p::addrbook::MAX_AGE](../../crates/p2p/src/addrbook.rs#L17) | Production | [addrbook.rs:99](../../crates/p2p/src/addrbook.rs#L99) |
| [p2p::addrbook::BAN_SECONDS](../../crates/p2p/src/addrbook.rs#L19) | Production | [addrbook.rs:157](../../crates/p2p/src/addrbook.rs#L157) |
| [p2p::addrbook::MAX_BANS](../../crates/p2p/src/addrbook.rs#L21) | Production | [addrbook.rs:41](../../crates/p2p/src/addrbook.rs#L41) |
| [p2p::addrbook::VERIFIED_SECONDS](../../crates/p2p/src/addrbook.rs#L23) | Production | [addrbook.rs:61](../../crates/p2p/src/addrbook.rs#L61) |
| [p2p::addrbook::RETRY_SECONDS](../../crates/p2p/src/addrbook.rs#L26) | Production | [addrbook.rs:204](../../crates/p2p/src/addrbook.rs#L204) |
| [p2p::addrbook::MAX_RETRY_SECONDS](../../crates/p2p/src/addrbook.rs#L28) | Production | [addrbook.rs:206](../../crates/p2p/src/addrbook.rs#L206) |
| [p2p::addrbook::SHARED_TIME_GRANULARITY](../../crates/p2p/src/addrbook.rs#L34) | Production | [addrbook.rs:300](../../crates/p2p/src/addrbook.rs#L300) |
| [p2p::addrbook::SNAPSHOT_VERSION](../../crates/p2p/src/addrbook.rs#L39) | Production | [addrbook.rs:461](../../crates/p2p/src/addrbook.rs#L461) |
| [p2p::addrbook::MAX_SNAPSHOT_BYTES](../../crates/p2p/src/addrbook.rs#L41) | Production | [peers_file.rs:20](../../crates/runtime/src/peers_file.rs#L20) |
| [p2p::address::TOR_V3_NETWORK_ID](../../crates/p2p/src/address.rs#L13) | Production | [address.rs:64](../../crates/p2p/src/address.rs#L64) |
| [p2p::address::TOR_V3_ADDRESS_LEN](../../crates/p2p/src/address.rs#L15) | Production | [message.rs:317](../../crates/p2p/src/message.rs#L317) |
| [p2p::message::PROTOCOL_VERSION](../../crates/p2p/src/message.rs#L15) | Production | [peer.rs:153](../../crates/p2p/src/peer.rs#L153) |
| [p2p::message::MAX_MESSAGE_LEN](../../crates/p2p/src/message.rs#L17) | Production | [message.rs:326](../../crates/p2p/src/message.rs#L326) |
| [p2p::message::MAX_INVENTORY](../../crates/p2p/src/message.rs#L19) | Production | [message.rs:337](../../crates/p2p/src/message.rs#L337) |
| [p2p::message::MAX_HEADERS](../../crates/p2p/src/message.rs#L21) | Production | [message.rs:336](../../crates/p2p/src/message.rs#L336) |
| [p2p::message::MAX_LOCATOR](../../crates/p2p/src/message.rs#L23) | Production | [message.rs:335](../../crates/p2p/src/message.rs#L335) |
| [p2p::message::MAX_ADDRESSES](../../crates/p2p/src/message.rs#L25) | Production | [message.rs:334](../../crates/p2p/src/message.rs#L334) |
| [p2p::message::MAX_SNAPSHOT_MANIFEST_LEN](../../crates/p2p/src/message.rs#L27) | Production | [message.rs:89](../../crates/p2p/src/message.rs#L89) |
| [p2p::message::MAX_SNAPSHOT_CHUNK_LEN](../../crates/p2p/src/message.rs#L29) | Production | [message.rs:96](../../crates/p2p/src/message.rs#L96) |
| [p2p::message::MAX_SNAPSHOT_TOTAL_LEN](../../crates/p2p/src/message.rs#L31) | Production | [message.rs:92](../../crates/p2p/src/message.rs#L92) |
| [p2p::message::MAX_SNAPSHOT_CHUNKS](../../crates/p2p/src/message.rs#L33) | Production | [message.rs:107](../../crates/p2p/src/message.rs#L107) |
| [p2p::message::tag::VERSION](../../crates/p2p/src/message.rs#L289) | Production | [message.rs:331](../../crates/p2p/src/message.rs#L331) |
| [p2p::message::tag::VERACK](../../crates/p2p/src/message.rs#L290) | Production | [message.rs:332](../../crates/p2p/src/message.rs#L332) |
| [p2p::message::tag::PING](../../crates/p2p/src/message.rs#L291) | Production | [message.rs:333](../../crates/p2p/src/message.rs#L333) |
| [p2p::message::tag::PONG](../../crates/p2p/src/message.rs#L292) | Production | [message.rs:333](../../crates/p2p/src/message.rs#L333) |
| [p2p::message::tag::GET_ADDR](../../crates/p2p/src/message.rs#L293) | Production | [message.rs:332](../../crates/p2p/src/message.rs#L332) |
| [p2p::message::tag::ADDR](../../crates/p2p/src/message.rs#L294) | Production | [message.rs:334](../../crates/p2p/src/message.rs#L334) |
| [p2p::message::tag::GET_HEADERS](../../crates/p2p/src/message.rs#L295) | Production | [message.rs:335](../../crates/p2p/src/message.rs#L335) |
| [p2p::message::tag::HEADERS](../../crates/p2p/src/message.rs#L296) | Production | [message.rs:336](../../crates/p2p/src/message.rs#L336) |
| [p2p::message::tag::INV](../../crates/p2p/src/message.rs#L297) | Production | [message.rs:337](../../crates/p2p/src/message.rs#L337) |
| [p2p::message::tag::GET_DATA](../../crates/p2p/src/message.rs#L298) | Production | [message.rs:337](../../crates/p2p/src/message.rs#L337) |
| [p2p::message::tag::NOT_FOUND](../../crates/p2p/src/message.rs#L299) | Production | [message.rs:337](../../crates/p2p/src/message.rs#L337) |
| [p2p::message::tag::BLOCK](../../crates/p2p/src/message.rs#L300) | Production | [message.rs:338](../../crates/p2p/src/message.rs#L338) |
| [p2p::message::tag::TX](../../crates/p2p/src/message.rs#L301) | Production | [message.rs:339](../../crates/p2p/src/message.rs#L339) |
| [p2p::message::tag::STEM_TX](../../crates/p2p/src/message.rs#L302) | Production | [message.rs:339](../../crates/p2p/src/message.rs#L339) |
| [p2p::message::tag::COMPACT_BLOCK](../../crates/p2p/src/message.rs#L303) | Production | [message.rs:343](../../crates/p2p/src/message.rs#L343) |
| [p2p::message::tag::GET_BLOCK_TXN](../../crates/p2p/src/message.rs#L304) | Production | [message.rs:348](../../crates/p2p/src/message.rs#L348) |
| [p2p::message::tag::BLOCK_TXN](../../crates/p2p/src/message.rs#L305) | Production | [message.rs:349](../../crates/p2p/src/message.rs#L349) |
| [p2p::message::tag::CONNECTION_LINK](../../crates/p2p/src/message.rs#L306) | Production | [message.rs:333](../../crates/p2p/src/message.rs#L333) |
| [p2p::message::tag::GET_SNAPSHOT_MANIFEST](../../crates/p2p/src/message.rs#L307) | Production | [message.rs:350](../../crates/p2p/src/message.rs#L350) |
| [p2p::message::tag::SNAPSHOT_MANIFEST](../../crates/p2p/src/message.rs#L308) | Production | [message.rs:351](../../crates/p2p/src/message.rs#L351) |
| [p2p::message::tag::GET_SNAPSHOT_CHUNK](../../crates/p2p/src/message.rs#L309) | Production | [message.rs:356](../../crates/p2p/src/message.rs#L356) |
| [p2p::message::tag::SNAPSHOT_CHUNK](../../crates/p2p/src/message.rs#L310) | Production | [message.rs:357](../../crates/p2p/src/message.rs#L357) |
| [p2p::message::MAX_FRAME_HEADER_LEN](../../crates/p2p/src/message.rs#L314) | Production | [transport.rs:933](../../crates/p2p/src/transport.rs#L933) |
| [p2p::peer::BAN_THRESHOLD](../../crates/p2p/src/peer.rs#L11) | Production | [addrbook.rs:156](../../crates/p2p/src/addrbook.rs#L156) |
| [p2p::peer::PING_INTERVAL](../../crates/p2p/src/peer.rs#L13) | Production | [peer.rs:211](../../crates/p2p/src/peer.rs#L211) |
| [p2p::peer::PING_TIMEOUT](../../crates/p2p/src/peer.rs#L15) | Production | [peer.rs:79](../../crates/p2p/src/peer.rs#L79) |
| [p2p::peer::KNOWN_INVENTORY_CAP](../../crates/p2p/src/peer.rs#L17) | Production | [peer.rs:221](../../crates/p2p/src/peer.rs#L221) |
| [p2p::peer::SELF_CONNECTION](../../crates/p2p/src/peer.rs#L20) | Production | [peer.rs:167](../../crates/p2p/src/peer.rs#L167) |
| [p2p::sync::MAX_IN_FLIGHT](../../crates/p2p/src/sync.rs#L18) | Production | [sync.rs:348](../../crates/p2p/src/sync.rs#L348) |
| [p2p::sync::MAX_IN_FLIGHT_PER_PEER](../../crates/p2p/src/sync.rs#L20) | Production | [sync.rs:341](../../crates/p2p/src/sync.rs#L341) |
| [p2p::sync::MIN_CHAIN_WORK](../../crates/p2p/src/sync.rs#L23) | Production | [sync.rs:120](../../crates/p2p/src/sync.rs#L120) |
| [p2p::sync::REQUEST_TIMEOUT](../../crates/p2p/src/sync.rs#L25) | Production | [sync.rs:118](../../crates/p2p/src/sync.rs#L118) |
| [p2p::sync::HEADERS_LOW_WATER](../../crates/p2p/src/sync.rs#L27) | Production | [sync.rs:30](../../crates/p2p/src/sync.rs#L30) |
| [p2p::sync::MAX_QUEUED_HEADERS](../../crates/p2p/src/sync.rs#L30) | Production | [sync.rs:179](../../crates/p2p/src/sync.rs#L179) |
| [runtime::tor::HANDSHAKE_TIMEOUT](../../crates/runtime/src/tor/network.rs#L26) | Production | [network.rs:77](../../crates/runtime/src/tor/network.rs#L77) |
| [runtime::tor::CONNECT_TIMEOUT](../../crates/runtime/src/tor/network.rs#L28) | Production | [network.rs:76](../../crates/runtime/src/tor/network.rs#L76) |

### wallet (8)

| Declaration | Status | Representative consumer / test evidence |
| --- | --- | --- |
| [wallet::keys::MAX_SCAN_ADDRESSES](../../crates/wallet/src/keys.rs#L15) | Production | [keys.rs:42](../../crates/wallet/src/keys.rs#L42) |
| [wallet::seed::WORD_COUNT](../../crates/wallet/src/seed.rs#L18) | Production | [seed.rs:42](../../crates/wallet/src/seed.rs#L42) |
| [wallet::tree::SHARDS](../../crates/wallet/src/tree.rs#L41) | Production | [wallet.rs:210](../../crates/wallet/src/wallet.rs#L210) |
| [wallet::tree::CAP](../../crates/wallet/src/tree.rs#L43) | Production | [wallet.rs:211](../../crates/wallet/src/wallet.rs#L211) |
| [wallet::tree::CHECKPOINTS](../../crates/wallet/src/tree.rs#L45) | Production | [wallet.rs:212](../../crates/wallet/src/wallet.rs#L212) |
| [wallet::tree::DEPTH](../../crates/wallet/src/tree.rs#L48) | Production | [tree.rs:132](../../crates/wallet/src/tree.rs#L132) |
| [wallet::tree::SHARD_HEIGHT](../../crates/wallet/src/tree.rs#L51) | Production | [tree.rs:132](../../crates/wallet/src/tree.rs#L132) |
| [wallet::tree::MAX_CHECKPOINTS](../../crates/wallet/src/tree.rs#L54) | Production | [tree.rs:141](../../crates/wallet/src/tree.rs#L141) |

### runtime (35)

| Declaration | Status | Representative consumer / test evidence |
| --- | --- | --- |
| [runtime::api::API_VERSION](../../crates/runtime/src/api.rs#L13) | Production | [api.rs:159](../../crates/runtime/src/api.rs#L159) |
| [runtime::api::MAX_SAFE_INTEGER](../../crates/runtime/src/api.rs#L15) | Production | [api.rs:17](../../crates/runtime/src/api.rs#L17) |
| [runtime::api::MAX_REQUEST_ID](../../crates/runtime/src/api.rs#L17) | Production | [wallet_api.rs:265](../../crates/runtime/src/wallet_api.rs#L265) |
| [runtime::api::MAX_MEMPOOL_PAGE](../../crates/runtime/src/api.rs#L19) | Production | [api.rs:382](../../crates/runtime/src/api.rs#L382) |
| [runtime::api::DEFAULT_MEMPOOL_PAGE](../../crates/runtime/src/api.rs#L21) | Production | [api.rs:302](../../crates/runtime/src/api.rs#L302) |
| [runtime::api::MAX_MEMPOOL_OFFSET](../../crates/runtime/src/api.rs#L23) | Production | [api.rs:382](../../crates/runtime/src/api.rs#L382) |
| [runtime::api::MAX_COMPACT_RANGE_COUNT](../../crates/runtime/src/api.rs#L25) | Production | [api.rs:396](../../crates/runtime/src/api.rs#L396) |
| [runtime::api::MAX_COMPACT_RANGE_BYTES](../../crates/runtime/src/api.rs#L27) | Production | [api.rs:577](../../crates/runtime/src/api.rs#L577) |
| [runtime::api::MAX_SUBMIT_BYTES](../../crates/runtime/src/api.rs#L29) | Production | [api.rs:411](../../crates/runtime/src/api.rs#L411) |
| [runtime::api::CAPABILITIES](../../crates/runtime/src/api.rs#L31) | Production | [api.rs:341](../../crates/runtime/src/api.rs#L341) |
| [runtime::config::OUTBOUND_TARGET](../../crates/runtime/src/config.rs#L15) | Production | [cli.rs:150](../../crates/runtime/src/cli.rs#L150) |
| [runtime::config::MEMPOOL_CAPACITY](../../crates/runtime/src/config.rs#L17) | Production | [api.rs:23](../../crates/runtime/src/api.rs#L23) |
| [runtime::config::DEFAULT_MAX_INBOUND](../../crates/runtime/src/config.rs#L19) | Production | [cli.rs:198](../../crates/runtime/src/cli.rs#L198) |
| [runtime::config::DEFAULT_P2P_PORT](../../crates/runtime/src/config.rs#L22) | Production | [cli.rs:153](../../crates/runtime/src/cli.rs#L153) |
| [runtime::config::Network::ALL](../../crates/runtime/src/config.rs#L35) | Production | [config.rs:59](../../crates/runtime/src/config.rs#L59) |
| [runtime::dandelion::EPOCH_SECONDS](../../crates/runtime/src/dandelion.rs#L17) | Production | [dandelion.rs:79](../../crates/runtime/src/dandelion.rs#L79) |
| [runtime::dandelion::FLUFF_PERCENT](../../crates/runtime/src/dandelion.rs#L19) | Production | [dandelion.rs:154](../../crates/runtime/src/dandelion.rs#L154) |
| [runtime::dandelion::EMBARGO_MIN](../../crates/runtime/src/dandelion.rs#L21) | Production | [dandelion.rs:172](../../crates/runtime/src/dandelion.rs#L172) |
| [runtime::dandelion::EMBARGO_JITTER](../../crates/runtime/src/dandelion.rs#L23) | Production | [dandelion.rs:173](../../crates/runtime/src/dandelion.rs#L173) |
| [runtime::dandelion::MAX_EMBARGOES](../../crates/runtime/src/dandelion.rs#L25) | Production | [dandelion.rs:168](../../crates/runtime/src/dandelion.rs#L168) |
| [runtime::discovery::EXCHANGE_SECONDS](../../crates/runtime/src/discovery.rs#L7) | Production | [node.rs:3782](../../crates/runtime/src/node.rs#L3782) |
| [runtime::discovery::SAMPLE_SIZE](../../crates/runtime/src/discovery.rs#L9) | Production | [discovery.rs:13](../../crates/runtime/src/discovery.rs#L13) |
| [runtime::discovery::REPLY_SECONDS](../../crates/runtime/src/discovery.rs#L11) | Production | [node.rs:2011](../../crates/runtime/src/node.rs#L2011) |
| [runtime::discovery::OUTBOUND_ADDR_ALLOWANCE](../../crates/runtime/src/discovery.rs#L13) | Production | [discovery.rs:20](../../crates/runtime/src/discovery.rs#L20) |
| [runtime::discovery::INBOUND_ADDR_ALLOWANCE](../../crates/runtime/src/discovery.rs#L15) | Production | [discovery.rs:21](../../crates/runtime/src/discovery.rs#L21) |
| [runtime::metrics::BLOCK_TIMING_BUCKETS_MS](../../crates/runtime/src/metrics.rs#L15) | Production | [metrics.rs:41](../../crates/runtime/src/metrics.rs#L41) |
| [runtime::net::MAX_PENDING_INBOUND](../../crates/runtime/src/net.rs#L354) | Production | [node.rs:1034](../../crates/runtime/src/node.rs#L1034) |
| [runtime::paths::CHAIN_DIR](../../crates/runtime/src/paths.rs#L78) | Production | [paths.rs:98](../../crates/runtime/src/paths.rs#L98) |
| [runtime::paths::WALLET_FILE](../../crates/runtime/src/paths.rs#L80) | Production | [paths.rs:103](../../crates/runtime/src/paths.rs#L103) |
| [runtime::peers_file::PEERS_FILE](../../crates/runtime/src/peers_file.rs#L18) | Production | [peers_file.rs:24](../../crates/runtime/src/peers_file.rs#L24) |
| [runtime::rpc::TOKEN_FILE](../../crates/runtime/src/rpc.rs#L47) | Production | [paths.rs:108](../../crates/runtime/src/paths.rs#L108) |
| [runtime::rpc::QUEUE_TIMEOUT](../../crates/runtime/src/rpc.rs#L56) | Production | [rpc.rs:302](../../crates/runtime/src/rpc.rs#L302) |
| [runtime::rpc::DISPATCH_TIMEOUT](../../crates/runtime/src/rpc.rs#L58) | Production | [rpc.rs:302](../../crates/runtime/src/rpc.rs#L302) |
| [runtime::rpc::MAX_TOKEN_LEN](../../crates/runtime/src/rpc.rs#L64) | Production | [rpc.rs:97](../../crates/runtime/src/rpc.rs#L97) |
| [runtime::sync_bodies::MAX_STAGED_BYTES](../../crates/runtime/src/sync_bodies.rs#L17) | Production | [sync_bodies.rs:203](../../crates/runtime/src/sync_bodies.rs#L203) |
