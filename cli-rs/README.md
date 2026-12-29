# `aegis-cli` — Air-Gapped PQ Keystore, Ceremony & Signer CLI

Rust CLI for Aegis TON-PQ `WOTS+C-256-Fast` / XMSS operations, built on
[`../crypto-rs`](../crypto-rs). Designed for air-gapped key generation, ceremony
attestation/deployment manifests, stateful offline signing, verification,
rotation budgeting, and Oracle Epoch Merkle proof generation.

```bash
cargo build --release
cargo test --release -- --nocapture
./target/release/aegis-cli --help
```

## Keystore format (`aegis-pq-keystore` v1)

WebCrypto-interoperable (verified against Node `crypto.webcrypto` in
`tests/webcrypto_interop.rs`):

- **KDF:** `PBKDF2-HMAC-SHA256`, `310,000` iterations, fresh random 16-byte salt
  per write (UTF-8 passphrase).
- **Cipher:** `AES-256-GCM`, fresh random 12-byte IV per write, 128-bit tag
  appended to ciphertext (WebCrypto default format), plaintext = 32-byte
  `master_seed` (ciphertext is 48 bytes / 96 hex chars).
- **AAD:** the public metadata is bound as AES-GCM additional authenticated data
  (see below), so tampering with slot state or public parameters fails decryption.
- **File mode:** `0600` on Unix; atomic writes via `<path>.tmp` + `sync_all()` +
  `rename` + parent-directory fsync; an exclusive advisory lock on
  `<path>.lock` guards read-modify-write reservation cycles (5 s wait bound,
  `KEYSTORE_LOCK_TIMEOUT`).

```json
{
  "format": "aegis-pq-keystore",
  "version": 1,
  "kdf": "PBKDF2-HMAC-SHA256",
  "kdf_iterations": 310000,
  "cipher": "AES-256-GCM",
  "public": {
    "scheme": "WOTS+C-256-Fast",
    "root_hex": "<64 lowercase hex>",
    "pk_seed_hex": "<64 lowercase hex>",
    "height": 12,
    "leaf_count": 4096,
    "slot_capacity": 1024,
    "slots": [
      { "slot": 0, "capacity": 1024, "next_leaf": 0, "bitmap": "0x0000000000000000" },
      { "slot": 1, "capacity": 1024, "next_leaf": 0, "bitmap": "0x0000000000000000" },
      { "slot": 2, "capacity": 1024, "next_leaf": 0, "bitmap": "0x0000000000000000" },
      { "slot": 3, "capacity": 1024, "next_leaf": 0, "bitmap": "0x0000000000000000" }
    ],
    "fingerprint_sha256": "<64 lowercase hex>"
  },
  "crypto": {
    "salt_hex": "<32 hex = 16 bytes>",
    "iv_hex": "<24 hex = 12 bytes>",
    "ciphertext_hex": "<96 hex = 32B seed + 16B tag>",
    "aad_sha256_hex": "<64 hex = SHA256(AAD bytes)>"
  }
}
```

### Canonical AAD string (UTF-8)

```text
aegis-pq-keystore:v1:<scheme>:<root_hex>:<pk_seed_hex>:<height>:<slot0>:<next_leaf0>:<bitmap0>|<slot1>:<next_leaf1>:<bitmap1>|...
```

- `root_hex` / `pk_seed_hex` lowercase; `bitmap` formatted `0x` + 16 lowercase
  hex digits; slot entries in ascending slot order `0..=3`.
- WebCrypto decryption:
  `AES-GCM.decrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) }, key, ciphertext)`
  where `key = PBKDF2(passphraseUtf8, salt, 310000, SHA-256, AES-256-GCM)`.
- `public` is stored separately from `crypto`, so `inspect` works without a
  passphrase and never decrypts `master_seed`.

### Fingerprint

```text
fingerprint_sha256 = hex(SHA256("AEGIS-PQ-FINGERPRINT-v1" || root[32] || pk_seed[32] || height[u8]))
```

## Stateful signing safety

`sign` acquires the keystore lock, decrypts the seed, reserves the leaf in the
requested slot (`0..=3`; default next unused leaf, or explicit `--leaf` obeying
the spec's 64-leaf sliding window), re-encrypts the updated public metadata with
fresh salt/IV, and **durably commits** the state (`tmp + sync_all + rename`)
before building the tree, signing, or emitting any signature. Leaf reuse,
exhausted slots, and out-of-range leaves are hard-refused (non-zero exit,
keystore unchanged). Concurrent invocations serialize on the lock (acquisition
waits at most 5 s, `KEYSTORE_LOCK_TIMEOUT`) and never reuse a leaf. Decrypted
seeds, AES keys, and passphrase buffers are volatile-wiped with a compiler
fence.

Every `--out` target is preflighted **before** any passphrase read or leaf
reservation: existing files are never overwritten, and symlinks, hardlinks
(`nlink > 1`), non-regular targets, missing/unwritable parent directories, and
paths aliasing any input or its derived `<input>.lock` sidecar are refused.
Output paths with the reserved `.lock` suffix are rejected (ASCII
case-insensitive matching plus Unicode case-folding with default-ignorable /
format characters stripped, e.g. `ks.json.LOCK` or `ks.json.loc\u{212A}`).

`sign` passes either message fields (`--workchain`, `--contract-addr`,
`--network-id`, `--valid-until`, `--payload-hash`) which are bound with the
committed `leaf_idx` into `msg_hash`, or a precomputed `--msg-hash`. Both modes
require an explicit future `--valid-until` Unix timestamp (`> 0` and strictly
greater than current time, checked before any leaf reservation); missing/zero
or expired timestamps are rejected with the keystore unchanged. Untrusted JSON
inputs reject duplicate object keys and conflicting camelCase/snake_case
aliases. Whitespace-only passphrases and hardlinked input files are refused.

## Subcommands

| Command | Purpose |
| :--- | :--- |
| `keygen --out <file> [--height 2..=16]` | CSPRNG master/pk seeds, full XMSS tree, encrypted keystore (`0600`), prints root, `pk_seed`, 4 slot leaf ranges |
| `ceremony init-signer --signer-id <id> --role <oracle\|guardian> (--keystore <f> \| --root/--pk-seed/--height) [--out <f>]` | Public-only attestation JSON (`format`, `version`, `signer_id`, `role`, `height`, `root_hex`, `pk_seed_hex`, `fingerprint_sha256`) |
| `ceremony combine --attestations <a,b,...> --threshold <k> [--role ...] [--out <f>]` | Validates `1 <= k <= n <= 5`, rejects duplicate roots/`pk_seed`s/signer IDs, mismatched role/height, bad fingerprints; emits deterministic Deployment Manifest JSON with `checksum_sha256` |
| `sign --keystore <f> (--slot 0..=3 \| --leaf <u32>) ...` | Offline `WOTS+C-256-Fast` signing; JSON includes `leaf_idx`, `slot`, `slot_offset`, `counter`, `msg_hash`, `chains[136]`, `auth_path[height]` |
| `verify --signature <f\|-> (--keystore <f> \| --root/--pk-seed/--height) [...]` | Offline verification; exits 0 valid / 1 invalid, prints `{ valid, reason?, ... }` |
| `inspect --keystore <f>` | Public root/`pk_seed`/height/per-slot used & remaining counts; no password, no decryption |
| `rotate-check --keystore <f> [--threshold 10]` | Rotation needed if any slot has `remaining <= threshold% * capacity`; exits `2` when rotation needed, `0` otherwise |
| `oracle-merkle build --input <feeds.json> [--epoch-id N] [--epoch-ts T] [--out <f>]` | Builds Oracle Epoch Merkle tree, root, epoch payload hash, per-feed inclusion proofs |
| `oracle-merkle verify --proofs <tree.json> [--input <feeds.json>] [--feed-id N] [--root <hex>]` | Verifies epoch payload hash, root, leaf hash, and inclusion proofs; exits 0 valid / 1 invalid |
| `sign-incident --incident <f> --keystore <f> --guardian-addr <0:...> [--network-id -239] [--slot 0] [--valid-until-sec 600] [passphrase opts] [--out <f>]` | Verifies sentinel `OP_GOV_INSTANT_PAUSE` incident (4 MiB cap, symlink/fstat safe), independently recomputes exact 53-byte `guardian_timelock.tolk` payload hash, refuses before leaf burn on any mismatch/bad guardian, commit-before-sign WOTS+C self-verified cosigner JSON (`0600`); `--valid-until-sec` must be `1..=2,592,000` (30 days) |
| `combine-pause-sigs --incident <f> --sigs <p1,p2,...> --threshold <k> --guardian-addr <0:...> [--network-id -239] [--out <f>]` | Enforces `1 <= k <= n <= 5` and `k >= 2` when `n >= 2`; independently recomputes incident payload hash, cryptographically verifies every cosigner WOTS+C signature against committed `msgHash`, rejects duplicates/mismatched opId/targetPool/guardianAddr/networkId/payloadHashHex and zero/expired `validUntil`, writes `0600` quorum JSON |
| `sign-oracle-epoch --epoch-id <u64> --epoch-ts <u32> --root-hex <64hex> --oracle-addr <0:...> [--inline-pools <a,b,...>] [--bundle <f>] [--network-id -239] --keystore <f> [--slot 0] [--valid-until-sec 600] [passphrase opts] [--out <f>]` | Independently computes exact `oracle_epoch.tolk` legacy or inline-pool-cell payload hash, cross-checks `--bundle` epoch fields/`payloadHashHex` before leaf burn, commit-before-sign self-verified relayer-compatible oracle cosigner JSON (`0600`); `--valid-until-sec` must be `1..=2,592,000` (30 days) |

Passphrase options for `keygen`/`sign`/`sign-incident`/`sign-oracle-epoch`:
`--passphrase-file <f>`, `--passphrase-env <VAR>`, `--passphrase-stdin`, else
`AEGIS_PASSPHRASE` env var, else stdin. Secrets are never accepted as
command-line flag values and are never printed.

### Deployment Manifest checksum

`checksum_sha256 = hex(SHA256(compact_json(manifest without checksum_sha256)))`
with signers sorted lexicographically by `signer_id`; pretty-printed output is
deterministic for identical inputs regardless of input attestation order.

### Oracle Merkle JSON

Feed inputs accept top-level `[...]` or `{"feeds":[...]}` / `{"leaves":[...]}`.
`price_wad` / `sigma_wad` accept decimal strings, `0x` hex strings, or safe JSON
integers and are emitted as decimal strings. Leaf wire format matches
`crypto-rs`: `feed_id[u16] || price_wad[u128] || sigma_wad[u128] || sample_ts[u32]`.
Oracle tree verification caps `leaf_count` at `1,048,576` (`MAX_ORACLE_TREE_LEAVES`).

## Air-gapped incident pause cosigning

### `sign-incident`

All incident verification happens **before** any passphrase use or keystore
leaf reservation, so tampered bundles never burn a stateful WOTS+C leaf:

1. Strictly loads the sentinel incident JSON (`MAX_JSON_INPUT_BYTES = 4 MiB`,
   symlink refusal, post-open `fstat` identity check).
2. Requires `op == "OP_GOV_INSTANT_PAUSE"`, opcode `0xae500001` (integer or
   `"0x..."` hex string, including `opcodeHex` consistency), non-zero `opId`,
   canonical non-zero Basechain `0:<64hex>` `targetPool` (`wc = 0`, rejects
   masterchain/placeholder), and validates `--guardian-addr` as a canonical
   non-zero Basechain address (rejects masterchain/placeholder/zero).
3. Independently reconstructs the exact 53-byte preimage and checks it against
   both `payloadHashHex` and (when present) `payloadPreimageHex`:

```text
DOM_GOV      8 bytes  ASCII "AEGISGOV"
opcode       4 bytes  uint32 big-endian 0xAE500001
opId         8 bytes  uint64 big-endian
targetWc     1 byte   int8 (0 for Basechain)
targetHash  32 bytes  address hash (uint256)
payloadHash = SHA256(the 53 bytes)
```

4. Commit-before-sign: reserves the `--slot` leaf, atomically commits the
   re-encrypted keystore (`tmp + sync_all + rename`, exclusive lock), computes
   `msgHash = compute_msg_hash(0, guardian_addr_hash, networkId, leafIdx,
   validUntil, payloadHash)`, signs `WOTS+C-256-Fast`, self-verifies against the
   keystore public root, and atomically writes the `0600` cosigner JSON:

```json
{
  "schema": "aegis-pq-guardian-pause-cosignature-v1",
  "op": "OP_GOV_INSTANT_PAUSE",
  "opId": 42,
  "targetPool": "0:<64 hex>",
  "guardianAddr": "0:<64 hex>",
  "networkId": -239,
  "validUntil": 1766260600,
  "payloadHashHex": "<64 hex>",
  "signerRootHex": "<64 hex>",
  "signerPkSeedHex": "<64 hex>",
  "height": 12,
  "leafIdx": 0,
  "msgHashHex": "<64 hex>",
  "signature": { "format": "aegis-pq-signature", "...": "..." }
}
```

Air-gapped example (passphrase from interactive stdin; `--slot` defaults to `0`,
`--valid-until-sec` defaults to `600` seconds from now):

```bash
aegis-cli sign-incident \
  --incident /media/incidents/42-0-<hash8>.json \
  --keystore /media/guardian-signer-0.json \
  --guardian-addr 0:<GUARDIAN_TIMELOCK_HASH_64HEX> \
  --network-id -239 \
  --slot 0 \
  --valid-until-sec 600 \
  --passphrase-stdin \
  --out /media/guardian-0-pause-42.cosig.json
```

### `combine-pause-sigs`

Runs on a clean online/offline coordinator (no keys, no passphrase). Enforces
`1 <= threshold <= sigs <= 5`, and **rejects weak `threshold >= 2` quorum when
2 or more signatures are supplied** (`threshold = 1` is only allowed for a
single-signer quorum). For every cosigner file it:

- independently recomputes the incident 53-byte payload hash;
- requires matching `op == "OP_GOV_INSTANT_PAUSE"`, non-zero `opId`,
  `targetPool`, `guardianAddr`, `networkId`, `payloadHashHex`;
- recomputes `msgHash` from `(0, guardian_addr_hash, networkId, leafIdx,
  validUntil, payloadHash)` and requires `msgHashHex` + nested signature fields
  to match;
- cryptographically verifies the WOTS+C signature against
  `(signerRootHex, signerPkSeedHex, height, msgHashHex)`;
- rejects duplicate signers (`signerRootHex` / `signerPkSeedHex`), malformed or
  tampered signatures, and fewer than `threshold` valid cosignatures.

Writes an atomic `0600` quorum JSON (`schema`, `op`, `opcode`, `opId`,
`targetPool`, `guardianAddr`, `networkId`, `threshold`, `sigCount`,
`totalSigners`, `payloadHashHex`, `signatures[]` sorted by root):

```bash
aegis-cli combine-pause-sigs \
  --incident /media/incidents/42-0-<hash8>.json \
  --sigs /media/guardian-0-pause-42.cosig.json,/media/guardian-1-pause-42.cosig.json \
  --threshold 2 \
  --guardian-addr 0:<GUARDIAN_TIMELOCK_HASH_64HEX> \
  --network-id -239 \
  --out /media/incidents/42-pause-quorum.json
```

## Air-gapped Oracle epoch cosigning

### `sign-oracle-epoch`

Independently computes the exact on-chain `oracle_epoch.tolk` payload hash:

```text
legacy: DOM_ORACLE[64] || epochId[64] || epochTs[32] || root[256]
inline: DOM_ORACLE[64] || epochId[64] || epochTs[32] || root[256] || inlinePoolCell.hash[256]
```

where `DOM_ORACLE = "AEGISORC"` and `inlinePoolCell` is the canonical TON cell
linked list `storeAddress(poolAddr) | [ref nextCell]` (max 32 Basechain
addresses, hash computed with standard TON cell representation hash). When
`--inline-pools` is non-empty, the 32-byte `inlinePoolCell.hash()` is appended
exactly as in `oracle_epoch.tolk::computeOracleEpochInlinePayloadHash` and
`aegis-core::compute_oracle_epoch_payload_hash_with_inline_pools`.

If `--bundle <relayer-checkpoint-or-bundle.json>` is supplied, any
`epochId`/`epoch_ts`, `epochTs`, `rootHex`, `payloadHashHex` (camelCase or
snake_case, standalone bundle or `lastUnsignedBundle`/`lastSignedBundle`/
checkpoint summary) present is cross-checked against the independently computed
values **before** any leaf reservation; any mismatch hard-refuses with **zero
leaves burned**. Epoch fields supplied only by the bundle may be used when the
corresponding flag is omitted.

Commit-before-sign reservation, WOTS+C self-verification, and atomic `0600`
output match `sign-incident`. The output is a clean cosigner JSON usable by
`aegis-oracle-relayer`'s `ORACLE_COSIGNER_SIGNATURES_DIR` (top-level
`epochId`, `epochTs`, `rootHex`, `payloadHashHex`, `signerId`, `signature`,
plus `schema`, `op`, `oracleAddr`, `networkId`, `validUntil`, `inlinePools`
when non-empty, `signerRootHex`, `signerPkSeedHex`, `height`, `leafIdx`,
`msgHashHex`). `--signer-id <u8>` defaults to `0` and is optional.

```bash
# Legacy epoch payload (no inline pools)
aegis-cli sign-oracle-epoch \
  --epoch-id 42 \
  --epoch-ts 1766259995 \
  --root-hex <EPOCH_MERKLE_ROOT_64HEX> \
  --oracle-addr 0:<ORACLE_EPOCH_VERIFIER_HASH_64HEX> \
  --network-id -239 \
  --keystore /media/oracle-signer-0.json \
  --slot 0 \
  --valid-until-sec 600 \
  --passphrase-stdin \
  --out /media/oracle-0-epoch-42.cosig.json

# Inline-pool payload hash + relayer checkpoint cross-check
aegis-cli sign-oracle-epoch \
  --epoch-id 42 \
  --epoch-ts 1766259995 \
  --root-hex <EPOCH_MERKLE_ROOT_64HEX> \
  --oracle-addr 0:<ORACLE_EPOCH_VERIFIER_HASH_64HEX> \
  --inline-pools 0:<POOL_A_64HEX>,0:<POOL_B_64HEX> \
  --bundle /media/oracle-state.json \
  --network-id -239 \
  --keystore /media/oracle-signer-0.json \
  --passphrase-file /media/passphrase.txt \
  --out /media/oracle-0-epoch-42.cosig.json
```

Covered by the full `cli-rs` suite: **56 passed / 0 failed / 0 ignored**
(`cargo test --release`; `clippy --all-targets -- -D warnings` clean),
including `tests/e5_security_hardening.rs`, `tests/fail_closed_regression.rs`,
and `tests/incident_oracle_cosign_cli.rs` (53-byte pause parity, zero leaf burn
on tampered incident/guardian/bundle, 2-of-3 combine + duplicate/tampered/weak-
threshold/mismatch rejections, legacy/inline oracle payload hash parity with
`oracle_epoch.tolk`/`aegis-core` golden vectors).
