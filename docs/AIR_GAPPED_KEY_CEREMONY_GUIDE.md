# Tinta Protocol — Air-Gapped Key Ceremony & Stateful Signing Guide

**Scope:** End-to-end air-gapped key generation, public attestation, deterministic deployment manifest assembly, and stateful signing/verification for:
- **Oracle quorum**: `OracleEpochVerifier` (`k`-of-`m`, production target **3-of-5**; test fixtures often 2-of-3), and
- **Guardian Timelock**: `GuardianTimelock` (`k`-of-`m`, deploy script minimum **2-of-3**; production target 2-of-3 or 3-of-5), and
- Future **rotation ceremonies** after deployment.

**Tooling:** `aegis-cli` (`cli-rs`) built on `crypto-rs` `WOTS+C-256-Fast` / XMSS (`H = 2..=16`, default `12`). Deployment wiring via `contracts/scripts/deployTestnet.ts` and `contracts/scripts/smokeTestnet.ts`.
**Release status:** Clean-room tested across all 7 subsystems: **199/199 Lean 4 theorems documented and kernel-audited (100%, standard axioms only, 0 `sorry`, 0 `admit`, 0 custom `axiom`); 1586 passing (+11 ignored `services-rs`) executable tests PASS** (contracts 16 suites / 123 tests incl. deterministic 170-step fuzzer and audit F-01–F-07 / F-12 / F-14 / F-15 regressions, crypto-rs 19, cli-rs 56 passed / 0 failed / 0 ignored incl. `e5_security_hardening` and `fail_closed_regression`, wasm-rs 9, services-rs 789 passed / 0 failed / 11 ignored across 6 crates incl. `financial_invariants_fuzz`, `daemon_crash_chaos`, `liquidator_chaos`, `indexer_hill_climb_bench`, `core_hotpath_hill_climb_bench`, `aegis-ohlcv` and `aegis-sentinel`, services/TMA 590 tests across 10 Jest suites: `Services`, `ChartsAndSwapFixes`, `FrontendAudit86r`, `OnchainHistory`, `Wave9BackendHardening`, `OracleAuditFixes`, `IndexerTonGatewayTandem`, `TmaChaosResilience`, `Wave2BRemediation`, `CrossStackParity`). `protocol_registry.tolk`, updated deploy/smoke scripts, `RegistryAndSecurityGuards.spec.ts`, `ProductionCompletion.spec.ts`, `UpgradeSafety.lean` (71 theorems), and `aegis-sentinel` are part of the verified release. `aegis-cli` cosigning subcommands `sign-incident`, `combine-pause-sigs`, and `sign-oracle-epoch` are covered by 56/56 CLI tests. Public TON Testnet (`networkId = -3`, deployment `#6d5c073`) is live at **Epoch 1** (`epochTs = 1798390237`, root `0e1455c1f2307ce5a97947e0be242f2d93c5ba225252cd903fb7ef74241e91bf`): `ProtocolRegistry` `EQBnm3T7RZQ458iL6un5ooK2k6mxtl1QljTwV3bOOB3tOBjE`, `GuardianTimelock` `EQBw6qJQm9s98g5zCwh15CtD5dTu2whHIiv-DXW7FhJUELPZ`, `OracleEpochVerifier` `EQDgDwI5RB0Dg0Zk_flNtaW94efjalZ7B3SXstSSjwk768gS`, `WtonMaster` `EQA2Ua31d7_R3Aff0ahaXPNoUKnC2lokF8_1MdjKhtNDj6My`, Markets 0/1/2 `EQC__qoWfHy6SnvWKmwgYz6jLEP4QYCQ8KtcwAnoxP7pTv0n`, `EQAfHcIvY6RpdljcjoeeHYuspKia0XppiXyeZzz2bxmKWg8H`, `EQDHA8Jyd3M9ib3aFTdkWM5Xgd98wOejUVvq-ymj98LUYFUf`. Mainnet remains gated on the external independent human audit and live ceremony rehearsal per §8.

---

## 1. Roles, Devices & 4-Slot Separation

### 1.1 Ceremony roles

| Role | Count (production) | Holds | Never holds / does |
| :--- | :--- | :--- | :--- |
| Ceremony coordinator | 1 (can be dual-controlled) | Public runbook, signer roster, blank media, manifest archive | Private seeds, passphrases, online private keys |
| Signer / operator | 5 (Oracle 3-of-5, Guardian 3-of-5) or 3 (Guardian 2-of-3) | One dedicated air-gapped device + one keystore file + passphrase custody | Network connection during keygen/signing; other signers' secrets |
| Deployment operator | 1–2 | Online deployer wallet (funded TON only), `ORACLE_MANIFEST_PATH`, `GUARDIAN_MANIFEST_PATH`, RPC access | Any signer keystore/seed/passphrase |
| Independent witness(es) | ≥1 per ceremony | Ceremony log, hash/procedure attestation | Secret material |
| Offline verifier / auditor | ≥1 | Copy of `aegis-cli`, public manifests/attestations/signatures | Private keys unless independently authorized |

### 1.2 Hardware / software isolation rules

- Build `aegis-cli` from the audited source tree and record the binary SHA-256 + `git rev-parse HEAD`; run `aegis-cli --version` and `aegis-cli --help` on each air-gapped device and compare hashes before use. Rebuild/reproduce if a hash differs.
- Air-gapped signing devices: fresh/clean OS or live boot media, full-disk encryption at rest, no Wi-Fi/Bluetooth/cellular, no webcam/mic if removable, USB ports controlled via shielded/one-way media policy. Ideally one device per signer key; never inject signer keystores onto an online host.
- Media procedure: dedicate brand-new or securely wiped removable media; label with signer ID/purpose; write-protect (read-only) whenever only reading public files; use a two-person chain-of-custody log; scan files on a separate non-signing station before moving public attestations/manifests online; never move private keystores except for encrypted backup (separate encrypted media) or rotation.
- Backup discipline: keep at least two offline encrypted copies of each keystore file in geographically/physically separate safes; passphrase stored separately (e.g., split knowledge/sealed envelope) and never with the keystore. **Never restore an older keystore backup after signing has advanced the slot state in the current keystore** — that would roll back leaf counters and cause catastrophic WOTS leaf reuse. If a restore is unavoidable, treat that key as burned and rotate to a fresh root.
- Passphrase hygiene: `aegis-cli` never accepts passphrase as a flag value and never prints it. Use `--passphrase-stdin` (interactive) on air-gapped devices, or `--passphrase-file <path>` on a separate encrypted medium, or `--passphrase-env <VAR>`. If none are given, `AEGIS_PASSPHRASE` is read (and removed from the process env) if set, otherwise stdin. Exactly one option may be selected; empty, whitespace-only, or oversized passphrases and malformed files are rejected. Avoid shell history exposure; clear screen/logs.
- Keystore file format (`aegis-pq-keystore` v1, `0600`, atomic `tmp + fsync + rename` under exclusive lock):
  - KDF: `PBKDF2-HMAC-SHA256`, `310,000` iterations, fresh random 16-byte salt per write.
  - Cipher: `AES-256-GCM`, fresh random 12-byte IV per write, 128-bit tag; plaintext = 32-byte `master_seed`.
  - AAD binds public metadata: `aegis-pq-keystore:v1:<scheme>:<root_hex>:<pk_seed_hex>:<height>:<slot0>:<next_leaf0>:<bitmap0>|...|...` (4 slots, ascending).
  - `public` metadata includes `scheme`, `root_hex`, `pk_seed_hex`, `height`, `leaf_count`, `slot_capacity`, `slots[4]`, `fingerprint_sha256`, and is readable by `inspect`/`verify`/ceremony without the passphrase.
  - Fingerprint: `SHA256("AEGIS-PQ-FINGERPRINT-v1" || root[32] || pk_seed[32] || height[u8])` lowercase hex.

### 1.3 4-slot device separation and the 64-leaf replay window

- One XMSS root of height `H` has `2^H` leaves (default `H = 12` → `4,096`). The design splits leaves into **4 disjoint slots** (`slot = leaf_idx >> (H - 2)`; `offset = leaf_idx & ((1 << (H - 2)) - 1)`), each with capacity `2^(H-2)` leaves (`1,024` for `H = 12`). Slot `s` covers leaf indices `[s*capacity, (s+1)*capacity - 1]`.
- Each slot maintains `(next_leaf: uint16, bitmap: uint64)` — a **64-leaf sliding replay window**. `next_leaf` advances monotonically when consuming at/after the front; consuming an older offset is allowed only if within 64 leaves behind `next_leaf` and not already marked; reuse/out-of-window is rejected (`ERR_PQ_LEAF_REUSED (105)`). On-chain contracts enforce this via `consumeFourSlotLeaf` (`contracts/contracts/common/wotsc256.tolk`); `aegis-cli` enforces the same via `DeviceSlotTracker`/`SlotState`.
- **Operational slot policy (recommended):**
  - Treat each slot as a separate signing device/operator lane. Example: slot `0` = primary air-gapped device for this signer ID; slot `1` = verified backup device; slots `2–3` = reserved for future rotation/continuity. Never clone the same keystore onto two active machines and sign from both — `next_leaf`/bitmap state will diverge and leaves can be reused.
  - Sequential policy: always sign with `--slot <s>` (auto-consume next unused leaf) during normal operation. Reserve `--leaf <u32>` for documented recovery/replay-safe ceremonies only; it must match the slot (if both supplied) and be unused and within the window. Never use the same leaf for two messages.
  - `aegis-cli sign` **commits before signing**: reserves leaf, builds updated public metadata, re-encrypts keystore with fresh salt/IV, atomically writes/fsyncs/renames under `<keystore>.lock`, and only then derives/signs and emits the signature. If signing fails after reservation (e.g., grinding exhaustion, process crash), the leaf remains consumed and state is not rolled back (NIST SP 800-208 discipline).
  - All 4 slots are bound into the keystore AAD; tampering with slot counters/bitmap/root/pk_seed/height fails AES-GCM decryption.
- **Oracle vs Guardian keys are different roles:** generate a separate set of keystores per role and never register the same root/pkSeed in both `OracleEpochVerifier` and `GuardianTimelock`. Each contract tracks its own `retiredRoots`; cross-role reuse expands compromise blast radius and is not prevented by `ceremony combine` (it only checks duplicates within one manifest).

### 1.4 NIST SP 800-208 stateful-hash-signature discipline (mandatory)

1. **One leaf = one message, forever.** A WOTS+C-256 leaf must never sign two different messages (or two messages at all on retries). A failed/aborted signing attempt consumes the leaf; retry with a fresh leaf (and a fresh operation ID where applicable).
2. **Commit state before emitting signature.** `aegis-cli` does this; do not extract seeds or run alternate signers that sign before persisting slot state. Never use `wasm-rs`/browser vault for production mainnet signing until cross-tab locking/commit semantics are verified.
3. **Backup = point-in-time state.** Back up keystores only after completed signing sessions (slot counters must include all consumed leaves). Never restore an older state after any signature was emitted from a newer state. If backup freshness is uncertain, rotate the root.
4. **Monitor leaf budget.** Run `aegis-cli inspect` and `aegis-cli rotate-check` regularly; initiate rotation before slot exhaustion or when `rotate-check` exits `2` (default threshold: any slot remaining ≤ 10% of capacity).
5. **Retire roots, never re-register.** Both `GuardianTimelock` and `OracleEpochVerifier` maintain `retiredRoots`; registering a previously retired root (even under a new signer ID) reverts `ERR_INVALID_PARAM (401)`. Keep an offline ceremony ledger of roots ever generated/registered/retired.
6. **Key ceremony integrity:** two-person rule, signed ceremony transcript (device IDs, binary hash, operator IDs, timestamps in UTC, output public values), no secret cameras/network, verify public fingerprints aloud/independently, and seal backups in tamper-evident bags.

---

## 2. `aegis-cli` Reference (verified flags, exit codes)

Build/test: `cd cli-rs && cargo build --release && cargo test --release -- --nocapture` (56/56 tests PASS, 0 failed / 0 ignored, incl. `e5_security_hardening.rs`, `fail_closed_regression.rs`, and cosigning CLI tests; `cargo clippy --all-targets -- -D warnings` is clean); binary at `cli-rs/target/release/aegis-cli` (or `target/release/aegis-cli`). `--help`/`-h` and `--version` supported.

| Subcommand | Exact usage / flags |
| :--- | :--- |
| `keygen` | `aegis-cli keygen --out <keystore.json> [--height <2..=16, default 12>] [passphrase opts]` |
| `ceremony init-signer` | `aegis-cli ceremony init-signer --signer-id <id> --role <oracle\|guardian> (--keystore <f> \| --root <hex> --pk-seed <hex> --height <h>) [--out <attestation.json>]` |
| `ceremony combine` | `aegis-cli ceremony combine --attestations <a.json,b.json,...> --threshold <k> [--role <oracle\|guardian>] [--out <manifest.json>]` (also accepts repeated `--attestation <file>` or positional files; at least 1, at most 5 attestations) |
| `sign` | `aegis-cli sign --keystore <f> (--slot <0..=3> \| --leaf <u32>) [--out <sig.json>] --valid-until <u32> (--msg-hash <hex> \| --contract-addr <hex> --network-id <i32> --payload-hash <hex> [--workchain <i8>]) [passphrase opts]` (`--valid-until` is required in both modes: explicit future Unix timestamp) |
| `verify` | `aegis-cli verify --signature <f\|-> [--keystore <f> \| --root <hex> --pk-seed <hex> --height <h>] [--msg-hash <hex> \| --contract-addr <hex> --network-id <i32> --valid-until <u32> --payload-hash <hex> [--workchain <i8>]]` |
| `inspect` | `aegis-cli inspect --keystore <f>` (public metadata only; no passphrase/decryption) |
| `rotate-check` | `aegis-cli rotate-check --keystore <f> [--threshold <percent, default 10>]` (exit `2` if rotation needed, `0` otherwise) |
| `oracle-merkle build` | `aegis-cli oracle-merkle build --input <feeds.json> [--epoch-id <u64>] [--epoch-ts <u32>] [--out <tree.json>]` |
| `oracle-merkle verify` | `aegis-cli oracle-merkle verify --proofs <tree.json> [--input <feeds.json>] [--feed-id <u16>] [--root <hex>]` |
| `sign-incident` | `aegis-cli sign-incident --incident <f> --keystore <f> --guardian-addr <0:...> [--network-id -239] [--slot 0] [--valid-until-sec 600] [passphrase opts] [--out <f>]` — verifies sentinel `OP_GOV_INSTANT_PAUSE` incident, exact 53-byte GuardianTimelock payload hash, refuses tampered/placeholder/masterchain input before leaf burn, commit-before-sign cosigner JSON (`0600`); `--valid-until-sec` must be `1..=2,592,000` (30 days) |
| `combine-pause-sigs` | `aegis-cli combine-pause-sigs --incident <f> --sigs <p1,p2,...> --threshold <k> --guardian-addr <0:...> [--network-id -239] [--out <f>]` — enforces `1 <= k <= n <= 5` (k>=2 when n>=2), verifies every cosigner signature, rejects zero/expired `validUntil` and duplicates/mismatches, writes sorted quorum JSON |
| `sign-oracle-epoch` | `aegis-cli sign-oracle-epoch --epoch-id <u64> --epoch-ts <u32> --root-hex <64hex> --oracle-addr <0:...> [--inline-pools <a,b,...>] [--bundle <f>] [--network-id -239] --keystore <f> [--slot 0] [--valid-until-sec 600] [passphrase opts] [--out <f>]` — exact legacy/inline-pool oracle epoch payload hash; cross-checks optional bundle before leaf burn; self-verified relayer-compatible cosigner JSON (`0600`); `--valid-until-sec` must be `1..=2,592,000` (30 days) |

Passphrase options (`keygen`, `sign`, `sign-incident`, and `sign-oracle-epoch`): `--passphrase-file <path>`, `--passphrase-env <VAR>`, `--passphrase-stdin`. Otherwise `AEGIS_PASSPHRASE` env is used if set, else stdin is read. Never accepted as a flag value; empty/whitespace-only passphrases are rejected. Default `--network-id` for `sign` is `-239`; default `--workchain` is `0`; always pass both explicitly for ceremony/operations.

Exit codes: `0` success / signature valid / no rotation needed; `1` error or verification failed; `2` `rotate-check` says rotation needed. `sign` requires an explicit future `--valid-until <u32>` in both message-field and `--msg-hash` modes. For `sign`, `--msg-hash` cannot be mixed with `--contract-addr`/`--contract`/`--payload-hash`/`--workchain`/`--network-id`; only `verify --msg-hash` forbids mixing `--valid-until` (its message-field group includes `--valid-until`). `verify` requires public parameters either as `--keystore` or all three of `--root`, `--pk-seed`, `--height`; embedded signature anchors must match supplied parameters.

`oracle-merkle` feed JSON accepts a top-level array or `{"feeds":[...]}`/`{"leaves":[...]}` objects with fields `feed_id` (u16), `price_wad`, `sigma_wad` (decimal strings, `0x` hex strings, or safe JSON ints), `sample_ts` (u32). Output format `aegis-pq-oracle-merkle`, version 1, includes `root_hex`, `epoch_payload_hash_hex`, `proofs[]` with `leaf_hash_hex` and `steps[{is_right, sibling_hex}]`. `verify` exits `1` on invalid proof/root/payload.

---

## 3. Ceremony Preparation

1. **Define ceremony profile** and write it in the public ceremony plan:
   - Oracle: `n = 5`, `k = 3`, role `oracle`, height `H = 12` (4096 leaves; 1024 per slot; ~3,500–4,000 signing events budget across quorum signers if one signature per event per operator; monitor `rotate-check`).
   - Guardian: Option A `n = 3, k = 2`; Option B `n = 5, k = 3`; role `guardian`, height `12`.
   - `deployTestnet.ts` validates: `1 <= total_signers <= 5`, `1 <= threshold <= total_signers`, **threshold ≥ 2 when total_signers ≥ 2**, height `2..16`, unique signer IDs/roots/pkSeeds, 64 lowercase hex roots/seeds/fingerprints, non-zero roots/seeds, recomputed fingerprints/checksum. `ceremony combine` itself enforces `1 <= k <= n <= 5` and unique IDs/roots/pkSeeds/uniform role+height; production MUST use `k >= 2` (and `n = 3` or `5`).
2. **Assign signer IDs and on-chain signerId mapping.**
   - `signer_id` accepted chars: ASCII letters/digits plus `_ - . @`, length `1..128`; duplicates rejected; signers sorted lexicographically in manifest/checksum output.
   - On-chain `GuardianTimelock`/`OracleEpochVerifier` signer keys are `uint8` IDs (`0..255`). `deployTestnet.ts::manifestToContractSigners` maps:
     - a numeric `signer_id` string (all digits) to that number if `0 <= id <= 255`;
     - otherwise to the signer's array index in the manifest/attestation order (0-based);
     - collisions are resolved by incrementing; >255 throws.
   - **Recommended:** use numeric signer IDs (`0`, `1`, `2`, `3`, `4`) matching on-chain signer IDs exactly. If you use human labels (`guardian-0`, `oracle-0`, ...), publish and verify the manifest→on-chain signerId table before any signing operation; `aegis-cli sign` does not encode signerId into the signature JSON (the quorum assembler passes it).
3. **Provision devices/media** per §1.2; prepare printed forms/checksheets; assign witness; set UTC start time.
4. **Prepare two clean offline copies of `aegis-cli`**; verify SHA-256 matches audited build; never connect a signer device to any network.

---

## 4. Step-by-Step Ceremony (Oracle 3-of-5 & Guardian 2-of-3 / 3-of-5)

Repeat on each signer's air-gapped device. Commands below use Guardian examples; for Oracle substitute `--role oracle`, `oracle` filenames, and `n = 5`/`k = 3`.

### Step 4.1 — Generate encrypted keystore on each signer device

```bash
# On air-gapped device for signer <i> (run from anywhere; media paths shown)
aegis-cli keygen \
  --out /media/guardian-signer-<i>.json \
  --height 12 \
  --passphrase-stdin
```

- `keygen` generates CSPRNG `master_seed`/`pk_seed`, builds the full XMSS tree, encrypts keystore with fresh salt/IV/AAD, writes atomically `0600`; prints public JSON:
  `{ keystore, format: "aegis-pq-keystore", version: 1, scheme: "WOTS+C-256-Fast", root_hex, pk_seed_hex, height, leaf_count, slot_capacity, fingerprint_sha256, slots:[{slot, first_leaf, last_leaf, capacity} x4] }`.
- **Verify locally without passphrase:**
  ```bash
  aegis-cli inspect --keystore /media/guardian-signer-<i>.json
  ```
  Confirm `root_hex`, `pk_seed_hex`, `height == 12`, `slot_capacity == 1024` (for H=12), `slots` 0..3 ranges `[0..1023]`, `[1024..2047]`, `[2048..3071]`, `[3072..4095]`, and `total_remaining == 4096`. Record public values in ceremony transcript.
- Back up the keystore encrypted file to two offline encrypted media sets (never plaintext copies); label with signer ID and date; store passphrase separately. Delete temporary copies; clear screen.
- Recheck: keygen must be run **once** per signer/root. Do not reuse a root across signer IDs or roles. If a device is compromised/ceremony aborts after any signing occurred, discard/rotate root; otherwise restart with new media and new keygen.

### Step 4.2 — Export public-only attestation (no passphrase required)

```bash
# On the same signer device, after keygen
aegis-cli ceremony init-signer \
  --keystore /media/guardian-signer-<i>.json \
  --signer-id <i> \
  --role guardian \
  --out /media/guardian-att-<i>.json
```

- `--keystore` path reads `public` metadata only (never decrypts `master_seed`, never asks for passphrase), recomputes the fingerprint, and writes/prints attestation JSON:
  `{ format: "aegis-pq-attestation", version: 1, signer_id, role, height, root_hex, pk_seed_hex, fingerprint_sha256 }`.
- If you prefer attestation without ever opening the keystore file on the coordinator side, the signer device itself runs this command and exports only the attestation to write-once media. (The `--root/--pk-seed/--height` input form exists for public-only re-attestation; it must match the keystore if both are provided.)
- Check no secret fields are present (`ciphertext`, `master_seed`, `salt`, passphrase); attestation must contain only the public fields above. Verify `fingerprint_sha256 = SHA256("AEGIS-PQ-FINGERPRINT-v1" || root || pk_seed || height)`.
- Attestations for **Oracle** use `--signer-id <i> --role oracle --out /media/oracle-att-<i>.json` on each of 5 devices.

### Step 4.3 — Collect and combine attestations into a deterministic Deployment Manifest (offline coordinator)

Move **only public attestation JSON files** from signer devices to the coordinator's offline machine (never keystores/passphrases).

**Guardian 2-of-3 example:**
```bash
aegis-cli ceremony combine \
  --attestations /media/guardian-att-0.json,/media/guardian-att-1.json,/media/guardian-att-2.json \
  --threshold 2 \
  --role guardian \
  --out /media/guardian-manifest-a.json
```

**Guardian 3-of-5 example:**
```bash
aegis-cli ceremony combine \
  --attestations /media/guardian-att-0.json,/media/guardian-att-1.json,/media/guardian-att-2.json,/media/guardian-att-3.json,/media/guardian-att-4.json \
  --threshold 3 \
  --role guardian \
  --out /media/guardian-manifest-3of5.json
```

**Oracle 3-of-5 example:**
```bash
aegis-cli ceremony combine \
  --attestations /media/oracle-att-0.json,/media/oracle-att-1.json,/media/oracle-att-2.json,/media/oracle-att-3.json,/media/oracle-att-4.json \
  --threshold 3 \
  --role oracle \
  --out /media/oracle-manifest-3of5.json
```

- Validation performed by `combine`: at least 1 and at most 5 attestations; each attestation format/version/role/height verified; fingerprints recomputed; duplicate `signer_id`, `root_hex`, or `pk_seed_hex` rejected; mixed roles or heights rejected; optional `--role` must match every attestation; `1 <= threshold <= n`; **weak 1-of-n quorums are rejected (`threshold >= 2` whenever `n >= 2`)** in `cli-rs`, the `GuardianTimelock`/`OracleEpoch` wrapper builders, and `deployTestnet.ts` (covered by `cli-rs/tests/ceremony_cli.rs` and `RegistryAndSecurityGuards.spec.ts`).
- Output manifest JSON (`aegis-pq-deployment-manifest`, version `1`, scheme `WOTS+C-256-Fast`) fields: `format`, `version`, `scheme`, `role`, `threshold`, `total_signers`, `height`, `signers` sorted lexicographically by `signer_id` with fields `{signer_id, role, height, root_hex, pk_seed_hex, fingerprint_sha256}`, and `checksum_sha256`.
- Determinism: `checksum_sha256 = hex(SHA256(compact_json(manifest without checksum_sha256)))` with signers sorted by `signer_id`; identical inputs in any order produce identical manifest bytes. Run combine twice with reversed input order/positional args into two distinct fresh output files to confirm identical output/hash. `--out` is preflighted before any passphrase/leaf use and refuses to overwrite existing files by design (also rejecting symlinks, hardlinks, non-regular targets, missing/unwritable parent directories, input/`<input>.lock` aliases, and paths with the reserved `.lock` suffix — ASCII case-insensitive or Unicode case-folded with default-ignorable/format characters stripped, e.g. `ks.json.LOCK`/`ks.json.loc\u{212A}`), so every rerun/quorum must use a new filename: for example, run 1 writes `/media/guardian-manifest-a.json` (as in the 2-of-3 example above) and the reversed-attestation rerun writes `/media/guardian-manifest-b.json`, then compare them:
  ```bash
  diff -u /media/guardian-manifest-a.json /media/guardian-manifest-b.json
  sha256sum /media/guardian-manifest-a.json /media/guardian-manifest-b.json
  ```
  Verify manifest JSON checksum independently or with `deployTestnet.ts` validation in dry-run, then archive the verified manifest as `guardian-manifest.json`/`oracle-manifest.json`.
- Publish/archive public manifests (`oracle-manifest.json`, `guardian-manifest.json`) + attestations + checksums to the release record and offline backup. **Never put keystores/seeds/passphrases in the release repo, docs, tickets, or chat.**

### Step 4.4 — Wire manifests into deployment and smoke scripts

`contracts/scripts/deployTestnet.ts` reads the manifest paths directly from environment (required, also for dry-run):

```bash
cd contracts
export ORACLE_MANIFEST_PATH=/secure/public/oracle-manifest.json
export GUARDIAN_MANIFEST_PATH=/secure/public/guardian-manifest.json

# Optional deploy controls (exact env names from deployTestnet.ts)
export AEGIS_NETWORK_ID=-3               # default -3 (TON testnet); set deliberately for target network
export AEGIS_TIMELOCK_DELAY_SEC=86400    # 86400..172800 (24-48h); default 86400
export AEGIS_DEPLOYED_MARKETS_OUT=./deployed-markets.json   # default ./deployed-markets.json
export AEGIS_DRY_RUN=1                   # offline plan validation only (no keys/network)
# For live deploy (AEGIS_DRY_RUN unset):
# export USDT_JETTON_MASTER=<basechain-address>
# export USDT_JETTON_WALLET_CODE_BOC=<base64-or-hex BOC>
# export TSTON_JETTON_MASTER=<basechain-address>
# export TSTON_JETTON_WALLET_CODE_BOC=<base64-or-hex BOC>
# export TSTON_HAS_SILENT_BOUNCE_FLAG=false
# optional pilot caps:
# export AEGIS_MAX_SUPPLY_CAP=<base-units>
# export AEGIS_MAX_COL_CAP=<base-units>
# export AEGIS_MARKET_0_MAX_SUPPLY_CAP=<base-units>
# export AEGIS_MARKET_<id>_MAX_COL_CAP=<base-units>
# export AEGIS_MARKET_<id>_SUNSET_MODE=false
```

- Execute `deployTestnet.ts` through your Blueprint/TypeScript runner (`run(provider)` export with `@ton/blueprint`; `buildDeploymentPlan` / `runDryRun` are exported for offline tests/tooling). It validates both manifests with expected roles (`guardian` and `oracle`), maps signers to contract `uint8` IDs, deploys `GuardianTimelock`, `OracleEpochVerifier`, `WtonMaster`, 3 `IsolatedPool` markets, and `ProtocolRegistry` (initial V1 market entries using actual compiled pool code hash), then writes `deployed-markets.json`.
- **Smoke wiring reality check:** `contracts/scripts/smokeTestnet.ts` does **not** read `ORACLE_MANIFEST_PATH` or `GUARDIAN_MANIFEST_PATH`. It reads the **deployed-markets manifest**:
  ```bash
  export AEGIS_DEPLOYED_MARKETS_PATH=./deployed-markets.json   # default ./deployed-markets.json
  export AEGIS_SMOKE_DRY_RUN=1                                 # offline manifest validation only
  # Live smoke (network/RPC):
  # export AEGIS_SMOKE_MAX_ORACLE_AGE_SEC=86400               # default 86400
  # export AEGIS_SMOKE_OWNER=<basechain-address>              # optional non-destructive UserPosition getter check
  ```
  `smokeTestnet.ts` validates the deployed manifest format/addresses/markets and (live mode) checks Guardian `getGovState` threshold/delay + guardian manifest threshold metadata, Oracle `getEpochState` threshold/epoch freshness, wTON 1:1 backing, `ProtocolRegistry.getRegistryInfo`/`getLatestMarketVersion`/`getMarketVersion` and per-market getters/caps/security guards. It embeds the manifest metadata written by `deployTestnet.ts` (`manifests.{guardian,oracle}.{role, threshold, totalSigners, checksumSha256}`); archive both manifests and `deployed-markets.json` together.
- After deployment verify: on-chain `GuardianTimelock.getGovState()` and `getSignerInfo(0..n-1)` roots/pkSeeds/heights match the combined manifests; `OracleEpochVerifier.getEpochState()` and `getSignerInfo` match; `getGuardianAddress()` equals GuardianTimelock; `deployed-markets.json` checksums match manifests; signer ID mapping table stored in runbook.

---

## 5. Stateful Signing Operations (Post-Ceremony)

### 5.1 Signing governance actions (Guardian quorum)

For emergency pause, unpause, or queue actions, the quorum signs the **exact payload hash** (do not sign arbitrary digests). Full procedure, layouts and assembly script are in `INCIDENT_RESPONSE_PLAYBOOK.md` §6/§8 and `UPGRADE_AND_MIGRATION_RUNBOOK.md` §4. Core commands per signer:

```bash
aegis-cli sign \
  --keystore /media/guardian-signer-<i>.json \
  --slot <0..3> \
  --workchain 0 \
  --contract-addr <GUARDIAN_TIMELOCK_HASH> \
  --network-id <GUARDIAN_NETWORK_ID> \
  --valid-until <UNIX_TS> \
  --payload-hash <PAYLOAD_HASH_HEX> \
  --out /media/guardian-<i>-<purpose>.sig.json \
  --passphrase-stdin

# Verify offline before sending anywhere (no passphrase with --keystore)
aegis-cli verify \
  --signature /media/guardian-<i>-<purpose>.sig.json \
  --keystore /media/guardian-signer-<i>.json \
  --workchain 0 \
  --contract-addr <GUARDIAN_TIMELOCK_HASH> \
  --network-id <GUARDIAN_NETWORK_ID> \
  --valid-until <UNIX_TS> \
  --payload-hash <PAYLOAD_HASH_HEX>
```

- Verify returns exit `0` + JSON `valid: true`; exit `1` means stop and investigate. For `OP_GOV_QUEUE` (`0xae500003`) payload hash layout and assembly see playbook §8/§12. For `OP_GOV_PAUSE_NOW` (`0xae500001`) 53-byte layout see playbook §4.4/§6.3.
- `--contract-addr` is the 32-byte hash (64 hex chars) of the deployed GuardianTimelock address, not the raw `0:...` string. `--network-id` must equal deployed `GuardianTimelock.networkId` (from `deployed-markets.json`/deploy plan; `deployTestnet.ts` uses `AEGIS_NETWORK_ID`, default `-3`). Sentinel `SENTINEL_NETWORK_ID` is blank by default and auto-aligns to `TON_NETWORK` (`testnet -> -3`, `mainnet -> -239`; both blank -> `-239`); an explicit value that conflicts with `TON_NETWORK` fails closed at startup. Verify the resolved sentinel network id matches deployed `GuardianTimelock.networkId` before relying on incident cli hints.
- Each signer must consume a fresh leaf; collect at least `threshold` distinct signerId signatures (up to 32). On any `valid: false` or on-chain revert (e.g., `ERR_PQ_ROOT_MISMATCH=104`, `ERR_PQ_LEAF_REUSED=105`, `ERR_EXPIRED=102`), do not reuse that leaf; generate a new proposal/nonce as appropriate with fresh leaves.

### 5.2 Oracle epoch signing & Merkle proofs

Automatic path: `aegis-oracle-relayer` signs each epoch using `ORACLE_KEYSTORE_PATH` (slot `ORACLE_KEYSTORE_SLOT`, signer `ORACLE_SIGNER_ID`, `ORACLE_NETWORK_ID`, `ORACLE_VALID_UNTIL_SEC`) over `payload_hash = SHA256("AEGISORC" || epochId[u64] || epochTs[u32] || epochPriceRoot[32] [|| inlinePoolCell.hash 32 if inline pools non-empty])` and contract address hash `ORACLE_EPOCH_ADDRESS`; see `UPGRADE_AND_MIGRATION_RUNBOOK.md` §5.1 for env wiring and the live-broadcast caveat. Manual/offline verification/operation:

```bash
# Build & verify the Oracle Merkle tree / epoch payload hash offline from feeds.json
aegis-cli oracle-merkle build --input /media/feeds.json --epoch-id <u64> --epoch-ts <u32> --out /media/oracle-tree-epoch-<N>.json
aegis-cli oracle-merkle verify --proofs /media/oracle-tree-epoch-<N>.json --input /media/feeds.json --root <ROOT_HEX>

# Sign the epoch payload hash on an air-gapped signer device
aegis-cli sign \
  --keystore /media/oracle-signer-<i>.json \
  --slot <0..3> \
  --workchain 0 \
  --contract-addr <ORACLE_EPOCH_ADDRESS_HASH> \
  --network-id <ORACLE_NETWORK_ID> \
  --valid-until <UNIX_TS> \
  --payload-hash <EPOCH_PAYLOAD_HASH_HEX> \
  --out /media/oracle-<i>-epoch-<epochId>.sig.json \
  --passphrase-stdin

aegis-cli verify --signature /media/oracle-<i>-epoch-<epochId>.sig.json \
  --keystore /media/oracle-signer-<i>.json --workchain 0 \
  --contract-addr <ORACLE_EPOCH_ADDRESS_HASH> --network-id <ORACLE_NETWORK_ID> \
  --valid-until <UNIX_TS> --payload-hash <EPOCH_PAYLOAD_HASH_HEX>
```

- Use a per-epoch Oracle tree filename (`<N>` is the epoch id). `--out` is preflighted before any passphrase/leaf use and refuses to overwrite existing files by design (rejects symlinks, hardlinks, non-regular targets, missing/unwritable parents, input/`<input>.lock` aliases, and reserved `.lock` suffix variants including ASCII case-insensitive, Unicode case-folded, and default-ignorable-stripped names), so re-running the build for an epoch or building another epoch must use a fresh filename and `verify` must point at the matching path.

- **Inline pool caveat:** when the relayer pushes to inline/registered pools with `hasInlinePools=true`, the signed payload hash includes the 32-byte `inlinePoolCell.hash()` (address-list cell, max 32 Basechain addresses) appended after `epochPriceRoot`; `aegis-cli oracle-merkle build` produces only the 3-field `epoch_payload_hash_hex` (without inline pools). Do not sign/compare a tree-only hash if inline pools are included — compute the exact inline hash matching the relayer/contract (`compute_oracle_epoch_payload_hash_with_inline_pools` / `computeOracleEpochPayloadHashWithInlinePools`). Verify against expected OC list and contract epoch transition (`epochId` strictly increases, `epochTs >= prev`, `<= now + 5`).
- Oracle admin operations (rotation/pool registration) originate from GuardianTimelock (oracle `guardianAddr`): queue via GuardianTimelock targeting `OracleEpochVerifier` with inner payload `OP_ORACLE_ROTATE_SIGNER (0xae400002)`; see §6.

---

## 6. Rotation Checklist & `retiredRoots` Procedure

### 6.1 When to rotate

- `aegis-cli rotate-check --keystore <f> --threshold 10` exits `2` (`rotation_needed=true`; `triggering_slots` non-empty) — any slot remaining ≤ threshold% capacity; or `inspect` shows any slot near exhaustion.
- Suspected/confirmed key or device compromise, operator departure, lost backup, passphrase exposure, or scheduled key-lifetime policy.
- Never let a slot exhaust: `aegis-cli sign` hard-refuses exhausted slots/leaf reuse; plan rotation with headroom (e.g., rotate when ≥ 20% remaining or at latest default 10% trigger).

### 6.2 Root/retirement rules (verified on-chain)

- Both `GuardianTimelock` and `OracleEpochVerifier` store `retiredRoots: map<uint256, bool>`:
  - On registering a signer (new or overwriting an existing `signerId` with a new `xmssRoot`/`pkSeed`): the new root is marked in `retiredRoots` immediately, and **any previously registered root for that signerId** is marked retired. `assert(!st.retiredRoots.exists(xmssRoot))` rejects any root already seen/retired (even under a different signer ID). Overwriting the same signer ID with identical `(xmssRoot, pkSeed)` is rejected (`prev.xmssRoot != xmssRoot || prev.pkSeed != pkSeed`).
  - On removing a signer: requires `signerCount > threshold`; marks old root retired; deletes signer; `signerCount -= 1`.
  - Set threshold: `newThreshold >= minAllowed` (`2` when `signerCount >= 2`, else `1`) and `<= signerCount`.
  - Guardian set delay: `86400 <= newDelay <= 172800`.
  - Oracle set pool/guardian sub-actions also exist; guardian change requires Guardian-sender oracle op, so queue it through GuardianTimelock intentionally.
- **Consequence:** a retired root can never be registered again (even as a "replacement"). Each rotation must generate a **fresh root + pkSeed** on a fresh air-gapped ceremony; keep a permanent root registry ledger with fingerprint, role, signer ID, device ID, generated/registered/retired dates.

### 6.3 Guardian Timelock rotation procedure (`OP_GOV_ROTATE_GUARDIAN = 0xae500007`)

Use a new air-gapped key ceremony (§4) for the replacement signer(s)/new root(s) first; only public roots/attestations move online.

- **Payload/command shapes (verified in `guardian_timelock.tolk`):**
  - Outer Guardian message body: `op(32)=0xae500007 | opId(64) | subAction(8) | sigCount(8) | ref sigListRef | ref actionPayload`.
  - Payload hash signed by quorum: `SHA256("AEGISGOV" || 0xae500007[u32] || opId[u64] || subAction[u8] || actionPayload.hash[32])`.
  - `actionPayload` cell by `subAction`:
    - `0 = GOV_ROTATE_SET_SIGNER`: `signerId(8) | xmssRoot(256) | pkSeed(256) | height(8)`; `height` 2..16.
    - `1 = GOV_ROTATE_REMOVE_SIGNER`: `signerId(8)`.
    - `2 = GOV_ROTATE_SET_THRESHOLD`: `newThreshold(8)`.
    - `3 = GOV_ROTATE_SET_DELAY`: `newDelay(32)`.
  - After quorum verification, `OP_GOV_ROTATE_GUARDIAN` enqueues a **self-targeted** timelocked transaction (`target = GuardianTimelock`, `payload = SELF_OP_ROTATE_GUARDIAN (0xae5f0002) | subAction(8) | ref actionPayload`, `valueCoins = 0`, `delay = st.delaySec`). It does not take effect immediately: after `eta`, anyone sends `OP_GOV_EXECUTE(txId)` (`0xae500004`), and GuardianTimelock executes the self-action.
- **Steps:**
  1. Run fresh ceremony for replacement root(s); verify manifest/attestation fingerprints; record keeper.
  2. Choose operation order that preserves threshold:
     - **Add new signer** first (if `signerCount` can grow; maximum 5 per manifest convention; contract map supports more `uint8` IDs but deploy manifest total_signers limited 1..5, so plan IDs within 0..4 or documented).
     - **Replace in place** (`SET_SIGNER` with an existing `signerId`): allowed if new root/seed differs from prev; signs immediately under new key after execution; old root retired. Existing `slots` resets for new key.
     - **Remove old signer** only if `signerCount > threshold`; verify enough new-key signers can form quorum before removing old key.
     - **Threshold/delay changes:** keep `threshold >= 2` for multi-signer production; changes are effective after the timelock execution of that proposal (note threshold change proposal itself is verified under current threshold at queue time; execution is permissionless).
  3. Quorum operators build `actionPayload` (cell BOC), compute payload hash, sign with `aegis-cli sign` over `--contract-addr <GUARDIAN_TIMELOCK_HASH> --network-id <GUARDIAN_NETWORK_ID> --payload-hash <payload_hash>`, verify, assemble `OP_GOV_ROTATE_GUARDIAN` body and broadcast internal message to GuardianTimelock with ~0.2 TON.
  4. Verify queue: `getGovState().nextTxId` incremented; `getQueuedTx(txId)` shows `target=GuardianTimelock`, expected `eta`; record `txId`.
  5. After `eta`, send `OP_GOV_EXECUTE(txId)` (~0.1–0.2 TON); verify trace exit `0`.
  6. Verify on-chain: `getGovState()` (`threshold`, `signerCount`, `delaySec`); `getSignerInfo(newSignerId)` shows expected root/pkSeed/height and empty slots (0 used); old signer removed if applicable; old root can no longer be registered (retired). Re-run a quorum-signed no-op/safe test proposal on testnet using the new quorum before relying on it in production; update signer roster, manifests/ceremony records, and operator comms. Securely destroy old keystores/media per policy after retention window; record root retirement.

### 6.4 Oracle signer rotation procedure (`OP_ORACLE_ROTATE_SIGNER = 0xae400002`)

Oracle admin ops require `in.senderAddress == st.guardianAddr` (GuardianTimelock), so in production they are queued through GuardianTimelock `OP_GOV_QUEUE` targeting `OracleEpochVerifier` (not signed by oracle quorum, but approved by Guardian quorum + 24–48h timelock).

- Inner payload body (`op(32)=0xae400002 | opId(64) | subAction(8) ...`):
  - `0 = ORACLE_ADMIN_SET_SIGNER`: `signerId(8) | xmssRoot(256) | pkSeed(256) | height(8)`.
  - `1 = ORACLE_ADMIN_REMOVE_SIGNER`: `signerId(8)`.
  - `2 = ORACLE_ADMIN_SET_THRESHOLD`: `newThreshold(8)`.
  - `3 = ORACLE_ADMIN_SET_POOL`: `marketId(8) | hasAddr(bool) | [poolAddr(address)]`; registers/clears `st.pools[marketId]`.
  - `4 = ORACLE_ADMIN_SET_GUARDIAN`: `newGuardian(address)`.
- **Steps:**
  1. Generate fresh Oracle key ceremony for new signer/root(s); record root ledger.
  2. Build the inner `OP_ORACLE_ROTATE_SIGNER` payload cell, then queue it with GuardianTimelock `OP_GOV_QUEUE` (Guardian quorum signs the queue payload hash; see `UPGRADE_AND_MIGRATION_RUNBOOK.md` §1.2/§4 and playbook §8); after eta `OP_GOV_EXECUTE(txId)` targets `OracleEpochVerifier`.
  3. Verify `OracleEpochVerifier.getEpochState()` (`threshold`, `signerCount`), `getSignerInfo` new root, `getGuardianAddress()` unchanged, and (if set) `getRegisteredPool(marketId)` for pool registration. Old root retired; registering it again reverts.
  4. Update off-chain relayer signer config per operator (`ORACLE_SIGNER_ID`, `ORACLE_KEYSTORE_PATH`, `ORACLE_KEYSTORE_SLOT`, passphrase source, `ORACLE_NETWORK_ID`); new quorum must produce fresh epoch with new leaves; verify on-chain epochId advances and root matches `OracleEpochVerifier.getEpochState().epochPriceRoot`; monitor until new quorum healthy. Securely retire old Oracle keystores/media.
  5. Note Oracle `OP_ORACLE_ROTATE_SIGNER` itself executes immediately once GuardianTimelock sends it (after the timelock queue); it is not separately timelocked by Oracle. That is why the Guardian queue delay is mandatory and must be verified before execution.

### 6.5 Backup, compromise & recovery checklist

- [ ] Keystores backed up only after signing, two encrypted copies, separated from passphrases; restore never rolls back slot counters.
- [ ] `inspect`/`rotate-check` run at least monthly and after every signing ceremony; rotation initiated at/before threshold (exit 2).
- [ ] Fresh root generated on fresh air-gapped device for every rotation; no retired/zero/duplicate root/pkSeed registered; no same root across roles.
- [ ] Ceremony manifests/attestations re-generated for new quorum and archived; deployment env points to updated manifests; signature checks pass.
- [ ] If key/device compromise suspected: immediately pause affected pools via Guardian `OP_GOV_PAUSE_NOW` (if Guardian compromised, use emergency procedures/external incident plan), rotate Guardian signer IDs/threshold/delay and Oracle signer IDs/root via timelocked governance, update relayer configs, revoke/replace any operator access, preserve evidence. Never reuse compromised root/keystore/leaf.
- [ ] Verify leaf slots on-chain (`getSignerInfo(signerId).slots`) match composition policy; note on-chain slots advance whenever a signature is included in a successful verification (or even if later steps in a tx fail after `verifyAndConsumeQuorum` commits? Contracts commit consumed leaves before outbound messages; a failed inner action after verification still consumes leaves — treat every broadcast as consuming leaves).
- [ ] Audit trail: signed/verified signature JSONs, tx hashes, manifests, ceremony logs, device hashes retained per retention policy (public signatures/hashes only; no secrets).

---

## 7. Exact Env & Deployment Wiring Summary

| Script / component | Env vars verified | Notes |
| :--- | :--- | :--- |
| Shared TON transport (all Rust daemons) | `TON_NETWORK` (`mainnet` \| `testnet`), `TON_RPC_SOURCE` (`adnl` \| `adnl_with_http_fallback` \| `http`), `TON_LITESERVER_CONFIG_PATH`, `TON_ADNL_MAX_CONNECTIONS` (`1..=20`, default `6`), `TON_ADNL_TIMEOUT_MS` (`1000..=60000`, default `10000`), `RPC_FALLBACK_ENDPOINTS`. | Blank `TON_RPC_SOURCE` = `adnl_with_http_fallback` when `RPC_ENDPOINT` is set, pure `adnl` when unset; target-bearing daemons left blank still fail closed without `RPC_ENDPOINT`. Explicit `TON_RPC_SOURCE=adnl` is the pure-ADNL exception allowing monitored targets without `RPC_ENDPOINT`. Explicit conflicting `TON_NETWORK` values fail closed. Full defaults in `infra/.env.example`; compose forwards every key. |
| `contracts/scripts/deployTestnet.ts` | Required: `GUARDIAN_MANIFEST_PATH`, `ORACLE_MANIFEST_PATH`; even with dry-run. Optional: `AEGIS_NETWORK_ID` (default `-3`), `AEGIS_TIMELOCK_DELAY_SEC` (`86400..172800`, default `86400`), `AEGIS_DRY_RUN=1`, `AEGIS_DEPLOYED_MARKETS_OUT` (default `./deployed-markets.json`), `AEGIS_MAX_SUPPLY_CAP`, `AEGIS_MAX_COL_CAP`, `AEGIS_MARKET_<id>_MAX_SUPPLY_CAP`, `AEGIS_MARKET_<id>_MAX_COL_CAP`, `AEGIS_MARKET_<id>_SUNSET_MODE`, `AEGIS_SUNSET_MODE`, `USDT_JETTON_MASTER`, `USDT_JETTON_WALLET_CODE_BOC`, `TSTON_JETTON_MASTER`, `TSTON_JETTON_WALLET_CODE_BOC`, `TSTON_HAS_SILENT_BOUNCE_FLAG`. | Manifest roles validated `guardian`/`oracle`; threshold `>=2` when n≥2; deploy output records `manifests.{guardian,oracle}.{role,threshold,totalSigners,checksumSha256}` and `contracts.protocolRegistry`. |
| `contracts/scripts/smokeTestnet.ts` | `AEGIS_DEPLOYED_MARKETS_PATH` (default `./deployed-markets.json`), `AEGIS_SMOKE_DRY_RUN=1`, `AEGIS_SMOKE_MAX_ORACLE_AGE_SEC` (default `86400`), `AEGIS_SMOKE_OWNER` (optional). | Does **not** read manifest path env vars. Reads `deployed-markets.json`; requires `contracts.protocolRegistry`; checks manifest metadata + on-chain state. |
| `aegis-oracle-relayer` | `ORACLE_EPOCH_ADDRESS`, `ORACLE_KEYSTORE_PATH`, `ORACLE_KEYSTORE_SLOT` (`0..3`), `ORACLE_KEYSTORE_PASSPHRASE_FILE` (preferred) **or** legacy `AEGIS_PASSPHRASE` (must stay blank with file-based injection), `ORACLE_SIGNER_ID` (`0..255`), `ORACLE_NETWORK_ID` (blank auto-aligns to `TON_NETWORK`; both blank -> `-239`; conflict fails closed), `ORACLE_VALID_UNTIL_SEC` (default `300`), `PROTOCOL_REGISTRY_ADDRESS`, `RPC_ENDPOINT`, `RPC_API_KEY`, shared TON transport envs (`TON_NETWORK`, `TON_RPC_SOURCE`, `TON_LITESERVER_CONFIG_PATH`, `TON_ADNL_MAX_CONNECTIONS`, `TON_ADNL_TIMEOUT_MS`, `RPC_FALLBACK_ENDPOINTS`), `ORACLE_INLINE_POOLS`, `ORACLE_EXTRA_FEED_IDS` (optional comma-separated `>= 3`, max 32), `MIN_SOURCES`, `ORACLE_START_EPOCH_ID`, `CHECKPOINT_PATH`, `HEALTHCHECK_PATH`, feed source envs. | Must match deployed network id and signer IDs; `PROTOCOL_REGISTRY_ADDRESS` requires `RPC_ENDPOINT` unless `TON_RPC_SOURCE=adnl`; live broadcast caveat in upgrade runbook §5.1; compose whitelist caveat. |
| `aegis-sentinel` | `SENTINEL_NETWORK_ID` (blank auto-aligns to `TON_NETWORK`; both blank -> `-239`; conflict fails closed), `GUARDIAN_TIMELOCK_ADDRESS`, `WTON_MASTER_ADDRESS`, `PROTOCOL_REGISTRY_ADDRESS`, `RPC_ENDPOINT`, `RPC_API_KEY`, shared TON transport envs (`TON_NETWORK`, `TON_RPC_SOURCE`, `TON_LITESERVER_CONFIG_PATH`, `TON_ADNL_MAX_CONNECTIONS`, `TON_ADNL_TIMEOUT_MS`, `RPC_FALLBACK_ENDPOINTS`), `TSTON_TON_ANCHOR` (default `auto`), `SENTINEL_INCIDENT_DIR`, `CHECKPOINT_PATH`, thresholds/gas envs. | Resolved network id must equal deployed `GuardianTimelock.networkId`; otherwise incident `cliSignHint` signatures will fail on-chain. `TON_RPC_SOURCE=adnl` allows pure-ADNL monitoring without `RPC_ENDPOINT`. |
| `aegis-indexer` | Shared TON transport envs, `RPC_ENDPOINT`, `RPC_API_KEY`, `PROTOCOL_REGISTRY_ADDRESS`, `POOL_ADDRESS_MARKET_0..2`, `HOST`/`PORT` (`HOST=` blank in `.env.example`; bare-metal binds `127.0.0.1`, compose resolves `${HOST:-0.0.0.0}`; `PORT` compose `${PORT:-8080}`), `CORS_ORIGIN`/`CORS_ORIGINS` (compose derives from `AEGIS_DOMAIN` when blank), `MAX_CONSECUTIVE_ERRORS`, `TRUST_PROXY` (bare-metal blank = `false`; compose default `true`), `TRUST_CLOUDFLARE_HEADER` (`false`), `INDEXER_OHLCV_SOURCE` (`adnl` default), `INDEXER_OHLCV_LITESERVER_CONFIG_PATH`, `INDEXER_OHLCV_ADNL_MAX_CONNECTIONS`, `INDEXER_OHLCV_ADNL_TIMEOUT_MS`. | Gateway routes `/api/v1/ton/pq-state/:address` and `/api/v1/wallet/:address/balances` accept `?fresh=1`; `/api/v1/ohlcv/:market_id` accepts `?tf=` in `{1m,5m,15m,30m,1h,4h,1d}`; gateway returns `503 ton_gateway_unavailable` when no TON transport/gateway is attached. |

---

## 8. Ceremony Verification Checklist (attach to release record)

- [ ] `cli-rs` `cargo test --release -- --nocapture` passes; binary SHA-256 recorded; same binary hash used on every air-gapped device; `--help`/`--version` checked.
- [ ] Every signer device generated its own keystore with `keygen --height 12` and passphrase via stdin/file/env (no CLI secret flags); `inspect` confirms root/pk_seed/height/4 slots per signer.
- [ ] `ceremony init-signer` attestations contain only public fields (`format: aegis-pq-attestation`, `version: 1`, `signer_id`, `role`, `height`, `root_hex`, `pk_seed_hex`, `fingerprint_sha256`) and no secret/ciphertext fields.
- [ ] `ceremony combine` outputs deterministic manifests with sorted signers; threshold/role/count/checksum verified; reversed-order rerun byte-identical; public-only files archived; no keystores/passphrases outside signer custody.
- [ ] Manifest signer→on-chain `uint8` mapping documented and verified; Oracle ≥3-of-5, Guardian 2-of-3 or 3-of-5 `k>=2`; `deployTestnet.ts` manifest validation dry-run passes; `AEGIS_NETWORK_ID` and `AEGIS_TIMELOCK_DELAY_SEC` (24–48h) recorded.
- [ ] Deployment executed only after `ORACLE_MANIFEST_PATH`/`GUARDIAN_MANIFEST_PATH` verified; `deployed-markets.json` includes both manifests' checksums and `contracts.protocolRegistry`; `smokeTestnet.ts` (dry-run + live) passes; on-chain `getGovState`/`getSignerInfo`/`getEpochState` match manifests and thresholds.
- [ ] TON transport env verified (`TON_NETWORK`, `TON_RPC_SOURCE`, `TON_LITESERVER_CONFIG_PATH`, ADNL connection/timeout bounds, `RPC_FALLBACK_ENDPOINTS`) and `SENTINEL_NETWORK_ID` resolved id matches deployed `GuardianTimelock.networkId` (blank auto-aligns to `TON_NETWORK`; explicit conflict fails closed).
- [ ] First post-ceremony signing rehearsed (testnet proposal/epoch) with `aegis-cli sign` + `verify`; fresh leaves consumed; slot state backed up after signing; `rotate-check` baseline saved; retirement/rotation plan documented.
- [ ] No secrets or real private key material in repository, docs, deployment manifests, tickets, or logs; backup media sealed and logged.
