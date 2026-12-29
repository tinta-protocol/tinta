# Tinta Protocol — Immutable V1 → V2 Upgrade & Migration Runbook

**Scope:** Zero-`SETCODE`, immutable `IsolatedPool` V1 → V2 upgrades on TON Basechain (`wc = 0`) using `ProtocolRegistry`, `GuardianTimelock` (24–48h timelock), `OP_POOL_SET_CAPS` Sunset/Wind-down mode, automatic relayer/liquidator servicing of V1 `SUNSET` pools while `B_total > 0`, the standalone Web App 2-step V1→V2 Migration Assistant, and final V1 retirement via `OP_REG_SET_STATUS(DEPRECATED)`.
**Audience:** Release manager, Guardian quorum operators, protocol engineer, SRE, support/ops.
**Companion docs:** `INCIDENT_RESPONSE_PLAYBOOK.md` (emergency pause/reconcile), `AIR_GAPPED_KEY_CEREMONY_GUIDE.md` (quorum manifests/signing).

---

## 0. Source, ABI & Working-Tree Status

- **Verified release:** Clean-room **7/7 subsystems PASS — 199/199 Lean 4 theorems (100% kernel-audited, 0 `sorry`, 0 `admit`, 0 custom `axiom`) + 1602 passing (+12 ignored `services-rs`) executable tests** (contracts 16 suites / 123 tests incl. deterministic 170-step fuzzer and audit F-01–F-07 / F-12 / F-14 / F-15 regressions, crypto-rs 19, cli-rs 56 passed / 0 failed / 0 ignored incl. `e5_security_hardening` and `fail_closed_regression`, wasm-rs 9, services-rs 805 passed / 0 failed / 12 ignored across 6 crates incl. `financial_invariants_fuzz`, `daemon_crash_chaos`, `liquidator_chaos`, `indexer_hill_climb_bench`, `core_hotpath_hill_climb_bench`, `aegis-ohlcv` and `aegis-sentinel`, services/TMA 590 tests across 10 Jest suites: `Services`, `ChartsAndSwapFixes`, `FrontendAudit86r`, `OnchainHistory`, `Wave9BackendHardening`, `OracleAuditFixes`, `IndexerTonGatewayTandem`, `TmaChaosResilience`, `Wave2BRemediation`, `CrossStackParity`); `aegis-cli` cosigning subcommands `sign-incident`, `combine-pause-sigs`, `sign-oracle-epoch` tested in 56/56 CLI tests. Public TON Testnet (`networkId = -3`, deployment `#6d5c073`) is live at **Epoch 1** (`epochTs = 1798390237`, root `0e1455c1f2307ce5a97947e0be242f2d93c5ba225252cd903fb7ef74241e91bf`): `ProtocolRegistry` `EQBnm3T7RZQ458iL6un5ooK2k6mxtl1QljTwV3bOOB3tOBjE`, `GuardianTimelock` `EQBw6qJQm9s98g5zCwh15CtD5dTu2whHIiv-DXW7FhJUELPZ`, `OracleEpochVerifier` `EQDgDwI5RB0Dg0Zk_flNtaW94efjalZ7B3SXstSSjwk768gS`, `WtonMaster` `EQA2Ua31d7_R3Aff0ahaXPNoUKnC2lokF8_1MdjKhtNDj6My`, Markets 0/1/2 `EQC__qoWfHy6SnvWKmwgYz6jLEP4QYCQ8KtcwAnoxP7pTv0n`, `EQAfHcIvY6RpdljcjoeeHYuspKia0XppiXyeZzz2bxmKWg8H`, `EQDHA8Jyd3M9ib3aFTdkWM5Xgd98wOejUVvq-ymj98LUYFUf`. Referenced sources:
  - [`contracts/contracts/common/opcodes.tolk`](../contracts/contracts/common/opcodes.tolk)
  - [`contracts/contracts/protocol_registry.tolk`](../contracts/contracts/protocol_registry.tolk)
  - [`contracts/contracts/isolated_pool.tolk`](../contracts/contracts/isolated_pool.tolk)
  - [`contracts/contracts/guardian_timelock.tolk`](../contracts/contracts/guardian_timelock.tolk)
  - [`contracts/contracts/oracle_epoch.tolk`](../contracts/contracts/oracle_epoch.tolk)
  - [`contracts/contracts/wton_master.tolk`](../contracts/contracts/wton_master.tolk)
  - [`contracts/wrappers/ProtocolRegistry.ts`](../contracts/wrappers/ProtocolRegistry.ts), [`IsolatedPool.ts`](../contracts/wrappers/IsolatedPool.ts), [`GuardianTimelock.ts`](../contracts/wrappers/GuardianTimelock.ts)
  - [`contracts/scripts/deployTestnet.ts`](../contracts/scripts/deployTestnet.ts), [`contracts/scripts/smokeTestnet.ts`](../contracts/scripts/smokeTestnet.ts)
  - [`services-rs/crates/aegis-core/src/ton/registry.rs`](../services-rs/crates/aegis-core/src/ton/registry.rs), [`services-rs/crates/aegis-oracle-relayer/src/lib.rs`](../services-rs/crates/aegis-oracle-relayer/src/lib.rs), [`services-rs/crates/aegis-liquidator/src/lib.rs`](../services-rs/crates/aegis-liquidator/src/lib.rs), [`services-rs/crates/aegis-sentinel/src/daemon.rs`](../services-rs/crates/aegis-sentinel/src/daemon.rs)
  - [`services/src/tma/src/migrationPanel.ts`](../services/src/tma/src/migrationPanel.ts), [`services/src/tma/src/apiClient.ts`](../services/src/tma/src/apiClient.ts), [`services/src/tma/src/txBuilder.ts`](../services/src/tma/src/txBuilder.ts)
- **Release verification status:** `protocol_registry.tolk` (incl. latest-active guard), `deployTestnet.ts`, `smokeTestnet.ts`, `wrappers/ProtocolRegistry.ts`, `wrappers/WtonMaster.ts`, `wrappers/WtonWallet.ts`, `RegistryAndSecurityGuards.spec.ts`, `ProductionCompletion.spec.ts`, `Wave2FuzzAndInvariants.spec.ts` (deterministic 170-step fuzzer), `AuditF01F07Regressions.spec.ts`, `OracleAuditFixes.spec.ts`, `UpgradeSafety.lean` (71 theorems), `aegis-sentinel`, `aegis-ohlcv`, `aegis-core/src/ton/registry.rs`, and the TMA/migration/KYT modules are verified release code. Contracts: 16 suites / 123 tests PASS; crypto-rs: 19 tests PASS; cli-rs: 56 passed / 0 failed / 0 ignored PASS (`clippy --all-targets -- -D warnings` clean; incl. `e5_security_hardening`, `fail_closed_regression`); wasm-rs: 9 tests PASS; services-rs: 805 passed / 0 failed / 12 ignored (6 crates; incl. `financial_invariants_fuzz`, `daemon_crash_chaos`, `liquidator_chaos`, `indexer_hill_climb_bench`, `core_hotpath_hill_climb_bench`); services/TMA: 590 tests PASS across 10 Jest suites (`Services`, `ChartsAndSwapFixes`, `FrontendAudit86r`, `OnchainHistory`, `Wave9BackendHardening`, `OracleAuditFixes`, `IndexerTonGatewayTandem`, `TmaChaosResilience`, `Wave2BRemediation`, `CrossStackParity`); formal: 199/199 theorems verified (0 `sorry`, 0 `admit`, 0 custom `axiom`); total **1602 passing (+12 ignored `services-rs`)**. Post-deploy pentest and audit remediation (F-01–F-17) covers TVM mode-128 prefund-safe refunds + bounce-on-action-fail, pool-push-aware oracle gas preflight (`0.40 TON` default), O(log k) `powRay` IRM compounding with full Tolk↔Rust saturation parity, wTON burn excess refunds and `internal_transfer` gas guard, workchain-checked Guardian bounces, `TRUST_CLOUDFLARE_HEADER` separation, Binance `USDCUSDT` inversion with stablecoin base allowlist (`USDC`/`FDUSD`/`TUSD`/`DAI`/`USDP`, `QuoteCurrency::Usdc` strictly for `USDCUSDT`) + USDT→USD normalization + Kraken/Coinbase anchors + USDC-cross collapse, strict `pair_floor_abs` 2-inlier gate, share-price `BadDebtDrop` + immutable pinned `bootstrapped_lst_anchor_wad` / explicit `TSTON_TON_ANCHOR` priority over sliding `SecurityGuards` anchors, `cashAvail`-capped reserve withdrawals and post-SKIM recovery/bounce cuts, symmetric `ESCROW_KIND_SUPPLY_BOUNCE` quarantine forfeit unwinding, `escrowLiq`-before-`processedOps` ordering in `SUBOP_LIQUIDATE`, `MIN_OP_GAS_CLAIM = 0.12 TON` with `SEND_MODE_IGNORE_ERRORS` on refund excess, cumulative reserve-withdraw cushion accounting, opcode-domain-separated reserve-withdraw replay keys, lazy dynamic-cell loads, expanded-BOC DAG bounds, secret-redacting HTTP/fetcher `Debug` impls, fail-closed Web Locks-only TMA keystore locking, and historical OHLCV seeding. Remaining mainnet gate is the external independent human audit on the final commit plus live deployment rehearsals.
- **Never include addresses/hashes/keys as guesses.** Use deployment manifests, on-chain getters, and fresh compile output; placeholders like `<V2_CODE_HASH>` must be replaced and cross-checked before any transaction.

---

## 1. Immutable Upgrade Architecture & Exact ABI

### 1.1 Invariants

1. **No `SETCODE`/`SETDATA` backdoors.** All contracts use `contract.setData` only for their own state; code cells are immutable at deploy. `IsolatedPool` code is never replaced in place. V2 is a newly deployed `IsolatedPool` at a distinct Basechain address with a new compiled code hash.
2. **`ProtocolRegistry` is an append-only version ledger** on Basechain (`wc = 0`), owned/controlled by `guardianAddr` (= the `GuardianTimelock` contract address). Its status enum (`uint8`):
   - `0 = ACTIVE`
   - `1 = SUNSET`
   - `2 = DEPRECATED`
3. **Status transitions are strictly monotonic and latest-active protected:** `OP_REG_SET_STATUS` asserts `newStatus <= 2` and `newStatus > entry.status`, and rejects changing the latest active version so a market cannot be stranded (`RegistryInvariant.latestActive`); an entry can move `ACTIVE → SUNSET → DEPRECATED` (or `ACTIVE → DEPRECATED`), never backwards, and the latest active version leaves ACTIVE only via `OP_REG_PROPOSE_UPGRADE`. `poolAddr`, `codeHash`, `deployedAt`, `successorAddr` are never altered by status updates. `OP_REG_PROPOSE_UPGRADE` requires the old entry to be `ACTIVE`, records the old entry as `SUNSET` with `successorAddr = newPoolAddr` and `migrationDeadline`, and adds a new `ACTIVE` version entry; the formal models in `UpgradeSafety.lean` pin these transition, wTON burn-reserve, and isolated-pool gate semantics to the Tolk implementation.
4. **All registry mutations/most pool controls are authenticated by sender identity, not by embedded signatures at the target contract:** `ProtocolRegistry` checks `in.senderAddress == st.guardianAddr`; `IsolatedPool` management ops (`OP_POOL_SET_CAPS`, `OP_POOL_SET_SECURITY_GUARDS`, `OP_POOL_SET_PAUSE`, `OP_POOL_RECONCILE_QUARANTINE`, etc.) check `in.senderAddress == addrs.guardianAddr`. In production both `guardianAddr` values are the `GuardianTimelock` contract address, so every such action is executed only after:
   - Guardian quorum signs an `OP_GOV_QUEUE` payload hash (`0xae500003`) via WOTS+C-256, with the inner call cell as `opPayloadCell` and delay `>= st.delaySec` (24–48h), then
   - anyone calls `OP_GOV_EXECUTE(txId)` after `eta` (within the 7-day grace period).
   **Do not send management ops directly from an EOA** — they revert `ERR_UNAUTHORIZED (100)`.
5. **Sunset mode is one-way.** `OP_POOL_SET_CAPS` sets `st.marketId |= 0x8000` when `sunsetMode=true`; a later call cannot set it false (`assert(!hasSunsetMode(st) || newSunsetMode)`). Sunset blocks new Supply, Deposit Collateral, and Borrow; Repay, Withdraw Supply, Withdraw Collateral, Liquidate, and Emergency Exit remain available. (See `formal/AegisFormal/UpgradeSafety.lean` `sunset_*` theorems and `ProductionCompletion.spec.ts` cap/sunset tests.)
6. **V1 actors remain live for users' exits:** registry status and pool `sunsetMode` do not disable repayment/withdrawals/emergency exits/liquidations. Retiring V1 in the registry is a discovery/UX/status step, not a fund freeze.

### 1.2 Opcode & body reference (verified)

| Op | Hex | Sender requirement | Body layout (after `parseHeader`: op(32) + opId(64)) | Effects |
| :--- | :--- | :--- | :--- | :--- |
| `OP_REG_REGISTER_MARKET` | `0xae610801` | Registry `guardianAddr` | `marketId(16) | version(16) | poolAddr(address) | codeHash(256)` | Adds `ACTIVE` entry; only sets `latest` if market absent; `entryCount += 1`; rejects existing `(marketId, version)`, masterchain pool, zero hash. |
| `OP_REG_PROPOSE_UPGRADE` | `0xae610802` | Registry `guardianAddr` | `marketId(16) | oldVersion(16) | newVersion(16) | newPoolAddr(address) | newCodeHash(256) | migrationDeadline(32)` | Requires old entry `ACTIVE`, `newVersion > oldVersion`, new key unused, `newPool != oldPool`, Basechain, `newCodeHash != 0`. Marks old `SUNSET` + successor + deadline (preserves old pool/codeHash/deployedAt); inserts new `ACTIVE`; updates `latest` (`activeVersion=newVersion`, `sunsetVersion=oldVersion`, `hasSunset=true`, `migrationDeadline`); `entryCount += 1`. |
| `OP_REG_SET_STATUS` | `0xae610803` | Registry `guardianAddr` | `marketId(16) | version(16) | newStatus(8)` | Strictly monotonic `newStatus <= 2 && newStatus > entry.status`; only `status` changes. |
| `OP_REG_SET_CORE_ADDRESSES` | `0xae610804` | Registry `guardianAddr` | `oracleAddr(address) | wtonMasterAddr(address) | minClientVersion(32)` | Updates core addresses/min client version in registry info (Basechain only). |
| `OP_POOL_SET_CAPS` | `0xae300008` | Pool `guardianAddr` | `maxSupplyCap(coins) | maxColCap(coins) | sunsetMode(bool)` | Writes caps; setting `true` sets irreversible Sunset bit. `getCapState()` returns `(maxSupplyCap, maxColCap, sunset)`. Cap `0` means unlimited. |
| `OP_POOL_SET_SECURITY_GUARDS` | `0xae300009` | Pool `guardianAddr` | `maxPriceJumpBps(16 ≤ 5000) | anchorColPriceWad(128) | anchorLoanPriceWad(128) | maxSingleBorrow(coins) | maxSingleWithdraw(coins) | badDebtAutoPauseBps(16 ≤ 10000)` | Updates lazy `SecurityGuards` (price-jump CB threshold/anchors, per-tx borrow/withdraw caps, bad-debt auto-pause). Optional existing-v1 pools may have `guards = null` → getter returns zeros. |
| `OP_ORACLE_UPDATE_EPOCH` | `0xae400001` | Oracle quorum (internal message) | `epochId(64) | epochTs(32) | epochPriceRoot(256) | sigCount(8) | hasInlinePools(bool) | ref sigList | [ref inlinePoolCell]` | Advances verifier epoch monotonically (`epochTs >= prev`, `<= now + 5`), consumes signer leaves, pushes `OP_POOL_UPDATE_ORACLE_ROOT` to registered pools (`st.pools`) and optional inline pools. |
| `OP_ORACLE_ROTATE_SIGNER` | `0xae400002` | Oracle `guardianAddr` (GuardianTimelock) | `subAction(8) ...` (`0` set signer, `1` remove signer, `2` set threshold, `3` set pool, `4` set guardian) | Rotates oracle admin state; sub-action `3` sets/removes `st.pools[marketId]`. |

`GuardianTimelock` queue mechanics (all governance actions above):
- Body `OP_GOV_QUEUE`: `op(32)=0xae500003 | opId(64) | target(address) | valueCoins(coins) | delayOverride(32) | sigCount(8) | ref sigListRef | ref opPayloadCell`.
- Queue payload hash: `SHA256("AEGISGOV" || 0xae500003[u32] || opId[u64] || targetWc[i8] || targetHash[32] || valueCoins[u128] || delayOverride[u32] || opPayloadCell.hash[32])`.
- `delay = delayOverride == 0 ? st.delaySec : delayOverride`; must satisfy `st.delaySec <= delay <= 172800`. Initial `delaySec` from deploy `AEGIS_TIMELOCK_DELAY_SEC` (`86400..172800`, default `86400`). Note: `OP_GOV_QUEUE` allows `delayOverride >= st.delaySec` only — you cannot shorten the delay via override.
- `OP_GOV_EXECUTE` body: `op(32)=0xae500004 | opId(64) | txId(64)`; permissionless once `eta <= now <= eta + 604800`; `txId` is previous `getGovState().nextTxId` before queueing.
- `getGovState()` → `(threshold, signerCount, delaySec, nextTxId)`; `getQueuedTx(txId)` → `(found, target, payload, eta, valueCoins, executed, cancelled)`; `getMarketAddress(marketId)` is Guardian's own map (separate from `ProtocolRegistry`).

### 1.3 Current deploy/smoke wiring (`deployTestnet.ts` & `smokeTestnet.ts`)

- `deployTestnet.ts` now:
  - Requires `GUARDIAN_MANIFEST_PATH` and `ORACLE_MANIFEST_PATH` (validated roles `guardian` / `oracle`, format `aegis-pq-deployment-manifest`, version 1, scheme `WOTS+C-256-Fast`, `1 <= threshold <= total_signers <= 5`, threshold `>= 2` when signer count `>= 2`, distinct roots/pk_seeds/signer IDs, recomputed fingerprints and checksum, rejects zero placeholders).
  - Compiles `guardian_timelock.tolk`, `oracle_epoch.tolk`, `isolated_pool.tolk`, `user_position.tolk`, `wton_master.tolk`, `wton_wallet.tolk`, `protocol_registry.tolk` and computes `poolCodeHash = poolCode.hash()`.
  - Deploys `GuardianTimelock` → `OracleEpochVerifier` → `WtonMaster` → 3 `IsolatedPool` markets → `ProtocolRegistry` (with V1 markets `version: 1`, actual `poolCodeHash`, `deployedAt`, `migrationDeadline: 0` in initial storage).
  - Market Jetton layouts: market 0 `TON/USDT` `loanLayout=1` (Jetton v2 USDT), `colLayout=0` (wTON/wTON wallet); market 1 `tsTON/USDT` `loanLayout=1`, `colLayout=0` (tsTON); market 2 `tsTON/TON` `loanLayout=0` (wTON), `colLayout=0` (tsTON). `TSTON_HAS_SILENT_BOUNCE_FLAG` defaults false.
  - Writes `deployed-markets.json` (`AEGIS_DEPLOYED_MARKETS_OUT`, default `./deployed-markets.json`) with `format: "aegis-ton-pq-deployed-markets"`, version 1, `networkId`, `deployer`, `protocolRegistry`, `contracts.{guardianTimelock, oracleEpochVerifier, wtonMaster, protocolRegistry, usdtJettonMaster, tsTonJettonMaster}`, `manifests.{guardian, oracle}` (`role`, `threshold`, `totalSigners`, `checksumSha256`), `markets[3]` (pool address, Jetton masters/wallets/layouts, caps, sunsetMode).
- `smokeTestnet.ts`:
  - Env: `AEGIS_DEPLOYED_MARKETS_PATH` (default `deployed-markets.json`), `AEGIS_SMOKE_DRY_RUN=1` (offline manifest validation only), `AEGIS_SMOKE_MAX_ORACLE_AGE_SEC` (default `86400`), `AEGIS_SMOKE_OWNER` (optional UserPosition smoke owner; falls back to `manifest.smokeOwner`/`manifest.deployer`).
  - **It does not read `ORACLE_MANIFEST_PATH` or `GUARDIAN_MANIFEST_PATH`.** Those are consumed by `deployTestnet.ts`; `smokeTestnet.ts` reads the resulting `deployed-markets.json` and checks its embedded manifest metadata (e.g. guardian threshold) plus on-chain state.
  - Checks: Guardian `getGovState` (threshold not too low, `86400 <= delaySec <= 172800`, matches manifest threshold); Oracle `getEpochState` (threshold, epochId/root non-zero, timestamp not future >300s, age <= `AEGIS_SMOKE_MAX_ORACLE_AGE_SEC`); wTON `get_jetton_data` + raw TON balance `>= totalSupply + MIN_STORAGE_RESERVE (50_000_000 nanoTON)`; ProtocolRegistry `getRegistryInfo` (`protocolVersion == 2`, `minClientVersion >= 1`, guardian/oracle/wton addresses match manifest, `entryCount >= markets.length`), including `getLatestMarketVersion(marketId)` and `getMarketVersion(marketId, activeVersion)` (`found`, `ACTIVE`, address match, non-zero `codeHash`); per pool `getPoolState`, `getOracleState`, `getIrmState`, `getCircuitBreakerState`, `getEscrowCounts`, `getCapState`, `getJettonLayouts`, `getJettonWallets`, `getRiskParams`, `getSecurityGuards` (bounds `maxPriceJumpBps <= 5000`, `badDebtAutoPauseBps <= 10000`); solvency `sTotal >= bTotal`; caps/sunset/layouts/locked wallet match manifest; pool oracle epoch/root matches verifier; optional UserPosition `getPositionState`/`getPqState`.
  - Current smoke requires `contracts.protocolRegistry` in the deployed manifest (`Invalid deployed-markets manifest: contracts.protocolRegistry required for smoke checks`). Older manifests without it will fail — regenerate or patch only from verified deployment records.

---

## 2. Pre-Upgrade Verification & Release Gates (T-7 to T-1 days)

### 2.1 Freeze the candidate & record digests

1. Pin the exact source commit and archive it; record `git rev-parse HEAD` and confirm `git status --short` is clean. Do not deploy from a dirty tree without an explicit signed-off snapshot.
2. **Compute V2 `IsolatedPool` compiled `codeHash`** (TVM cell hash of compiled code cell; registry stores this as `newCodeHash`). Run from `contracts/`:

   ```bash
   cd contracts
   node - <<'NODE'
   const fs = require('fs');
   const path = require('path');
   const { Cell } = require('@ton/core');
   const { runTolkCompiler } = require('@ton/tolk-js');
   (async () => {
     const entry = 'contracts/isolated_pool.tolk';
     const res = await runTolkCompiler({
       entrypointFileName: entry,
       fsReadCallback: (p) => fs.readFileSync(path.join(process.cwd(), p), 'utf8'),
     });
     if (res.status === 'error') { console.error(res.message); process.exit(1); }
     const code = Cell.fromBoc(Buffer.from(res.codeBoc64, 'base64'))[0];
     const cellHash = code.hash().toString('hex');
     console.log(JSON.stringify({
       tolkVersion: res.tolkVersion,
       codeHashHex: cellHash,
       tolkReportedHashHex: res.codeHashHex,
       codeBocBytes: Buffer.from(res.codeBoc64, 'base64').length,
       codeBocSha256: require('crypto').createHash('sha256').update(Buffer.from(res.codeBoc64, 'base64')).digest('hex'),
     }, null, 2));
     if (res.codeHashHex && res.codeHashHex.toLowerCase() !== cellHash) {
       console.error('codeHash mismatch between tolk-js and Cell.hash');
       process.exit(1);
     }
   })();
   NODE
   ```

   Record the normalized lowercase 64-hex `codeHashHex` in the release manifest. Also record compiled hashes/BOCs for `user_position.tolk` (`userPosCode` embedded in V2 pool data), `oracle_epoch.tolk`, `guardian_timelock.tolk`, `wton_master.tolk`, `wton_wallet.tolk`, `protocol_registry.tolk`. **Registry `codeHash` binds only the pool code cell; the pool's `userPosCode` lives in config data — pin it in the release package and verify V2 initial data.**
3. Do not rely on a UI/API-supplied `activeCodeHash` as the source of truth. Compare it against this independently computed `codeHashHex`; they must match exactly after lowercasing.

### 2.2 Run all verification suites (fresh logs attached to release)

```bash
# 1) Lean 4 formal proofs + axiom audit
export PATH="$HOME/.elan/bin:$PATH"
(cd formal && lake build && lake env lean AegisFormal/AxiomAudit.lean)

# 2) Tolk/TVM v12 contracts, wrappers, Sandbox/Jest suites
(cd contracts && npx tsc --noEmit && npx jest --runInBand)

# 3) Rust crypto-rs (WOTS+C-256 / XMSS library + benchmarks)
(cd crypto-rs && cargo test --release -- --nocapture)

# 4) Rust cli-rs (air-gapped keystore/ceremony/signer)
(cd cli-rs && cargo test --release -- --nocapture)

# 5) Rust wasm-rs (native ABI + wasm32 artifact + locked golden verify)
(cd wasm-rs && cargo test --release && cargo build --release --target wasm32-unknown-unknown \
  && node js/verify_wasm.mjs)

# 6) Pure-Rust services-rs workspace (aegis-core/indexer/liquidator/oracle-relayer/sentinel)
(cd services-rs && cargo test --release -- --nocapture && cargo build --release --workspace)

# 7) TypeScript services + standalone Web App / migration assistant + infra config validation
(cd services && npm run sync:wasm && npm test && npm run build)
docker compose -f infra/docker-compose.yml --env-file infra/.env.example config --quiet
docker compose -f infra/docker-compose.yml --profile ts-ref --env-file infra/.env.example config --quiet
```

Verified release inventory (aligned with §0):
- Formal: **199 theorem/lemma declarations** across `Rounding.lean` 51, `AsyncFSM.lean` 27, `MathBounds.lean` 22, `WotsPQ.lean` 28, `UpgradeSafety.lean` 71 (covering caps/sunset, wTON bounce/reserve/backing conservation, registry invariants, SecurityGuards liquidation liveness, and exact Tolk transition / burn-reserve / pool-gate parity); `AxiomAudit.lean` prints **199 `#print axioms` entries** (199/199, 0 missing/extra); standard axioms only; zero `sorry`/`admit`/`native_decide`/`custom axioms` in `formal/AegisFormal/`.
- Contracts: 16 Jest suites, **123 `it`/`test(...)` tests PASS** (including `ReserveWithdraw.spec.ts`, `RegistryAndSecurityGuards.spec.ts`, `ProductionCompletion.spec.ts`, `SecurityRemediations.spec.ts`, `ExploitHardening.spec.ts`, `Wave2FuzzAndInvariants.spec.ts` covering the **deterministic 170-step fuzzer**, R-1..R-12 & #66r contract hardening, and post-deploy pentest remediation: cumulative reserve-withdraw cushion, opcode-domain-separated reserve replay keys, lazy dynamic-cell loads).
- Rust: `services-rs` **805 passed / 0 failed / 12 ignored** across 6 crates incl. `financial_invariants_fuzz`, `daemon_crash_chaos`, `liquidator_chaos`, `indexer_hill_climb_bench`, and `core_hotpath_hill_climb_bench`; `crypto-rs` 19; `cli-rs` **56 passed / 0 failed / 0 ignored** (`clippy --all-targets -- -D warnings` clean; incl. `e5_security_hardening`, `fail_closed_regression`, and cosigning subcommands `sign-incident`, `combine-pause-sigs`, `sign-oracle-epoch`); `wasm-rs` 9.
- Services/Web App: 10 Jest suites with **590 `it`/`test(...)` tests PASS** (`Services`, `ChartsAndSwapFixes`, `FrontendAudit86r`, `OnchainHistory`, `Wave9BackendHardening`, `OracleAuditFixes`, `IndexerTonGatewayTandem`, `TmaChaosResilience`, `Wave2BRemediation`, `CrossStackParity`; includes indexer API contract, TMA registry client, migration panel BOC builders, KYT gate, XSS/CSP guards, fail-closed Web Locks-only keystore lock/WASM interop, buffer parity, chart/swap/on-chain history fixes, STON swap & multi-market hardening, Wave 9 backend/oracle resilience, post-deploy pentest hardening & historical OHLCV seeding API, instant on-chain `OP_POS_INIT` confirmation, solid consumer UI, ink chevron/gear/arrow SVGs, Retina sparklines/mobile touch scrubbing/prod network switcher, and compose/CI parity).
- Total: **1602 passing (+12 ignored `services-rs`)** executable tests (`123 + 19 + 56 + 9 + 805 + 590 = 1602`; Lean 4: 199 theorems, 0 `sorry`, 0 `admit`, 0 custom `axiom`).
- Release gate: all 7 verification command groups exit `0`; no `todo!`/`unimplemented!` in `services-rs/crates/`; no secrets/keys committed; CI (`.github/workflows/ci.yml`, 8 jobs incl. compose config validation) green on the release commit. `infra/Dockerfile.services` sets `AEGIS_RELEASE_CHECK=1` for the image build, while local `npm run build` skips the release-manifest gate unless `AEGIS_RELEASE_CHECK=1` (or `--release`) is set; root `.dockerignore` excludes VCS metadata, secrets, caches, docs, and prebuilt output from Docker build contexts while preserving required `COPY` inputs.

> **External-audit gate:** Any post-audit change to `isolated_pool.tolk`, `protocol_registry.tolk`, `user_position.tolk`, `guardian_timelock.tolk`, `oracle_epoch.tolk`, `wton_*`, `crypto-rs`, `cli-rs`, or security-sensitive Rust/TMA paths requires an external re-review/audit closure before mainnet value is at risk. Record the exact commit reviewed for the audit.

### 2.3 Verify current on-chain state before announcing an upgrade

Using RPC getters (or Blueprint/scripts):

1. **GuardianTimelock:** `getGovState()` → `(threshold, signerCount, delaySec, nextTxId)`; threshold `>= 2`, `delaySec ∈ [86400, 172800]`; `getSignerInfo(0..m-1)` roots/pkSeeds/heights match ceremony manifest; `nextTxId` recorded (used to identify new txIds).
2. **OracleEpochVerifier:** `getEpochState()` → `(epochId, epochTs, epochPriceRoot, threshold, signerCount)`; epochId > 0, root non-zero, fresh (`age <= 120s` ideally; smoke allows up to `AEGIS_SMOKE_MAX_ORACLE_AGE_SEC` but production monitoring threshold 120s); signer threshold `>= 2`; `getGuardianAddress()` equals GuardianTimelock.
3. **ProtocolRegistry (must exist before upgrade):**
   - `getRegistryInfo()` → `protocolVersion == 2`, `minClientVersion >= 1`, `guardianAddr == GuardianTimelock`, `oracleAddr == OracleEpochVerifier`, `wtonMasterAddr == WtonMaster`, `entryCount`.
   - For each market `0,1,2`: `getLatestMarketVersion(marketId)` → `found=true`, `activeVersion=1`, `activePoolAddr=<V1 pool>`, `sunsetVersion=0`, `sunsetPoolAddr=null`, `migrationDeadline=0`; `getMarketVersion(marketId, 1)` → `found=true`, `status=0 (ACTIVE)`, `poolAddr=<V1 pool>`, `successorAddr=null`, `codeHash=<V1 pool compiled codeHash>`, `deployedAt>0`.
   - If registry is not yet deployed/initialized, deploy through the reviewed `deployTestnet.ts` flow or register V1 via timelocked `OP_REG_REGISTER_MARKET`; do **not** attempt an upgrade proposal until all markets show `ACTIVE` v1.
4. **V1 pools (each market):** `getPoolState()` (marketId lower 15 bits, `paused=false`, `haltedInsolvent=false`, healthy `bTotal <= sTotal`), `getCapState()` (current caps/sunset=false), `getJettonWallets()` (`walletsLocked=true`, expected wallet addresses), `getJettonLayouts()` matches manifest (market 0/1 loanLayout 1, colLayout 0; market 2 loanLayout 0, colLayout 0), `getOracleState()` matches verifier epoch/root, `getSecurityGuards()` (if set) within bounds.
5. **wTON:** master balance >= totalSupply + 50,000,000 nanoTON.
6. **Off-chain:** indexer `/api/v1/registry` reports protocolVersion 2 and V1 active; sentinel healthy; oracle relayer/liquidator healthy (dry-run liquidator unless live validated); TMA build hash matches release.

---

## 3. Deploy V2 `IsolatedPool` Markets (V1 untouched)

Deploy one new `IsolatedPool` per market (new addresses, new code cell) while V1 remains live. Use the exact reviewed `IsolatedPool.createFromConfig` data layout (via Blueprint/TS or equivalent Rust/TS builder):

- `market`: `MARKET_TON_USDT` (id 0), `MARKET_TSTON_USDT` (id 1), `MARKET_TSTON_TON` (id 2) from `contracts/wrappers/MarketConfigs.ts`. This config sets `marketId`, risk/IRM/CB/oracle parameters (LLTV/HF/LIF, `uStar`, `kD`, `kU`, `kP`, `dzMax`, `rStarMin/rStarMax/rMin/rMax`, `alphaBw`, `alphaLiq`, `gammaOracle`, `tMaxBw`, `tMaxLiq`, `deltaMaxLiq`, CB params, `tLockSec`, `dustLoanUnits`, feed IDs).
- `guardianAddr = <same GuardianTimelock>`, `oracleAddr = <same OracleEpochVerifier>`, `deployerAddr = <deployer>`.
- `userPosCode = compile(user_position.tolk)` (new deployment may reuse unchanged audited code or updated code; pin its hash).
- `initialLastAccrualTs = nowSec`, `initialRStarWad` per market calibrated to `DEFAULT_MARKET_RSTAR_WAD` (`60_000_000_000_000_000n` = 6.0% for market 0, `55_000_000_000_000_000n` = 5.5% for market 1, `107_000_000_000_000_000n` = 10.7% for market 2) or reviewed value, `initialMaxSupplyCap`/`initialMaxColCap` per `resolveMarketCaps` (defaults: market 0 `10_000e6 / 2_000e9`, market 1 `10_000e6 / 1_851_851_851_852`, market 2 `2_000e9 / 1_851_851_851_852`; env overrides `AEGIS_MAX_SUPPLY_CAP`, `AEGIS_MAX_COL_CAP`, `AEGIS_MARKET_<id>_MAX_SUPPLY_CAP`, `AEGIS_MARKET_<id>_MAX_COL_CAP`), `initialSunsetMode=false`.
- Deploy with `toNano('0.25')` (or ≥ storage reserve); wait for deployment confirmation.
- Derive pool Jetton wallets via `deriveJettonWalletAddress` (TEP-74 deterministic address using master, wallet code, pool owner, layout/silent flag) and initialize once via `sendSetJettonWallets` (`OP_POOL_SET_JETTON_WALLETS = 0xae300007`) with **mandatory** `JettonDerivation`:
  - `loanJettonMaster`, `colJettonMaster`, `loanWalletCode`, `colWalletCode`, `hasSilentBounceFlag`, `loanLayout`, `colLayout`, per-side silent flags.
  - Layouts must match the actual Jettons: **mainnet USDT is Jetton v2 (layout 1)** — verify the live wallet code/master/wallet-data derivation against mainnet before locking. wTON/tsTON use standard layout 0 (config `TSTON_HAS_SILENT_BOUNCE_FLAG` matters if the real tsTON wallet code has the optional silent-bounce flag). `OP_POOL_SET_JETTON_WALLETS` rejects wrong derived wallets, mismatched derivation, duplicate loan==col wallet.
  - Verify lock: `getJettonWallets()` returns `walletsLocked=true` and expected addresses; `getJettonLayouts()` returns expected `(loanLayout, colLayout)`.
- Optional initial `OP_POOL_SET_SECURITY_GUARDS` via timelocked governance (price-jump bps ≤ 5000, anchors, per-tx borrow/withdraw caps, bad-debt auto-pause bps ≤ 10000). For V2 production, setting strict guards is recommended (e.g. tighter `maxPriceJumpBps` than default 1500 caps sentinel threshold) — do this before opening V2 caps.
- Verify V2 with getters before announcing: `getPoolState()` marketId/paused=false/haltedInsolvent=false/zero totals; `getCapState()` matches planned caps & `sunset=false`; `getOracleState()` matches verifier epoch/root; `getSecurityGuards()`; `getIrmState()`, `getCircuitBreakerState()`, `getRiskParams()`; Jetton wallets locked; wTON/Jetton registrations checked.
- **Oracle delivery to V2:** with `PROTOCOL_REGISTRY_ADDRESS` configured in `aegis-oracle-relayer`, the relayer's inline pool fan-out includes active V2 + sunset V1-with-debt and binds the list into the signed payload hash. Until the registry upgrade is executed, V2 is not yet the registry's active pool, so also either register V2 in the oracle's `st.pools` map via a timelocked `OP_ORACLE_ROTATE_SIGNER` sub-action `ORACLE_ADMIN_SET_POOL (3)` for each market (`marketId(8) | hasAddr(true) | poolAddr(address)` after header; only GuardianTimelock can call) or use `ORACLE_INLINE_POOLS`/registry once active. Verify `OracleEpochVerifier.getRegisteredPool(marketId)` returns the V2 pool and that V2 `getOracleState()` follows a fresh epoch before enabling V2.
- Record V2 pool addresses, `codeHash`, `userPosCode` hash, initial caps, wallet addresses/layouts, and constructor params in the release record. Update runtime config only when cutover makes V2 active (`POOL_ADDRESS_MARKET_*` etc. — note sentinel/indexer/liquidator can rely on registry instead of static pools).

---

## 4. Queue & Execute Timelocked V1 Wind-Down + Registry Upgrade

All actions below are `guardianAddr`-only at the target; send via `GuardianTimelock` `OP_GOV_QUEUE` then permissionless `OP_GOV_EXECUTE`. Guardian quorum uses the incident/ceremony signing flow (`aegis-cli sign` with the `OP_GOV_QUEUE` payload hash, `--contract-addr <GUARDIAN_TIMELOCK_HASH>`, `--network-id <NETWORK_ID>`, `--valid-until <ts>`, fresh slot leaf); each queue action gets a unique `opId` (outer Guardian header) and `opPayload` has its own inner opId used for logs/observability.

### 4.1 Action A — `OP_POOL_SET_CAPS` with `sunsetMode = true` on each V1 pool

For each market `0,1,2` (V1 pool target):

```js
// contracts/ wrappers
const innerPayload = packPoolSetCaps({
  opId: <V1_CAPS_OP_ID>,                 // uint64 inner op id for V1 pool message
  maxSupplyCap: <V1_CURRENT_OR_KEEP_CAP>, // coins; can keep existing caps; Sunset blocks new supply/col/borrow anyway
  maxColCap: <V1_CURRENT_OR_KEEP_CAP>,
  sunsetMode: true,
});
// Then queue via GuardianTimelock:
// target = V1 pool address
// valueCoins = 0n (executor sends GOV_EXEC_GAS 0.05 TON) or explicit >= 0.05 TON
// delayOverride = 0 (use st.delaySec, 24-48h)
// opPayload = innerPayload
// quorum signs OP_GOV_QUEUE payload hash (see §1.2)
```

- Why: immediately stops new Supply/DepositCol/Borrow on V1 while leaving Repay/Withdraw/Liquidate/Emergency Exit open; also surfaces sunset bit in `getCapState`/indexer/TMA.
- Verify after execution: V1 `getCapState().sunsetMode == true`; new Supply/DepositCol/Borrow attempts reject/NACK and refund (existing tests in `ProductionCompletion.spec.ts`); Repay/Withdraw/Liquidate/Emergency Exit still work.

### 4.2 Action B — `OP_REG_PROPOSE_UPGRADE` on `ProtocolRegistry`

For each market `0,1,2` (target = `ProtocolRegistry`):

```js
const innerPayload = packProposeUpgrade({
  opId: <REG_UPGRADE_OP_ID>,       // uint64 inner op id
  marketId: <0|1|2>,
  oldVersion: 1,
  newVersion: 2,
  newPoolAddr: <V2_POOL_ADDRESS>,
  newCodeHash: BigInt('0x' + <V2_COMPILED_CODE_HASH_HEX>), // non-zero 256-bit; must equal §2.1 codeHashHex
  migrationDeadline: <UNIX_SECONDS>, // e.g. now + 30..90 days; u32; stored and surfaced by registry/API/TMA
});
// Queue via GuardianTimelock: target = ProtocolRegistry, valueCoins = 0n, delayOverride = 0
```

- Preconditions enforced: old `(marketId,1)` exists and is `ACTIVE`; `newVersion(2) > oldVersion(1)`; `(marketId,2)` unused; `newPoolAddr != old V1 pool`; Basechain; `newCodeHash != 0`. Reverts `ERR_INVALID_PARAM (401)`/`ERR_DUPLICATE_OP (207)`/`ERR_UNAUTHORIZED (100)` on violation.
- Effect: V1 entry becomes `SUNSET (1)` with `successorAddr=V2` and `migrationDeadline`; V1 `codeHash/poolAddr/deployedAt` preserved; V2 entry becomes `ACTIVE (0)` with `deployedAt=now`, `migrationDeadline`; `latest` updated to `activeVersion=2, sunsetVersion=1, hasSunset=true, migrationDeadline`; `entryCount += 1`.
- Important: `OP_REG_PROPOSE_UPGRADE` can only be applied once to an ACTIVE old version. Queue/execute carefully and verify before announcing.

### 4.3 Recommended transaction ordering & window

1. Queue both Action A (3 markets) and Action B (3 markets) in the same Guardian quorum signing session (6 queue txs, distinct outer `opId`s, each with its own `txId` from `getGovState().nextTxId` sequence). Each uses fresh WOTS leaves. All use the same `delaySec` (24–48h).
2. After all `eta` pass (within 7-day grace), execute in this order:
   - Execute Action A for each market (stop new V1 risk) — verify `sunsetMode=true`.
   - Execute Action B for each market (announce V1 sunset/V2 active in registry) — verify statuses/successors/codeHashes.
3. Verify all six tx traces exit `0`; if any tx bounced, `GuardianTimelock.onBouncedMessage` rolls back `q.executed` for that `txId` (matching pending target/payload hash); re-check `getQueuedTx(txId)` and retry execution after diagnosing. If a queued action must be abandoned, cancel with `OP_GOV_CANCEL` (`0xae500005`, quorum-signed; body `opId(64)|txId(64)|sigCount(8)|ref sigList`; executes immediately) before `executed`.
4. Post-cutover verification:
   - `ProtocolRegistry.getRegistryInfo().entryCount == oldEntryCount + 3` (if all three markets had v1 entries).
   - For each market: `getMarketVersion(marketId,1)` → `found=true`, `status=1 (SUNSET)`, `poolAddr=V1`, `successorAddr=V2`, `codeHash=V1 codeHash unchanged`; `getMarketVersion(marketId,2)` → `found=true`, `status=0 (ACTIVE)`, `poolAddr=V2`, `codeHash=V2 codeHash`, `successorAddr=null`; `getLatestMarketVersion(marketId)` → `activeVersion=2, activePoolAddr=V2, sunsetVersion=1, sunsetPoolAddr=V1, migrationDeadline=<chosen>`.
   - Indexer `/api/v1/registry` (after poll) shows `protocolVersion=2`, `markets[].activeVersion=2`, `activePoolAddr=V2`, `activeCodeHash=V2 hash`, `sunsetVersion=1`, `sunsetPoolAddr=V1`, `sunsetStatus="SUNSET"`, `migrationDeadline`; `/api/v1/markets` shows `registryStatus="ACTIVE"`, `registryVersion=2` for active market, and market telemetry from V2.
   - TMA (standalone Web App) loads registry and displays the V1→V2 migration banner/assistant; verify manual/independent check of `v2CodeHash` matches V2 `codeHash` (see §6).
   - V1 pool `getCapState().sunsetMode=true`; `getPoolState` unchanged except ongoing user activity; V2 active and receives oracle epochs.

---

## 5. Off-Chain Servicing During Coexistence (V1 `SUNSET` with `B_total > 0`)

All services validate Basechain addresses (`wc = 0`) and use `ProtocolRegistry` getters (`getRegistryInfo`, `getLatestMarketVersion`, `getMarketVersion`) when configured. Exact env wiring matters; autodiscovery is only active when `PROTOCOL_REGISTRY_ADDRESS` is set and (for relayer/liquidator/sentinel) `RPC_ENDPOINT` is set or `TON_RPC_SOURCE=adnl` is set explicitly for pure-ADNL operation.

### 5.1 `aegis-oracle-relayer`

- **Env (verified):** `PROTOCOL_REGISTRY_ADDRESS` (requires `RPC_ENDPOINT` unless `TON_RPC_SOURCE=adnl` is set explicitly), `RPC_ENDPOINT`, `RPC_API_KEY`, `TON_NETWORK`, `TON_RPC_SOURCE`, `TON_LITESERVER_CONFIG_PATH`, `TON_ADNL_MAX_CONNECTIONS`, `TON_ADNL_TIMEOUT_MS`, `RPC_FALLBACK_ENDPOINTS`, `ORACLE_EPOCH_ADDRESS`, `ORACLE_KEYSTORE_PATH`, `ORACLE_KEYSTORE_SLOT` (`0..3`), `ORACLE_KEYSTORE_PASSPHRASE_FILE` (preferred mounted secret file; `AEGIS_PASSPHRASE` is a legacy fallback that must stay blank when file-based injection is used), `ORACLE_SIGNER_ID` (`0..255`), `ORACLE_NETWORK_ID` (blank auto-aligns to `TON_NETWORK`: `testnet -> -3`, `mainnet -> -239`; both blank -> `-239`; explicit conflicts fail closed), `ORACLE_VALID_UNTIL_SEC` (default `300`), `ORACLE_INLINE_POOLS` (optional comma-separated Basechain addresses, max 32), `ORACLE_EXTRA_FEED_IDS` (optional comma-separated extra feed ids `>= 3`, max 32, best-effort alongside canonical feeds `0..2`), `MIN_SOURCES` (default `3`; production must stay `3`), `ORACLE_START_EPOCH_ID` (default `1`), `ORACLE_POLL_INTERVAL_MS`/`POLL_INTERVAL_MS`, `CHECKPOINT_PATH`, `HEALTHCHECK_PATH`, `MAX_CONSECUTIVE_ERRORS`, source endpoint envs (`PYTH_HERMES_URL`, `PYTH_HERMES_API_KEY`, `PYTH_TON_PRICE_ID`, `PYTH_USDT_PRICE_ID`, `BINANCE_*`, `OKX_*`, `STONFI_*`, `DEDUST_*`, `TONSTAKERS_BASE_URL`, `MAX_SOURCE_AGE_SEC`, `SOURCE_FUTURE_SKEW_SEC`, `SOURCE_TIMEOUT_MS`), alert envs.
- **Automatic SUNSET servicing behavior:** `OracleDaemon::with_registry_transport` (created by `run_oracle_daemon` when `PROTOCOL_REGISTRY_ADDRESS` set) resolves markets `0,1,2` every cycle in `resolve_effective_inline_pools`:
  - includes `ORACLE_INLINE_POOLS` (deduped) + all `snapshot.active_pools()` + each registry `sunset_pools()` entry **only while** `getPoolState().b_total > 0` (RPC error → fail-safe treat as `has_debt=true` and keep pushing);
  - excludes sunset pools once a successful getter reports `b_total == 0`;
  - total effective inline pools capped at 32 (error if exceeded);
  - if effective inline pools list is non-empty, signed `payload_hash` binds `inlinePoolCell.hash()` using `compute_oracle_epoch_payload_hash_with_inline_pools` (matching `oracle_epoch.tolk` `computeOracleEpochInlinePayloadHash`), then `build_oracle_update_epoch` creates `OP_ORACLE_UPDATE_EPOCH` with `hasInlinePools=true` and the address-list cell ref.
  - Result: as long as any V1 SUNSET pool has borrower debt (`B_total > 0`), it continues to receive `OP_POOL_UPDATE_ORACLE_ROOT`, so liquidations/interest/repay remain usable; once all debt is repaid/settled (`B_total == 0`), it drops out of inline fan-out automatically.
- **Signing & broadcasting (verified hardening):**
  - Signing uses `ORACLE_KEYSTORE_PATH`/`ORACLE_KEYSTORE_SLOT`/`ORACLE_SIGNER_ID` and signs `MessageFields { workchain: 0, contract_addr: oracle_epoch_address.hash, network_id: ORACLE_NETWORK_ID, valid_until: now + ORACLE_VALID_UNTIL_SEC, payload_hash }`. A quorum requires distinct signer IDs/keystores (e.g., 3-of-5 operators); a single relayer only contributes one signature. `MIN_SOURCES` is parsed in `[2, 32]` (default 3) and signing with `< 2` is rejected at runtime; keep `MIN_SOURCES=3` in production.
  - **Live broadcaster:** `ToncenterEpochBroadcaster` hands the unsigned body to an operator-supplied `ORACLE_SIGNER_HOOK_PATH` wallet/KMS wrapper (`CommandOracleBocSigner`, bounded timeout/output), then strictly validates the returned BOC via `validate_external_in_epoch_boc` (single external-in root to a Basechain wallet, never OracleEpoch; cell tree must contain an internal message to `ORACLE_EPOCH_ADDRESS` with exact expected body hash) **before** `send_boc`. Live signing fails fast if the signer hook is missing; without a broadcaster it uses checkpointed `NoopBroadcaster` intent logging. Configure `ORACLE_SIGNER_HOOK_PATH`, `ORACLE_SIGNER_HOOK_TIMEOUT_MS`, `ORACLE_FORWARD_TON_AMOUNT_TON` (default `0.40` TON; must cover the on-chain gas floor for the configured quorum signature count and registered/inline pool pushes).
  - Compose + `.env.example` now forward all oracle/liquidator/sentinel/indexer env variables; confirm container env and inject secrets through secret files/compose overrides, never commit them. Checkpoint reserved-epoch intent is persisted before broadcast.

### 5.2 `aegis-liquidator`

- **Env (verified):** `PROTOCOL_REGISTRY_ADDRESS` (requires `RPC_ENDPOINT` unless `TON_RPC_SOURCE=adnl`), `RPC_ENDPOINT`, `RPC_API_KEY`, `TON_NETWORK`, `TON_RPC_SOURCE`, `TON_LITESERVER_CONFIG_PATH`, `TON_ADNL_MAX_CONNECTIONS`, `TON_ADNL_TIMEOUT_MS`, `RPC_FALLBACK_ENDPOINTS`, `POOL_ADDRESS_MARKET_0..2` (optional when registry set; legacy `POOL_ADDRESS` fallback), `CHECKPOINT_PATH` (`/app/data/liquidator-state.json`), `HEALTHCHECK_PATH`, `LIQUIDATOR_POLL_INTERVAL_MS`/`POLL_INTERVAL_MS`, `LIQUIDATOR_DRY_RUN` (default `true`), `LIQUIDATOR_ALLOW_ZOMBIE_CLEANUP` (default `false`; opt-in zombie cleanup), `LIQUIDATOR_WALLET_ADDRESS`, `LIQUIDATOR_JETTON_WALLET_ADDRESS` / `LIQUIDATOR_JETTON_WALLET_MARKET_0..2`, `LIQUIDATOR_SIGNER_HOOK_PATH`, `LIQUIDATOR_FORWARD_TON_AMOUNT_TON` (default `0.25` TON, must be `>= 0.20` TON / `200_000_000 nanoTON` = `MIN_OP_GAS_LIQ` `150_000_000 nanoTON` + forwarding-fee margin), `ORACLE_BUNDLE_PATH`, `LIQUIDATOR_WATCHLIST_PATH`, `POLICY_COOLDOWN_SEC`, `POLICY_MIN_MARGIN_USD`, `POLICY_MAX_GLOBAL_TX_PER_MINUTE`, `POLICY_IN_FLIGHT_TTL_SEC`, `POLICY_LAST_ATTEMPT_TTL_SEC`, `POLICY_MAX_ENTRIES`, `POLICY_MAX_RELATIVE_SPREAD`, `POLICY_GAS_COST_USD`, `MAX_ORACLE_AGE_SEC`, `MIN_GAS_RESERVE_TON`, `DISCOVERY_PAGE_SIZE`, `MAX_TRACKED_POSITIONS`, `DISCOVERY_MAX_PAGES_PER_POLL`, `MAX_CONSECUTIVE_ERRORS`, alert envs.
- **Automatic SUNSET servicing behavior:**
  - `MultiMarketScanningProvider::refresh_or_current_bindings` resolves markets `0..2` via registry each refresh; always includes active pools; for each sunset pool, checks `getPoolState().b_total > 0` (RPC error → fail-safe `has_debt=true`) and includes a binding with `is_sunset: true` while debt exists; retires it (in-memory `retired_sunset`) only once a successful getter reports `b_total == 0`.
  - Positions discovered on sunset pools are matched to `PositionState.pool_addr == binding.pool_address`; scanner uses exact `scan_position` (effective collateral `colShares + pendingWdCol`, seizure capped at `colShares`, zombie 0-collateral branch, directed rounding).
  - `LiveTonBroadcaster::resolve_binding` accepts a candidate pool only if it matches registry active or sunset for that market; if sunset, it re-reads `getPoolState()` and **refuses liquidation if `b_total == 0`** (`sunset pool ... has B_total == 0; refusing liquidation`). So V1 bad debt continues to be liquidated while `B_total > 0`, and the liquidator stops touching V1 when `B_total == 0`.
  - Restart behavior: `retired_sunset` is not persisted; after restart it re-checks `B_total` and safely excludes zero-debt sunset pools again. Checkpoints persist policy state (cooldowns/in-flight/attempts).
- **Live-mode validation:** `LIQUIDATOR_DRY_RUN=false` fails fast unless RPC/pools-or-registry, Basechain `LIQUIDATOR_WALLET_ADDRESS`, per-market Basechain liquidator Jetton wallets, existing regular non-symlink `LIQUIDATOR_SIGNER_HOOK_PATH`, and `forward_ton_amount >= 0.20` TON (`MIN_OP_GAS_LIQ` + forwarding-fee margin) are all configured. Compose + `.env.example` forward these live knobs; inject secrets via compose override/secret files. Keep dry-run true until testnet rehearsal.
- **Hardening verified:** `LiveTonBroadcaster` performs a fresh on-chain re-scan (position/pool/oracle root, `seize_shares <= actual_col_shares` and stale-share checks) immediately before signing, and the signer hook enforces a hard timeout + capped stdout/stderr; policy checkpoint saves independently of operational alert snapshots. Indexer sunset positions are resolved against their originating pool with `PositionState.pool_addr` matching and transient RPC errors preserve prior telemetry.

### 5.3 `aegis-sentinel` & `aegis-indexer` coexistence

- **Sentinel:** with `PROTOCOL_REGISTRY_ADDRESS`, monitors active + sunset pools while `B_total > 0`; on RPC error keeps sunset monitored; retires after successful `B_total == 0` and persists `retired_sunset_pools` in `CHECKPOINT_PATH`. Keep `GUARDIAN_TIMELOCK_ADDRESS` and `WTON_MASTER_ADDRESS` set so pause bundles have valid cli hints/backing checks. V1 pool incidents continue to be generated while debt remains; threshold violations on V1 still warrant pause/reconcile.
- **Indexer:** `getRegistryInfo`/`getLatestMarketVersion`/`getMarketVersion` populate `state.registry` and enrich each market with `registryStatus`, `registryVersion`, `successorAddr`, `codeHash`, `migrationDeadline`; `apply_registry_discovery_pools` subscribes discovery to active + sunset addresses; `/api/v1/registry` serves `RegistryTelemetry` (active/sunset statuses, code hashes, `migrationDeadline`). **Hardening verified:** sunset valuation uses originating-pool context and `PositionState.pool_addr` matching, transient RPC errors preserve prior telemetry, discovered positions populate real `getPqState` metadata and TMA accepts strict telemetry-only records, accounts map is bounded, XFF uses rightmost trusted hop. Reverse proxy Caddy/nginx configs forward only `/api/v1/*`, `/health`, `/livez`, and legacy `/markets`, `/positions/*`, `/alerts` routes; `/metrics` is blocked publicly (`403` by Caddy) and scraped locally at `127.0.0.1:8080/metrics`. The indexer also serves the fail-closed KYT screening gateway `GET /api/v1/kyt/screen/:address`, the cached `ton_gateway` read routes (`/api/v1/ton/pq-state/:address` and `/api/v1/wallet/:address/balances` with `?fresh=1` cache bypass; `/api/v1/markets/:id/activity`; `ton_gateway_unavailable` 503 when no gateway/transport is attached), `/api/v1/markets/:id/history`, `/api/v1/oracle/proof/:marketId`, and `/api/v1/ohlcv/:market_id` (`?tf=` in `{1m,5m,15m,30m,1h,4h,1d}`).
- **Environment checklist after cutover:** set `PROTOCOL_REGISTRY_ADDRESS=<registry>` on indexer, oracle-relayer, liquidator, sentinel; add registry address to your deployment/runbooks. Static `POOL_ADDRESS_MARKET_0..2` can stay as an explicit fallback/watch set only where supported (rarely needed; registry becomes authoritative). For `aegis-indexer` extra gas watch, set `ORACLE_EPOCH_ADDRESS`, `GUARDIAN_TIMELOCK_ADDRESS`, `LIQUIDATOR_ADDRESS` (these exact names or their aliases; verify container env).

---

## 6. User Guide — Standalone Web App 2-Step V1→V2 Migration Assistant

### 6.1 Where it lives and how to run it

- Source: `services/src/tma/` (standalone Vite Web App); key modules:
  - `src/migrationPanel.ts` — registry verification + 2-step migration UI/BOC builders (live mode rejects placeholder V1 UserPosition; explicit/indexer position address required).
  - `src/apiClient.ts` — strict API response validation (`fetchRegistry()` → `GET /api/v1/registry`; `fetchMarkets()` → `/api/v1/markets`; `fetchKytScreen()` → `/api/v1/kyt/screen/:address`; returns `null` on HTTP 404 or `configured:false`).
  - `src/txBuilder.ts` — exact `@ton/core` transaction/BOC builders, CSPRNG/WOTS signing, health-factor simulator (`effectiveColShares = colShares + pendingWdCol`; authoritative indexer HF/share fields used when present, preview marked when prices absent).
  - `src/kytClient.ts` — strict fail-closed KYT client and `runKytGatedAction` gate for owner/recipient/onBehalf actors.
  - `src/pqKeystore.ts` — encrypted keystore + cross-tab Web Lock + vault CAS commit-before-sign reconciliation.
  - `src/walletAdapter.ts`, `src/main.ts`, `src/styles.css`, `src/bufferShim.ts`, `index.html`.
- Build: `cd services && npm run build` (runs `sync:wasm`, `tsc --noEmit`, `vite build --config src/tma/vite.config.ts`, server build; output `services/dist/tma/`). Local dev: `npm run dev:tma` (Vite config port 5173; defaults to `http://127.0.0.1:8080` when `VITE_API_BASE_URL` is unset). API base URL: build/runtime `VITE_API_BASE_URL` (loaded by Vite config); production builds default to same-origin when `VITE_API_BASE_URL` is unset, so set it to your indexer origin/prefix per deployment when serving the API elsewhere. Do not serve from an origin without HTTPS/PQ-TLS in production; CSP is defined in `index.html` and deploy proxies. Local `npm run build` skips the release-manifest gate unless `AEGIS_RELEASE_CHECK=1` is set; `infra/Dockerfile.services` builds with `AEGIS_RELEASE_CHECK=1`, and root `.dockerignore` keeps VCS metadata, secrets, caches, docs, and prebuilt output out of the Docker build context.
- Indexer `/api/v1/registry` response (camelCase, consumed by TMA) fields per market: `marketId`, `activeVersion`, `activePoolAddr`, `activeCodeHash`, `sunsetVersion`, `sunsetPoolAddr`, `migrationDeadline`; top-level `protocolVersion`, `minClientVersion`, `guardianAddr`, `oracleAddr`, `wtonMasterAddr`, `markets`. `RegistryTelemetry` also emits `activeStatus`, `sunsetStatus`, `sunsetCodeHash`, `successorAddr`, `status`, `entryCount`, etc. (TMA parser currently validates the core fields above; verify indexer response has them on the deployed version).

### 6.2 Safety checks enforced by `migrationPanel.ts`

`verifyRegistryMarket(market)` (called before building any BOC; throws `MigrationPanelError` code `invalid_market`/`invalid_address`/`invalid_code_hash` and renders refusal instead of BOC):
- `marketId` integer in `0..2`.
- `sunsetVersion` integer `>= 1`; `activeVersion` integer strictly `> sunsetVersion` (so V2 `2 > 1`).
- `migrationDeadline` non-negative integer (u32 range in registry; UI shows UTC + remaining/expired via `formatMigrationDeadlineRemaining`/`formatMigrationDeadlineUtc`).
- `sunsetPoolAddr` and `activePoolAddr` both non-empty, parseable canonical TON addresses with **workchain `0` (Basechain)**; masterchain/malformed addresses rejected; the two addresses must be distinct.
- `activeCodeHash` must be exactly 64 hex chars (32 bytes), non-zero (not all-zero), normalized to lowercase; this normalized value is exposed as `verified.v2CodeHash`.
- `selectUpgradeRegistryMarkets` considers only rows that advertise both non-empty `sunsetPoolAddr` and `activePoolAddr`; `collectUpgradeMarkets` marks rows invalid instead of crashing the UI.
- UI labels: verified card shows `V1 Sunset → V2 Active`, `wc=0 verified`, `64-hex codeHash`; assistant shows `Step 1 · Exit V1 Sunset pool (OP_POS_WITHDRAW_COL / OP_POS_WITHDRAW_SUP / SUBOP_REPAY)` and `Step 2 · Deposit into verified V2 Active pool (SUBOP_SUPPLY / SUBOP_DEPOSIT_COL)`, buttons `#btn-migration-use-<marketId>`, `#btn-migration-step1`, `#btn-migration-step2`, output BOC hex/base64, payload hash, target pool, and `V2 codeHash`.
- **Trust boundary:** the Web App validates structure against the API response, but it cannot independently prove that `activePoolAddr`/`activeCodeHash` equal the intended deployment. Before announcing migration, operators MUST verify on-chain `getRegistryInfo`/`getMarketVersion` and compare `activeCodeHash` against the §2.1 compiled V2 `codeHashHex`. Never approve a migration market whose code hash/address was not independently verified.
- **Step 1 placeholder position guardrail:** in live mode `buildMigrationStep1ExitTx` requires an explicit real `v1UserPositionAddress` for `col`/`sup`; placeholder derivation is allowed only in explicit Demo Mode. The Web App auto-fills from the indexer position `positionAddress` when available, otherwise asks the user; never broadcast a placeholder-addressed withdraw. For Step 1 `repay`, the message is a Jetton transfer forward payload to the V1 pool, not a UserPosition-targeted internal message. **KYT gate:** Step 1/Step 2 migration and all signing/send actions screen owner + recipient/onBehalf via `/api/v1/kyt/screen/:address` before building/signing; blocked or unavailable actors fail closed and never consume a WOTS leaf.
- **Browser-stateful signing:** TMA stores the PQ keystore encrypted in browser storage; WOTS+C signing acquires a cross-tab Web Lock (`aegis-pq-keystore-v1`), re-reads the vault, rejects stale in-memory snapshots via CAS, commits the advanced keystore before WASM signing, and reconciles from the vault on every success/post-commit-error path (single leaf tracker synced from keystore). Never export/paste plaintext seeds or passphrases; prefer `aegis-cli` offline signing for high-value operations.

### 6.3 Operator / user migration procedure

**Before starting (per user + support):**
1. Confirm market is in `V1 Sunset → V2 Active` list; independently verify on-chain registry version/status and V2 `codeHash` as above.
2. Record deadline (`migrationDeadline`, UTC) and leave buffer; migration is user-driven and not atomic across V1→V2 (two separate transactions/steps).
3. Inventory V1 position:
   - `getUserPositionAddress(ownerHash)` on V1 pool → V1 UserPosition address.
   - `UserPosition.getPositionState()` → `initialized`, `supShares`, `colShares`, `debtShares`, `pendingWdSup`, `pendingWdCol`, `activeOp...`.
   - `UserPosition.getPqState()` → XMSS root/height/slot state (do not reuse old leaves).
   - `getRefundBalances(ownerHash)` on V1 pool (claim any existing `refundL`/`refundC` via `OP_POOL_CLAIM_REFUND`, gas ≥ 0.12 TON).
4. Ensure wallet has enough TON for gas: minimum protocol floors `MIN_OP_GAS_USER = 0.22 TON`, `MIN_OP_GAS_SUPPLY = 0.10 TON`, `MIN_OP_GAS_REP = 0.10 TON`, `MIN_OP_GAS_LIQ = 0.15 TON`; TMA attaches ~0.4 TON for user ops (`USER_OP_ATTACHED_TON`), adding floors. Keep buffer for Jetton wallet forward gas.

**Step 1 — Exit V1 Sunset pool:**
- **Repay debt first (recommended):** choose `repay`; TMA builds TEP-74 transfer to user's loan Jetton wallet forwarding `SUBOP_REPAY (0x03)` to V1 pool; require `OP_POOL_CLAIM_REFUND`-independent flow; wait for `getPositionState().debtShares == 0` (note interest accrual; max repay or exact). Repay remains enabled during Sunset/pause.
- **Withdraw Supply:** choose `sup`; TMA builds `OP_POS_WITHDRAW_SUP (0xae100011)` bound to V1 UserPosition with WOTS signature/new leaf, `shares` amount; requires real V1 UserPosition address; wait for `supShares` decrease/zero.
- **Withdraw Collateral:** choose `col`; TMA builds `OP_POS_WITHDRAW_COL (0xae100010)`; supply actual V1 UserPosition address (see caveat above), `shares` amount, `minAssetsOut` slippage guard; if debt remains, use oracle proof if required by pool (`tryVerifyDualOracle` for withdraw with debt) — TMA flow supports proof input; ensure pool returns success not NACK (e.g. HF/liquidity).
- **Emergency Exit fallback:** `OP_POS_EMERGENCY_EXIT (0xae100014)` remains available (bypasses pause, repays debt/withdraws) if normal exit is blocked; follow `txBuilder.ts`/wrapper; prefer repaying debt first if feasible.
- Wait for on-chain confirmation and verify `getPositionState()` and Jetton wallet balances. Claim any refunds (`OP_POOL_CLAIM_REFUND`) before closing out.

**Step 2 — Deposit into verified V2 Active pool:**
- Choose `sup` (supply loan token) → TEP-74 transfer to user's loan Jetton wallet with forward payload `SUBOP_SUPPLY (0x01)` and destination = V2 active pool; or `col` → `SUBOP_DEPOSIT_COL (0x02)` with destination = V2 active pool. TMA verifies target pool address is Basechain wc=0 and distinct from V1, and shows `v2CodeHash`.
- Use a fresh `opId` (never reuse V1 opIds/leaves). Confirm transaction success; find new V2 UserPosition via V2 pool `getUserPositionAddress(ownerHash)` (address differs because V2 pool/user position code/config differs) and refresh `getPositionState`/`getPqState`. Verify caps allow the deposit (`maxSupplyCap`/`maxColCap`; `sunsetMode=false`).
- **Support answer on deadline:** `migrationDeadline` is stored/displayed by registry/indexer/TMA and used for migration campaign tracking; V1 pool contracts remain callable after the deadline for Repay/Withdraw/Emergency Exit/Liquidate (Sunset mode permits exits). Do not tell users funds are lost at deadline, but do warn that liquidity/UX/support and indexer/TMA prominence may change once V1 is marked `DEPRECATED`; migrate early.
- **Pairs/opId uniqueness:** Use unique operation IDs (`opId`) per action; never reuse WOTS leaves between attempts. Failed/bounced actions require fresh leaf (and fresh opId if the pool already marked the previous op processed).

---

## 7. Retire V1 via Monotonic `OP_REG_SET_STATUS(DEPRECATED)`

Only after V1 has no outstanding borrows and no in-flight escrows/quarantine. This is a timelocked registry status finalization; it does not change V1 code or block user exits.

### 7.1 Preconditions (verify on-chain per market)

- [ ] Registry latest for market: `activeVersion=2`, `activePoolAddr=V2`, `sunsetVersion=1`, `sunsetPoolAddr=V1`; `getMarketVersion(marketId,1).status == 1 (SUNSET)`.
- [ ] V1 pool `getPoolState()`: `bTotal == 0` (all borrow debt repaid/liquidated/socialized); `paused` state understood (if paused for incident, resolve before retirement); `haltedInsolvent` reviewed.
- [ ] V1 pool `getEscrowCounts()` → `escrowIn == 0 && escrowOut == 0 && escrowLiq == 0 && quarantine == 0` (5th value `processedCount` is cumulative and need not be 0). Also check `getRecentSettledCount() == 0` if meaningful (`OP_POOL_SKIM_EXCESS` requires empty recentSettled too).
- [ ] V1 pool `getCapState().sunsetMode == true` (keeps new supply/col/borrow permanently blocked).
- [ ] Observed `bTotal == 0` across consecutive polls/at least one full monitoring cycle; oracle-relayer/liquidator/sentinel have logged retirement or no longer list V1 debt. No user reports of stuck V1 exits/refunds; unclaimed `refundL`/`refundC` balances documented (they remain claimable post-retirement; support can still help claims).
- [ ] V2 active markets healthy: oracle fresh, caps set, liquidity/liquidations validated; monitors (sentinel/indexer) healthy.

### 7.2 Queue & execute `OP_REG_SET_STATUS`

For each market (target = `ProtocolRegistry`):

```js
const innerPayload = packSetStatus({
  opId: <SET_STATUS_OP_ID>, // uint64 inner op id
  marketId: <0|1|2>,
  version: 1,               // V1 entry
  newStatus: 2,             // DEPRECATED (MarketStatus.DEPRECATED)
});
// Queue via GuardianTimelock: target = ProtocolRegistry, valueCoins = 0n, delayOverride = 0
```

- Registry checks sender is `guardianAddr`, `newStatus <= 2`, entry exists, and `newStatus > entry.status` (here `2 > 1`). Reverts if already DEPRECATED or status is 2 (no-op/revert `ERR_INVALID_PARAM 401`). Timelocked 24–48h (`OP_GOV_QUEUE` → after eta `OP_GOV_EXECUTE`).
- Effect: V1 entry `status = 2 DEPRECATED`; `poolAddr`, `codeHash`, `successorAddr`, `deployedAt`, `migrationDeadline` unchanged; `latest` pointers unchanged; `entryCount` unchanged.
- Verify:
  - `getMarketVersion(marketId,1)` → `found=true`, `status=2`, `poolAddr=V1`, `successorAddr=V2`, `codeHash=V1 codeHash unchanged`.
  - `getLatestMarketVersion(marketId)` → `activeVersion=2`, `activePoolAddr=V2`, `sunsetVersion=1`, `sunsetPoolAddr=V1` (sunset pointer remains for history), `migrationDeadline` unchanged.
  - `getRegistryInfo().entryCount` unchanged.
  - Indexer `/api/v1/registry` shows `sunsetStatus: "DEPRECATED"` for market (after poll); `/api/v1/markets` active market fields unchanged.
  - Note: TMA `migrationPanel.ts` currently selects rows with both `sunsetPoolAddr` and `activePoolAddr` non-empty and does not parse `sunsetStatus`; it may continue showing the migration assistant until a UI/API gate is added. Confirm intended UX separately; on-chain status is authoritative. Users can still exit V1 via direct contract calls/wrappers if TMA hides migration.

### 7.3 Rollback / contingency

- There is **no status rollback** (`DEPRECATED` never returns to `SUNSET/ACTIVE`). If V2 has an incident after retirement, pause V2 via `OP_GOV_PAUSE_NOW` and, if a fix requires new code, deploy V3 and `OP_REG_PROPOSE_UPGRADE` from V2 active version `2` to `3` (old V2 becomes `SUNSET`), preserving immutable history. V1 remains readable in registry for audits.
- If V1 retirement was attempted too early (bug found in precondition), do not cancel executed status; status only changes discovery, user exits remain available in V1 code. Resume incident handling per `INCIDENT_RESPONSE_PLAYBOOK.md`.
- If a queued registry action is wrong and not yet executed, cancel via `OP_GOV_CANCEL` with quorum before `eta`/execution; once executed, only forward migration (status monotonic).

---

## 8. Migration Release Checklist

- [ ] V2 source snapshot/commit + compiled `IsolatedPool` `codeHash` and `user_position` code hash recorded; `activeCodeHash` matches compiled hash.
- [ ] All 7 verification command groups pass (199/199 Lean 4 theorems; 1602 passing (+12 ignored `services-rs`) executable tests: contracts 16 suites / 123, crypto-rs 19, cli-rs 56/56 (0 ignored; `clippy --all-targets -- -D warnings` clean), wasm-rs 9, services-rs 805 passed / 12 ignored, services 590 across 10 Jest suites; incl. 170-step deterministic fuzzer); logs archived; CLI cosigning subcommands `sign-incident`, `combine-pause-sigs`, `sign-oracle-epoch` covered by 56/56 `cli-rs` tests; external human audit on final commit still required for mainnet.
- [ ] Guardian & Oracle manifests valid (`ORACLE_MANIFEST_PATH`, `GUARDIAN_MANIFEST_PATH`), on-chain signer roots/thresholds match; ceremony/rotation backups verified.
- [ ] ProtocolRegistry deployed/registered V1 ACTIVE v1, `protocolVersion=2`; smoke passes (`AEGIS_DEPLOYED_MARKETS_PATH` points to current manifest with `contracts.protocolRegistry`).
- [ ] V2 pools deployed, Jetton wallets locked/derivation verified (live mainnet USDT Jetton v2 check complete), oracle roots reach V2, caps/guards set, `sunsetMode=false`.
- [ ] Timelocked V1 `OP_POOL_SET_CAPS(sunsetMode=true)` + `OP_REG_PROPOSE_UPGRADE` queued/signed by quorum and executed after eta; all six tx traces exit 0; registry/indexer show V1 SUNSET, V2 ACTIVE; deadline set.
- [ ] Off-chain services configured with `PROTOCOL_REGISTRY_ADDRESS` + live signer/wallet env (compose env parity verified); oracle relayer `/liquidator` SUNSET servicing verified (V1 with `B_total > 0` receives oracle pushes / liquidations; zero-debt V1 skipped). Oracle `ORACLE_SIGNER_HOOK_PATH` external-in BOC wrapper + preflight validated on testnet; KYT provider/denylist configured (`KYT_FAIL_MODE=closed`, no vendor key in browser).
- [ ] Standalone Web App built/served correctly (API base URL, `/api/v1/*` proxy, HTTPS/PQ-TLS, CSP); migration assistant verified with real registry fields; live-mode explicit V1 UserPosition enforced; Web Lock/CAS keystore reconciliation verified; KYT gate verified before build/sign/send/migration; support FAQ/tutorial published.
- [ ] Incident response ready: `aegis-sentinel` live with non-null GuardianTimelock/network id, `aegis-cli` offline signers tested with fresh leaves, emergency pause/unpause/reconcile drill on testnet complete.
- [ ] Post-migration monitoring until V1 retired: V1 `B_total` approaching 0, quarantine zero, refunds claimed, V2 caps/liquidity/solvency, oracle freshness, liquidator health; then queue `OP_REG_SET_STATUS(DEPRECATED)` per market after §7 preconditions and archive evidence.

---

## 9. Quick Verification Commands & References

```bash
# On-chain registry snapshot (Toncenter v2 JSON-RPC; use your RPC/API key)
curl -sS "$RPC_ENDPOINT" -H 'content-type: application/json' \
  -H "X-API-Key: $RPC_API_KEY" \
  --data '{"id":"1","jsonrpc":"2.0","method":"runGetMethod","params":{"address":"0:<registry_hash>","method":"getRegistryInfo","stack":[]}}'

# Offline manifest / deploy-plan validation (no keys/network):
# set these env vars, then invoke runDryRun() / buildDeploymentPlan() from
# contracts/scripts/deployTestnet.ts through your Blueprint or TS test harness.
export ORACLE_MANIFEST_PATH=/safe/oracle-manifest.json
export GUARDIAN_MANIFEST_PATH=/safe/guardian-manifest.json
export AEGIS_DRY_RUN=1
# And for the smoke manifest validator (no network):
export AEGIS_DEPLOYED_MARKETS_PATH=./deployed-markets.json
export AEGIS_SMOKE_DRY_RUN=1

# Indexer API registry view (replace with your HTTPS API origin)
curl -sS "https://<AEGIS_DOMAIN>/api/v1/registry" | jq '.markets[] | {marketId, activeVersion, activePoolAddr, activeCodeHash, sunsetVersion, sunsetPoolAddr, sunsetStatus, migrationDeadline}'
```

Both scripts follow `@ton/blueprint` (`NetworkProvider` default export `run(provider)` in `contracts/scripts/deployTestnet.ts` / `smokeTestnet.ts`); no Blueprint CLI flags are assumed here because the repository does not pin a `blueprint.config.*`. `deployTestnet.ts` requires the two manifest env vars even for `AEGIS_DRY_RUN=1`; `smokeTestnet.ts` performs offline manifest validation with `AEGIS_SMOKE_DRY_RUN=1`. Both also export pure functions used by the Jest suite.

Verified key opcodes summary: `OP_REG_PROPOSE_UPGRADE = 0xae610802`, `OP_REG_SET_STATUS = 0xae610803`, `OP_REG_REGISTER_MARKET = 0xae610801`, `OP_REG_SET_CORE_ADDRESSES = 0xae610804`, `OP_POOL_SET_CAPS = 0xae300008`, `OP_POOL_SET_SECURITY_GUARDS = 0xae300009`, `OP_GOV_QUEUE = 0xae500003`, `OP_GOV_EXECUTE = 0xae500004`, `OP_GOV_PAUSE_NOW = 0xae500001`, `OP_GOV_UNPAUSE = 0xae500002`, `OP_GOV_CANCEL = 0xae500005`.
