# Tinta Protocol — Incident Response Playbook

**Scope:** Production operation of the Tinta Protocol lending stack: `aegis-sentinel` alert and incident bundles, read-only invariant/anomaly monitoring, emergency pause via `GuardianTimelock` (`OP_GOV_PAUSE_NOW` / `OP_GOV_INSTANT_PAUSE`), offline Guardian quorum cosigning with `aegis-cli`, quarantine reconciliation (`OP_POOL_RECONCILE_QUARANTINE`), and timelocked resume (`OP_GOV_UNPAUSE` → `OP_GOV_EXECUTE`).
**Audience:** On-call security engineer, Guardian quorum operators, treasury/multisig operators, release manager.
**Chain:** TON Basechain (`workchain = 0`), TVM v12, Tolk v1.5. All addresses in this playbook are Basechain unless explicitly noted; masterchain (`wc = -1`) targets are rejected by contracts and typed decoders.

---

## 0. Source & ABI Status (read this before an incident)

- **Verified release:** Clean-room 7/7 subsystems PASS — **199/199 Lean 4 theorems (100% kernel-audited, 0 `sorry`, 0 `admit`, 0 custom `axiom`)** and **1586 passing (+11 ignored `services-rs`) executable tests** (contracts 16 suites / 123 tests incl. deterministic 170-step fuzzer and audit F-01–F-07 / F-12 / F-14 / F-15 regressions, crypto-rs 19, cli-rs 56 passed / 0 failed / 0 ignored incl. `e5_security_hardening` and `fail_closed_regression`, wasm-rs 9, services-rs 789 passed / 0 failed / 11 ignored across 6 crates incl. `financial_invariants_fuzz`, `daemon_crash_chaos`, `liquidator_chaos`, `indexer_hill_climb_bench`, `core_hotpath_hill_climb_bench`, `aegis-ohlcv` and `aegis-sentinel`, services/TMA 590 tests across 10 Jest suites: `Services`, `ChartsAndSwapFixes`, `FrontendAudit86r`, `OnchainHistory`, `Wave9BackendHardening`, `OracleAuditFixes`, `IndexerTonGatewayTandem`, `TmaChaosResilience`, `Wave2BRemediation`, `CrossStackParity`). Post-deploy pentest and audit hardening (F-01–F-17) includes TVM mode-128 prefund-safe refunds + bounce-on-action-fail, pool-push-aware oracle gas preflight (`0.40 TON` default), O(log k) `powRay` IRM compounding with Tolk↔Rust saturation parity, wTON burn excess refunds and `internal_transfer` gas guard, workchain-checked Guardian bounces, `TRUST_CLOUDFLARE_HEADER` separation, Binance `USDCUSDT` inversion with stablecoin base allowlist (`USDC`/`FDUSD`/`TUSD`/`DAI`/`USDP`, `QuoteCurrency::Usdc` strictly for `USDCUSDT`) + USDT→USD normalization + Kraken/Coinbase anchors + USDC-cross collapse, strict `pair_floor_abs` 2-inlier gate, share-price `BadDebtDrop` + immutable pinned `bootstrapped_lst_anchor_wad` / explicit `TSTON_TON_ANCHOR` priority over sliding `SecurityGuards` anchors, `cashAvail`-capped reserve withdrawals and post-SKIM recovery/bounce cuts, symmetric `ESCROW_KIND_SUPPLY_BOUNCE` quarantine forfeit unwinding, `escrowLiq`-before-`processedOps` ordering in `SUBOP_LIQUIDATE`, `MIN_OP_GAS_CLAIM = 0.12 TON` with `SEND_MODE_IGNORE_ERRORS` on refund excess, domain-separated reserve-withdraw replay keys, cumulative reserve cushion accounting, expanded-BOC DAG limits, secret-redacting HTTP/fetcher `Debug` output, fail-closed Web Locks-only TMA keystore locking, and historical OHLCV seeding. `aegis-cli` cosigning subcommands **`sign-incident`**, **`combine-pause-sigs`**, and **`sign-oracle-epoch`** are implemented and tested (56/56 CLI tests). Public TON Testnet (`networkId = -3`, deployment `#6d5c073`) is live at **Epoch 1** (`epochTs = 1798390237`, root `0e1455c1f2307ce5a97947e0be242f2d93c5ba225252cd903fb7ef74241e91bf`): `ProtocolRegistry` `EQBnm3T7RZQ458iL6un5ooK2k6mxtl1QljTwV3bOOB3tOBjE`, `GuardianTimelock` `EQBw6qJQm9s98g5zCwh15CtD5dTu2whHIiv-DXW7FhJUELPZ`, `OracleEpochVerifier` `EQDgDwI5RB0Dg0Zk_flNtaW94efjalZ7B3SXstSSjwk768gS`, `WtonMaster` `EQA2Ua31d7_R3Aff0ahaXPNoUKnC2lokF8_1MdjKhtNDj6My`, Markets 0/1/2 `EQC__qoWfHy6SnvWKmwgYz6jLEP4QYCQ8KtcwAnoxP7pTv0n`, `EQAfHcIvY6RpdljcjoeeHYuspKia0XppiXyeZzz2bxmKWg8H`, `EQDHA8Jyd3M9ib3aFTdkWM5Xgd98wOejUVvq-ymj98LUYFUf`. Sources verified:
  - Opcodes: [`contracts/contracts/common/opcodes.tolk`](../contracts/contracts/common/opcodes.tolk), mirrored in `contracts/wrappers/MarketConfigs.ts` and `services-rs/crates/aegis-core/src/ton/registry.rs`.
  - Governance contract: [`contracts/contracts/guardian_timelock.tolk`](../contracts/contracts/guardian_timelock.tolk).
  - Pool/Registry contracts: [`contracts/contracts/isolated_pool.tolk`](../contracts/contracts/isolated_pool.tolk), [`contracts/contracts/protocol_registry.tolk`](../contracts/contracts/protocol_registry.tolk), [`contracts/contracts/wton_master.tolk`](../contracts/contracts/wton_master.tolk).
  - Sentinel daemon: [`services-rs/crates/aegis-sentinel/src/`](../services-rs/crates/aegis-sentinel/src/) (`config.rs`, `evaluate.rs`, `gov.rs`, `state.rs`, `daemon.rs`, `prices.rs`).
  - Shared alert/ops logic + KYT gateway: [`services-rs/crates/aegis-core/src/alerts.rs`](../services-rs/crates/aegis-core/src/alerts.rs), [`services-rs/crates/aegis-core/src/kyt.rs`](../services-rs/crates/aegis-core/src/kyt.rs), and indexer daemon [`services-rs/crates/aegis-indexer/src/daemon.rs`](../services-rs/crates/aegis-indexer/src/daemon.rs).
  - CLI: [`cli-rs/README.md`](../cli-rs/README.md), [`cli-rs/src/main.rs`](../cli-rs/src/main.rs).
- **Operational note:** re-run `npx tsc --noEmit && npx jest --runInBand` and `cargo test --release -- --nocapture` after any deployed contract/service change, and re-check the opcode/wire table in §12 against the exact deployment commit. Mainnet remains gated on the external independent human audit, air-gapped key ceremony, live mainnet USDT Jetton v2 derivation verification, KMS/HSM operations, bug bounty, guarded caps, and legal/BaaS onboarding.
- **Never fabricate addresses, keys, hashes, or signatures.** Incident JSON contains only public hashes and unsigned proposal material. Guardian private seeds, keystore passphrases, and deployer wallet mnemonics never belong in `docs/`, shells, tickets, chat, or the sentinel volume.

---

## 1. Golden Rules

1. **`aegis-sentinel` is read-only by design.** It only performs RPC getter/transaction/balance reads and writes local JSON/BOC incident artifacts. It holds no signing keys, never signs, and never submits messages. Never attempt to "make sentinel pause the pool"; a human Guardian quorum must sign and broadcast.
2. **Guardian quorum is the only emergency brake.** `OP_GOV_PAUSE_NOW` (`0xae500001`) is the on-chain zero-delay instant pause, executed by `GuardianTimelock` after verifying `sigCount >= threshold` valid, distinct `WOTS+C-256-Fast` signatures over the 53-byte preimage hash defined in §12.
3. **Unpause is deliberately slow.** `OP_GOV_UNPAUSE` (`0xae500002`) only enqueues a timelocked `OP_POOL_SET_PAUSE(opId, false)` with `delaySec` (`86400..172800`, default `86400`) and 7-day execution grace (`TIMELOCK_GRACE_PERIOD = 604800`). It is permissionless to execute after `eta`.
4. **Every Guardian signature consumes one unique XMSS leaf.** `aegis-cli sign` atomically reserves and durably commits the leaf before signing (NIST SP 800-208 commit-before-sign). Never retry a failed/aborted action with the same leaf; never restore an old keystore backup; never clone a keystore across machines. If a leaf is consumed, re-sign with the next unused leaf (and a new `opId` if the action itself must be re-created).
5. **Verify before signing.** Verify the incident JSON fields, payload hash preimage, target pool (`wc = 0`), `network_id`, `guardian_timelock`, and the exact `aegis-cli` command before touching a keystore. Never sign a placeholder such as `<GUARDIAN_TIMELOCK_HASH>`.
6. **Set `GUARDIAN_TIMELOCK_ADDRESS` (or legacy `GUARDIAN_ADDRESS`) on the sentinel.** If it is unset, pause-worthy findings can still write incident JSON/BOC with `guardian_timelock: null`, but the sentinel **never emits a placeholder hash**: `cli_sign_hint` explicitly refuses with "GUARDIAN_TIMELOCK_ADDRESS is not configured; incident bundle cannot be signed until the GuardianTimelock contract hash is known". The pause payload hash is guardian-independent, but the WOTS `msg_hash` binds the GuardianTimelock contract hash, so a signature cannot be produced until the real address is configured. Treat a null `guardian_timelock` / refused hint as a configuration incident: fix env, then derive the payload/signature from the verified guardian address.
7. **Attach sufficient TON when broadcasting.** The GuardianTimelock pause handler sends `GOV_EXEC_GAS = 0.05 TON` to the target pool (`NoBounce`) and returns excess to the sender. Attach at least `0.2 TON` (e.g. `0.2–0.7 TON`) from a funded Basechain wallet; a bare body cell is **not** a valid message BOC for `sendBoc`.
8. **Preserve evidence.** Copy incident JSON, `.boc`, checkpoint, and tx traces to offline/WORM storage before remediation. Do not edit files inside `SENTINEL_INCIDENT_DIR`.
9. **`OP_POOL_SKIM_EXCESS` is a guardian-attested operation.** On-chain code cannot synchronously read the Loan Jetton wallet balance; the Timelocked quorum supplies `actualBalanceL`, which is checked against `(S_total - B_total) + R_reserve + accountedLExtra + excessAmount` and all escrow/quarantine/recentSettled maps must be empty. Require multi-source on-chain balance verification before queueing a skim; a mistaken/malicious attestation can only inflate `R_reserve` (never custody user principal), but it is a trusted-quorum accounting assumption.

---

## 2. Monitoring Architecture & Configuration

### 2.1 Components

| Component | Binary / Path | Role in an incident |
| :--- | :--- | :--- |
| `aegis-sentinel` | `services-rs/crates/aegis-sentinel` → `aegis-sentinel` | 24/7 read-only watchdog. Polls active pools (and SUNSET pools with outstanding debt), oracle state, price feeds, wTON backing, and GuardianTimelock transactions. Emits Critical/Warning alerts and writes atomic `0600` incident JSON + `.boc` bundles for pause-worthy findings. |
| `aegis-indexer` | `services-rs/crates/aegis-indexer` → `aegis-indexer` | REST API (`/health`, `/livez`, `/metrics` [internal only], `/api/v1/registry`, `/api/v1/markets`, `/api/v1/markets/:id`, `/api/v1/markets/:id/positions`, `/api/v1/markets/:id/history`, `/api/v1/markets/:id/activity`, `/api/v1/positions/:owner`, `/api/v1/oracle/proof/:marketId`, `/api/v1/kyt/screen/:address`, `/api/v1/ohlcv/:market_id`, `/api/v1/ton/pq-state/:address`, `/api/v1/wallet/:address/balances`) and operational alert derivation from telemetry (circuit breaker, quarantine, stale oracle, bad debt, paused, halted insolvent, **`LOW_TON_GAS_RESERVE`**). Read-only TON gateway routes are served by the cached singleflight `ton_gateway` over the shared ADNL/HTTP transport. KYT gateway is fail-closed by default with local JSON denylist/HTTPS vendor providers. |
| `aegis-oracle-relayer` | `services-rs/crates/aegis-oracle-relayer` → `aegis-oracle-relayer` | Aggregates 3 canonical feeds (`0` TON/USD, `1` USDT/USD, `2` tsTON/USD) with median/MAD (`MIN_SOURCES`, default `3`), builds epoch Merkle bundle, signs/broadcasts `OP_ORACLE_UPDATE_EPOCH`. |
| `aegis-liquidator` | `services-rs/crates/aegis-liquidator` → `aegis-liquidator` | Multi-market scanner + Tether-style policy engine. `LIQUIDATOR_DRY_RUN=true` by default. |
| `GuardianTimelock` | `contracts/contracts/guardian_timelock.tolk` | `k`-of-`m` WOTS+C-256 governance + timelock + zero-delay emergency pause. |
| `IsolatedPool` | `contracts/contracts/isolated_pool.tolk` | 1:1 isolated lending market; holds escrows, quarantine, refunds, pause/Sunset bits. |

### 2.2 Exact Sentinel Environment Variables

`SentinelConfig` is loaded strictly from environment (`load_sentinel_config`):

| Env var | Default / compose value | Meaning / constraints |
| :--- | :--- | :--- |
| `CHECKPOINT_PATH` | `./data/sentinel-state.json`; compose `/app/sentinel/sentinel-state.json` | Atomic sentinel checkpoint (`SentinelCheckpointV1`). Persists `govCursor`, `poolPrev`, `feedPrev`, `incidentMarkers`, `incidents`, `next_pause_op_id`, `retired_sunset_pools`. |
| `SENTINEL_INCIDENT_DIR` | `./data/incidents`; compose `/app/sentinel` | Directory for atomic `0600` incident JSON + `.boc` (rejects symlink directory). Compose mounts named volume `sentinel-incidents` at `/app/sentinel`. |
| `SENTINEL_POLL_INTERVAL_MS` | `30000` (fallback `POLL_INTERVAL_MS`) | `[100, 3600000]`. |
| `MAX_CONSECUTIVE_ERRORS` | `10` | `[1, 1000]`; daemon loop stops after this many failed ticks. |
| `HEALTHCHECK_PATH` | compose `/tmp/aegis-sentinel.healthy` | Heartbeat file touched by daemon loop; compose healthcheck requires mtime < 120s. |
| `MAX_ORACLE_AGE_SEC` | `120` | `[1, 86400]`. Oracle age > max = Warning; age > `2*max` or `epochTs == 0` = Critical; both are non-pause-worthy alerts. |
| `MAX_LST_DEPEG_BPS` | `200` (compose maps `SENTINEL_MAX_LST_DEPEG_BPS` → `MAX_LST_DEPEG_BPS`) | tsTON/TON ratio deviation threshold in bps. |
| `MAX_STABLE_DEPEG_BPS` | `100` (compose maps `SENTINEL_MAX_STABLE_DEPEG_BPS` → `MAX_STABLE_DEPEG_BPS`) | USDT/USD deviation threshold in bps. |
| `MAX_PRICE_JUMP_BPS` | `1500` (compose maps `SENTINEL_MAX_PRICE_JUMP_BPS` → `MAX_PRICE_JUMP_BPS`) | Epoch-to-epoch price jump cap; tightened by strictest non-zero on-chain `SecurityGuards.maxPriceJumpBps`. |
| `MAX_S_TOTAL_DROP_BPS` | `500` | `S_total` drop vs previous tick; tightened by `SecurityGuards.badDebtAutoPauseBps`. |
| `MAX_ESCROW_IN` / `MAX_ESCROW_OUT` | `32` / `32` | Stale escrow warning thresholds. |
| `MIN_WTON_RESERVE_TON` | `0.05` (= `MIN_STORAGE_RESERVE = 50_000_000` nanoTON) | Required backing reserve above `totalSupply`. |
| `TSTON_TON_ANCHOR` | `auto` (blank or `auto`) | `auto` resolves the tsTON/TON anchor from the immutable pinned `bootstrapped_lst_anchor_wad` (sanity-bounded), then Market 2 `SecurityGuards.anchorColPriceWad / anchorLoanPriceWad`, then the first healthy observed feed ratio. A positive decimal (e.g. `1.0`) is an explicit operator override with top priority and is never overridden by sliding on-chain anchors. |
| `USDT_USD_ANCHOR` | `1.0` | USDT/USD anchor. |
| `PROTOCOL_REGISTRY_ADDRESS` | empty | Optional Basechain registry; requires `RPC_ENDPOINT` unless `TON_RPC_SOURCE=adnl` is set explicitly (pure ADNL liteserver transport). With blank `TON_RPC_SOURCE`, target-bearing startup without `RPC_ENDPOINT` fails closed (`PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT`). Enables active + SUNSET-with-debt discovery. |
| `GUARDIAN_TIMELOCK_ADDRESS` | empty (fallback `GUARDIAN_ADDRESS`) | Basechain GuardianTimelock; **must be set for valid incident signing hints**. |
| `WTON_MASTER_ADDRESS` | empty | Basechain wTON master for 1:1 backing check. |
| `POOL_ADDRESS_MARKET_0..2` | empty | All three or none; Basechain. Legacy fallback `POOL_ADDRESS` maps only market 0. |
| `TON_NETWORK` | empty | Target TON network: `mainnet` or `testnet`; blank infers from `RPC_ENDPOINT` host / network-id hints and falls back to `mainnet`. Explicit conflicts fail closed. |
| `TON_RPC_SOURCE` | empty | `adnl` (direct ADNL liteservers only, zero HTTP), `adnl_with_http_fallback`, or `http` (requires `RPC_ENDPOINT`). Blank = `adnl_with_http_fallback` when `RPC_ENDPOINT` is set, pure `adnl` when unset; explicit `adnl` is the only exception allowing monitored targets without `RPC_ENDPOINT` (blank still fails closed with the legacy error). |
| `TON_LITESERVER_CONFIG_PATH` | empty | Optional TON global config JSON path for custom public liteservers; blank uses the embedded 18 mainnet / 8 testnet official liteservers. |
| `TON_ADNL_MAX_CONNECTIONS` | `6` | `[1, 20]`; maximum concurrent ADNL liteserver connections per daemon. |
| `TON_ADNL_TIMEOUT_MS` | `10000` | `[1000, 60000]`; per-query ADNL liteserver timeout in ms. |
| `RPC_ENDPOINT` | empty | Required when any monitored address is configured **unless** `TON_RPC_SOURCE=adnl` is set explicitly (pure ADNL exception, zero HTTP). Auto-selects Toncenter v2 `/api/v2/jsonRPC` or v3 (`/api/v3/*`) by substring `/api/v3`. |
| `RPC_API_KEY` | empty | Sent as `X-API-Key`; redacted in debug output. |
| `RPC_FALLBACK_ENDPOINTS` | empty | Ordered comma-separated fallback HTTPS RPC endpoints (loopback HTTP allowed only for trusted local nodes); `RPC_API_KEY` is forwarded only to same-origin fallbacks; network conflicts fail closed. |
| `SENTINEL_NETWORK_ID` | blank (auto-aligns to `TON_NETWORK`; both blank -> `-239`) | Blank/whitespace auto-aligns to `TON_NETWORK` (`testnet -> -3`, `mainnet -> -239`). An explicit value that conflicts with `TON_NETWORK` fails closed with a startup config conflict error. Bound into WOTS `msg_hash` (`--network-id` in `cli_sign_hint`); must match deployed `GuardianTimelock.networkId` and `aegis-cli --network-id`, otherwise signatures fail on-chain. |
| `SENTINEL_PRICE_MODE` | unset → `file` if a feed file is configured else `live` | `file`, `live`, or `none`/`off`/`disabled`. |
| `SENTINEL_PRICE_FEEDS_FILE` / `ORACLE_BUNDLE_PATH` / `SENTINEL_FEED_SNAPSHOTS_PATH` | empty | First non-empty path; file-mode feed snapshots. |
| `SENTINEL_GOV_PAGE_SIZE` | `50` | `[1, 256]`; tx polling page size. |
| `SENTINEL_GOV_MAX_PAGES_PER_POLL` | `4` | `[1, 64]`; max pages per tick. |
| `ALERT_COOLDOWN_SEC`, `ALERT_TIMEOUT_MS`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_API_BASE_URL`, `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_BEARER_TOKEN` | compose defaults; secrets blank/placeholder | Shared alert dispatcher. Telegram requires both token and chat ID; webhook bearer optional. Never log secrets. |

### 2.3 Indexer / Race / Operational Alert Environment (relevant subset)

- Indexer: `RPC_ENDPOINT`, `RPC_API_KEY`, `TON_NETWORK`, `TON_RPC_SOURCE`, `TON_LITESERVER_CONFIG_PATH`, `TON_ADNL_MAX_CONNECTIONS`, `TON_ADNL_TIMEOUT_MS`, `RPC_FALLBACK_ENDPOINTS`, `POOL_ADDRESS_MARKET_0..2` or `PROTOCOL_REGISTRY_ADDRESS`, `HOST` (compose `${HOST:-0.0.0.0}`; bare-metal default `127.0.0.1`), `PORT` (compose `${PORT:-8080}`), `CORS_ORIGIN`, `CORS_ORIGINS` (compose derives from `https://${AEGIS_DOMAIN}` when blank; `CORS_ORIGINS` wins over `CORS_ORIGIN`), `CHECKPOINT_PATH` (`/app/data/indexer-state.json`), `HEALTHCHECK_PATH` (`/tmp/aegis-indexer.healthy`), `INDEXER_POLL_INTERVAL_MS` (`15000`), `MAX_CONSECUTIVE_ERRORS` (compose `${MAX_CONSECUTIVE_ERRORS:-10}`), `EPOCH_MAX_AGE_SEC` (`120`), `MIN_GAS_RESERVE_TON` (`0.5`), `ORACLE_EPOCH_ADDRESS`/`ORACLE_ADDRESS`, `GUARDIAN_TIMELOCK_ADDRESS`/`GUARDIAN_ADDRESS`, `LIQUIDATOR_ADDRESS`/`LIQUIDATOR_WALLET_ADDRESS`, `ORACLE_BUNDLE_PATH`, `RATE_LIMIT_PER_SEC`, `RATE_LIMIT_BURST`, `RATE_LIMIT_MAX_IPS`, `TRUST_PROXY` (bare-metal blank = `false`; compose `${TRUST_PROXY:-true}` behind Caddy), `TRUST_CLOUDFLARE_HEADER` (`false`), `TRUSTED_PROXY_HOPS` (`1`), `MAX_URL_LENGTH`, `CORS_ALLOW_CREDENTIALS`.
- Indexer OHLCV: `INDEXER_OHLCV_ENABLED` (`false`), `INDEXER_OHLCV_SOURCE` (`adnl` default zero-HTTP; `adnl_with_http_fallback`; `http`; OHLCV pools `0..=4` remain pinned to TON Mainnet), `INDEXER_OHLCV_LITESERVER_CONFIG_PATH`, `INDEXER_OHLCV_ADNL_MAX_CONNECTIONS` (`6`), `INDEXER_OHLCV_ADNL_TIMEOUT_MS` (`10000`), `INDEXER_OHLCV_SEED_HISTORY` (blank = false for `adnl`, true for HTTP-capable sources), `INDEXER_OHLCV_BACKFILL_DAYS` (`7`), `INDEXER_OHLCV_DIR`.
- Oracle relayer extras: `ORACLE_EXTRA_FEED_IDS` (optional comma-separated feed ids `>= 3`, max 32; aggregated best-effort alongside canonical feeds `0..2` without blocking canonical epochs; invalid/duplicate/out-of-range ids fail config). Oracle uses the same shared TON transport envs (`TON_NETWORK`, `TON_RPC_SOURCE`, `TON_LITESERVER_CONFIG_PATH`, `TON_ADNL_MAX_CONNECTIONS`, `TON_ADNL_TIMEOUT_MS`, `RPC_FALLBACK_ENDPOINTS`) and `RPC_FALLBACK_ENDPOINTS`; `ORACLE_NETWORK_ID` blank auto-aligns to `TON_NETWORK` with fail-closed conflict errors.
- Indexer HTTP routes & `ton_gateway` semantics: complete route list is `/health`, `/livez`, `/metrics` (blocked externally by Caddy with `403`; scraped locally at `127.0.0.1:8080/metrics`), `/api/v1/registry`, `/api/v1/markets`, `/api/v1/markets/:id`, `/api/v1/markets/:id/positions`, `/api/v1/markets/:id/history` (`?timeframe=` optional, default `7d`), `/api/v1/markets/:id/activity` (`?limit=` optional, default `12`), `/api/v1/positions/:owner`, `/api/v1/oracle/proof/:marketId`, `/api/v1/kyt/screen/:address`, `/api/v1/ohlcv/:market_id` (`?tf=` in `{1m,5m,15m,30m,1h,4h,1d}`, default `15m`; `?limit=` `1..=1000`, default `256`), `/api/v1/ton/pq-state/:address`, and `/api/v1/wallet/:address/balances`. `?fresh=1` (or `?fresh=true`) on `ton/pq-state` and `wallet/.../balances` bypasses the short-lived gateway cache once past the min-fresh age (default 1s) and does not coalesce onto an older in-flight fetch; OHLCV uses `?tf=`/`?limit=` and rejects `fresh`. Gateway errors: `503 {"error":"ton_gateway_unavailable"}` = read-only gateway not attached (no TON transport configured), `503 ton_gateway_overloaded` = bounded upstream concurrency/in-flight cap reached, `502 ton_upstream_error` = upstream RPC failure, `400` for invalid addresses/queries (`invalid_address`, `invalid_query`, `invalid_tf`, `invalid_fresh`).
- `LOW_TON_GAS_RESERVE` is derived by **`aegis-indexer`** (`derive_operational_alerts`), not by `aegis-sentinel`. It watches pool balances (`pool-0`, `pool-1`, `pool-2`) plus configured `oracle`, `guardian`, `liquidator` Basechain accounts, with floor `MIN_GAS_RESERVE_TON` (default `0.5` TON; extra account env names `ORACLE_EPOCH_ADDRESS`/`ORACLE_ADDRESS`, `GUARDIAN_TIMELOCK_ADDRESS`/`GUARDIAN_ADDRESS`, `LIQUIDATOR_ADDRESS`/`LIQUIDATOR_WALLET_ADDRESS`).
- **Compose env parity verified:** `x-oracle-env`, `x-liquidator-env`, `x-sentinel-env`, and `x-indexer-env` forward every parsed daemon env variable with safe placeholder/blank defaults (`HOST`/`PORT`/`CORS_ORIGIN`/`CORS_ORIGINS`/`MAX_CONSECUTIVE_ERRORS` use `${VAR:-default}` overrides; blank `CORS_ORIGIN`/`CORS_ORIGINS` derive from `https://${AEGIS_DOMAIN}`; sentinel's canonical `SENTINEL_MAX_*` knobs are mapped to the daemon's `MAX_LST_DEPEG_BPS`/`MAX_STABLE_DEPEG_BPS`/`MAX_PRICE_JUMP_BPS` names, while legacy `MAX_*` env lines are bare-metal aliases and are intentionally not read by compose; per-service `CHECKPOINT_PATH`/`HEALTHCHECK_PATH` are compose-fixed); `services/tests/Services.spec.ts` enforces parity against the Rust env parsers. For keystores, prefer `ORACLE_KEYSTORE_PASSPHRASE_FILE` (mounted secret file); `AEGIS_PASSPHRASE` is a legacy fallback and must stay blank when file-based injection is used. Still confirm the running container env (`docker compose exec sentinel env | sort`) and supply secrets through a compose override/secret injection mechanism rather than committing them.
- **KYT gateway env (indexer):** `KYT_ENABLED` (default `true`), `KYT_PROVIDER` (`local_denylist` default; `chainalysis` | `trm` | `custom`), `KYT_API_KEY` (blank placeholder; never committed/logged), `KYT_ENDPOINT_URL` (HTTPS-only; required for custom), `KYT_DENYLIST_PATH` (local JSON; blank = empty offline denylist; synthetic example `infra/kyt-denylist.example.json`), `KYT_FAIL_MODE` (`closed` default), `KYT_BLOCK_SEVERITY` (`severe` default), `KYT_CACHE_TTL_SEC` (300), `KYT_TIMEOUT_MS` (5000). Sentinel monitoring failures now emit Critical non-pause-worthy `MONITORING_DEGRADED` alerts (never silent blind spots), and per-pool observation errors do not abort other pools/governance.

---

## 3. Alert Catalog & Severity Matrix

Alert kind strings are produced by `AlertKind::as_str()` in `services-rs/crates/aegis-core/src/alerts.rs`. Keys below are the exact `AlertEvent.key` formats.

### 3.1 Sentinel findings (pool / price / wTON / governance)

| Alert kind | Severity | Key | Target / `pause_worthy` | Incident bundle? | Trigger |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `SOLVENCY_BREACH` | CRITICAL | `solvency:<pool_raw>` | pool / yes | yes | `B_total > S_total + R_reserve` (`pool_state` getters). |
| `UTILIZATION_BREACH` | CRITICAL | `utilization:<pool_raw>` | pool / yes | yes | `B_total > S_total` (or `S_total == 0 && B_total > 0`). |
| `MARKET_HALTED_INSOLVENT` | CRITICAL | `halted-insolvent:<pool_raw>` | pool / yes | yes | `st.haltedInsolvent == true` (set on-chain when socialization exhausts `S_total`). |
| `BAD_DEBT_DROP` | CRITICAL | `bad-debt-drop:<pool_raw>` | pool / yes | yes | `S_total` dropped more than effective bps threshold vs previous checkpoint tick. |
| `BAD_DEBT_SOCIALIZED` | CRITICAL | `bad-debt:<pool_raw>` | pool / yes | yes | `badDebtSocialized` increased (or is non-zero on first observation). |
| `ORACLE_EPOCH_STALE` | WARNING / CRITICAL | `oracle-stale:<pool_raw>` (sentinel); `oracle-stale:<marketId>` (indexer) | pool / no | no | `epochTs == 0`, age > `MAX_ORACLE_AGE_SEC` (Warning), or age > `2 * MAX_ORACLE_AGE_SEC` (Critical). |
| `QUARANTINE_ACTIVE` | WARNING | `quarantine:<pool_raw>` (sentinel); `quarantine:<marketId>` (indexer) | pool / no | no | `getEscrowCounts().quarantine > 0`. |
| `ESCROW_STALE` | WARNING | `escrow-in:<pool_raw>`, `escrow-out:<pool_raw>` | pool / no | no | `escrowIn > MAX_ESCROW_IN` or `escrowOut > MAX_ESCROW_OUT`. |
| `WTON_BACKING_DEFICIT` | CRITICAL | `wton-backing:<master_raw>` | global (all monitored pools) / yes | yes per pool | `get_address_balance(wton_master) < totalSupply + MIN_WTON_RESERVE_TON`. |
| `LST_DEPEG` | CRITICAL | `lst-depeg:tston-ton` | global / yes | yes per pool | `tsTON/USD` ratio vs `TON/USD` deviates from anchor by `> MAX_LST_DEPEG_BPS`. |
| `STABLE_DEPEG` | CRITICAL | `stable-depeg:usdt-usd` | global / yes | yes per pool | feed 1 (`USDT/USD`) deviates from `USDT_USD_ANCHOR` by `> MAX_STABLE_DEPEG_BPS`. |
| `PRICE_JUMP` | CRITICAL | `price-jump:feed-<id>` | global / yes | yes per pool | Epoch-to-epoch price change on any feed `> effective_price_jump_bps` (strictest non-zero on-chain `SecurityGuards.maxPriceJumpBps` capped by `MAX_PRICE_JUMP_BPS`). Only evaluated when the epoch advanced (`current_epoch_id != prev.epoch_id`/prev epoch 0); first observation seeds history. |
| `GOV_QUEUE` | CRITICAL | `gov-queue:<opId>:<txLt>` | target (if decoded) / no | no | `GuardianTimelock` tx decodes `OP_GOV_QUEUE` (`0xae500003`); details include target, `valueCoins`, `delayOverride`, computed `delaySec`, `eta`, `sigCount`, `opPayloadHashHex`; message notes 24–48h notice window. |
| `GOV_EXECUTE` | CRITICAL | `gov-execute:<txId>:<txLt>` | none / no | no | `GuardianTimelock` tx decodes `OP_GOV_EXECUTE` (`0xae500004`); details include `txId`, `opId`, tx metadata. |
| `GOV_INSTANT_PAUSE` | CRITICAL | `gov-instant-pause:<opId>:<txLt>` | target / no | no | `GuardianTimelock` tx decodes `OP_GOV_PAUSE_NOW` (`0xae500001`); details include target, `sigCount`, `payloadHashHex`. |
| `GOV_UNPAUSE` | CRITICAL | `gov-unpause:<opId>:<txLt>` | target / no | no | `OP_GOV_UNPAUSE` (`0xae500002`) queued timelocked unpause observed; details include target/sigCount. |
| `GOV_CANCEL` | CRITICAL | `gov-cancel:<opId>:<txLt>` | target / no | no | `OP_GOV_CANCEL` (`0xae500005`) executed; details include txId/sigCount. |
| `GOV_REGISTER_MARKET` | CRITICAL | `gov-register-market:<opId>:<txLt>` | target / no | no | `OP_GOV_REGISTER_MARKET` (`0xae500006`) observed; details include marketId/pool/sigCount. |
| `GOV_ROTATE_GUARDIAN` | CRITICAL | `gov-rotate-guardian:<opId>:<txLt>` | target / no | no | `OP_GOV_ROTATE_GUARDIAN` (`0xae500007`) observed; details include subAction/sigCount. |
| `MONITORING_DEGRADED` | CRITICAL (not pause-worthy) | `monitoring-degraded:<source>` | global/pool / no | no | Data-source failure (price provider/zero TON feed, missing wTON balance, RPC/governance poll failure) — pages ops rather than silently skipping a check. |

### 3.2 Indexer-derived operational alerts (shared AlertKind names)

| Alert kind | Severity | Key | Trigger |
| :--- | :--- | :--- | :--- |
| `CIRCUIT_BREAKER_TRIPPED` | CRITICAL | `cb-trip:<marketId>` | Indexer telemetry marks circuit breaker triggered (EWMA outflow / TVL threshold). |
| `QUARANTINE_ACTIVE` | WARNING | `quarantine:<marketId>` | Telemetry `quarantinedCount > 0`; includes `quarantineAmountLoan`. |
| `ORACLE_EPOCH_STALE` | WARNING / CRITICAL | `oracle-stale:<marketId>` | Dynamic age (`now - epochTs`); invalid/negative age or `> 2*max` = Critical. |
| `BAD_DEBT_SOCIALIZED` | CRITICAL | `bad-debt:<marketId>` | Telemetry `badDebtSocialized > 0`. |
| `MARKET_PAUSED` | WARNING | `paused:<marketId>` | Pool `paused == true`; note Repay/Liquidate remain open. |
| `MARKET_HALTED_INSOLVENT` | CRITICAL | `insolvent:<marketId>` | Telemetry `haltedInsolvent == true`. |
| `LOW_TON_GAS_RESERVE` | Critical if balance == 0, else WARNING | `gas:<account>` (`gas:pool-0..2`, `gas:oracle`, `gas:guardian`, `gas:liquidator`) | `gasReserveNano < minGasReserveNano` (`MIN_GAS_RESERVE_TON`, default 0.5 TON); details `gasReserveNano`, `minGasReserveNano`. |

### 3.3 Sentinel monitoring behavior / blind-spot cautions

- **Pool resolution:** With `PROTOCOL_REGISTRY_ADDRESS`, sentinel monitors `snapshot.active_pools()` (V2 ACTIVE) plus `snapshot.sunset_pools()` (V1 SUNSET) while `getPoolState().b_total > 0`. On RPC error for a sunset pool it keeps monitoring (fail-safe) and retires it only after a successful getter reports `B_total == 0`; retired pools are persisted in `checkpoint.retired_sunset_pools` (bounded to 128). Without registry it monitors static `POOL_ADDRESS_MARKET_0..2` (or legacy `POOL_ADDRESS` for market 0 only).
- **Incident generation:** Only `pause_worthy` findings generate bundles. For pool-specific findings the target is that pool; for global findings (`target_pool = None`: wTON deficit, LST/stable depeg, price jump) the sentinel writes one bundle per monitored pool. Bundle cooldown is `INCIDENT_COOLDOWN_SEC = 3600` per `<target_raw>:<alert.key>` marker; `opId` starts at `1` (`next_pause_op_id`) and increments persistently across restarts and bundles.
- **Known fail-open/fail-closed caveats in current code (operate accordingly):**
  - Price-provider errors are logged as warnings only; the tick still succeeds. Watch daemon logs/heartbeat for `price feed provider unavailable`; do not treat a quiet sentinel as proof price monitoring is alive.
  - If `get_address_balance` returns `None`, the wTON backing check is skipped with a warning only. Independently verify wTON master balance during any wTON/TON incident.
  - A single pool getter error or RPC error aborts the tick (sentinel is fail-closed on availability); repeated errors stop the daemon after `MAX_CONSECUTIVE_ERRORS`. Monitor sentinel container health/logs continuously.
  - `OracleEpochStale` findings are `pause_worthy = false`; stale oracle alone does not create a pause bundle. Decide pause manually under §5.6.
  - `gov.rs` currently decodes only `OP_GOV_QUEUE`, `OP_GOV_EXECUTE`, and `OP_GOV_PAUSE_NOW` (plus `OP_GOV_INSTANT_PAUSE` alias). `OP_GOV_UNPAUSE`, `OP_GOV_CANCEL`, `OP_GOV_REGISTER_MARKET`, and `OP_GOV_ROTATE_GUARDIAN` are **not** individually alerted today. Audit GuardianTimelock `getQueuedTx`/transactions manually during any suspected governance incident.
- **Alert dispatch:** Shared dispatcher (Telegram/webhook) applies per-key cooldown (`ALERT_COOLDOWN_SEC`, default 300) and fails open to log only if no sender configured. Incident bundle writes are independent of alert delivery success.

---

## 4. Incident Artifact Layout & Inspection

### 4.1 File locations

- In production compose (`infra/docker-compose.yml`, project name `aegis-ton-pq`):
  - Container service: `sentinel`, command `aegis-sentinel`.
  - `SENTINEL_INCIDENT_DIR=/app/sentinel`; named volume `sentinel-incidents:/app/sentinel`.
  - Checkpoint: `CHECKPOINT_PATH=/app/sentinel/sentinel-state.json`.
- On a host running the binary directly: default `SENTINEL_INCIDENT_DIR=./data/incidents`, `CHECKPOINT_PATH=./data/sentinel-state.json`.

```bash
# List incident bundles inside the running container
docker compose -f infra/docker-compose.yml --env-file infra/.env exec sentinel ls -l /app/sentinel

# Copy one incident JSON + BOC to an offline incident folder (do not modify originals)
docker compose -f infra/docker-compose.yml --env-file infra/.env \
  cp sentinel:/app/sentinel/<incident_id>.json ./ir-<date>/
docker compose -f infra/docker-compose.yml --env-file infra/.env \
  cp sentinel:/app/sentinel/<incident_id>.boc  ./ir-<date>/

# Sentinel logs (recent)
docker compose -f infra/docker-compose.yml --env-file infra/.env logs --since=2h sentinel

# Confirm compose health/heartbeat
docker compose -f infra/docker-compose.yml --env-file infra/.env ps
```

### 4.2 Incident JSON schema (`SentinelIncident`, format `aegis-sentinel-incident`, version 1)

| Field | Meaning |
| :--- | :--- |
| `format`, `version` | `"aegis-sentinel-incident"`, `1`. |
| `incidentId` | `<opId>-<marketId>-<first 4 bytes of target hash as 8 hex chars>`. |
| `createdAt` | Unix seconds. |
| `severity` | `"CRITICAL"` (uppercase) for pause-worthy bundles. |
| `marketId` | `0`, `1`, or `2` (or `0` fallback when target not in current pools list). |
| `targetPool` | Canonical raw Basechain address `0:<64 lowercase hex>`. |
| `op` | `"OP_GOV_INSTANT_PAUSE"` (same handler as on-chain `OP_GOV_PAUSE_NOW`). |
| `opcode`, `opcodeHex` | `0xae500001` / `"0xae500001"`. |
| `opId` | Unique pause `opId` allocated from checkpoint `next_pause_op_id`. |
| `guardianTimelock` | Canonical raw address of monitored GuardianTimelock, or `null` if unset (do not sign). |
| `networkId` | Resolved sentinel network id: explicit `SENTINEL_NETWORK_ID`, else auto-aligned to `TON_NETWORK` (`testnet -> -3`, `mainnet -> -239`; both blank -> `-239`). |
| `payloadHashHex` | `SHA256(DOM_GOV || opcode || opId || targetWc || targetHash)` (32-byte hex). |
| `payloadPreimageHex` | Exact 53-byte preimage, hex-encoded. |
| `preimageBocBase64` | BOC of the preimage cell (optional convenience; `payloadPreimageHex` is authoritative bytes). |
| `unsignedBocBase64` / `unsignedBodyBocBase64` | Both are the unsigned `OP_GOV_PAUSE_NOW` body BOC: `op(32) | opId(64) | targetPool(address) | sigCount(8)=0 | ref emptySigListCell`. This is **not** a full TON message BOC. |
| `cliSignHint` | Pre-filled command with `--contract-addr <guardian_timelock_hash>` and `--network-id <networkId>`; verify it against incident fields before use. |
| `reasons[]` | `{ key, kind, severity, message, details? }` — e.g. `SOLVENCY_BREACH`, `UTILIZATION_BREACH`, `WTON_BACKING_DEFICIT`, `LST_DEPEG`, `STABLE_DEPEG`, `PRICE_JUMP`, `MARKET_HALTED_INSOLVENT`. |

The matching `.boc` file contains the exact bytes of `unsignedBodyBocBase64` (atomic `0600` write; incident JSON similarly `0600`). Checkpoint `incidents[]` stores `IncidentRef` entries (`incidentId`, `jsonPath`, `bocPath`, `createdAt`, `marketId`, `targetPool`, `opId`, `payloadHashHex`, `reasonKey`), bounded to 256 entries; markers bounded to 4096.

### 4.3 Step 1 — Inspect fields and permissions

```bash
# Choose one incident copied to ./ir-<date>/
INCIDENT_JSON=./ir-<date>/<incident_id>.json
INCIDENT_BOC=./ir-<date>/<incident_id>.boc

# 0600 on originals; files must not be symlinks
ls -l "$INCIDENT_JSON" "$INCIDENT_BOC"

# Summary of the fields that drive emergency signing
jq '{incidentId, createdAt, severity, marketId, targetPool, op, opcode, opcodeHex, opId,
     guardianTimelock, networkId, payloadHashHex, cliSignHint,
     reasons: [.reasons[] | {key, kind, severity, message}]}' "$INCIDENT_JSON"
```

**Stop and fix configuration if** `guardianTimelock` is `null`, `cliSignHint` contains a refused/placeholder guidance string instead of a concrete `--contract-addr` hash, `targetPool` does not start with `0:`, or `payloadHashHex` length is not 64 lowercase hex. Do not let a Guardian sign such a bundle.

### 4.4 Step 2 — Verify the payload hash independently (no trust in sentinel output)

The pause preimage layout (verified against `guardian_timelock.tolk` `OP_GOV_PAUSE_NOW`, `services-rs/crates/aegis-core/src/ton/registry.rs`, `contracts/wrappers/GuardianTimelock.ts` `hashGovPausePayload`) is:

```text
DOM_GOV       8 bytes  ASCII "AEGISGOV" (0x4145474953474f56)
opcode        4 bytes  uint32 big-endian 0xAE500001
opId          8 bytes  uint64 big-endian
targetWc      1 byte   int8 (must be 0 for Basechain)
targetHash   32 bytes  address hash (uint256)
TOTAL        53 bytes
payloadHash = SHA256(the 53 bytes)
```

Run this offline verifier on the copied incident pair (remember `SentinelIncident` is serialized with `#[serde(rename_all = "camelCase")]`, so JSON keys are camelCase):

```bash
python3 - "$INCIDENT_JSON" "$INCIDENT_BOC" <<'PY'
import base64, hashlib, json, struct, sys
json_path, boc_path = sys.argv[1], sys.argv[2]
inc = json.load(open(json_path, "r", encoding="utf-8"))
pre = bytes.fromhex(inc["payloadPreimageHex"])
assert len(pre) == 53, f"preimage length {len(pre)} != 53"
assert pre[0:8] == b"AEGISGOV", "bad DOM_GOV"
assert int.from_bytes(pre[8:12], "big") == 0xAE500001, "not OP_GOV_PAUSE_NOW"
op_id = int.from_bytes(pre[12:20], "big")
wc = int.from_bytes(pre[20:21], "big", signed=True)
target_hash = pre[21:53]
assert wc == 0, "target is not Basechain wc=0"
assert inc["targetPool"] == f"{wc}:{target_hash.hex()}", "target mismatch"
assert inc["op"] == "OP_GOV_INSTANT_PAUSE"
assert inc["opcode"] == 0xAE500001 and inc["opcodeHex"] == "0xae500001"
assert inc["opId"] == op_id, "opId mismatch"
assert inc["payloadHashHex"] == hashlib.sha256(pre).hexdigest(), "hash mismatch"
# Independent reconstruction (do not trust payloadPreimageHex)
rebuilt = (
    b"AEGISGOV"
    + struct.pack(">I", 0xAE500001)
    + struct.pack(">Q", op_id)
    + struct.pack(">b", wc)
    + target_hash
)
assert rebuilt == pre, "preimage bytes differ from canonical layout"
assert hashlib.sha256(rebuilt).hexdigest() == inc["payloadHashHex"]
# Check BOC file equals the unsigned body BOC in JSON
assert inc["unsignedBocBase64"] == inc["unsignedBodyBocBase64"]
assert open(boc_path, "rb").read() == base64.b64decode(inc["unsignedBodyBocBase64"])
print("VERIFIED", inc["incidentId"], "opId=", op_id, "target=", inc["targetPool"],
      "payloadHash=", inc["payloadHashHex"])
PY
```

Also cross-check the incident against **on-chain state** using fresh RPC getters (`runGetMethod`) before pausing:

| Getter | Return tuple (order) | Use |
| :--- | :--- | :--- |
| `getPoolState` | `(marketId, paused, haltedInsolvent, sTotal, sShares, bTotal, bShares, rReserve, badDebtSocialized, cTotal, cShares, accountedLExtra, accountedCExtra)` | Verify solvency (`B_total <= S_total + R_reserve`), paused/halted flags, market ID (lower 15 bits). |
| `getOracleState` | `(epochId, epochTs, epochPriceRoot)` | Verify freshness/root against `OracleEpochVerifier.getEpochState()` `(epochId, epochTs, epochPriceRoot, threshold, signerCount)`. |
| `getEscrowCounts` | `(escrowIn, escrowOut, escrowLiq, quarantine, processedCount)` | Verify `quarantine > 0`, stale escrows; `processedCount` is cumulative. |
| `getCapState` | `(maxSupplyCap, maxColCap, sunsetMode)` | Verify caps/Sunset flag (`0` cap = unlimited; Sunset blocks supply/depositCol/borrow). |
| `getSecurityGuards` | `(maxPriceJumpBps, anchorColPriceWad, anchorLoanPriceWad, maxSingleBorrow, maxSingleWithdraw, badDebtAutoPauseBps)` | Verify effective thresholds used by sentinel. |
| `getCircuitBreakerState` | `(outflowEwma, tvlRefEma, lastCbTs, cbGammaWad, cbWindowSec, cbBetaInWad)` | CB triage. |
| `getJettonWallets` / `getJettonLayouts` | `(loanJettonWallet, colJettonWallet, walletsLocked)` / `(loanLayout, colLayout)` | Confirm wallet lock/layout. |

Example Toncenter v2 JSON-RPC call (use your own `RPC_ENDPOINT`; add `X-API-Key: <RPC_API_KEY>` if required):

```bash
curl -sS "https://toncenter.com/api/v2/jsonRPC" \
  -H 'content-type: application/json' \
  ${RPC_API_KEY:+-H "X-API-Key: $RPC_API_KEY"} \
  --data '{
    "id":"1","jsonrpc":"2.0","method":"runGetMethod",
    "params":{"address":"0:<pool_hash_64hex>","method":"getPoolState","stack":[]}
  }' | jq '.result'
```

For v3 endpoints (`RPC_ENDPOINT` containing `/api/v3`), POST `{"address":"0:<pool_hash>","method":"getPoolState","stack":[]}` to `<base>/api/v3/runGetMethod`; `aegis-core` auto-selects v2 vs v3 and handles both.

---

## 5. Alert-by-Alert Response Procedures

> In every case: open an incident channel, record UTC timestamps, assign Incident Commander + Scribe + Guardian Liaison, and preserve logs/artifacts. Any decision to pause requires proceeding to §6–§7.

### 5.1 `SOLVENCY_BREACH` / `UTILIZATION_BREACH` (`B_total > S_total + R_reserve`, `B_total > S_total`)

- **Severity / artifacts:** CRITICAL; key `solvency:<pool_raw>` / `utilization:<pool_raw>`; incident bundle per target pool. (Global findings can also produce bundles for every pool in the same tick.)
- **Immediate checks:**
  1. Call `getPoolState` on the target pool; compute coverage `sTotal + rReserve`; compare with `bTotal`. Record all 13 fields.
  2. Call `getEscrowCounts`, `getCapState`, `getCircuitBreakerState`, `getOracleState`. Determine if an in-flight 2PC/escrow event or bad-debt socialization is responsible.
  3. Check recent `aegis-sentinel` logs for `BAD_DEBT_SOCIALIZED`, `BAD_DEBT_DROP`, `PRICE_JUMP`, `WTON_BACKING_DEFICIT`, or governance alerts in the same tick.
- **Actions:**
  1. Trigger emergency pause for the affected pool (or all pools if global/uncertain) via §6–§7 using the existing incident bundle. Pause blocks supply/borrow/withdraw; `Repay`/`Liquidate` and `OP_POS_EMERGENCY_EXIT` are designed to remain usable.
  2. Notify Guardian quorum and treasury; freeze any planned cap/parameter changes.
  3. Do **not** use `OP_POOL_SKIM_EXCESS` while any escrow/quarantine/recentSettled entry exists; contract reverts `ERR_QUARANTINE_NOT_EMPTY (208)`.
  4. Investigate root cause (oracle, Jetton v2 layout, async bounce, liquidation rounding, wTON). Engage audit/engineering. Resume only via §8.

### 5.2 `WTON_BACKING_DEFICIT` (`wTON` 1:1 underbacking)

- **Severity / artifacts:** CRITICAL; key `wton-backing:<master_raw>`; global target → bundle per monitored pool. Details: `wtonMaster`, `totalSupply`, `minWtonReserve`, `backingBalance`, `requiredBacking`, `deficit`.
- **Invariant:** `balance(wton_master) >= totalSupply + MIN_WTON_RESERVE_TON` (default `0.05 TON = 50,000,000 nanoTON`; on-chain `MIN_STORAGE_RESERVE`).
- **Checks:**
  1. `get_jetton_data` on `WTON_MASTER_ADDRESS` → `totalSupply`; fetch raw TON balance of the same Basechain address.
  2. Confirm `WTON_MASTER_ADDRESS` in sentinel/indexer env matches the deployed wTON master recorded in `deployed-markets.json` and `ProtocolRegistry.getRegistryInfo().wtonMasterAddr`.
  3. Inspect wTON master/wallet transactions for unexpected burns/sweeps/silent bounces.
- **Actions:** Pause all pools that use wTON as loan or collateral (markets 0, 1, 2 all reference wTON directly or via TON/tsTON pairs; safest is all pools). Halt/verify `aegis-oracle-relayer` and liquidator. Investigate master/wallet accounting; do not attempt to "top up" backing by sending TON to the master unless the master's sweep/funding semantics are verified (funding top-ups to contracts must not be sweepable by arbitrary callers). Note: if sentinel lacked an RPC balance method, it logs a warning and skips this check; this alert may be absent even when underbacked — verify manually.

### 5.3 `LST_DEPEG` (`tsTON/TON` LST depeg)

- **Severity / artifacts:** CRITICAL; key `lst-depeg:tston-ton`; global target → bundle per monitored pool. Details: `tonPriceWad`, `tstonPriceWad`, `ratioWad`, `anchorRatioWad`, `deviationBps`, `thresholdBps`.
- **Math:** feeds: `0 = TON/USD`, `1 = USDT/USD`, `2 = tsTON/USD`; `ratio = floor(feed2.priceWad * WAD / feed0.priceWad)`; anchor resolution follows `TSTON_TON_ANCHOR`: default `auto` uses the immutable pinned `bootstrapped_lst_anchor_wad` (sanity-bounded), then market 2 `SecurityGuards.anchorColPriceWad / anchorLoanPriceWad` if present and both > 0, then the first healthy feed ratio; an explicit positive decimal `TSTON_TON_ANCHOR` (e.g. `1.0`) is a fixed override with top priority. Breach if `|ratio - anchor| * 10000 / anchor > MAX_LST_DEPEG_BPS` (default 200 bps). If `ton.price_wad == 0`, the ratio check is skipped and a Critical non-pause-worthy `MONITORING_DEGRADED` (`ton-feed-zero`) alert is emitted — verify feeds manually when TON price feed is broken.
- **Actions:**
  1. Verify underlying tsTON/TON redemption rate from independent sources (Tonstakers contract/API, DEX pools) and confirm the oracle epoch root/`epochTs`.
  2. Pause affected pools (at minimum market 2 tsTON/TON; markets 1 also use tsTON collateral; pausing all pools is conservative).
  3. If the depeg is an oracle anomaly, coordinate oracle relayer halt/fix and re-push a corrected epoch; do not unpause until feeds/root are consistent.

### 5.4 `STABLE_DEPEG` (`USDT/USD` depeg)

- **Severity / artifacts:** CRITICAL; key `stable-depeg:usdt-usd`; global target → bundle per monitored pool. Details: `feedId=1`, `priceWad`, `anchorWad`, `deviationBps`, `thresholdBps`.
- **Math:** `|feed1.priceWad - USDT_USD_ANCHOR| * 10000 / USDT_USD_ANCHOR > MAX_STABLE_DEPEG_BPS` (default 100 bps vs anchor 1.0).
- **Actions:** Pause markets with USDT loans (markets 0 and 1; consider all). Verify USDT price independently across Pyth/Binance/OKX/on-chain DEX; check whether the deviation is a real stablecoin depeg or a bad source. Do not liquidate into a dislocated stablecoin price without quorum/IC review. Resume via §8 after depeg resolves or oracle handling is agreed.

### 5.5 `PRICE_JUMP` (Moonwell-style price-jump circuit breaker)

- **Severity / artifacts:** CRITICAL; key `price-jump:feed-<id>`; global target → bundle per monitored pool. Details: `feedId`, `previousPriceWad`, `priceWad`, `jumpBps`, `thresholdBps`, `currentEpochId`, `previousEpochId`.
- **Behavior:** Evaluated only when epoch advances (prev epoch stored in checkpoint `feedPrev`); threshold = min(strictest non-zero on-chain `SecurityGuards.maxPriceJumpBps` across observed pools, `MAX_PRICE_JUMP_BPS` default 1500). On-chain pools independently reject extreme price jumps via `SecurityGuards.maxPriceJumpBps` and EWMA outflow circuit breakers (see `getCircuitBreakerState` / `getCollateralCircuitBreakerState`); `aegis-indexer` may simultaneously emit `CIRCUIT_BREAKER_TRIPPED`.
- **Actions:**
  1. Identify which feed jumped and compare `previousPriceWad` vs `priceWad` and independent market prices.
  2. Verify oracle relayer logs (`aegis-oracle`), source quorum (`MIN_SOURCES` default 3), and source staleness/outliers; check for compromised API/source.
  3. Pause all pools or affected market immediately if jump is unexplained/spurious. If it is a real market move, verify liquidations are economically sane, consider pausing new borrows while monitoring; pause remains the safe default.
  4. Quarantine any failed liquidation/2PC entries per §9.

### 5.6 `ORACLE_EPOCH_STALE` (Warning/Critical)

- **Severity / artifacts:** Warning at age > `MAX_ORACLE_AGE_SEC` (120s), Critical if `epochTs == 0` or age > `2 * max`. No incident bundle (`pause_worthy=false`).
- **Actions:** Check `aegis-oracle-relayer` logs/container health, signer leaf state/`ORACLE_KEYSTORE_*`, RPC availability, source aggregation quorum, `OracleEpochVerifier.getEpochState()`, and whether `getSignerInfo` shows healthy signers. If Critical or affecting all pools, pause via §6 using a manual proposal (generate from current pool state) rather than waiting for a bundle. Also check for `ORACLE_EPOCH_STALE` vs `getPoolState` oracle mismatch.

### 5.7 `OP_GOV_QUEUE` / `OP_GOV_EXECUTE` / `OP_GOV_PAUSE_NOW` governance alerts

- **Severity / artifacts:** all CRITICAL; no automatic incident bundle (`pause_worthy=false`). Sentinel watches transactions touching `GUARDIAN_TIMELOCK_ADDRESS`, incrementally from persisted checkpoint `govCursor {lastLt, lastHash}`.
- **Triage against the authorized change calendar:**
  1. `GOV_QUEUE` details: `op`, `opId`, `target`, `valueCoins`, `delayOverride`, `delaySec`, `eta`, `sigCount`, `opPayloadHashHex`, `txLt`, `txHash`, `txNow`. Note sentinel computes `effective_delay = delayOverride==0 ? getGovState().delaySec : delayOverride`, `eta = tx.now + effective_delay`.
  2. `GOV_EXECUTE` details: `txId`, `opId`, tx metadata. Query `getQueuedTx(txId)` (returns `found, target, payload, eta, valueCoins, executed, cancelled`) and `getGovState()` (`threshold, signerCount, delaySec, nextTxId`).
  3. `GOV_PAUSE_NOW` alert details: `target`, `sigCount`, `payloadHashHex`; verify on-chain pool `getPoolState().paused == true` as expected.
- **If unauthorized:**
  - For a queued (not yet executed) malicious action: quorum should immediately evaluate whether to pause affected pools via emergency pause (zero delay), and/or prepare `OP_GOV_CANCEL` with quorum `opId` + `txId`; cancel is also timelocked? `OP_GOV_CANCEL` itself executes immediately upon quorum verification (does not queue) — check `guardian_timelock.tolk` `OP_GOV_CANCEL` handler: it verifies quorum and marks `q.cancelled = true`. Use fresh leaf.
  - For unexpected execution/rotation: pause pools first, rotate Guardian/Oracle roots via timelocked `OP_GOV_ROTATE_GUARDIAN` / `OP_ORACLE_ROTATE_SIGNER`, and investigate key compromise. Remember `OP_GOV_UNPAUSE` and `OP_GOV_ROTATE_*` consume quorum and are not alerted by sentinel today; inspect GuardianTimelock transactions/getters directly.
- **Delay bounds:** `OP_GOV_QUEUE` requires `delay >= st.delaySec && delay <= 172800`; initial deploy delay is `AEGIS_TIMELOCK_DELAY_SEC` constrained `86400..172800` (default 86400). Execution requires `eta <= now <= eta + 604800` (7-day grace).

### 5.8 `QUARANTINE_ACTIVE` (`quarantine > 0`)

- **Severity / artifacts:** WARNING; sentinel key `quarantine:<pool_raw>` / indexer key `quarantine:<marketId>`. Not pause-worthy, no incident bundle. A large quarantine cluster concurrent with solvency alerts escalates to Critical manual triage.
- **Checks:**
  1. `getEscrowCounts()` → quarantine count (4th value).
  2. Enumerate quarantined entries. Prefer `getQuarantineEntryScoped(ownerHash, opId)` when you know owner/op; `getQuarantineEntry(opId)` scans all entries for matching `opId` and can be ambiguous if the same `opId` exists for different owners.
  3. Inspect `getPoolState` totals and `getEscrowCounts` other maps (`escrowIn`, `escrowOut`, `escrowLiq`) before reconciling.
- **Actions:** Follow §9. Do not try to bypass quarantine by calling `OP_POOL_CLAIM_REFUND` (only credits existing `refundL`/`refundC`; refunds stay zero until reconciled) or `OP_POOL_SKIM_EXCESS` (blocked while quarantine non-empty).

### 5.9 `LOW_TON_GAS_RESERVE`

- **Severity / artifacts:** emitted by `aegis-indexer`, not sentinel. Key `gas:<account>`: `gas:pool-0..2` (pool contract balances), and `gas:oracle`, `gas:guardian`, `gas:liquidator` when corresponding addresses configured. Critical if balance is exactly 0, otherwise Warning while `< MIN_GAS_RESERVE_TON` (default 0.5 TON). Details `gasReserveNano`, `minGasReserveNano`.
- **Actions:**
  1. Verify account raw address and balance via RPC; distinguish wallet/contract addresses.
  2. Top up pool/GuardianTimelock/OracleEpochVerifier from treasury via standard TON funding top-up (contracts accept plain internal funding messages with empty body; pool needs enough TON for storage rent and outbound messages). For pool top-ups, confirm target is the pool contract address and value ≥ storage rent headroom; do not send funds to Jetton wallets or user positions.
  3. Recheck health and remaining alert; ensure top-up transaction is confirmed and not bounced. Low gas on contracts can brick outbound settlement/messages and storage rent, so treat near-zero as pre-incident.

### 5.10 `MARKET_HALTED_INSOLVENT` (`haltedInsolvent`)

- **Severity / artifacts:** CRITICAL; sentinel key `halted-insolvent:<pool_raw>` (pause-worthy, incident bundle); indexer key `insolvent:<marketId>`. Details: `poolAddress`, `badDebtSocialized` (sentinel).
- **Meaning:** Set on-chain when `S_total` is exhausted by bad-debt socialization (`S_total == 0` after Tier 2). `getPoolState().haltedInsolvent == true`.
- **Actions:**
  1. Pause immediately via §6–§7 (bundle exists); freeze all parameter/cap actions.
  2. Capture `getPoolState`, `getEscrowCounts`, `getRefundBalances`, recent tx history, and all linked alerts (`BAD_DEBT_DROP`, `BAD_DEBT_SOCIALIZED`, `SOLVENCY_BREACH`, `PRICE_JUMP`).
  3. Reconcile quarantine (§9), ensure `Repay`/`Liquidate`/emergency exit paths remain available where contract permits; communicate with LPs/users; plan wind-down/upgrade per `UPGRADE_AND_MIGRATION_RUNBOOK.md`. Note liquidation/repay stay open by design even paused/insolvent.

### 5.11 Other alerts (`BAD_DEBT_*`, `ESCROW_STALE`, `CIRCUIT_BREAKER_TRIPPED`, `MARKET_PAUSED`)

- `BAD_DEBT_DROP` / `BAD_DEBT_SOCIALIZED`: CRITICAL, pause-worthy; treat as solvency event and proceed to pause + root-cause investigation. `BAD_DEBT_DROP` threshold is min(configured `MAX_S_TOTAL_DROP_BPS` default 500, on-chain `SecurityGuards.badDebtAutoPauseBps` if non-zero).
- `ESCROW_STALE` (`escrow-in`/`escrow-out` > `MAX_ESCROW_IN/OUT`): WARNING; inspect escrow entries via `getEscrowCounts`/logs and transaction history. If accompanied by solvency/quarantine, escalate; if standalone, monitor for stuck 2PC operations and consider `OP_POS_RETRY_RELEASE`/`OP_POS_RECOVER_LOCK` by authorized/anyone per contract rules (do not manually force state).
- `CIRCUIT_BREAKER_TRIPPED` (indexer): CRITICAL; inspect `getCircuitBreakerState` and `getCollateralCircuitBreakerState`; CB blocks borrow/large withdraw while Repay/Liquidate/EmergencyExit remain open. Pause only if cause unknown/insolvency suspected; otherwise let CB window/beta decay plus root-cause feed/Oracle issue.
- `MARKET_PAUSED` (indexer): WARNING; expected after an emergency pause. Confirm which actor paused (`getPoolState().paused` and tx history), ensure the pause was authorized by Guardian quorum, and follow §8 for resume.

---

## 6. Guardian Quorum Cosigning (Offline, 2-of-3 / 3-of-5)

### 6.1 Preconditions per Guardian operator

- Air-gapped signing device with reviewed `aegis-cli` binary and your role-specific keystore (see `AIR_GAPPED_KEY_CEREMONY_GUIDE.md`).
- Incident bundle copied via controlled media; run the §4.4 verifier offline on the signing device or a clean offline verifier.
- Guardian quorum threshold/IDs confirmed from deployment manifest and on-chain `GuardianTimelock.getGovState()` (`threshold`, `signerCount`, `delaySec`, `nextTxId`), plus `getSignerInfo(signerId)` for root/pkSeed/height/slots. Remember on-chain `signerId` mapping produced by `deployTestnet.ts::manifestToContractSigners`:
  - numeric `signer_id` string → that uint8 value;
  - non-numeric/out-of-range → array index (0-based), skipping collisions.
  Publish the manifest→on-chain `signerId` table during ceremony; never guess.
- `networkId` must equal `GuardianTimelock.networkId` and incident JSON `networkId`; `deployTestnet.ts` uses `AEGIS_NETWORK_ID=-3` (testnet). Sentinel `SENTINEL_NETWORK_ID` is blank by default and auto-aligns to `TON_NETWORK` (`testnet -> -3`, `mainnet -> -239`; both blank -> `-239`); an explicit `SENTINEL_NETWORK_ID` that conflicts with `TON_NETWORK` fails closed at startup. **If sentinel network id does not match the deployed GuardianTimelock, `aegis-cli` signatures will fail on-chain with `ERR_PQ_ROOT_MISMATCH (104)` or equivalent; fix sentinel env before signing.**
- Pick a `validUntil` unix timestamp comfortably in the future (e.g., now + 1 hour / 3600s; `nowTs <= validUntil` is checked on-chain at execution). Use the same `validUntil` across all quorum signers for the same proposal (simplest audit flow).
- Derive `GUARDIAN_TIMELOCK_HASH` = 32-byte hash of the GuardianTimelock contract address (from `guardian_timelock` raw `0:<64hex>` take the 64 hex chars after `0:`; or from `cli_sign_hint --contract-addr` after verifying it matches). Never use a placeholder.

### 6.2 Signing commands (exact `aegis-cli` flags)

On **each** Guardian air-gapped signer device (only the required number `k`, e.g. 2 for 2-of-3 or 3 for 3-of-5; more up to `sigCount <= 32` allowed but never duplicate signer IDs):

```bash
# Recommended: interactive passphrase from stdin on the air-gapped terminal
# (or --passphrase-file /path/on/encrypted/media; NEVER pass secrets as flag values)
aegis-cli sign \
  --keystore /offline/guardian-<n>.json \
  --slot <0..3> \
  --workchain 0 \
  --contract-addr <GUARDIAN_TIMELOCK_HASH> \
  --network-id <INCIDENT_NETWORK_ID> \
  --valid-until <UNIX_TS> \
  --payload-hash <INCIDENT_PAYLOAD_HASH_HEX> \
  --out /media/guardian-<n>-pause-<opId>.sig.json \
  --passphrase-stdin

# Alternative: passphrase file on separate encrypted offline media
# ... --passphrase-file /media/passphrase.txt  (trailing newline stripped)
```

Notes:
- `--slot` chooses the next unused sequential leaf in slot `0..3`; `--leaf <u32>` is an alternative explicit selector (must belong to the same slot if `--slot` also given). Never specify a previously used leaf. `aegis-cli sign` prints the signature JSON to stdout and writes `0600` to `--out` if supplied; JSON includes `format: "aegis-pq-signature"`, `version: 1`, `scheme: "WOTS+C-256-Fast"`, `root_hex`, `pk_seed_hex`, `height`, `slot`, `slot_offset`, `leaf_idx`, `counter`, `valid_until`, `msg_hash`, `chains[136]`, `auth_path[height]`.
- Do not reuse a slot across physically separate devices; follow slot allocation policy in `AIR_GAPPED_KEY_CEREMONY_GUIDE.md`.
- `aegis-cli sign` refuses leaf reuse, exhausted slot, out-of-range leaf, and has already durably committed the new leaf before producing the signature (failed signing still consumes the leaf).

**Native cosigning subcommands (preferred for sentinel/oracle flows):** `aegis-cli sign-incident` reads a sentinel `OP_GOV_INSTANT_PAUSE` incident bundle, independently recomputes the exact 53-byte GuardianTimelock payload hash, rejects tampered/placeholder/masterchain inputs **before** any leaf burn, and commits-before-sign to a `0600` cosigner JSON; `aegis-cli combine-pause-sigs` aggregates verified Guardian cosignatures with `threshold` enforcement (`1 <= k <= n <= 5`, `>=2` when `n>=2`), duplicate/mismatch rejection, and sorted quorum JSON; `aegis-cli sign-oracle-epoch` produces relayer-compatible oracle epoch cosignatures for legacy or inline-pool payloads with optional bundle cross-check. Exact flags are in `cli-rs/README.md`; 5 dedicated cosign CLI tests are part of the 56/56 `cli-rs` suite.

Verify each signature offline (no passphrase needed with `--keystore`; it reads public metadata only; or use `--root/--pk-seed/--height` on a separate verifier without the keystore):

```bash
aegis-cli verify \
  --signature /media/guardian-<n>-pause-<opId>.sig.json \
  --keystore /offline/guardian-<n>.json \
  --workchain 0 \
  --contract-addr <GUARDIAN_TIMELOCK_HASH> \
  --network-id <INCIDENT_NETWORK_ID> \
  --valid-until <UNIX_TS> \
  --payload-hash <INCIDENT_PAYLOAD_HASH_HEX>
```

Expected exit code `0` and JSON with `"valid": true`, matching `leaf_idx`, `msg_hash`, `root_hex`, `pk_seed_hex`, `height`. Exit code `1` = invalid; stop and escalate (do not retry with same leaf blindly). The verifier recomputes `msg_hash` from the supplied fields and the signature's `leaf_idx`:
`SHA256("AEGISMSG" || workchain[i8] || contract_addr[32] || network_id[i32 BE] || leaf_idx[u32 BE] || valid_until[u32 BE] || payload_hash[32])`.

### 6.3 Assemble the final `OP_GOV_PAUSE_NOW` body (online, no keys)

The sentinel `.boc` is the **unsigned** body only (`sigCount=0`, empty sigList). After collecting verified signature JSONs (each paired with its on-chain `signerId`), assemble the signed body exactly as `GuardianTimelock.buildGovPauseNowBody` does:

Body layout (`OP_GOV_PAUSE_NOW`; same layout for `OP_GOV_UNPAUSE` with opcode `0xae500002`):
```text
op(32) = 0xae500001
opId(64)
targetPool(address: 2-bit tag + int8 wc + 256-bit hash = 267 bits; use storeAddress)
sigCount(8)
ref sigListCell
```
`sigListCell` is a linked list: each entry cell =
`signerId(8) | leafIdx(32) | validUntil(32) | ref wotsSigCell | [ref nextEntryCell]`.
`wotsSigCell` = `counter(32) | ref chainCell(46 cells, chains[135] then cells of three chains... ) | ref authCell` (grouped auth_path chunks of 3, matching `contracts/wrappers/WotsC256.ts::packWotsSignatureCell` and `services-rs/crates/aegis-core/src/ton/payloads.rs::pack_wots_signature_cell`).

Self-contained Node.js assembler (run from `contracts/` so `@ton/core` resolves; supports pause/unpause/queue):

```bash
cat > /tmp/assemble_guardian_body.cjs <<'NODE'
// Usage:
//  pause|unpause <opId> <targetPoolRaw> <signerId=sig.json> [...]
//  queue          <opId> <targetRaw> <valueCoinsNano> <delayOverrideSec> <opPayload.boc> <signerId=sig.json> [...]
const fs = require('fs');
const crypto = require('crypto');
const { Address, beginCell, Cell } = require('@ton/core');

function packWotsSignature(sig) {
  if (!Array.isArray(sig.chains) || sig.chains.length !== 136) throw new Error('chains must be 136');
  if (!Array.isArray(sig.auth_path) || sig.auth_path.length < 2 || sig.auth_path.length > 16) throw new Error('bad auth_path');
  const chains = sig.chains.map((h) => Buffer.from(h, 'hex'));
  const authPath = sig.auth_path.map((h) => Buffer.from(h, 'hex'));
  let chainCell = beginCell().storeBuffer(chains[135]).endCell();
  for (let c = 44; c >= 0; c--) {
    chainCell = beginCell()
      .storeBuffer(chains[3 * c]).storeBuffer(chains[3 * c + 1]).storeBuffer(chains[3 * c + 2])
      .storeRef(chainCell).endCell();
  }
  const groups = [];
  for (let i = 0; i < authPath.length; i += 3) groups.push(authPath.slice(i, i + 3));
  let authCell = null;
  for (let g = groups.length - 1; g >= 0; g--) {
    let b = beginCell();
    for (const sib of groups[g]) b = b.storeBuffer(sib);
    if (authCell) b = b.storeRef(authCell);
    authCell = b.endCell();
  }
  let root = beginCell().storeUint(sig.counter >>> 0, 32).storeRef(chainCell);
  if (authCell) root = root.storeRef(authCell);
  return root.endCell();
}

function packQuorumSigList(entries) {
  if (entries.length === 0 || entries.length > 32) throw new Error('sig count must be 1..32');
  const seen = new Set();
  let cur = null;
  for (let i = entries.length - 1; i >= 0; i--) {
    const { signerId, sig } = entries[i];
    if (!Number.isInteger(signerId) || signerId < 0 || signerId > 255) throw new Error('bad signerId');
    if (seen.has(signerId)) throw new Error('duplicate signerId ' + signerId);
    seen.add(signerId);
    let b = beginCell()
      .storeUint(signerId, 8)
      .storeUint(sig.leaf_idx >>> 0, 32)
      .storeUint(sig.valid_until >>> 0, 32)
      .storeRef(packWotsSignature(sig));
    if (cur) b = b.storeRef(cur);
    cur = b.endCell();
  }
  return cur;
}

function sha256(...parts) { const h = crypto.createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); }
function u32be(n) { const b = Buffer.alloc(4); b.writeUInt32BE(Number(n) >>> 0); return b; }
function u64be(n) { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; }
function i8(n) { const b = Buffer.alloc(1); b.writeInt8(Number(n)); return b; }
function u128be(n) { return Buffer.from(BigInt(n).toString(16).padStart(32, '0'), 'hex'); }

const args = process.argv.slice(2);
const mode = args[0];
const opId = BigInt(args[1]);
const target = Address.parse(args[2]);
if (target.workChain !== 0) throw new Error('target must be Basechain wc=0');
const sigArgs = mode === 'queue' ? args.slice(6) : args.slice(3);
const valueCoins = mode === 'queue' ? BigInt(args[3]) : 0n;
const delayOverride = mode === 'queue' ? Number(args[4]) : 0;
const opPayload = mode === 'queue' ? Cell.fromBoc(fs.readFileSync(args[5]))[0] : null;
const entries = sigArgs.map((s) => {
  const idx = s.indexOf('=');
  if (idx < 0) throw new Error('expected signerId=sig.json, got ' + s);
  return { signerId: Number(s.slice(0, idx)), sig: JSON.parse(fs.readFileSync(s.slice(idx + 1), 'utf8')) };
});
const sigList = packQuorumSigList(entries);
let body, expectedHash;
if (mode === 'pause' || mode === 'unpause') {
  const opcode = mode === 'pause' ? 0xae500001 : 0xae500002;
  body = beginCell().storeUint(opcode, 32).storeUint(opId, 64).storeAddress(target)
    .storeUint(entries.length, 8).storeRef(sigList).endCell();
  expectedHash = sha256(Buffer.from('AEGISGOV', 'ascii'), u32be(opcode), u64be(opId), i8(target.workChain), target.hash);
} else if (mode === 'queue') {
  const opcode = 0xae500003;
  body = beginCell().storeUint(opcode, 32).storeUint(opId, 64).storeAddress(target)
    .storeCoins(valueCoins).storeUint(delayOverride, 32).storeUint(entries.length, 8)
    .storeRef(sigList).storeRef(opPayload).endCell();
  expectedHash = sha256(Buffer.from('AEGISGOV', 'ascii'), u32be(opcode), u64be(opId), i8(target.workChain), target.hash,
    u128be(valueCoins), u32be(delayOverride), opPayload.hash());
} else { throw new Error('mode must be pause|unpause|queue'); }
if (process.env.PAYLOAD_HASH && expectedHash.toString('hex') !== process.env.PAYLOAD_HASH.toLowerCase()) {
  throw new Error('payload hash mismatch: expected ' + process.env.PAYLOAD_HASH + ' got ' + expectedHash.toString('hex'));
}
console.log(JSON.stringify({
  mode, opId: opId.toString(), target: target.toRawString(), sigCount: entries.length,
  signerIds: entries.map((e) => e.signerId), payloadHashHex: expectedHash.toString('hex'),
  bodyBocBase64: body.toBoc().toString('base64'), bodyBocHex: body.toBoc().toString('hex')
}, null, 2));
NODE

# Example: 2-of-3 emergency pause using the incident's opId/target
PAYLOAD_HASH=<INCIDENT_PAYLOAD_HASH_HEX> \
node /tmp/assemble_guardian_body.cjs pause <opId> 0:<target_pool_hash_64hex> \
  0=/media/guardian-0-pause-<opId>.sig.json \
  1=/media/guardian-1-pause-<opId>.sig.json \
  > /tmp/pause-<opId>-signed-body.json
```

The script recomputes the canonical payload hash from `(opcode, opId, target, ...)` and **refuses** if it differs from `PAYLOAD_HASH`. It validates signature count `1..32` and rejects duplicate `signerId`s; operators must additionally confirm `sigCount >= getGovState().threshold` (contract enforces `ERR_PQ_QUORUM_INSUFFICIENT 106` otherwise) and must have already run `aegis-cli verify` on every signature JSON. Verify the output `bodyBocBase64` on an offline verifier if desired; then **wrap and send** via a funded Basechain wallet as a normal internal message:

- Destination: `GuardianTimelock` Basechain address (`0:<guardian_timelock_hash>` or friendly form).
- Value: attach e.g. `0.2 TON` (`200_000_000 nanoTON`); contract sends `0.05 TON` to target pool and refunds excess.
- Body: the assembled cell (`bodyBocBase64` decoded). Bounce flag: standard wallet transfer; the handler is internal-only.

Do **not** send `bodyBocBase64` directly to Toncenter `sendBoc` — `sendBoc` expects a serialized full message BOC (Toncenter v2 JSON-RPC method `sendBoc` with `{"boc":"<base64>"}`; v3 `/api/v3/message` with `{"boc":"<base64>"}`), and wallets must sign the internal transfer from your custody stack. (If using a wallet library, build the wallet external-in transfer with destination/Guardian/body as above.) After broadcast, verify the accepted transaction trace:

1. `GuardianTimelock` tx decodes op `0xae500001`, exit code `0`, consumes signer leaves; emits internal message `OP_POOL_SET_PAUSE (0xae300004)` with `opId` and `paused=true` to `targetPool`.
2. `IsolatedPool.getPoolState()` now shows `paused == true`; `getCapState` unchanged unless separately queued.
3. Sentinel will emit `GOV_INSTANT_PAUSE` on the GuardianTimelock tx and `MARKET_PAUSED` / indexer alert reflects paused state.
4. Record tx hashes, leaves consumed (`aegis-cli inspect --keystore ...`), and signatures in incident log.

---

## 7. Emergency Pause Decision Matrix (which targets?)

| Finding | Target(s) to pause | Reason |
| :--- | :--- | :--- |
| Pool-specific solvency/utilization/bad-debt/halted bundle | That pool; optionally all pools if cause is shared (e.g. oracle/Jetton/wTON) | Contain affected market; global pause is reversible only after timelock. |
| `WTON_BACKING_DEFICIT` | All monitored pools | Every market references wTON (collateral/loan), and backing invariant is shared. |
| `LST_DEPEG` | All pools (at minimum market 1 & market 2; market 0 has no tsTON, but oracle feed shared; conservative = all) | Protect tsTON collateral valuation; avoid liquidations at broken tsTON price. |
| `STABLE_DEPEG` | Markets 0 & 1 (USDT loans); conservative = all | Protect USDT loan valuation and liquidations. |
| `PRICE_JUMP` | All pools or feed-affected markets; conservative = all | Unknown oracle corruption affects shared epoch root/feed root. |
| `MARKET_HALTED_INSOLVENT` | That pool (or all if cause systemic) | Freeze governance/config while planning wind-down. |
| Governance anomaly | Affected pool(s) + prepare quorum cancellation/rotation per §5.7 | Zero-delay brake before timelock changes. |

Sentinel bundles already encode the correct per-target `opId` and target pool for pause-worthy findings. If you need an ad-hoc pause (e.g., stale oracle or governance risk without a bundle), coordinate quorum to allocate a fresh unique `opId` (never reuse a prior pause `opId`; keep an incident register), compute the 53-byte payload hash with the exact layout in §12, and sign with `aegis-cli` using the fields path. Pause messages use fresh WOTS leaves; never reuse leaves from an earlier attempted pause.

---

## 8. Timelocked Resume / Unpause (and Parameter Actions)

Unpause is **not** instant. Procedure (exact layouts verified against `guardian_timelock.tolk` and `GuardianTimelock.ts`):

1. **Quorum signing for `OP_GOV_UNPAUSE` (`0xae500002`):**
   - Allocate a fresh `opId` (register it in the incident log; do not reuse the pause `opId`).
   - Payload hash = `SHA256("AEGISGOV" || 0xae500002 || opId || targetWc(int8) || targetHash(32))` (same 53-byte layout as pause, different opcode).
   - Each signer runs `aegis-cli sign` with `--payload-hash <unpause_payload_hash>`, `--contract-addr <GUARDIAN_TIMELOCK_HASH>`, `--network-id <networkId>`, `--valid-until <ts>`, fresh slot leaf; verify with `aegis-cli verify`.
   - Assemble body with the same script: `node /tmp/assemble_guardian_body.cjs unpause <opId> 0:<target_pool_hash> <signerId=sig.json> ...` (or `buildGovUnpauseBody`).
2. **Submit the unpause call** to GuardianTimelock (internal message from funded wallet, ~0.2 TON). The `OP_GOV_UNPAUSE` handler immediately verifies quorum, consumes leaves, and `enqueueTx`s a new queued transaction with:
   - `target = targetPool`
   - `payload = OP_POOL_SET_PAUSE(opId, false)`
   - `valueCoins = GOV_EXEC_GAS = 0.05 TON`
   - `eta = now + st.delaySec` (24–48h configured; cannot bypass)
   - `txId` = prior `getGovState().nextTxId` value.
3. **Verify queue entry on-chain:** `getGovState().nextTxId` incremented by 1; `getQueuedTx(txId)` returns `found=true`, `target=pool`, `payload` matching `OP_POOL_SET_PAUSE`, `eta`, `valueCoins=50000000`, `executed=false`, `cancelled=false`. Save `txId` and `eta`; add a war-room timer for `eta`.
4. **After `eta`:** anyone (permissionless) sends `OP_GOV_EXECUTE` (`0xae500004`) body:
   - `op(32) = 0xae500004 | opId(64) | txId(64)` (header `opId` is any unique u64 for logging; use `txId` or incident counter; no signature required).
   - Internal message to GuardianTimelock with ~0.1–0.2 TON attached. Early call reverts `ERR_TIMELOCK_NOT_READY (400)`. Execution allowed while `eta <= now <= eta + 604800` (7-day grace); after that `ERR_EXPIRED (102)` and a new quorum proposal is required.
   - GuardianTimelock sends `OP_POOL_SET_PAUSE(opId, false)` to pool (`valueCoins = 50_000_000` nanoTON) with `RichBounce`; if target bounces, `onBouncedMessage` clears `q.executed` if it matches the pending tx, allowing retry within grace.
5. **Verify resumed state:**
   - Tx trace exit code `0` at GuardianTimelock and pool; pool emits no errors.
   - `IsolatedPool.getPoolState().paused == false`; `getEscrowCounts`, `getPoolState` solvency invariants healthy; `getCapState` caps as intended.
   - `getQueuedTx(txId).executed == true`.
   - Sentinel health resumes; leave on-call elevated for at least one full monitoring cycle plus 24h.
6. **Timelocked governance actions** (quarantine reconcile, caps, security guards, upgrade proposal, status changes, rotation) use the same pattern with `OP_GOV_QUEUE` (`0xae500003`):
   - Quorum signs `OP_GOV_QUEUE` payload hash = `SHA256("AEGISGOV" || 0xae500003 || opId || targetWc || targetHash || valueCoins[u128 BE] || delayOverride[u32 BE] || opPayloadCell.hash[32])`.
   - Body: `op(32) | opId(64) | target(address) | valueCoins(coins) | delayOverride(32) | sigCount(8) | ref sigList | ref opPayloadCell`. Use `assemble_guardian_body.cjs queue ...` with inner payload BOC.
   - `delayOverride == 0` uses `st.delaySec`; non-zero must be `>= st.delaySec` and `<= 172800`.
   - After `eta`, execute with `OP_GOV_EXECUTE(txId)` (permissionless) and verify trace + target state.
   - Cancel a queued tx before execution with `OP_GOV_CANCEL` (`0xae500005`): body `op(32) | opId(64) | txId(64) | sigCount(8) | ref sigList`; payload hash `SHA256("AEGISGOV" || 0xae500005 || opId || txId)`; only if `!executed && !cancelled`; executes immediately on quorum.

---

## 9. Quarantine Reconciliation (`OP_POOL_RECONCILE_QUARANTINE`)

Occurs when a 2PC outbound transfer times out/bounces/silent-bounces and `OP_LOCK_EXPIRED_NOTIFY` moves an `escrowOut` entry to `quarantine` (actor-scoped key = `processedOpKey(ownerHash, targetOpId)`; see `isolated_pool.tolk`). Quarantine is deliberately not auto-refunded; GuardianTimelock must reconcile after checking the Jetton transfer outcome.

### 9.1 Inspect quarantine entries

1. Fresh `getEscrowCounts()` → `(escrowIn, escrowOut, escrowLiq, quarantine, processedCount)`; confirm `quarantine > 0` and note `escrowOut`.
2. Get the entry:
   - Preferred: `getQuarantineEntryScoped(ownerHash, targetOpId)` with stack `[["num","<ownerHash>"],["num","<targetOpId>"]]` (uses direct map key).
   - Fallback: `getQuarantineEntry(targetOpId)` scans entries by `opId` (verify returned `ownerHash` matches intended actor; `opId` alone may not be unique across owners).
   - Return tuple: `(found, isCol, ownerHash, recipientHash, amount, shares, debtShares, kind, posCommitted, jwState, createdAt)`.
     - `kind`: `0..4` map to escrow kind values from pool ops (withdraw/borrow kinds); `5 = ESCROW_KIND_REFUND`, `6 = ESCROW_KIND_LIQ_SEIZE`, `7 = ESCROW_KIND_SUPPLY_BOUNCE`.
     - `jwState`: `0 = JW_STATE_PRE_JW`, `1 = JW_STATE_SENT`, `2 = JW_STATE_BOUNCED`.
     - `isCol`: true = collateral-side (C), false = loan-side (L).
3. Cross-check `getPoolState()` (totals/accounted extras), `getRefundBalances(ownerHash)` (`refundL`, `refundC`), and wallet/tx history for the Jetton transfer (sent vs bounced). Also check `getRecentSettledEntry(tag)` / `getRecentSettledCount()` if relevant to excesses recovery; `OP_POOL_SKIM_EXCESS` requires all escrows/quarantine/recentSettled empty.

### 9.2 Decide `toRefund`

`OP_POOL_RECONCILE_QUARANTINE` body layout (after `parseHeader` op + opId):
```text
op(32) = 0xae300002
opId(64)             // outer operation id for this reconcile message
targetOpId(64)       // quarantined operation's opId
ownerHash(256)       // actor hash returned by getter
toRefund(bool/1 bit)
```
Contract effects (verified in current `isolated_pool.tolk`):
- Requires `in.senderAddress == addrs.guardianAddr` (so it must be sent by GuardianTimelock via `OP_GOV_QUEUE`/`OP_GOV_EXECUTE`; a direct EOA tx fails `ERR_UNAUTHORIZED (100)`).
- Pops the quarantine entry at `processedOpKey(ownerHash, targetOpId)`; fails `ERR_DUPLICATE_OP (207)` if absent and `ERR_UNAUTHORIZED (100)` if popped entry's `ownerHash` mismatches.
- If `kind == ESCROW_KIND_SUPPLY_BOUNCE (7)` (supply/credit bounced after liquidity was already lent out; totals were preserved at bounce):
  - `toRefund = true`: requires liquidity (`amount <= S_total - B_total` and `shares <= S_shares` for loan; `amount <= C_total` and `shares <= C_shares` for collateral), subtracts `amount` from `S_total`/`C_total` and `shares` from `S_shares`/`C_shares`, then credits pull-claimable `refundL`/`refundC` for `recipientHash`. If illiquid, reverts `ERR_INSUFFICIENT_LIQUIDITY (203)` and leaves entry in quarantine (retry after repayments restore liquidity).
  - `toRefund = false`: burns the claim shares (`S_shares`/`C_shares` minus `shares`) and reduces `S_total`/`C_total` by `amount` where available (`amount <= available` / `<= total`); credits **no** refund. This forfeits the claim into the pool rather than refunding the user — use only when evidence shows the transfer/claim should be written off per policy/legal decision.
- For all other kinds (borrow/withdraw/refund/seize escrow):
  - Decrements `accountedCExtra` (if `isCol`) or `accountedLExtra` (if loan) by `amount` (floor zero).
  - `toRefund = true`: additionally credits `refundC`/`refundL` for `recipientHash` by `amount` (user/recipient claims later via `OP_POOL_CLAIM_REFUND` with sufficient gas).
  - `toRefund = false`: no refund credited (write-off).
- Reconcile only after verifying the actual Jetton outcome. For a transfer that truly reverted/silent-bounced and no tokens reached the recipient, `toRefund = true` is normally correct (for kind 7 wait until liquidity exists). Never set `toRefund = true` for a transfer that actually succeeded — that would over-credit refunds and break cash coverage; investigation must confirm whether bounce/excesses occurred.

### 9.3 Queue and execute reconciliation

1. Build the inner payload cell:
   ```js
   // From contracts/ (or reproduce in your ops tooling)
   const fs = require('fs');
   const { beginCell } = require('@ton/core');
   const payload = beginCell()
     .storeUint(0xae300002, 32)
     .storeUint(reconcileOpId, 64)
     .storeUint(targetOpId, 64)
     .storeUint(BigInt('0x' + ownerHashHex), 256)
     .storeBit(toRefund)
     .endCell();
   fs.writeFileSync('/tmp/reconcile-<targetOpId>.boc', payload.toBoc());
   ```
   (Note `ownerHash` is a uint256; encode canonical big-endian hex via `BigInt('0x'+hex)` as in `contracts/wrappers/IsolatedPool.ts::packPoolReconcileQuarantine`: `storeUint(ownerHash, 256)`.)
2. Compute/verify `OP_GOV_QUEUE` payload hash and get Guardian quorum signatures on it (`target = pool`, `valueCoins = 0n` or e.g. `50_000_000n`; if `valueCoins == 0n`, `OP_GOV_EXECUTE` sends `GOV_EXEC_GAS = 0.05 TON` from GuardianTimelock to pool; `delayOverride = 0` uses `st.delaySec`), then assemble queue body with `assemble_guardian_body.cjs queue <govOpId> 0:<pool_hash> <valueCoins> 0 /tmp/reconcile-<targetOpId>.boc <signerId=sig.json>...` and broadcast to GuardianTimelock.
3. After `eta`, send `OP_GOV_EXECUTE(txId)` permissionlessly as in §8; verify pool tx `OP_POOL_RECONCILE_QUARANTINE` exit code `0`.
4. Verify:
   - `getQuarantineEntryScoped(...).found == false`; `getEscrowCounts().quarantine` decremented.
   - `getRefundBalances(ownerHash)` shows expected `refundL`/`refundC` if `toRefund=true`.
   - Pool invariants (`getPoolState`; `B_total <= S_total + R_reserve`) remain consistent.
5. Recipient claims refund with **`OP_POOL_CLAIM_REFUND`** (`0xae300001`): body `op(32) | opId(64) | isCol(bool)`; sender must be canonical Basechain `0:<hash>` matching `refundL`/`refundC` key; attach gas `>= MIN_OP_GAS_CLAIM = 120_000_000 nanoTON (0.12 TON)` (`ERR_INSUFFICIENT_GAS (206)` otherwise); transfer moves from refund into `escrowOut` and sends Jetton with excesses tracking (`SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS` on the excess return). If claim transfer fails/bounces, entry can return to quarantine/refunds per contract logic; re-check counts and do not double-credit.

---

## 10. Post-Incident Checklist

- [ ] Incident timeline, evidence hashes, copied JSON/BOC, tx traces, container logs archived.
- [ ] Pause/unpause/reconciliation tx hashes recorded with on-chain exit codes and post-state getters.
- [ ] Consumed WOTS leaves recorded per signer (`aegis-cli inspect --keystore ...`), keystores backed up safely (never old backups restored), and `rotate-check` run (exit `2` = rotation needed at threshold).
- [ ] Root cause documented; remediation PR/change reviewed; if contract/off-chain bug, notify auditors and track remediation with the appropriate owners.
- [ ] Sentinel/indexer health restored, no ongoing quarantine, thresholds/anchors verified, on-call debrief scheduled.
- [ ] TON transport and gateway state recorded/verified: `TON_NETWORK`, `TON_RPC_SOURCE` (explicit `adnl` permits pure-ADNL operation without `RPC_ENDPOINT`), `TON_LITESERVER_CONFIG_PATH`, `TON_ADNL_MAX_CONNECTIONS`/`TON_ADNL_TIMEOUT_MS`, `RPC_FALLBACK_ENDPOINTS`, `SENTINEL_NETWORK_ID`/`TON_NETWORK` alignment, plus indexer `ton_gateway_unavailable` / `ton_gateway_overloaded` / `ton_upstream_error` counters in logs and `/metrics`.
- [ ] If key compromise suspected: rotate Guardian/Oracle signer roots via timelocked governance (`OP_GOV_ROTATE_GUARDIAN` / `OP_ORACLE_ROTATE_SIGNER` with sub-actions), follow `AIR_GAPPED_KEY_CEREMONY_GUIDE.md`, and never reuse the compromised root/leafs.
- [ ] If users were affected, publish accurate post-mortem and remediation/cap adjustments through approved comms; coordinate legal/compliance.

---

## 11. Quick Command Reference (verified flags only)

```bash
# Build / test CLI
cd cli-rs && cargo build --release && cargo test --release -- --nocapture
# Binary: cli-rs/target/release/aegis-cli ; --help / --version supported

# Public keystore inspection (no passphrase, no decryption)
aegis-cli inspect --keystore <keystore.json>
aegis-cli rotate-check --keystore <keystore.json> [--threshold <percent>]  # exit 2 = rotation needed

# Sign emergency pause payload hash (field mode; passphrase via stdin/file/env only)
aegis-cli sign --keystore <keystore.json> --slot <0..3> --workchain 0 \
  --contract-addr <GUARDIAN_TIMELOCK_HASH> --network-id <NETWORK_ID> \
  --valid-until <UNIX_TS> --payload-hash <PAYLOAD_HASH_HEX> --out <sig.json> --passphrase-stdin

# Verify signature offline
aegis-cli verify --signature <sig.json> --keystore <keystore.json> --workchain 0 \
  --contract-addr <GUARDIAN_TIMELOCK_HASH> --network-id <NETWORK_ID> \
  --valid-until <UNIX_TS> --payload-hash <PAYLOAD_HASH_HEX>
```

- Passphrase options (keygen/sign/sign-incident/sign-oracle-epoch only): `--passphrase-file <path>`, `--passphrase-env <VAR>`, `--passphrase-stdin`; otherwise `AEGIS_PASSPHRASE` env if set, else stdin. Exactly one option may be chosen. Secrets are never accepted as flag values and are never printed.
- `--slot <0..=3>` or `--leaf <u32>` is required for `sign`; `--msg-hash <hex>` is an alternative to the message-fields group (`--contract-addr`/`--payload-hash`/`--workchain`/`--network-id`) and cannot be mixed with them. `sign` still requires an explicit future `--valid-until <u32>` in both message-field and `--msg-hash` modes; only `verify --msg-hash` forbids mixing `--valid-until` (its message-field group includes `--valid-until`).

---

## 12. Appendix — Exact Wire Layouts & Decoder Reference

### 12.1 Governance domain & payload hashes (`DOM_GOV = 0x4145474953474f56` = ASCII `AEGISGOV`)

| Op | Opcode | Payload hash preimage (all big-endian unless noted) |
| :--- | :--- | :--- |
| `OP_GOV_PAUSE_NOW` / `OP_GOV_INSTANT_PAUSE` | `0xae500001` | `DOM_GOV[8] || opcode[u32] || opId[u64] || targetWc[i8] || targetHash[32]` (53 bytes) |
| `OP_GOV_UNPAUSE` | `0xae500002` | same as pause with opcode `0xae500002` |
| `OP_GOV_QUEUE` | `0xae500003` | `DOM_GOV || opcode || opId[u64] || targetWc[i8] || targetHash[32] || valueCoins[u128] || delayOverride[u32] || opPayloadCell.hash[32]` (105 bytes) |
| `OP_GOV_EXECUTE` | `0xae500004` | no quorum signature; body = header `op(32) | opId(64)` followed by `txId[u64]`; permissionless once `eta <= now <= eta + 604800` |
| `OP_GOV_CANCEL` | `0xae500005` | `DOM_GOV || opcode || opId[u64] || txId[u64]` |
| `OP_GOV_REGISTER_MARKET` | `0xae500006` | `DOM_GOV || opcode || opId[u64] || marketId[u8] || poolWc[i8] || poolHash[32]` |
| `OP_GOV_ROTATE_GUARDIAN` | `0xae500007` | `DOM_GOV || opcode || opId[u64] || subAction[u8] || actionPayload.hash[32]` |

WOTS message hash (verified in `crypto-rs/src/lib.rs::compute_msg_hash`, `cli-rs`, `guardian_timelock.tolk::computeWotsMsgHash`):
`SHA256("AEGISMSG" || workchain[i8] || contract_addr[32] || network_id[i32] || leaf_idx[u32] || valid_until[u32] || payload_hash[32])`.

### 12.2 Pool / Registry / Oracle opcodes referenced

| Opcode | Value | Notes |
| :--- | :--- | :--- |
| `OP_POOL_SET_PAUSE` | `0xae300004` | body `op(32) | opId(64) | paused(bool)`; sender must pool `guardianAddr`. |
| `OP_POOL_RECONCILE_QUARANTINE` | `0xae300002` | body `op(32) | opId(64) | targetOpId(64) | ownerHash(256) | toRefund(bool)`; sender must pool `guardianAddr`. |
| `OP_POOL_CLAIM_REFUND` | `0xae300001` | body `op(32) | opId(64) | isCol(bool)`; gas ≥ 120,000,000 nanoTON. |
| `OP_POOL_SET_CAPS` | `0xae300008` | body `op(32) | opId(64) | maxSupplyCap(coins) | maxColCap(coins) | sunsetMode(bool)`; one-way sunset. |
| `OP_POOL_SET_SECURITY_GUARDS` | `0xae300009` | body `op(32) | opId(64) | maxPriceJumpBps(u16 ≤ 5000) | anchorColPriceWad(u128) | anchorLoanPriceWad(u128) | maxSingleBorrow(coins) | maxSingleWithdraw(coins) | badDebtAutoPauseBps(u16 ≤ 10000)`; sender pool `guardianAddr`. |
| `OP_POOL_SKIM_EXCESS` | `0xae300003` | blocked while escrowIn/Out/Liq/quarantine/recentSettled non-empty (`ERR_QUARANTINE_NOT_EMPTY 208`); loan-side only. |
| `OP_REG_REGISTER_MARKET` | `0xae610801` | registry `guardianAddr` only; `marketId(16) | version(16) | poolAddr | codeHash(256)`. |
| `OP_REG_PROPOSE_UPGRADE` | `0xae610802` | registry `guardianAddr` only; see upgrade runbook. |
| `OP_REG_SET_STATUS` | `0xae610803` | registry `guardianAddr` only; monotonic `ACTIVE(0) → SUNSET(1) → DEPRECATED(2)`. |
| `OP_REG_SET_CORE_ADDRESSES` | `0xae610804` | registry `guardianAddr` only; updates oracle/wton addresses and min client version. |
| `OP_ORACLE_UPDATE_EPOCH` | `0xae400001` | oracle quorum; payload `DOM_ORACLE || epochId[u64] || epochTs[u32] || epochPriceRoot[32]` (+ inline-pool cell hash if `hasInlinePools`). |
| `OP_ORACLE_ROTATE_SIGNER` | `0xae400002` | oracle `guardianAddr` only; sub-actions set/remove signer, threshold, pool, guardian. |

### 12.3 GuardianTimelock getters & error code reference

- `getGovState()` → `(threshold: u8, signerCount: u8, delaySec: u32, nextTxId: u64)`.
- `getQueuedTx(txId: u64)` → `(found: bool, target: address?, payload: cell?, eta: u32, valueCoins: coins, executed: bool, cancelled: bool)`.
- `getSignerInfo(signerId: u8)` → `(found: bool, xmssRoot: u256, pkSeed: u256, height: u8, slots: FourSlots?)`.
- `getTimelockDelay()` → `delaySec: u32`; `getMarketAddress(marketId: u8)` → `address?` (Guardian markets map, separate from ProtocolRegistry).
- Errors: `ERR_UNAUTHORIZED=100`, `ERR_EXPIRED=102`, `ERR_PQ_ROOT_MISMATCH=104`, `ERR_PQ_LEAF_REUSED=105`, `ERR_PQ_QUORUM_INSUFFICIENT=106`, `ERR_EXTERNAL_FORBIDDEN=107`, `ERR_PAUSED=200`, `ERR_DUPLICATE_OP=207`, `ERR_QUARANTINE_NOT_EMPTY=208`, `ERR_TIMELOCK_NOT_READY=400`, `ERR_INVALID_PARAM=401`. (Full table in `contracts/contracts/common/opcodes.tolk`.)
- Constants: `MIN_TIMELOCK_DELAY = 86400`, `MAX_TIMELOCK_DELAY = 172800`, `TIMELOCK_GRACE_PERIOD = 604800`, `GOV_EXEC_GAS = 50_000_000`, `MIN_STORAGE_RESERVE = 50_000_000`, `DOM_GOV = 0x4145474953474f56`.

---

## 13. Verification Checklist (for maintainers)

- [ ] Re-run `cd contracts && npx tsc --noEmit && npx jest --runInBand` and `cd services-rs && cargo test --release -- --nocapture` after any change to `isolated_pool.tolk`, `protocol_registry.tolk`, `wton_*.tolk`, `guardian_timelock.tolk`, `opcodes.tolk`, `aegis-sentinel`, `kyt.rs`, or `registry.rs`.
- [ ] Confirm `GUARDIAN_TIMELOCK_ADDRESS` is wired in production `.env` and forwarded by the compose service; verify incident JSON has non-null `guardianTimelock`.
- [ ] Confirm `SENTINEL_NETWORK_ID` equals deployed `GuardianTimelock.networkId` (`deployTestnet.ts` uses `AEGIS_NETWORK_ID`, default `-3`; blank `SENTINEL_NETWORK_ID` auto-aligns to `TON_NETWORK` — `testnet -> -3`, `mainnet -> -239` — and an explicit conflict with `TON_NETWORK` fails closed at startup).
- [ ] Confirm sentinel compose volume mount and `0600` files; archive sample valid incident artifact from tests (`solvency_breach_writes_incident_with_exact_pause_hash_and_unsigned_boc_0600`) or staging.
- [ ] Rehearse the §6 `aegis-cli sign` → verify → assemble → broadcast → `OP_GOV_UNPAUSE` → `OP_GOV_EXECUTE` flow on testnet with threshold signers and fresh leaves; record timing and gas.
- [ ] Confirm zero secrets/keystore material in sentinel volume, logs, docs, or issue trackers.
