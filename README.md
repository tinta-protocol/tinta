<p align="center">
  <img src="./docs/assets/tinta-logo.svg" width="96" height="96" alt="Tinta Protocol" />
</p>

<h1 align="center">Tinta Protocol</h1>

<p align="center">
  <strong>Post-quantum, formally verified isolated lending protocol on TON.</strong><br />
  WOTS+C-256 signing · 199 Lean 4 theorems · Tolk v1.5 contracts · pure-Rust backend · live STON.fi swaps.
</p>

<p align="center">
  <a href="./LICENSE"><img src="./docs/assets/badge-license.svg" alt="license: MIT" /></a>
  <a href="https://app-tinta.inf-dev.org/"><img src="./docs/assets/badge-status.svg" alt="status: public testnet · pre-audit" /></a>
  <a href="./formal/"><img src="./docs/assets/badge-proofs.svg" alt="Lean 4: 199 theorems · 0 sorry" /></a>
  <a href="#quick-start--verification"><img src="./docs/assets/badge-tests.svg" alt="tests: 1602 passing" /></a>
  <img src="./docs/assets/badge-audit.svg" alt="external audit: none completed" />
</p>

<p align="center">
  <img src="./docs/assets/stack-badges.svg" alt="Tolk v1.5 · Rust · Lean 4 · WASM · TypeScript" />
</p>

<p align="center">
  <a href="https://tinta.inf-dev.org/">Website</a> ·
  <a href="https://app-tinta.inf-dev.org/">Launch App</a> ·
  <a href="./spec/">Specification</a> ·
  <a href="./formal/">Formal Proofs</a> ·
  <a href="./docs/README.md">Runbooks</a>
</p>

---

Tinta Protocol is a lending protocol designed for TON's asynchronous execution model and the transition to post-quantum cryptography. It combines isolated 1:1 lending markets, a strict asynchronous accounting state machine, stateful hash-based signatures, machine-checked Lean 4 proofs, and a standalone Web App with a Pure Rust backend.

## Architecture Highlights

- **Isolated 1:1 markets** — Immutable `(Collateral, Loan)` actor pairs (`GRAM/USDT`, `tsTON/USDT`, `tsTON/GRAM`; native TON coin displayed as `GRAM`), Jetton v2 (TON USDT) plus a deterministic 1:1 `wTON`, and append-only `ProtocolRegistry` supporting V1→V2 upgrades without `SETCODE`.
- **Async correctness** — Strict 2PC FSM, actor-scoped escrow ledgers, 96-bit bounce headers, TVM v12 rich bounces, quarantine handling, `retry_release`, and pull-refunds.
- **Risk & math** — Virtual Shares `(10^6, 1)`, direct compounding, bounded `C^1` adaptive IRM with `Pade33_m6`, exact-to-target-HF liquidation, a 2-tier Bad Debt Shield, and `SecurityGuards` with crash-live liquidations.
- **Post-quantum authentication** — `WOTS+C-256-Fast` (SHA-256/SHA-512), 4 disjoint device slots, an epoch-Merkle oracle, and TEP-911 backup hashes.
- **Off-chain stack** — 4 Pure Rust binaries (`aegis-indexer`, `aegis-oracle-relayer`, `aegis-liquidator`, `aegis-sentinel`) sharing a direct ADNL LiteClient transport (TL/TL-B decoding, BOC proof/Merkle verification, HTTP fallback) and a cached singleflight read-only `ton_gateway`, a fail-closed KYT screening gateway (`GET /api/v1/kyt/screen/:address`), WASM `WOTS+C-256` signing with cross-tab Web Lock commit-before-sign, and a V1→V2 migration assistant.
- **Formal verification** — Pure Lean 4 proofs (no Mathlib): **199 theorem/lemma declarations** across rounding, async FSM, math bounds, WOTS-PQ, and upgrade safety; `AxiomAudit.lean` checks all 199 declarations use only standard axioms with no `sorry`/`admit`/`native_decide`/custom axioms.

## Public Testnet Deployment

Deployment `#6d5c073` on TON Testnet (`networkId = -3`, released 2026-12-27). `OracleEpochVerifier` and Markets 0/1/2 are live at **Epoch 1** (`epochTs = 1798390237`, oracle root `0e1455c1f2307ce5a97947e0be242f2d93c5ba225252cd903fb7ef74241e91bf`).

| Contract / Market | Friendly address | Raw address (`wc:hex`) |
| :--- | :--- | :--- |
| `ProtocolRegistry` | `EQBnm3T7RZQ458iL6un5ooK2k6mxtl1QljTwV3bOOB3tOBjE` | `0:679b74fb459438e7c88beae9f9a282b693a9b1b65d509634f05776ce381ded38` |
| `GuardianTimelock` | `EQBw6qJQm9s98g5zCwh15CtD5dTu2whHIiv-DXW7FhJUELPZ` | `0:70eaa2509bdb3df20e730b0875e42b43e5d4eedb0847222bfe0d75bb16125410` |
| `OracleEpochVerifier` | `EQDgDwI5RB0Dg0Zk_flNtaW94efjalZ7B3SXstSSjwk768gS` | `0:e00f0239441d03834664fdf94db5a5bde1e7e36a567b077497b2d4928f093beb` |
| `WtonMaster` | `EQA2Ua31d7_R3Aff0ahaXPNoUKnC2lokF8_1MdjKhtNDj6My` | `0:3651adf577bfd1dc07dfd1a85a5cf36850a9c2da5a2417cff531d8ca86d3438f` |
| Market 0 (`TON/USDT`, displayed as `GRAM/USDT`) | `EQC__qoWfHy6SnvWKmwgYz6jLEP4QYCQ8KtcwAnoxP7pTv0n` | `0:bffeaa167c7cba4a7bd62a6c20633ea32c43f8418090f0ab5cc009e8c4fee94e` |
| Market 1 (`tsTON/USDT`) | `EQAfHcIvY6RpdljcjoeeHYuspKia0XppiXyeZzz2bxmKWg8H` | `0:1f1dc22f63a4697658dc8e879e1d8baca4a89ad17a69897c9e673cf66f198a5a` |
| Market 2 (`tsTON/TON`, displayed as `tsTON/GRAM`) | `EQDHA8Jyd3M9ib3aFTdkWM5Xgd98wOejUVvq-ymj98LUYFUf` | `0:c703c27277733d89bdda15376458ce5781df7cc0e7a3515beafb29a3f7c2d460` |

Live endpoints: Web App <https://app-tinta.inf-dev.org/>, Website <https://tinta.inf-dev.org/>, indexer API `https://app-tinta.inf-dev.org/api/v1/`.

## Repository Structure

```text
.
├── contracts/        # Tolk v1.5 + Blueprint + TVM v12 smart contracts & tests
├── formal/           # Pure Lean 4 formal proofs & axiom audit
├── crypto-rs/        # Rust WOTS+C-256-Fast keygen, grinder & signer
├── wasm-rs/          # wasm32 WOTS+C-256 module + JS/TS loader
├── cli-rs/           # Air-gapped keystore, ceremony & signer CLI
├── services-rs/      # Pure Rust backend (indexer, oracle, liquidator, sentinel)
├── services/         # TypeScript reference stack + standalone Web App
├── infra/            # Production docker-compose, Dockerfiles, env example
├── spec/             # Technical, wire, math & PQ specifications
├── docs/             # Operational runbooks
├── paper/            # Whitepaper PDF/X-4, build script & previews
└── README.md
```

- [`spec/`](./spec/) — Technical specifications: [`01-architecture-and-markets.md`](./spec/01-architecture-and-markets.md), [`02-async-fsm-and-wire.md`](./spec/02-async-fsm-and-wire.md), [`03-math-and-invariants.md`](./spec/03-math-and-invariants.md), [`04-full-pq-wotsc256.md`](./spec/04-full-pq-wotsc256.md).
- [`formal/`](./formal/) — Pure Lean 4 (`v4.37.1`, no Mathlib) proofs: **199 theorem/lemma declarations** across `Rounding.lean` (51), `AsyncFSM.lean` (27), `MathBounds.lean` (22), `WotsPQ.lean` (28), and `UpgradeSafety.lean` (71: caps/sunset, wTON bounce/reserve/backing conservation, registry invariants, SecurityGuards price-jump liquidation liveness, and exact Tolk transition/parity models); `AxiomAudit.lean` audits all 199 declarations.
- [`contracts/`](./contracts/) — Tolk v1.5 + Blueprint + TVM v12 Sandbox smart contracts: Jetton v2 (TON USDT), 1:1 `wTON`, immutable append-only `ProtocolRegistry` (V1→V2, no `SETCODE`), `SecurityGuards`; locked gas benchmarks (`HillClimbBench.spec.ts`), security remediation, exploit-hardening, post-deploy pentest remediation (cumulative reserve-withdraw cushion, opcode-domain-separated replay keys, lazy dynamic-cell loads), audit remediations F-01–F-07 (TVM mode-128 prefund-safe refunds, bounce-on-action-fail, `powRay` O(log k) IRM compounding, wTON burn excess refund, internal_transfer gas guard, workchain-checked Guardian bounces), registry/security-guards, and deterministic fuzzer/invariant suites; **16 suites, 123 tests**.
- [`crypto-rs/`](./crypto-rs/) — High-speed Rust `WOTS+C-256-Fast` keygen/grinder/signer library (ARMv8.2 `FEAT_SHA512`/`FEAT_SHA256` + persistent 10-thread `GrindPool`): `SIGN_MEAN_MS = 0.4017 ms`, `VERIFY = 10.62 µs`, `KEYGEN_H12 = 111.97 ms`; 19 tests, bit-exact corpus fingerprint and full `H=12` root.
- [`cli-rs/`](./cli-rs/) — Air-gapped Rust keystore, ceremony, and signer CLI (`aegis-cli`): WebCrypto-interoperable `aegis-pq-keystore` v1 (`PBKDF2-HMAC-SHA256 310k` + `AES-256-GCM`, `0600`, atomic write, advisory lock, commit-before-sign 4-slot anti-reuse), 3-of-5 ceremony manifests (weak 1-of-n quorums rejected), Oracle Merkle proof generation, and cosigning subcommands `sign-incident`, `combine-pause-sigs`, `sign-oracle-epoch`; 56 tests (0 ignored; `clippy --all-targets -- -D warnings` clean).
- [`wasm-rs/`](./wasm-rs/) — Pure baseline `wasm32-unknown-unknown` module (`106,592 B`, SHA-256 `e3a280ff40247959a4b1a0504de04f290a4c9e1ae6079524453454d7526cac97`, no `simd128`/threads) + zero-dependency JS/TS loader: WASM signing mean `12.248 ms` (p50 `11.648` / p95 `21.968`), full `H=12` root `631.86 ms`; 9 ABI tests + locked `verify_wasm.mjs` golden-vector parity. Loader artifacts `aegisWasm.mjs` (`21,684 B`, SHA-256 `42d6fd05…beebe08`) and `aegisWasm.d.ts` (`3,293 B`, SHA-256 `e7e7f1b3…0c6b44`) are byte/SHA-256-pinned in `services/scripts/sync-wasm.mjs` and CI.
- [`services-rs/`](./services-rs/) — **Pure Rust backend** (production default, 6 crates): `aegis-core` (shared direct ADNL LiteClient transport with TL/TL-B decoding and BOC proof/Merkle verification, RPC/cell/stack/registry/keystore/oracle/checkpoint/KYT gateway) + `aegis-indexer` (REST `/api/v1/*` + cancellation-safe singleflight `ton_gateway`, `/api/v1/kyt/screen/:address`, `/livez`, multi-version position records, refund telemetry, historical OHLCV seeding, explicit `TRUST_CLOUDFLARE_HEADER` separation), `aegis-ohlcv` (clean-room STON.fi v1/v2 L1 OHLCV engine with carry-forward `prev_close`, 64 MiB atomic checkpoints, `1h`/`1d` horizon tiers, and historical seeding over ADNL or HTTP), `aegis-oracle-relayer` (multi-signer quorum aggregation + signed external-in BOC hook + pool-push-aware preflight, Binance `USDCUSDT` inversion, USDT→USD normalization, Kraken/Coinbase anchors + USDC-cross collapse), `aegis-liquidator` (fresh on-chain re-scan + bounded signer hook + direct-seize forward; `LIQUIDATOR_ALLOW_ZOMBIE_CLEANUP` defaults `false` — zombie cleanup is opt-in), `aegis-sentinel` (read-only watchdog + atomic `0600` incident bundles, share-price `BadDebtDrop`, pinned `bootstrapped_lst_anchor_wad`); **805 passed / 0 failed / 12 ignored** (6 crates; incl. `financial_invariants_fuzz`, `daemon_crash_chaos`, `liquidator_chaos`, `indexer_hill_climb_bench`, `core_hotpath_hill_climb_bench`, `decoder_hotpath_hill_climb_bench`); strict CORS/rate limiting, canonical owner keys, TTL-bounded policy state, median+MAD Byzantine aggregator (`minSources = 3`, `<2` rejected, strict `pair_floor_abs` 2-inlier gate), intent-before-broadcast checkpoints, expanded-BOC DAG bomb bounds, and secret-redacting HTTP/fetcher `Debug` impls.
- [`services/`](./services/) — TypeScript reference stack + **Standalone Web App (`tma`)**: Byzantine-resilient `oracle-relayer`, dry-run policy `liquidator`, hardened `indexer` REST API; TMA with encrypted PQ keystore, WASM `WOTS+C-256` interop, cross-tab Web Locks-only fail-closed lock + vault CAS commit-before-sign reconciliation, V1→V2 migration assistant, fail-closed KYT gate before build/sign/send/migration, strict CSP/XSS hardening, Buffer Node-parity shim, and PQ-TLS 1.3 deployment configs; **590 tests** (10 Jest suites: `Services`, `ChartsAndSwapFixes`, `FrontendAudit86r`, `OnchainHistory`, `Wave9BackendHardening`, `OracleAuditFixes`, `IndexerTonGatewayTandem`, `TmaChaosResilience`, `Wave2BRemediation`, `CrossStackParity`).
- [`infra/`](./infra/) — Production `docker-compose.yml` (Pure Rust default + opt-in `ts-ref` profile), `Dockerfile.rust-services`, `Dockerfile.services`, `.env.example`, and `kyt-denylist.example.json`; read-only non-root containers, `cap_drop: ALL`, `no-new-privileges`, tmpfs, digest-pinned runtime base images (`rust:1.99-bookworm` builder is tag-pinned pending release digest verification). Root `.dockerignore` keeps VCS metadata, secrets, caches, docs, and prebuilt output out of image builds; `Dockerfile.services` builds with `AEGIS_RELEASE_CHECK=1` (strict release-manifest gate); `.env.example` leaves `HOST=` blank so bare-metal `aegis-indexer` binds `127.0.0.1` while compose resolves `${HOST:-0.0.0.0}`.
- [`paper/`](./paper/) — 3-page PDF/X-4 whitepaper (`aegis-ton-pq-whitepaper-en.pdf`), build script, and rendered previews.
- [`docs/`](./docs/README.md) — Operational runbooks: [`INCIDENT_RESPONSE_PLAYBOOK.md`](./docs/INCIDENT_RESPONSE_PLAYBOOK.md), [`UPGRADE_AND_MIGRATION_RUNBOOK.md`](./docs/UPGRADE_AND_MIGRATION_RUNBOOK.md), [`AIR_GAPPED_KEY_CEREMONY_GUIDE.md`](./docs/AIR_GAPPED_KEY_CEREMONY_GUIDE.md), the optimization ledgers [`ADNL_HILL_CLIMB_LEDGER.md`](./docs/ADNL_HILL_CLIMB_LEDGER.md), [`INDEXER_HILL_CLIMB_LEDGER.md`](./docs/INDEXER_HILL_CLIMB_LEDGER.md), [`CORE_HOTPATH_HILL_CLIMB_LEDGER.md`](./docs/CORE_HOTPATH_HILL_CLIMB_LEDGER.md), and [`DECODER_HILL_CLIMB_LEDGER.md`](./docs/DECODER_HILL_CLIMB_LEDGER.md), and the overnight hardening report [`OVERNIGHT_REPORT_2026-12-29.md`](./docs/OVERNIGHT_REPORT_2026-12-29.md).

## Unified ADNL LiteClient + Gateway Tandem

All Rust daemons share one TON transport stack (`aegis-core::ton`): a direct ADNL LiteClient pool with TL/TL-B decoding, BOC proof/Merkle-tree verification, detailed transport telemetry, and automatic HTTP RPC fallback. `aegis-indexer` exposes a cancellation-safe, singleflight cache in front of the same transport through its read-only `ton_gateway` (bounded global upstream concurrency, strict jetton-master allowlist), so TMA wallet/PQ-state reads avoid per-request upstream fan-out.

- **Shared TON transport env (all daemons):** `TON_NETWORK` (`mainnet` | `testnet`; blank infers from `RPC_ENDPOINT`/network-id hints and falls back to mainnet; explicit conflicts fail closed), `TON_RPC_SOURCE` (`adnl` direct liteservers only; `adnl_with_http_fallback`; `http` HTTP RPC only — blank means `adnl_with_http_fallback` when `RPC_ENDPOINT` is set and pure `adnl` when it is unset, while target-bearing daemons left blank still fail closed without `RPC_ENDPOINT`), `TON_LITESERVER_CONFIG_PATH` (optional custom liteserver global config; blank uses the embedded 18 mainnet / 8 testnet official liteservers), `TON_ADNL_MAX_CONNECTIONS` (`1..=20`, default `6`), `TON_ADNL_TIMEOUT_MS` (`1000..=60000`, default `10000`), and `RPC_FALLBACK_ENDPOINTS` (ordered comma-separated HTTPS/loopback-HTTP fallbacks; `RPC_API_KEY` is forwarded only to same-origin fallbacks).
- **Indexer OHLCV env:** `INDEXER_OHLCV_SOURCE` (`adnl` default zero-HTTP, `adnl_with_http_fallback`, or `http`; OHLCV pools `0..=4` stay pinned to mainnet even when protocol daemons target testnet), `INDEXER_OHLCV_LITESERVER_CONFIG_PATH`, `INDEXER_OHLCV_ADNL_MAX_CONNECTIONS`, and `INDEXER_OHLCV_ADNL_TIMEOUT_MS` (`INDEXER_OHLCV_SEED_HISTORY` defaults false for pure ADNL and true for HTTP-capable sources).
- **Oracle relayer extras:** `ORACLE_EXTRA_FEED_IDS` (comma-separated feed ids `>= 3`, max 32) publishes best-effort extra feeds alongside canonical feeds `0..2` without blocking canonical epochs.
- See [`infra/.env.example`](./infra/.env.example) for every annotated default/constraint and [`infra/docker-compose.yml`](./infra/docker-compose.yml) for per-service forwarding.

**Indexer HTTP API (`aegis-indexer`):**

| Route | Notes |
| :--- | :--- |
| `GET /health`, `GET /livez`, `GET /metrics` | Readiness (503 until first completed tick; `INDEXER_HEALTH_REQUIRE_FRESH_ORACLE` opts into strict oracle-freshness gating), liveness, and Prometheus metrics. `/metrics` is blocked externally by Caddy (`403`) and scraped locally at `127.0.0.1:8080/metrics`. |
| `GET /api/v1/registry`, `/api/v1/markets`, `/api/v1/markets/:id`, `/api/v1/markets/:id/positions`, `/api/v1/positions/:owner` | Registry versions/status, market telemetry, per-market positions, and owner position records. |
| `GET /api/v1/markets/:id/history`, `/api/v1/markets/:id/activity` | Historical telemetry (`?timeframe=` optional, default `7d`) and decoded on-chain activity (`?limit=` optional, default `12`). |
| `GET /api/v1/oracle/proof/:marketId` | Oracle epoch Merkle proof telemetry for a market. |
| `GET /api/v1/kyt/screen/:address` | Fail-closed KYT/sanctions screening gateway. |
| `GET /api/v1/ohlcv/:market_id` | Clean-room STON.fi OHLCV candles (`0..=4`); `?tf=` in `{1m,5m,15m,30m,1h,4h,1d}` (default `15m`), `?limit=` `1..=1000` (default `256`). |
| `GET /api/v1/ton/pq-state/:address` | Read-only PQ keystore state via `ton_gateway`; `?fresh=1` (or `?fresh=true`) bypasses the short-lived cache after the min-fresh age. |
| `GET /api/v1/wallet/:address/balances` | Read-only wallet balances via `ton_gateway`; `?fresh=1` bypasses the short-lived cache; optional allowlisted `usdtMaster`/`tstonMaster`/`stonMaster` overrides. |

Gateway reads return `503 {"error":"ton_gateway_unavailable"}` when the read-only gateway is not attached (no TON transport configured), `503 ton_gateway_overloaded` when the bounded upstream concurrency is saturated, `502 ton_upstream_error` on upstream failure, and `400` for invalid addresses/queries. See the optimization ledgers for the ADNL, indexer, core, and decoder hot-path benchmarks: [`docs/ADNL_HILL_CLIMB_LEDGER.md`](./docs/ADNL_HILL_CLIMB_LEDGER.md), [`docs/INDEXER_HILL_CLIMB_LEDGER.md`](./docs/INDEXER_HILL_CLIMB_LEDGER.md), [`docs/CORE_HOTPATH_HILL_CLIMB_LEDGER.md`](./docs/CORE_HOTPATH_HILL_CLIMB_LEDGER.md), and [`docs/DECODER_HILL_CLIMB_LEDGER.md`](./docs/DECODER_HILL_CLIMB_LEDGER.md).

## Quick Start & Verification

```bash
# 1. Lean 4 formal proofs & axiom audit
export PATH="$HOME/.elan/bin:$PATH"
(cd formal && lake build && lake env lean AegisFormal/AxiomAudit.lean)

# 2. Tolk v1.5 contracts & test suites
(cd contracts && npx tsc --noEmit && npx jest --runInBand)

# 3. Rust crypto-rs (WOTS+C-256 signer & grinding benchmark)
(cd crypto-rs && cargo test --release -- --nocapture)

# 4. Rust cli-rs (air-gapped keystore, ceremony, signer & cosigning)
(cd cli-rs && cargo test --release -- --nocapture)

# 5. Rust wasm-rs (native ABI + wasm32 build + locked JS golden parity)
(cd wasm-rs && cargo test --release && cargo build --release --target wasm32-unknown-unknown && node js/verify_wasm.mjs)

# 6. Rust services-rs (Pure Rust backend + sentinel)
(cd services-rs && cargo test --release -- --nocapture && cargo build --release --workspace)

# 7. TypeScript services + infra + CI config
(cd services && npm test && npm run build)
docker compose -f infra/docker-compose.yml --env-file infra/.env.example config --quiet
docker compose -f infra/docker-compose.yml --profile ts-ref --env-file infra/.env.example config --quiet
```

> **Verified test inventory:** **199** Lean 4 theorems (0 `sorry`, 0 `admit`, 0 custom `axiom`), **16** contract suites / **123** tests, **19** crypto-rs tests, **56** cli-rs tests (0 ignored; `clippy --all-targets -- -D warnings` clean; incl. `e5_security_hardening`, `fail_closed_regression`), **9** wasm-rs tests, **805 passed / 0 failed / 12 ignored** services-rs tests (6 crates; incl. `financial_invariants_fuzz`, `daemon_crash_chaos`, `liquidator_chaos`, `indexer_hill_climb_bench`, `core_hotpath_hill_climb_bench`, `decoder_hotpath_hill_climb_bench`), and **590** TypeScript services/TMA tests (10 Jest suites: `Services`, `ChartsAndSwapFixes`, `FrontendAudit86r`, `OnchainHistory`, `Wave9BackendHardening`, `OracleAuditFixes`, `IndexerTonGatewayTandem`, `TmaChaosResilience`, `Wave2BRemediation`, `CrossStackParity`) — **1602 passing (+12 ignored services-rs)** executable tests (`123 + 19 + 56 + 9 + 805 + 590 = 1602`).

> **Mainnet readiness note:** Independent external human security audit, air-gapped key ceremony, live mainnet USDT Jetton v2 derivation verification, KMS/HSM signer integration, bug bounty, guarded TVL caps, and legal/KYC/BaaS onboarding remain mandatory pre-mainnet gates.

## License

Licensed under the [MIT License](./LICENSE) (`Copyright (c) 2026 Tinta Protocol Contributors`), matching `services-rs/Cargo.toml` (`license = "MIT"`).

The self-hosted Web App fonts bundled under `services/src/tma/src/fonts/` — **Inter**, **JetBrains Mono**, and **Unbounded** — are licensed under the [SIL Open Font License 1.1](https://openfontlicense.org/).
