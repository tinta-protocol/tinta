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
  <a href="#quick-start--verification"><img src="./docs/assets/badge-tests.svg" alt="tests: 1006 passing" /></a>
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
- **Off-chain stack** — 4 Pure Rust binaries (`aegis-indexer`, `aegis-oracle-relayer`, `aegis-liquidator`, `aegis-sentinel`), a fail-closed KYT screening gateway (`GET /api/v1/kyt/screen/:address`), WASM `WOTS+C-256` signing with cross-tab Web Lock commit-before-sign, and a V1→V2 migration assistant.
- **Formal verification** — Pure Lean 4 proofs (no Mathlib): **199 theorem/lemma declarations** across rounding, async FSM, math bounds, WOTS-PQ, and upgrade safety; `AxiomAudit.lean` checks all 199 declarations use only standard axioms with no `sorry`/`admit`/`native_decide`/custom axioms.

## Public Testnet Deployment

Deployment `#78b` on TON Testnet (`networkId = -3`, released 2026-12-25). `OracleEpochVerifier` and Markets 0/1/2 are live at **Epoch 2** (`epochTs = 1798231094`, oracle root `21c89e63c37f8a9b257e160ad47f89723479c9456dc58b692faa474b6a85d9a4`).

| Contract / Market | Friendly address | Raw address (`wc:hex`) |
| :--- | :--- | :--- |
| `ProtocolRegistry` | `EQA7CvRf8LRduJlEIiEPR_hqny6lH8IUHdOJn3rmL_Z8ON8_` | `0:3b0af45ff0b45db8994422210f47f86a9f2ea51fc2141dd3899f7ae62ff67c38` |
| `GuardianTimelock` | `EQAu8xMWDnrtFlAan3A1ZYDg2tLa_6Lrskkd6etjbhmqMtRi` | `0:2ef313160e7aed16501a9f70356580e0dad2daffa2ebb2491de9eb636e19aa32` |
| `OracleEpochVerifier` | `EQCxef1wkZXYu7w3KJb0sGX2OPx8QJW7gQXm2116KuCUOfYO` | `0:b179fd709195d8bbbc372896f4b065f638fc7c4095bb8105e6db5d7a2ae09439` |
| `WtonMaster` | `EQAZuW4PUegiqLE9vClcTOnUe9U2HZt0lPftCxblFu1AQyE1` | `0:19b96e0f51e822a8b13dbc295c4ce9d47bd5361d9b7494f7ed0b16e516ed4043` |
| Market 0 (`TON/USDT`, displayed as `GRAM/USDT`) | `EQDt6Qtg74FSxUQ2-ABx283UVpFy_GsSMVKVv4CGfGsEeD_Y` | `0:ede90b60ef8152c54436f80071dbcdd4569172fc6b12315295bf80867c6b0478` |
| Market 1 (`tsTON/USDT`) | `EQBXrMK0sTy0fmJ5jPCALupd9X68k0MoK9dbuoBPwtYCH04A` | `0:57acc2b4b13cb47e62798cf0802eea5df57ebc9343282bd75bba804fc2d6021f` |
| Market 2 (`tsTON/TON`, displayed as `tsTON/GRAM`) | `EQCoNWA4Vs8gusasX36_Q6i9Uz5eCnk-Yu3CGPsNs6UXs9w2` | `0:a835603856cf20bac6ac5f7ebf43a8bd533e5e0a793e62edc218fb0db3a517b3` |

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
- [`contracts/`](./contracts/) — Tolk v1.5 + Blueprint + TVM v12 Sandbox smart contracts: Jetton v2 (TON USDT), 1:1 `wTON`, immutable append-only `ProtocolRegistry` (V1→V2, no `SETCODE`), `SecurityGuards`; locked gas benchmarks (`HillClimbBench.spec.ts`), security remediation, exploit-hardening, post-deploy pentest remediation (cumulative reserve-withdraw cushion, opcode-domain-separated replay keys, lazy dynamic-cell loads), audit remediations F-01–F-07 (TVM mode-128 prefund-safe refunds, bounce-on-action-fail, `powRay` O(log k) IRM compounding, wTON burn excess refund, internal_transfer gas guard, workchain-checked Guardian bounces), registry/security-guards, and deterministic fuzzer/invariant suites; **16 suites, 118 tests**.
- [`crypto-rs/`](./crypto-rs/) — High-speed Rust `WOTS+C-256-Fast` keygen/grinder/signer library (ARMv8.2 `FEAT_SHA512`/`FEAT_SHA256` + persistent 10-thread `GrindPool`): `SIGN_MEAN_MS = 0.4017 ms`, `VERIFY = 10.62 µs`, `KEYGEN_H12 = 111.97 ms`; 19 tests, bit-exact corpus fingerprint and full `H=12` root.
- [`cli-rs/`](./cli-rs/) — Air-gapped Rust keystore, ceremony, and signer CLI (`aegis-cli`): WebCrypto-interoperable `aegis-pq-keystore` v1 (`PBKDF2-HMAC-SHA256 310k` + `AES-256-GCM`, `0600`, atomic write, advisory lock, commit-before-sign 4-slot anti-reuse), 3-of-5 ceremony manifests (weak 1-of-n quorums rejected), Oracle Merkle proof generation, and cosigning subcommands `sign-incident`, `combine-pause-sigs`, `sign-oracle-epoch`; 26 tests.
- [`wasm-rs/`](./wasm-rs/) — Pure baseline `wasm32-unknown-unknown` module (`106,592 B`, SHA-256 `e3a280ff40247959a4b1a0504de04f290a4c9e1ae6079524453454d7526cac97`, no `simd128`/threads) + zero-dependency JS/TS loader: WASM signing mean `12.248 ms` (p50 `11.648` / p95 `21.968`), full `H=12` root `631.86 ms`; 9 ABI tests + locked `verify_wasm.mjs` golden-vector parity.
- [`services-rs/`](./services-rs/) — **Pure Rust backend** (production default, 6 crates): `aegis-core` (shared RPC/cell/stack/registry/keystore/oracle/checkpoint/KYT gateway) + `aegis-indexer` (REST `/api/v1/*` + `/api/v1/kyt/screen/:address`, `/livez`, multi-version position records, refund telemetry, historical OHLCV seeding, explicit `TRUST_CLOUDFLARE_HEADER` separation), `aegis-ohlcv` (clean-room STON.fi v1/v2 L1 OHLCV engine with carry-forward `prev_close`, 64 MiB atomic checkpoints, `1h`/`1d` horizon tiers, and historical seeding), `aegis-oracle-relayer` (multi-signer quorum aggregation + signed external-in BOC hook + pool-push-aware preflight, Binance `USDCUSDT` inversion, USDT→USD normalization, Kraken/Coinbase anchors + USDC-cross collapse), `aegis-liquidator` (fresh on-chain re-scan + bounded signer hook + direct-seize forward), `aegis-sentinel` (read-only watchdog + atomic `0600` incident bundles, share-price `BadDebtDrop`, pinned `bootstrapped_lst_anchor_wad`); **402 tests** (`aegis-core` 155, `aegis-indexer` 94, `aegis-ohlcv` 49, `aegis-liquidator` 37, `aegis-sentinel` 37, `aegis-oracle-relayer` 30); strict CORS/rate limiting, canonical owner keys, TTL-bounded policy state, median+MAD Byzantine aggregator (`minSources = 3`, `<2` rejected, strict `pair_floor_abs` 2-inlier gate), intent-before-broadcast checkpoints, expanded-BOC DAG bomb bounds, and secret-redacting HTTP/fetcher `Debug` impls.
- [`services/`](./services/) — TypeScript reference stack + **Standalone Web App (`tma`)**: Byzantine-resilient `oracle-relayer`, dry-run policy `liquidator`, hardened `indexer` REST API; TMA with encrypted PQ keystore, WASM `WOTS+C-256` interop, cross-tab Web Locks-only fail-closed lock + vault CAS commit-before-sign reconciliation, V1→V2 migration assistant, fail-closed KYT gate before build/sign/send/migration, strict CSP/XSS hardening, Buffer Node-parity shim, and PQ-TLS 1.3 deployment configs; **425 tests** (6 Jest suites: `Services.spec.ts` 257, `ChartsAndSwapFixes.spec.ts` 44, `FrontendAudit86r.spec.ts` 70, `OnchainHistory.spec.ts` 19, `Wave9BackendHardening.spec.ts` 13, `OracleAuditFixes.spec.ts` 22).
- [`infra/`](./infra/) — Production `docker-compose.yml` (Pure Rust default + opt-in `ts-ref` profile), `Dockerfile.rust-services`, `Dockerfile.services`, `.env.example`, and `kyt-denylist.example.json`; read-only non-root containers, `cap_drop: ALL`, `no-new-privileges`, tmpfs, digest-pinned base images.
- [`paper/`](./paper/) — 3-page PDF/X-4 whitepaper (`aegis-ton-pq-whitepaper-en.pdf`), build script, and rendered previews.
- [`docs/`](./docs/README.md) — Operational runbooks: [`INCIDENT_RESPONSE_PLAYBOOK.md`](./docs/INCIDENT_RESPONSE_PLAYBOOK.md), [`UPGRADE_AND_MIGRATION_RUNBOOK.md`](./docs/UPGRADE_AND_MIGRATION_RUNBOOK.md), and [`AIR_GAPPED_KEY_CEREMONY_GUIDE.md`](./docs/AIR_GAPPED_KEY_CEREMONY_GUIDE.md).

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

> **Verified test inventory:** **199** Lean 4 theorem/lemma declarations (0 `sorry`), **16** contract suites / **123** tests, **19** crypto-rs, **26** cli-rs, **9** wasm-rs, **404** services-rs (6 crates), and **425** TypeScript services/TMA tests (6 Jest suites) — **1006 executable tests** total.

> **Mainnet readiness note:** Independent external human security audit, air-gapped key ceremony, live mainnet USDT Jetton v2 derivation verification, KMS/HSM signer integration, bug bounty, guarded TVL caps, and legal/KYC/BaaS onboarding remain mandatory pre-mainnet gates.

## License

Licensed under the [MIT License](./LICENSE) (`Copyright (c) 2026 Tinta Protocol Contributors`), matching `services-rs/Cargo.toml` (`license = "MIT"`).

The self-hosted Web App fonts bundled under `services/src/tma/src/fonts/` — **Inter**, **JetBrains Mono**, and **Unbounded** — are licensed under the [SIL Open Font License 1.1](https://openfontlicense.org/).
