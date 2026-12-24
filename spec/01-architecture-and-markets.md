# 01 — Architecture, Isolated Markets & Security Basis

**Protocol:** Aegis TON-PQ v1.0  
**Target Chain:** TON Basechain (`workchain = 0`), TVM v12, Tolk v1.5  
**Security Posture:** Full Post-Quantum authorization by default (`WOTS+C-256-Fast`, CNSA 2.0 Category 5 aligned), zero ECC trust in protocol authorization, zero lattice exposure, zero pairing-based trusted-setup ZK.

---

## 1. Actor Topology (1:1 Isolated Markets)

Unlike Ethereum's synchronous monolithic pools or TON's legacy multi-asset subaccount pools, Aegis TON-PQ implements a strict **one-collateral / one-loan actor graph** modeled on Morpho Blue's minimality and adapted natively to TON's asynchronous actor execution:

```text
                       ┌──────────────────────────┐
                       │    GuardianTimelock      │
                       │ (k-of-m WOTS+C-256 gov)  │
                       │ Instant pause / 24-48h   │
                       └────────────┬─────────────┘
                                    │ (pause / param / skim / register)
                                    ▼
┌───────────────────┐  ┌──────────────────────────┐  ┌────────────────────────┐
│OracleEpochVerifier│─▶│       IsolatedPool       │◀─│   Pool Jetton Wallets  │
│(k-of-m WOTS+C-256 │  │ Immutable 1:1 (C, L) pair│  │   (TEP-74: C and L)    │
│epoch_price_root)  │  │ Global ledgers & escrow  │  │ Verified by derivation │
└───────────────────┘  └────────────┬─────────────┘  └────────────────────────┘
                                    │ 2PC (96-bit hdr + TVM v12 Rich Bounces)
                                    ▼
                       ┌──────────────────────────┐
                       │       UserPosition       │
                       │ Deterministic StateInit  │
                       │ (pool, owner_hash)       │
                       │ 4-slot WOTS+C-256 auth   │
                       └──────────────────────────┘
```

### Core Contract Responsibilities

| Contract | File | Role & Single Source of Truth |
| :--- | :--- | :--- |
| **`IsolatedPool`** | `contracts/contracts/isolated_pool.tolk` | Sole owner of global market ledgers (`S_total`, `S_shares`, `B_total`, `B_shares`, `R_reserve`, `C_total`, `C_shares`, `bad_debt_socialized`), IRM state, EWMA Circuit Breaker state, 2PC escrow maps, `quarantine`, and pull-claimable `refund` balances. |
| **`UserPosition`** | `contracts/contracts/user_position.tolk` | Sole owner of a single user's isolated shares (`sup_shares`, `col_shares`, `debt_shares`), pending outbound locks (`pending_wd_col`, `pending_wd_sup`), `active_op`, `pending_release_ops`, 4-device-slot `WOTS+C-256` state, and optional `tep911_backup_hash`. |
| **`OracleEpochVerifier`** | `contracts/contracts/oracle_epoch.tolk` | Verifies `k-of-m` `WOTS+C-256` quorum attestations to advance `epoch_price_root` strictly monotonically; pushes the verified epoch root to registered pools. Individual lending/liquidation transactions supply only compact SHA-256 Merkle proofs (~3k gas). |
| **`GuardianTimelock`** | `contracts/contracts/guardian_timelock.tolk` | `k-of-m` `WOTS+C-256` multisig. Supports instant emergency pause (`OP_GOV_PAUSE_NOW`) with zero delay, mandatory 24–48h timelock (`DEFAULT_TIMELOCK_DELAY = 86400s`, max `172800s`) for unpause, parameter bounds updates, excess `skim`, and signer rotations, plus the canonical registry for all 3 markets. |

### Uniform TEP-74 Token Model
All three markets operate over verified TEP-74 Jetton Wallets (`wTON`/`pTON` wrapper for native TON at the periphery, `tsTON`, and `USDT`). Using uniform TEP-74 handling keeps `IsolatedPool` free of dual native-TON / Jetton accounting branches and makes wallet sender verification purely deterministic via `jetton_master + wallet_code`.

### Workchain & Storage Economics
All `IsolatedPool`, `UserPosition`, `OracleEpochVerifier`, and `GuardianTimelock` contracts deploy strictly on **Basechain (`workchain = 0`)** — Masterchain storage rent is 1,000× higher. Each `UserPosition` stores its PQ root, `pk_seed`, and 4-slot sliding replay window compactly (1 cell; ~0.0005–0.0007 TON/year basechain rent).

---

## 2. All 3 Production Market Configurations

| Parameter | Market 0: `TON / USDT` | Market 1: `tsTON / USDT` | Market 2: `tsTON / TON` |
| :--- | ---: | ---: | ---: |
| `market_id` | `0` | `1` | `2` |
| Collateral / Loan Decimals | `9` / `6` | `9` / `6` | `9` / `9` |
| Virtual Offset `(S_0, A_0)` | `(10^6, 1)` | `(10^6, 1)` | `(10^6, 1)` |
| `LLTV` (`WAD = 10^18`) | `0.77` (`770_000_000_000_000_000`) | `0.75` (`750_000_000_000_000_000`) | `0.94` (`940_000_000_000_000_000`) |
| `HF_target` | `1.05` (`1_050_000_000_000_000_000`) | `1.05` (`1_050_000_000_000_000_000`) | `1.03` (`1_030_000_000_000_000_000`) |
| `HF_crit` | `0.94` (`940_000_000_000_000_000`) | `0.94` (`940_000_000_000_000_000`) | `0.97` (`970_000_000_000_000_000`) |
| `LIF_min` / `LIF_max` | `1.03` / `1.10` | `1.03` / `1.10` | `1.01` / `1.04` |
| `ε` (solvency cushion) | `0.02` (`2%`) | `0.02` (`2%`) | `0.02` (`2%`) |
| `LIF_cap = min(LIF_max, (1-ε)/LLTV)` | `1.10` (`1.2727` capped) | `1.10` (`1.3067` capped) | `1.04` (`1.0426` capped) |
| `max(LIF · LLTV)` | `0.8470` | `0.8250` | `0.9776` |
| `min_den = HF_target - max(LIF·LLTV)` | `0.2030` | `0.2250` | `0.0524` |
| `CF(HF → 1⁻)` | `19.5%` | `18.0%` | `37.2%` |
| `φ_liq` (protocol cut of LIF bonus) | `0.10` (`10%`) | `0.10` (`10%`) | `0.10` (`10%`) |
| `reserve_factor` | `0.10` (`10%`) | `0.10` (`10%`) | `0.05` (`5%`) |
| IRM `u*` (target utilization) | `0.85` | `0.88` | `0.92` |
| IRM `k_d` / `k_u` | `4` / `6` | `4` / `6` | `4` / `5` |
| IRM `k_p` (`yr⁻¹`) / `dz_max` | `35` / `0.35` | `35` / `0.35` | `40` / `0.30` |
| IRM `[r*_min, r*_max]` | `[0.5%, 80%]` | `[0.5%, 80%]` | `[0.5%, 50%]` |
| IRM `[r_min, r_max]` | `[0.1%, 300%]` | `[0.1%, 300%]` | `[0.1%, 200%]` |
| Oracle `α_bw` / `α_liq` | `2.0` / `1.0` | `2.0` / `1.0` | `2.0` / `1.0` |
| Oracle `γ_o` (`s⁻¹`) | `0.020` | `0.020` | `0.015` |
| Oracle `T_max_bw` / `T_max_liq` | `60 s` / `120 s` | `60 s` / `120 s` | `60 s` / `120 s` |
| Oracle `δ_max_liq` | `2.0%` | `1.5%` | `1.0%` |
| Max oracle drag `(1+δ)/(1-δ)-1` | `4.08% < 5.0%` | `3.05% < 5.0%` | `2.02% < 3.0%` |
| Circuit Breaker `γ` / `W` / `β_in` | `15%` / `3600 s` / `0.5` | `15%` / `3600 s` / `0.5` | `20%` / `3600 s` / `0.5` |
| `T_lock` (quarantine timeout) | `120 s` | `120 s` | `120 s` |
| `D_dust` (full-liq dust threshold) | `50_000_000` (`50 USDT`) | `50_000_000` (`50 USDT`) | `10_000_000_000` (`10 TON`) |

Note on `tsTON/USDT`: `LLTV = 0.75` is deliberately tighter than `TON/USDT` (`0.77`) to price in secondary-market LST depeg risk during liquidation cascades.

---

## 3. Defense Matrix vs. EVAA Exploit (Dec 19, 2026)

| EVAA Failure Mode | Root Mechanism | Aegis TON-PQ Architectural Elimination |
| :--- | :--- | :--- |
| Failed withdraw created phantom debt | Shared mutable subaccount ledger & flawed rollback | Structural field separation (`col_shares`/`sup_shares` vs `debt_shares`). Zero withdraw code paths write to `debt_shares` or `B_total`. Proven in Lean 4 (`evaa_bug_violates_invariant`). |
| Deposit balance underflow / wiped supply | No authoritative single-owner escrow | `IsolatedPool` holds single-owner ledgers + per-`op_id` escrow maps + non-negativity guards before every subtraction. |
| Utilization > 100% & runaway APR | Uncapped rate formula on corrupted ratio | Strict `u = min(1, B / max(S, 1))` and hard `r_max = 300%` (`200%` on `tsTON/TON`), enforced in Tolk and proven in Lean 4. |
| 100 tsTON inflated to 2.2M tsTON | Corrupted exchange index + multi-asset subaccounts | Virtual Shares `(10^6, 1)` + directed `MULDIV`/`MULDIVC` rounding (`profit <= 0`) + direct compounding (no stored global `RAY` index) + 1:1 market isolation. |
| Protocol-wide freeze across 4 pools | Coupled pool dependencies | Independent market actors; bad debt stays in Tier 1 `R_reserve` → Tier 2 isolated `S_total` with `0%` cross-market contagion. |
| Silent Jetton transfer failure / replay | Assumed synchronous delivery | `response_destination = Pool, forward_ton_amount = 0` + `excesses(op_id)` confirmation + `quarantine` after `T_lock = 120s` + pull-`refund[user]`. |

---

## 4. Applied Research Foundations (`google-deepmind-crypto-math` Archive)

1. **`ecc_quantum_vulnerabilities_2026.pdf` (Google Quantum AI / Drake / Boneh):** 256-bit ECDLP estimates dropped ~20× to `<500k` physical qubits / 18–23 min (9–12 min primed). Identifies *Admin/Guardian/Oracle Vulnerability* and forbids pairing-based trusted-setup ZK (Groth16/KZG) due to catastrophic *on-setup* quantum attacks.
2. **`grover_aes_sha2_2026.pdf` (Lean-verified):** Under realistic `MAXDEPTH` bounds, parallelizing Grover saves zero total work; recent AI Grover speedups give `0` bits on single-target search and `<=0.57` bits on multi-target find-any. Confirms SHA-256 / SHA-512 hash-based PQ security remains intact.
3. **`alphaproof_code_signal.pdf` (AlphaProof Code):** Informs our Lean 4 formalization model: hostile async network (reorder/duplicate/drop), atomic rollback on error, held-out specification + `#print axioms` audit, and **mutation testing** (re-injecting EVAA's defect and proving `¬ GlobalInvariant`).
4. **`shannonprover_2026.pdf`:** Structured Decomposer → Proof-State Compiler → parallel Lemma Provers workflow for rapid formal verification.
5. **`alphaevolve_fhe_tpu_2026.pdf`:** Hardware-in-the-loop TVM gas optimization methodology — eliminate redundant `ENDC`/casts/range checks guided by real TVM Sandbox gas numbers under exhaustive bit-exact correctness gates.
6. **`covert-attacks-mpc-2025` (ePrint 2025/906):** Reject semi-honest MPC/TSS for oracle aggregation or governance; require independent `k-of-m` `WOTS+C-256` signatures verified on-chain.
7. **`2611.25599.pdf` (Tether):** Dry-run stateful policy engine placed in front of the off-chain liquidator bot before broadcasting transactions.
8. **`opal_private_memory_2026.pdf`:** Reserved architectural pattern for Phase 4 off-chain card/KYC/private position metadata storage (TEE + oblivious access).

Explicitly excluded (anti-buzzword filter): on-chain FHE (10^2–10^5× TVM overhead), SynthID, differential privacy (accounting requires exact integer precision), pairing-based SNARKs (Groth16/KZG), and unrelated pure mathematics.

---

## 5. AI-Accelerated 2-Week Roadmap

| Window | Milestone | Primary Artifacts |
| :--- | :--- | :--- |
| Days 1–3 | Complete specs, Lean 4 proofs (`0 sorry`), TVM v12 probe, optimized `WOTS+C-256` & `math.tolk` | `spec/`, `formal/`, `contracts/contracts/common/` |
| Days 4–7 | Protocol contracts (`OracleEpochVerifier`, `GuardianTimelock`, `IsolatedPool`, `UserPosition`, mock TEP-74), all 3 markets, lifecycle + chaos fuzz + mutation tests | `contracts/contracts/`, `contracts/tests/` |
| Days 8–10 | High-speed Rust `WOTS+C-256` signer/benchmark, `oracle-relayer`, Tether-policy `liquidator`, `indexer`, TMA + PQ-TLS 1.3 config | `crypto-rs/`, `services/` |
| Days 11–14 | Full clean-room verification, `AUDIT_AND_BENCHMARKS.md`, Testnet deploy scripts, external audit & bug bounty handoff | `AUDIT_AND_BENCHMARKS.md`, `contracts/scripts/deployTestnet.ts` |

Pre-mainnet human gates (outside code generation): independent external security audit (e.g., Trail of Bits / TonBit / competitive audit), public bug bounty, guarded TVL caps (`$25k → $100k → $500k`), and legal/KYC/BaaS onboarding for any future card rails.
