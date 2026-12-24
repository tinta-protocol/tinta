# 02 — Asynchronous 2PC FSM, Wire Protocol & Bounce Semantics

Every protocol message between `UserPosition`, `IsolatedPool`, `OracleEpochVerifier`, and `GuardianTimelock` starts with a canonical **96-bit header**:

```text
msg_body := op:uint32 || op_id:uint64 || <payload>
```

Because legacy TON `bounced` messages truncate the returned body to `0xffffffff` (32 bits) + the first **256 bits** of the original payload, placing `(op: uint32, op_id: uint64)` in the first **96 bits** guarantees every sender can correlate a bounce even if a legacy contract omits TVM v12 rich bounces. Between Aegis Tolk v1.5 contracts, TVM v12 rich bounce flags are also enabled for full diagnostics.

---

## 1. Complete Opcode Table

### 1.1 Standard TEP-74 Jetton Opcodes
| Name | Hex | Direction |
| :--- | :--- | :--- |
| `OP_JETTON_TRANSFER` | `0x0f8a7ea5` | Sender → JettonWallet |
| `OP_JETTON_INTERNAL_TRANSFER` | `0x178d4519` | JettonWallet → JettonWallet |
| `OP_JETTON_TRANSFER_NOTIFICATION` | `0x7362d09c` | PoolJettonWallet → `IsolatedPool` |
| `OP_JETTON_EXCESSES` | `0xd53276db` | UserJettonWallet → `IsolatedPool` (`query_id = op_id`) |

### 1.2 Jetton `forward_payload` Sub-Opcodes (inside `OP_JETTON_TRANSFER_NOTIFICATION`)
| Name | Hex | Wire Layout after `subop:uint8` |
| :--- | :--- | :--- |
| `SUBOP_SUPPLY` | `0x01` | `op_id:uint64 \|\| on_behalf_of:MsgAddress` |
| `SUBOP_DEPOSIT_COL` | `0x02` | `op_id:uint64 \|\| on_behalf_of:MsgAddress` |
| `SUBOP_REPAY` | `0x03` | `op_id:uint64 \|\| target_owner:MsgAddress` |
| `SUBOP_LIQUIDATE` | `0x04` | `op_id:uint64 \|\| target_owner:MsgAddress \|\| min_seize:Coins \|\| oracle_proof:Cell` |

### 1.3 User → `UserPosition` (Internal Messages Only — `gas_credit` Protection)
| Name | Hex | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `OP_POS_INIT` | `0xae100001` | Once (`!initialized`) | Initialize PQ `xmss_root`, `pk_seed`, `height`, `tep911_backup_hash`, `pool_addr`, `owner_addr` |
| `OP_POS_WITHDRAW_COL` | `0xae100010` | **Mandatory `WOTS+C-256`** | Lock & withdraw collateral shares with optional oracle proof |
| `OP_POS_WITHDRAW_SUP` | `0xae100011` | **Mandatory `WOTS+C-256`** | Lock & withdraw supply shares |
| `OP_POS_BORROW` | `0xae100012` | **Mandatory `WOTS+C-256`** | Start 2PC borrow with oracle proof |
| `OP_POS_ROTATE_ROOT` | `0xae100013` | **Mandatory `WOTS+C-256`** | Rotate `xmss_root` / `pk_seed` / `height` / `tep911_backup_hash` and reset 4 slots |
| `OP_POS_EMERGENCY_EXIT` | `0xae100014` | **Mandatory `WOTS+C-256`** | Withdraw free collateral/supply to a **new PQ-specified recipient address** |
| `OP_POS_RETRY_RELEASE` | `0xae100015` | Permissionless | Re-send `OP_BRW_RELEASE` for `op_id ∈ pending_release_ops` |
| `OP_POS_RECOVER_LOCK` | `0xae100016` | Permissionless (`now >= deadline`) | Release stuck `active_op` after `T_lock = 120s` and notify pool to quarantine |

### 1.4 `IsolatedPool` ↔ `UserPosition` 2PC Messages
| Name | Hex | Sender → Receiver |
| :--- | :--- | :--- |
| `OP_CREDIT_SUP` | `0xae200001` | Pool → UserPos |
| `OP_CREDIT_COL` | `0xae200002` | Pool → UserPos |
| `OP_CREDIT_ACK` | `0xae200003` | UserPos → Pool |
| `OP_WD_COL_REQ` | `0xae200010` | UserPos → Pool |
| `OP_WD_SUP_REQ` | `0xae200011` | UserPos → Pool |
| `OP_WD_ACK` | `0xae200012` | Pool → UserPos |
| `OP_WD_NACK` | `0xae200013` | Pool → UserPos |
| `OP_BRW_REQ` | `0xae200020` | UserPos → Pool |
| `OP_BRW_COMMIT` | `0xae200021` | Pool → UserPos |
| `OP_BRW_NACK` | `0xae200022` | Pool → UserPos |
| `OP_BRW_RELEASE` | `0xae200023` | UserPos → Pool |
| `OP_BRW_ABORT` | `0xae200024` | UserPos → Pool |
| `OP_REP_EXEC` | `0xae200030` | Pool → UserPos *(ignores `active_op`)* |
| `OP_LIQ_EXEC` | `0xae200040` | Pool → UserPos *(ignores `active_op`)* |
| `OP_LIQ_SETTLE` | `0xae200041` | UserPos → Pool |
| `OP_REP_SETTLE` | `0xae200042` | UserPos → Pool |
| `OP_LOCK_EXPIRED_NOTIFY` | `0xae200050` | UserPos → Pool |
| `OP_EMERGENCY_EXIT_REQ` | `0xae200060` | UserPos → Pool |

### 1.5 `IsolatedPool` Management & Pull-Recovery
| Name | Hex | Auth |
| :--- | :--- | :--- |
| `OP_POOL_CLAIM_REFUND` | `0xae300001` | Recipient (`msg.sender == user`) |
| `OP_POOL_RECONCILE_QUARANTINE` | `0xae300002` | `GuardianTimelock` (after proof that Jetton transfer reverted) |
| `OP_POOL_SKIM_EXCESS` | `0xae300003` | `GuardianTimelock` (only when `quarantine` empty; strictly into `R_reserve`) |
| `OP_POOL_SET_PAUSE` | `0xae300004` | `GuardianTimelock` |
| `OP_POOL_UPDATE_PARAMS` | `0xae300005` | `GuardianTimelock` (timelocked; strictly bounded) |
| `OP_POOL_UPDATE_ORACLE_ROOT` | `0xae300006` | `OracleEpochVerifier` |
| `OP_POOL_SET_JETTON_WALLETS` | `0xae300007` | Deployer once (`!wallets_locked`) |

### 1.6 `OracleEpochVerifier` & `GuardianTimelock`
| Name | Hex | Auth |
| :--- | :--- | :--- |
| `OP_ORACLE_UPDATE_EPOCH` | `0xae400001` | `k-of-m` `WOTS+C-256` quorum |
| `OP_ORACLE_ROTATE_SIGNER` | `0xae400002` | `GuardianTimelock` |
| `OP_GOV_PAUSE_NOW` | `0xae500001` | `k-of-m` `WOTS+C-256` quorum *(zero delay)* |
| `OP_GOV_UNPAUSE` | `0xae500002` | `k-of-m` `WOTS+C-256` quorum *(timelocked)* |
| `OP_GOV_QUEUE` | `0xae500003` | `k-of-m` `WOTS+C-256` quorum |
| `OP_GOV_EXECUTE` | `0xae500004` | Permissionless after `now >= eta` |
| `OP_GOV_CANCEL` | `0xae500005` | `k-of-m` `WOTS+C-256` quorum |
| `OP_GOV_REGISTER_MARKET` | `0xae500006` | `k-of-m` `WOTS+C-256` quorum *(timelocked)* |
| `OP_GOV_ROTATE_GUARDIAN` | `0xae500007` | `k-of-m` `WOTS+C-256` quorum *(timelocked)* |

---

## 2. Error Codes

| Range | Code | Constant | Meaning |
| :--- | ---: | :--- | :--- |
| Auth / PQ | `100` | `ERR_UNAUTHORIZED` | Unexpected sender address |
| Auth / PQ | `101` | `ERR_ALREADY_INITIALIZED` | `init` / `wallets_locked` called twice |
| Auth / PQ | `102` | `ERR_EXPIRED` | `now > valid_until` |
| Auth / PQ | `103` | `ERR_PQ_SUM_INVALID` | `Σ d_i != 254` |
| Auth / PQ | `104` | `ERR_PQ_ROOT_MISMATCH` | Computed XMSS root != stored root |
| Auth / PQ | `105` | `ERR_PQ_LEAF_REUSED` | Leaf older than 64-slot window or bit already set |
| Auth / PQ | `106` | `ERR_PQ_QUORUM_INSUFFICIENT` | Distinct valid signers `< threshold` |
| Auth / PQ | `107` | `ERR_EXTERNAL_FORBIDDEN` | External message rejected (never `accept_message` before PQ verify) |
| FSM / Pool | `200` | `ERR_PAUSED` | Pool paused (`Supply`/`Withdraw`/`Borrow` blocked; `Repay`/`Liquidate` allowed!) |
| FSM / Pool | `201` | `ERR_POSITION_LOCKED` | `active_op` is active for `WD`/`BRW` |
| FSM / Pool | `202` | `ERR_INSUFFICIENT_SHARES` | User lacks free shares |
| FSM / Pool | `203` | `ERR_INSUFFICIENT_LIQUIDITY` | `amount > S_total - B_total` |
| FSM / Pool | `204` | `ERR_INSUFFICIENT_HF` | Post-op `HF_cons < 1.0` |
| FSM / Pool | `205` | `ERR_CIRCUIT_BREAKER` | EWMA outflow exceeded `γ · TVL_ref` |
| FSM / Pool | `206` | `ERR_INSUFFICIENT_GAS` | Attached TON `< required_gas + storage_reserve` |
| FSM / Pool | `207` | `ERR_DUPLICATE_OP` | `op_id` already processed or missing escrow |
| FSM / Pool | `208` | `ERR_QUARANTINE_NOT_EMPTY` | `SkimExcess` blocked while quarantine non-empty |
| FSM / Pool | `209` | `ERR_LOCK_NOT_EXPIRED` | `now < active_op.deadline` |
| Oracle | `300` | `ERR_ORACLE_STALE` | `now - epoch_ts > T_max` |
| Oracle | `301` | `ERR_ORACLE_SPREAD_HIGH` | `σ / m > δ_max_liq` |
| Oracle | `302` | `ERR_ORACLE_PROOF_INVALID` | SHA-256 Merkle proof != `epoch_price_root` |
| Oracle | `303` | `ERR_ORACLE_EPOCH_OLD` | `new_epoch <= current_epoch` |
| Gov | `400` | `ERR_TIMELOCK_NOT_READY` | `now < eta` |
| Gov | `401` | `ERR_INVALID_PARAM` | Parameter outside protocol safety bounds |
| Math | `500` | `ERR_ZERO_AMOUNT` | Zero amount or zero minted shares |
| Math | `501` | `ERR_OVERFLOW_GUARD` | Safety cap prevents `int257` overflow |

---

## 3. State Layouts & Single Source of Truth

### 3.1 `IsolatedPool` State
- Immutable / market params: `market_id`, `guardian_addr`, `oracle_addr`, `loan_jetton_wallet`, `col_jetton_wallet`, `user_pos_code`, `wallets_locked`, `paused`, `halted_insolvent`, plus the risk/IRM/oracle/CB parameters from `spec/01`.
- Global ledgers (all non-negative `int257`):
  - Loan side `L`: `S_total`, `S_shares`, `B_total`, `B_shares`, `R_reserve`, `bad_debt_socialized`
  - Collateral side `C`: `C_total`, `C_shares`
  - Cached Jetton balance floor tracking: `accounted_L_extra` (`escrow_liq_L + refund_L + pending_out_L`), `accounted_C_extra` (`refund_C + pending_out_C`), updated atomically with every map mutation so invariant checks run in `O(1)`.
- IRM & CB: `last_accrual_ts`, `r_star`, `outflow_ewma`, `tvl_ref_ema`, `last_cb_ts`.
- Oracle cache: `epoch_id`, `epoch_price_root`, `epoch_ts`.
- Escrow dicts keyed by `op_id: uint64` (or `owner_hash: uint256` for `refund`):
  - `escrow_in`: `(is_col, owner_hash, amount, shares)`
  - `escrow_out`: `(is_col, recipient_hash, owner_hash, amount, shares, debt_shares, kind, pos_committed, jw_state)` where `jw_state ∈ {PRE_JW=0, SENT=1, BOUNCED_AT_USERJW=2}`
  - `escrow_liq`: `(payer_hash, target_owner_hash, amount, kind, min_seize, col_price_low, loan_price_high, lif_wad)`
  - `quarantine`: `(is_col, owner_hash, recipient_hash, amount, created_at)`
  - `refund_L`, `refund_C`: `owner_hash -> uint120` (pull-claimable)
  - `processed_ops`: `op_id -> uint1` (replay guard)

### 3.2 `UserPosition` State
- Identity & PQ Auth: `initialized`, `pool_addr`, `owner_hash`, `xmss_root: uint256`, `pk_seed: uint256`, `xmss_height: uint8` (`12` or `16`), `tep911_backup_hash: uint256`, `slot_states[4]` (`next_leaf: uint16, bitmap: uint64` = 320 bits total).
- Disjoint non-negative shares: `sup_shares`, `col_shares`, `debt_shares`.
- Outbound locks: `pending_wd_col`, `pending_wd_sup`, `pending_brw_op_id`, `active_op_id` (`0` = unlocked), `active_op_kind`, `active_op_deadline`.
- Retry set: `pending_release_ops` (`op_id -> (recipient_hash, amount)`), enabling permissionless idempotent `OP_POS_RETRY_RELEASE` if `OP_BRW_RELEASE` bounces!

---

## 4. All 5 Two-Phase Commit (2PC) Transition Tables

### 4.1 `Supply L` / `DepositCol C`
1. `UserJW → PoolJW → Pool (OP_JETTON_TRANSFER_NOTIFICATION)` with `subop ∈ {SUBOP_SUPPLY, SUBOP_DEPOSIT_COL}`.
2. Pool verifies `msg.sender == expected_pool_jetton_wallet`, accrues IRM, rejects paused/duplicate into `refund[on_behalf_of] += amount`.
3. Computes `shares = floor(amount * (S + S_0) / (A + A_0))`. If `shares == 0`, credits `refund[on_behalf_of] += amount`.
4. Otherwise adds `A += amount, S += shares`, inserts `escrow_in[op_id]`, marks `processed_ops[op_id]`, sends `OP_CREDIT_SUP`/`OP_CREDIT_COL` to deterministic `UserPosition`.
5. `UserPosition` credits `sup_shares += shares` (or `col_shares += shares`) and sends `OP_CREDIT_ACK` (works even while `active_op` is locked, **and does NOT boost in-flight `HF`**).
6. Pool pops `escrow_in[op_id]` on `OP_CREDIT_ACK`.
7. **Bounce at H3 (`Pool → UserPos`):** Pool `onBouncedMessage` pops `escrow_in[op_id]`, decrements `A -= amount, S -= shares`, and credits `refund[owner] += amount`.

### 4.2 `WithdrawCol C` / `WithdrawSup L` / `EmergencyExit`
1. User/relayer sends `OP_POS_WITHDRAW_COL` / `OP_POS_WITHDRAW_SUP` / `OP_POS_EMERGENCY_EXIT` with `WOTS+C-256` signature (internal msg!).
2. `UserPosition` verifies `!active_op`, verifies `WOTS+C-256` and marks leaf used **before** mutating balances, subtracts `shares` from `col_shares` (or `sup_shares`), adds to `pending_wd_*`, sets `active_op = (op_id, kind, now + T_lock)`, sends `OP_WD_*_REQ` (carrying `recipient`, `free_col_shares`, `debt_shares`, optional `oracle_proof`) to `Pool`.
3. `Pool` accrues IRM, validates `!paused`, `amount <= avail`, EWMA Circuit Breaker (for `WithdrawSup` and large `WithdrawCol` — `EmergencyExit` respects solvency & CB caps), and if `debt_shares > 0` verifies `HF_cons >= 1.0` using `free_col_shares` (already reduced!).
   - **If rejected:** sends `OP_WD_NACK`. `UserPosition` moves `pending_wd_*` back to `col_shares`/`sup_shares`, clears `active_op`. **Never touches `debt_shares`.**
   - **If accepted:** decrements `A -= amount, S -= shares`, updates EWMA outflow, inserts `escrow_out[op_id]` (`jw_state = PRE_JW`), sends `OP_WD_ACK` to `UserPosition` (clears `pending_wd_*` and `active_op`), AND sends `OP_JETTON_TRANSFER` (`response_destination = Pool, forward_ton_amount = 0, query_id = op_id`) to `PoolJW`, setting `jw_state = SENT`.
4. **H2 Bounce (`UserPos → Pool`):** `UserPosition.onBouncedMessage` returns `pending_wd_*` to `col_shares`/`sup_shares` and clears `active_op`.
5. **H3 Bounce (`Pool → PoolJW`):** `Pool.onBouncedMessage` pops `escrow_out[op_id]` (shares already burned on both sides) and moves `amount` to `refund[recipient]`.
6. **H4 Delivery (`PoolJW → UserJW`):** On success, `UserJW` sends `OP_JETTON_EXCESSES(query_id = op_id)` to `Pool`, which pops `escrow_out[op_id]`. On TEP-74 silent bounce (un-deployed recipient / insufficient gas), no `excesses` arrives; after `T_lock = 120s`, `OP_POS_RECOVER_LOCK` unlocks `UserPosition` and moves `escrow_out[op_id]` into `quarantine[op_id]` without blindly re-minting shares! Governance reconciles reverted transfers into `refund[recipient]` via `OP_POOL_RECONCILE_QUARANTINE`.

### 4.3 `Borrow L` (True 2PC)
1. User/relayer sends `OP_POS_BORROW` with `WOTS+C-256` signature (internal msg!).
2. `UserPosition` checks `!active_op`, verifies `WOTS+C-256` and marks leaf used, sets `active_op = (op_id, BRW, now + T_lock)`, sends `OP_BRW_REQ(amount, free_col_shares, debt_shares, oracle_proof)` to `Pool`.
3. `Pool` accrues IRM, checks `!paused`, CB, `amount <= S_total - B_total`, fresh oracle proof, `HF_cons >= 1.0`.
   - **If rejected:** sends `OP_BRW_NACK`; `UserPosition` clears `active_op`.
   - **If accepted:** computes `debt_shares_minted = ceil(amount * (B_s + S_0) / (B + A_0))`, **reserves** `B_total += amount, B_shares += debt_shares_minted`, inserts `escrow_out[op_id]` with `pos_committed = false, jw_state = PRE_JW`, sends `OP_BRW_COMMIT(amount, debt_shares_minted, col_price_low, loan_price_high, lltv)` to `UserPosition`.
4. `UserPosition` **re-checks `HF_cons >= 1.0`** on its live `col_shares` and `debt_shares + debt_shares_minted` (catches concurrent `LIQ_EXEC` race!).
   - **If `HF_cons < 1.0`:** clears `active_op`, sends `OP_BRW_ABORT`. Pool (only if `!pos_committed`) rolls back `B_total -= amount, B_shares -= debt_shares_minted` and deletes `escrow_out[op_id]`.
   - **If `HF_cons >= 1.0`:** commits `debt_shares += debt_shares_minted`, clears `active_op`, inserts `op_id` into `pending_release_ops`, sends `OP_BRW_RELEASE`.
5. `Pool` on `OP_BRW_RELEASE`: verifies `!pos_committed`, sets `pos_committed = true`, sends `OP_JETTON_TRANSFER` (`response_destination = Pool, forward_ton_amount = 0, query_id = op_id`) with `jw_state = SENT`.
6. **H3b Bounce (`UserPos → Pool` on `OP_BRW_RELEASE`):** Funds remain safely escrowed with `pos_committed = false`. Anyone calls `OP_POS_RETRY_RELEASE(op_id)` until `Pool` processes `OP_BRW_RELEASE` once (idempotent via `pos_committed` flag!).
7. **H3 Bounce (`Pool → UserPos` on `OP_BRW_COMMIT`):** Pool rolls back `B_total -= amount, B_shares -= debt_shares_minted` because `!pos_committed`.
8. **H4 Bounce (`Pool → PoolJW`):** Pool credits `refund_L[owner] += amount` (debt remains committed since user can pull funds).

### 4.4 `Repay L` (Lock-Independent)
1. `UserJW → PoolJW → Pool (SUBOP_REPAY, target_owner)`. Works even when `paused` or `UserPosition` is locked!
2. Pool accrues IRM, inserts `escrow_liq[op_id]`, sends `OP_REP_EXEC` to `target_owner`'s `UserPosition`.
3. `UserPosition` computes max repay shares/assets (ignores `active_op`), deducts `debt_shares_burned` (`pos.debt_shares` if full payoff), sends `OP_REP_SETTLE(debt_shares_burned, pay_amount, excess_refund)` back to Pool.
4. Pool pops `escrow_liq[op_id]`, decrements `B_shares -= debt_shares_burned`, `b_drop = min(B_total, pay_amount)`, `B_total -= b_drop`, `R_reserve += (pay_amount - b_drop)`, credits `refund_L[payer] += excess_refund`.
5. **H3 Bounce (`Pool → UserPos`):** Pool moves `escrow_liq[op_id].amount` to `refund_L[payer]`.

### 4.5 `Liquidate` (Lock-Independent + Dust Elimination + Bad Debt Shield)
1. `LiqJW → PoolJW → Pool (SUBOP_LIQUIDATE, target_owner, min_seize, oracle_proof)`. Works even when `paused`, circuit-broken, or target `UserPosition` is locked!
2. Pool accrues IRM, verifies fresh oracle proof with `δ <= δ_max_liq`, inserts `escrow_liq[op_id]`, sends `OP_LIQ_EXEC` carrying conservative prices `(P_col_low, P_loan_high)`, `LLTV`, `HF_target`, `HF_crit`, `LIF_min`, `LIF_max`, `ε`, `D_dust`, and pool snapshot `(S_total, B_total, B_shares, C_total, C_shares)`.
3. `UserPosition` ignores `active_op` and computes on live free `col_shares` and committed `debt_shares`:
   - If `debt_shares == 0` or `HF >= 1.0`: sends `OP_LIQ_SETTLE(0, 0, 0, amount, 0, 0)` → full refund to liquidator.
   - Otherwise computes Dynamic `LIF(HF)` and Exact-to-Target-HF `ΔD*` (100% if `HF <= LIF·LLTV` or remainder `< D_dust`).
   - **Insolvency Dust Fix:** when `HF <= LIF·LLTV` and repayment covers max collateral (`seize_cs >= col_shares`), forcibly sets `seize_cs = col_shares` (zero 1-wei collateral dust!).
   - Deducts `col_shares -= seize_cs`, `debt_shares -= dsb`; computes `bad_debt_shares = (col_shares == 0 && debt_shares > 0) ? debt_shares : 0`, setting `debt_shares = 0` if bad debt triggered.
   - Sends `OP_LIQ_SETTLE(dsb, actual_repay, seize_cs, refund_amt, bad_debt_shares, reserve_fee_col)` to Pool.
4. Pool pops `escrow_liq[op_id]`, decrements `B_shares`, `B_total` (routing 1-wei rounding excess to `R_reserve`), decrements `C_shares`/`C_total` by `seize_amt`, sends `seize_amt` (less protocol `φ_liq` bonus cut credited to reserve/treasury or retained in `C_total`) via `OP_JETTON_TRANSFER` (`response_destination = Pool, forward_ton_amount = 0`) to liquidator, credits `refund_L[payer] += refund_amt`.
5. If `bad_debt_shares > 0`, applies **2-Tier Bad Debt Shield** (Tier 1: `R_reserve`, Tier 2: isolated `S_total -= d_S` and `bad_debt_socialized += d_S`, NEVER zeroing `S_shares`).

---

## 5. Gas Forwarding & `rawReserve` Rules

1. Every mutating incoming message must attach at least `min_gas_for_op` covering the full forward + bounce/excess chain (`ERR_INSUFFICIENT_GAS` checked before state mutation).
2. `IsolatedPool` and `UserPosition` call `rawReserve(MIN_STORAGE_RESERVE, RESERVE_AT_MOST)` (`MIN_STORAGE_RESERVE = 50_000_000` nanoton = `0.05 TON` on basechain) so storage rent can never freeze or delete contract state (preserving `next_leaf` and `bitmap`).
3. Excess TON returns to the caller/relayer using `SEND_MODE_CARRY_ALL_BALANCE`.
4. Outgoing Jetton transfers always set `response_destination = Pool`, `forward_ton_amount = 0`, `query_id = op_id`.
