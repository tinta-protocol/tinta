# 03 — Fixed-Point Mathematics, IRM, Liquidations & Formal Invariants

All arithmetic executes in TVM `int257` ($[-2^{256}, 2^{256}-1]$) using 513-bit intermediate instructions:
- `muldiv(x, y, z) = MULDIV(x, y, z) = floor(x * y / z)` for $x, y \ge 0, z > 0$.
- `muldivC(x, y, z) = MULDIVC(x, y, z) = ceil(x * y / z)` for $x, y \ge 0, z > 0$.
- `WAD = 10^18`, `RAY = 10^27`, `SECONDS_PER_YEAR = 31_557_600` (`365.25 * 86400`).

---

## 1. Virtual Shares / Assets & Directed Rounding Calculus

For every asset ledger (`S` = supply of `L`, `C` = collateral of `C`, `B` = borrow of `L`), define:
```math
S_{\text{eff}} = S + S_0, \quad A_{\text{eff}} = A + A_0, \qquad S_0 = 10^6,\; A_0 = 1
```

| Operation | Formula | TVM Op | Rate Effect |
| :--- | :--- | :--- | :--- |
| `Supply(a)` / `DepositCol(a)` | $`\Delta s = \lfloor a \cdot (S + S_0) / (A + A_0) \rfloor`$ | `MULDIV` | $p' \ge p$ |
| `WithdrawByAssets(a)` | $`\Delta s = \lceil a \cdot (S + S_0) / (A + A_0) \rceil`$ | `MULDIVC` | $p' \ge p$ |
| `WithdrawByShares(s)` | $`\Delta a = \lfloor s \cdot (A + A_0) / (S + S_0) \rfloor`$ | `MULDIV` | $p' \ge p$ |
| `Borrow(a)` | $`\Delta s_B = \lceil a \cdot (S_B + S_0) / (B + A_0) \rceil`$ | `MULDIVC` | $q' \le q$ |
| `RepayByAssets(a)` | $`\Delta s_B = \lfloor a \cdot (S_B + S_0) / (B + A_0) \rfloor`$ | `MULDIV` | $q' \le q$ |
| `RepayByShares(s_B)` | $`\Delta a = \lceil s_B \cdot (B + A_0) / (S_B + S_0) \rceil`$ | `MULDIVC` | $q' \le q$ |

### Theorems (Proven in `formal/AegisFormal/Rounding.lean`)
1. **No Rounding Extraction (`profit <= 0`):** Any sequence of $N$ operations starting and ending with zero attacker shares leaves $`p_N \ge p_0`$ (supply) and $`q_N \le q_0`$ (borrow), forcing attacker profit $\le 0$.
2. **First-Depositor Inflation Defense:** Direct Jetton transfers do not enter `S_total`. Even if a donation function existed, wiping out victim deposit $V$ costs the attacker $`S_0 \cdot V = 10^6 \cdot V`$ in irrecoverable loss.
3. **Direct Compounding (`int257` Overflow Headroom):** We compound `B_total` and `S_total` directly using a transient `RAY` multiplier (no stored global `RAY` index), reclaiming 27 orders of magnitude. At `r_max = 300%`, overflow headroom exceeds **43–45 years** of continuous max APR (and intermediate `num * RAY` in `Pade33_m6` stays below $1.3 \times 10^{56} \ll 2^{512}$).

---

## 2. Bounded $C^1$ Adaptive Curve IRM & `Pade33_m6`

### 2.1 Utilization (Strictly Clamped)
```math
u = \begin{cases} 0 & S_{\text{total}} = 0 \\ \min\!\left(\text{WAD},\; \lfloor B_{\text{total}} \cdot \text{WAD} / S_{\text{total}} \rfloor\right) & S_{\text{total}} > 0 \end{cases}
```

### 2.2 $C^1$-Smooth Curve Around Target Utilization $`u^*`$
Normalized error:
```math
e(u) = \begin{cases} (u - u^*) / (1 - u^*) \in [0, 1] & u \ge u^* \\ (u - u^*) / u^* \in [-1, 0) & u < u^* \end{cases}
```

Curve multiplier with continuous first derivative at $`u^*`$ via $`\lambda = 1 - \frac{1 - k_d^{-1}}{u^*} \cdot \frac{1 - u^*}{k_u - 1}`$:
```math
c(u) = \begin{cases} 1 + (1 - k_d^{-1}) e(u) & e < 0 \\ 1 + (k_u - 1)\big((1 - \lambda) e(u) + \lambda e(u)^2\big) & e \ge 0 \end{cases}
```

(Note: if $\lambda < 0$, clamp $\lambda$ to `0` for strict convexity; for Markets 0, 1, 2: $\lambda \approx 0.9735, 0.9795, 0.9837$.)

### 2.3 Adaptive Controller with Step Clip & Hard Rate Cap
```math
\Delta z = \text{clamp}\!\left(k_p \cdot e(u) \cdot \frac{\Delta t}{\text{SECONDS\_PER\_YEAR}},\; -\Delta z_{\max},\; +\Delta z_{\max}\right)
```
```math
r^*(t + \Delta t) = \text{clamp}\!\left(r^*(t) \cdot \exp(\Delta z),\; r^*_{\min},\; r^*_{\max}\right)
```
```math
\bar{r}^* = \frac{r^*(t) + r^*(t + \Delta t)}{2}, \qquad \bar{r} = \text{clamp}\!\left(\bar{r}^* \cdot c(u),\; r_{\min},\; r_{\max}\right)
```

Interest accrual over $\Delta t > 0$ when $`B_{\text{total}} > 0`$:
```math
\text{factor}_{\text{RAY}} = \text{Pade33\_m6}\!\left(\left\lfloor \frac{\bar{r}_{\text{WAD}} \cdot \Delta t \cdot 10^9}{\text{SECONDS\_PER\_YEAR}} \right\rfloor\right)
```
```math
\Delta B = \left\lfloor \frac{B_{\text{total}} \cdot (\text{factor}_{\text{RAY}} - \text{RAY})}{\text{RAY}} \right\rfloor, \quad \Delta R = \left\lfloor \frac{\Delta B \cdot \text{reserve\_factor}}{\text{WAD}} \right\rfloor
```
```math
B_{\text{total}}' = B_{\text{total}} + \Delta B, \quad S_{\text{total}}' = S_{\text{total}} + (\Delta B - \Delta R), \quad R_{\text{reserve}}' = R_{\text{reserve}} + \Delta R
```

### 2.4 `Pade33_m6(x_ray)` Exponential (Zero Branching, Zero `ln 2` Dips)
For $0 \le x \le 4 \cdot \text{RAY}$:
```text
y   = x >> 6                                   // divide by 64
y2  = muldiv(y, y, RAY)
y3  = muldiv(y2, y, RAY)
num = 120*RAY + 60*y + 12*y2 + y3
den = 120*RAY - 60*y + 12*y2 - y3
r   = muldiv(num, RAY, den)
repeat 6 times: r = muldiv(r, r, RAY)          // raise to 64th power
return max(r, RAY + x)                         // lower-bound guard
```
For negative exponent $-|x|$ (used in EWMA decay): $`\exp(-|x|) = \lfloor \text{RAY}^2 / \text{Pade33\_m6}(|x|) \rfloor`$.

Measured relative error in `RAY`: `7.9e-26` (1s @ 10%), `5.5e-26` (1d @ 300%), `8.0e-21` (30d @ 300%), `3.2e-13` (1y @ 300%), `2.4e-12` (1y @ 400%), zero monotonicity dips.

---

## 3. Exact-to-Target-HF Liquidation, Dynamic LIF & Bad Debt Shield

### 3.1 Pessimistic Health Factor
With conservative collateral price $`P_C^{\text{low}}`$ and loan price $`P_L^{\text{high}}`$ (normalized to common USD/unit scale in `WAD`):
```math
V_C = \text{muldiv}(C_{\text{free\_amt}}, P_C^{\text{low}}, 10^{d_C}), \quad V_D = \text{muldiv}(D_{\text{amt}}, P_L^{\text{high}}, 10^{d_L}), \quad HF = \text{muldiv}(\text{muldiv}(V_C, \text{LLTV}, \text{WAD}), \text{WAD}, V_D)
```

### 3.2 Dynamic Liquidation Incentive Factor (LIF)
```math
\text{LIF}_{\text{cap}} = \min\!\left(\text{LIF}_{\max},\; \left\lfloor \frac{(\text{WAD} - \epsilon) \cdot \text{WAD}}{\text{LLTV}} \right\rfloor\right)
```
```math
\text{LIF}(HF) = \text{LIF}_{\min} + \text{muldiv}\!\left(\text{LIF}_{\text{cap}} - \text{LIF}_{\min},\; \text{clamp}\!\left(\frac{\text{WAD} - HF}{\text{WAD} - HF_{\text{crit}}},\; 0,\; \text{WAD}\right),\; \text{WAD}\right)
```

### 3.3 Closed-Form Exact-to-Target-HF Repayment
```math
\Delta V_D^* = \left\lceil \frac{V_D \cdot (HF_{\text{target}} - HF)}{HF_{\text{target}} - \text{muldiv}(\text{LIF}, \text{LLTV}, \text{WAD})} \right\rceil
```

- Denominator strictly $`\ge (HF_{\text{target}} - \text{WAD}) + \epsilon > 0`$ (proven for all 3 markets in `MathBounds.lean`).
- If $HF \le \text{LIF} \cdot \text{LLTV}$ or $`\Delta V_D^* \ge V_D`$ or $`(V_D - \Delta V_D^*) < V_{\text{dust}}`$: liquidate **100%** of position (`debt_shares_burned = pos.debt_shares`).
- Collateral seized: `seize_amt = floor(ΔV_D * LIF / P_C_low)`. In the insolvency branch (`HF <= LIF·LLTV`) when collateral is exhausted, **forcibly set `seize_cs = pos.col_shares`** (eliminates 1-wei dust).
- Protocol bonus cut: `bonus_col = seize_amt - repay_value_in_col`, `fee_col = floor(bonus_col * φ_liq / WAD)`.
- Strict improvement theorem: whenever $HF > \text{LIF} \cdot \text{LLTV}$, post-liquidation $HF' > HF$ strictly (and $`HF' \ge HF_{\text{target}}`$ in the partial branch due to `ceil` rounding on $`\Delta V_D^*`$).

### 3.4 Two-Tier Bad Debt Shield
When `pos.col_shares == 0` and `pos.debt_shares > 0` (`d = min(B_total, ceil(pos.debt_shares * (B + A_0) / (S_B + S_0)))`):
1. `B_total -= d`, `B_shares -= pos.debt_shares`, `pos.debt_shares = 0`.
2. **Tier 1 (Protocol Reserve):** `d_R = min(d, R_reserve)`, `R_reserve -= d_R`.
3. **Tier 2 (Isolated Socialization):** `d_S = d - d_R`; if `d_S > 0`:
   - `S_total -= d_S`, `bad_debt_socialized += d_S`.
   - `S_shares` is **never** zeroed.
   - If `S_total == 0`, set `halted_insolvent = true`.
   - Zero contagion to other markets.

---

## 4. Pessimistic Confidence-Weighted Pull Oracle & EWMA Circuit Breaker

### 4.1 Multi-Source Aggregation (Off-Chain Relayer + On-Chain Checks)
Given $k$-of-$n$ source quotes $`\{(p_i, \sigma_i, t_i)\}`$:
```math
m = \text{median}(p_i), \quad \hat{\sigma}_{\text{MAD}} = 1.4826 \cdot \text{median}(|p_i - m|), \quad \sigma_0 = \max(\text{median}(\sigma_i), \hat{\sigma}_{\text{MAD}}, \sigma_{\text{floor}} \cdot m)
```

### 4.2 On-Chain Staleness Expansion & Conservative Valuation
For age $`\Delta t_o = \max(0, \text{now} - t_{\text{epoch}})`$:
- Borrow/Withdraw: require $`\Delta t_o \le T_{\max,\text{bw}} = 60\text{s}`$; use $`\alpha_{\text{bw}} = 2.0`$.
- Liquidate: require $`\Delta t_o \le T_{\max,\text{liq}} = 120\text{s}`$; use $`\alpha_{\text{liq}} = 1.0`$ and require $`\sigma(\Delta t_o)/m \le \delta_{\max,\text{liq}}`$ (prevents false liquidation of healthy positions at `HF_target`).
```math
\sigma(\Delta t_o) = \text{muldiv}(\sigma_0, \text{Pade33\_m6}(\gamma_o \cdot \Delta t_o \cdot \text{RAY}), \text{RAY})
```
```math
P_{\text{col}}^{\text{low}} = \max(1, m - \lfloor \alpha \cdot \sigma(\Delta t_o) \rfloor), \qquad P_{\text{debt}}^{\text{high}} = m + \lceil \alpha \cdot \sigma(\Delta t_o) \rceil
```

### 4.3 EWMA Outflow Circuit Breaker
Using slow `tvl_ref_ema` (resists flash-deposit spoofing):
```math
O(t) = \max\!\left(0,\; \text{muldiv}(O(t_0), \exp(-(t - t_0)/W), \text{RAY}) + a_{\text{out}} - \text{muldiv}(\beta_{\text{in}}, a_{\text{in}}, \text{WAD})\right)
```
If $`O(t) > \gamma \cdot \text{tvl\_ref\_ema}`$: block `Borrow` and large `Withdraw`; **`Repay` and `Liquidate` remain open unconditionally**.

---

## 5. Global Formal Invariants (Lean 4 + Sandbox Fuzz)

1. **Non-Negativity:** `S_total, S_shares, B_total, B_shares, R_reserve, C_total, C_shares, bad_debt_socialized >= 0` and all user share/pending fields `>= 0`.
2. **Solvency & Utilization Cap:** `S_total >= B_total` (equivalently `u <= 100%`), and `S_total + bad_debt_socialized >= B_total + bad_debt_socialized`.
3. **Cash Coverage (Donation-Safe Inequality):**
   `B_actual_L >= (S_total - B_total) + R_reserve + accounted_L_extra`  
   `B_actual_C >= C_total + accounted_C_extra`  
   *(Never `==`, so direct 1-wei Jetton donations cannot DoS the pool.)*
4. **No Failed-Withdraw-to-Debt:** No `Withdraw` transition (ACK/NACK/Bounce/Quarantine) modifies `debt_shares` or `B_total`.
5. **Exact Mass Conservation:** Across every valid 2PC transition, `Δ(sum user balances + actual pool cash + in-flight wire) == 0`.
