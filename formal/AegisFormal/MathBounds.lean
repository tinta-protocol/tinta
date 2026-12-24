/-!
# Aegis TON-PQ Formal Verification — Math Bounds, `Pade33_m6`, Market Parameters & HF

Matches `spec/01-architecture-and-markets.md` §2 and `spec/03-math-and-invariants.md` §2–§3:
- Strict utilization `[0, WAD]` and IRM rate `[rMin, rMax]` clamping.
- `Pade33_m6` guarded monotonicity floor (never below `RAY + x`, not a standalone
  error bound), 512-bit intermediate non-overflow, and strict positive denominator
  for `0 ≤ x ≤ 4 * RAY`.
- Direct-compounding 40-year `r = 300%` `int257` headroom vs `RAY`-indexed storage.
- Positive liquidation denominator and oracle drag bounds for all 3 production markets.
- Strict post-liquidation health-factor improvement (both exact `WAD`-scaled and unscaled forms).
-/

namespace AegisFormal.MathBounds

def WAD : Nat := 10 ^ 18
def RAY : Nat := 10 ^ 27
def SECONDS_PER_YEAR : Nat := 31557600

theorem WAD_pos : 0 < WAD := by decide
theorem RAY_pos : 0 < RAY := by decide

/-! ### Utilization & IRM Clamping -/

def utilClamped (B S : Nat) : Nat :=
  if S = 0 then 0 else min WAD (B * WAD / S)

theorem util_bounded (B S : Nat) : utilClamped B S ≤ WAD := by
  unfold utilClamped
  split
  · omega
  · exact Nat.min_le_left WAD _

def rateClamped (r rMin rMax : Nat) : Nat :=
  min rMax (max rMin r)

theorem irm_bounded (r rMin rMax : Nat) (h : rMin ≤ rMax) :
    rMin ≤ rateClamped r rMin rMax ∧ rateClamped r rMin rMax ≤ rMax := by
  unfold rateClamped
  omega

/-! ### `Pade33_m6` Exponential Bounds (`spec/03` §2.4) -/

def pade33_num_ray (y : Nat) : Nat :=
  120 * RAY + 60 * y + 12 * (y * y / RAY) + ((y * y / RAY) * y / RAY)

def pade33_den_ray (y : Nat) : Nat :=
  120 * RAY + 12 * (y * y / RAY) - (60 * y + ((y * y / RAY) * y / RAY))

def pow64_ray (r : Nat) : Nat :=
  let r1 := r * r / RAY
  let r2 := r1 * r1 / RAY
  let r3 := r2 * r2 / RAY
  let r4 := r3 * r3 / RAY
  let r5 := r4 * r4 / RAY
  r5 * r5 / RAY

def pade33_m6_guarded (x : Nat) : Nat :=
  let y := x / 64
  let num := pade33_num_ray y
  let den := pade33_den_ray y
  let raw := if den = 0 then RAY + x else pow64_ray (num * RAY / den)
  max raw (RAY + x)

/-- Monotonicity floor only: `pade33_m6_guarded x` is defined using
    `max raw (RAY + x)`, so this theorem is a direct consequence of
    `Nat.le_max_right`. It guarantees the guarded value never drops below the
    linear floor `RAY + x`; it is not an approximation-error bound against the
    true exponential. -/
theorem pade33_m6_ge_one_plus_x (x : Nat) :
    pade33_m6_guarded x ≥ RAY + x := by
  unfold pade33_m6_guarded
  exact Nat.le_max_right _ _

theorem wad_lt_two_pow_60 : WAD < 2 ^ 60 := by
  have h1 : (10 : Nat) ^ 3 < 2 ^ 10 := by decide
  have h2 : ((10 : Nat) ^ 3) ^ 6 < (2 ^ 10) ^ 6 :=
    Nat.pow_lt_pow_left h1 (by decide)
  rw [← Nat.pow_mul, ← Nat.pow_mul] at h2
  exact h2

theorem ray_lt_two_pow_90 : RAY < 2 ^ 90 := by
  have h1 : (10 : Nat) ^ 3 < 2 ^ 10 := by decide
  have h2 : ((10 : Nat) ^ 3) ^ 9 < (2 ^ 10) ^ 9 :=
    Nat.pow_lt_pow_left h1 (by decide)
  rw [← Nat.pow_mul, ← Nat.pow_mul] at h2
  exact h2

theorem div_ray_le_ray {a b : Nat} (ha : a ≤ RAY) (hb : b ≤ RAY) :
    a * b / RAY ≤ RAY := by
  have hmul : a * b ≤ RAY * RAY := Nat.mul_le_mul ha hb
  calc a * b / RAY
      ≤ RAY * RAY / RAY := Nat.div_le_div_right hmul
    _ = RAY := Nat.mul_div_cancel RAY RAY_pos

theorem pade33_m6_intermediate_no_overflow (x : Nat) (hx : x ≤ 4 * RAY) :
    pade33_num_ray (x / 64) * RAY < 2 ^ 512 := by
  let y := x / 64
  have hy : y ≤ RAY := by
    change x / 64 ≤ RAY
    omega
  have hy2 : y * y / RAY ≤ RAY := div_ray_le_ray hy hy
  have hy3 : (y * y / RAY) * y / RAY ≤ RAY := div_ray_le_ray hy2 hy
  have hnum : pade33_num_ray y ≤ 193 * RAY := by
    unfold pade33_num_ray
    omega
  have hprod : pade33_num_ray y * RAY ≤ 193 * RAY * RAY :=
    Nat.mul_le_mul_right RAY hnum
  have h193 : (193 : Nat) < 2 ^ 8 := by decide
  have hR : RAY < 2 ^ 90 := ray_lt_two_pow_90
  have hbound : 193 * RAY * RAY < 2 ^ 8 * 2 ^ 90 * 2 ^ 90 := by
    have hA : 193 * RAY < 2 ^ 8 * 2 ^ 90 :=
      Nat.mul_lt_mul_of_lt_of_lt h193 hR
    exact Nat.mul_lt_mul_of_lt_of_lt hA hR
  have hpow : (2 : Nat) ^ 8 * 2 ^ 90 * 2 ^ 90 < 2 ^ 512 := by
    rw [← Nat.pow_add, ← Nat.pow_add]
    have h12 : 1 < 2 := by decide
    have hexp : 8 + 90 + 90 < 512 := by decide
    exact Nat.pow_lt_pow_right h12 hexp
  exact Nat.lt_of_le_of_lt hprod (Nat.lt_trans hbound hpow)

theorem pade33_m6_no_int257_denom_underflow (x : Nat) (hx : x ≤ 4 * RAY) :
    120 * RAY + 12 * ((x / 64) * (x / 64) / RAY) >
      60 * (x / 64) + (((x / 64) * (x / 64) / RAY) * (x / 64) / RAY) := by
  let y := x / 64
  have hy_small : y ≤ RAY := by
    change x / 64 ≤ RAY
    omega
  have hy2 : y * y / RAY ≤ RAY := div_ray_le_ray hy_small hy_small
  have hy3 : (y * y / RAY) * y / RAY ≤ RAY := div_ray_le_ray hy2 hy_small
  have hpos : 0 < RAY := RAY_pos
  change 120 * RAY + 12 * (y * y / RAY) > 60 * y + ((y * y / RAY) * y / RAY)
  omega

/-- Direct-compounding headroom: even using the loose upper bound `e < 3`,
    40 years at `r_max = 300%` (`e^120 < 3^120`) scaled by `WAD` stays strictly
    below `2^252 < 2^256` (TVM `int257` max positive bound). -/
theorem pade33_direct_compound_headroom : (3 : Nat) ^ 120 * WAD < 2 ^ 256 := by
  have h3_5 : (3 : Nat) ^ 5 < 2 ^ 8 := by decide
  have h3_120 : (3 : Nat) ^ 120 < 2 ^ 192 := by
    have hpow := Nat.pow_lt_pow_left h3_5 (by decide : 24 ≠ 0)
    rw [← Nat.pow_mul, ← Nat.pow_mul] at hpow
    exact hpow
  have hwad : WAD < 2 ^ 60 := wad_lt_two_pow_60
  have hprod : (3 : Nat) ^ 120 * WAD < 2 ^ 192 * 2 ^ 60 :=
    Nat.mul_lt_mul_of_lt_of_lt h3_120 hwad
  have h252 : (2 : Nat) ^ 192 * 2 ^ 60 < 2 ^ 256 := by
    rw [← Nat.pow_add]
    exact Nat.pow_lt_pow_right (by decide) (by decide)
  exact Nat.lt_trans hprod h252

/-- Contrast: a stored `RAY`-indexed accumulator exceeds `2^256` below `2^170 < e^120`. -/
theorem ray_index_headroom_tighter : (2 : Nat) ^ 170 * RAY > 2 ^ 256 := by
  have hray : (2 : Nat) ^ 89 < RAY := by
    have h1 : (2 : Nat) ^ 89 < 10 ^ 27 := by
      have : (2 : Nat) ^ 89 = 618970019642690137449562112 := by decide
      have : (10 : Nat) ^ 27 = 1000000000000000000000000000 := by decide
      omega
    exact h1
  have hprod : (2 : Nat) ^ 170 * 2 ^ 89 < (2 : Nat) ^ 170 * RAY :=
    Nat.mul_lt_mul_of_pos_left hray (Nat.pow_pos (by decide))
  have h259 : (2 : Nat) ^ 256 < (2 : Nat) ^ 170 * 2 ^ 89 := by
    rw [← Nat.pow_add]
    have h12 : 1 < 2 := by decide
    have hexp : 256 < 170 + 89 := by decide
    exact Nat.pow_lt_pow_right h12 hexp
  exact Nat.lt_trans h259 hprod

/-! ### Production Market Configurations (`spec/01` §2) -/

structure MarketConfig where
  market_id : Nat
  lltv : Nat
  hf_target : Nat
  lif_max : Nat
  delta_max_liq : Nat
  deriving Repr, DecidableEq

/-- Market 0: `TON / USDT`. -/
def market0_ton_usdt : MarketConfig := {
  market_id := 0
  lltv := 77 * 10 ^ 16
  hf_target := 105 * 10 ^ 16
  lif_max := 110 * 10 ^ 16
  delta_max_liq := 20 * 10 ^ 15
}

/-- Market 1: `tsTON / USDT`. -/
def market1_tston_usdt : MarketConfig := {
  market_id := 1
  lltv := 75 * 10 ^ 16
  hf_target := 105 * 10 ^ 16
  lif_max := 110 * 10 ^ 16
  delta_max_liq := 15 * 10 ^ 15
}

/-- Market 2: `tsTON / TON`. -/
def market2_tston_ton : MarketConfig := {
  market_id := 2
  lltv := 94 * 10 ^ 16
  hf_target := 103 * 10 ^ 16
  lif_max := 104 * 10 ^ 16
  delta_max_liq := 10 * 10 ^ 15
}

def liqDenomPos (m : MarketConfig) : Prop :=
  m.hf_target * WAD > m.lif_max * m.lltv

def oracleDragBelowTarget (m : MarketConfig) : Prop :=
  (WAD + m.delta_max_liq) * WAD < m.hf_target * (WAD - m.delta_max_liq)

theorem market0_liq_denom_pos : liqDenomPos market0_ton_usdt := by
  unfold liqDenomPos market0_ton_usdt WAD
  decide

theorem market1_liq_denom_pos : liqDenomPos market1_tston_usdt := by
  unfold liqDenomPos market1_tston_usdt WAD
  decide

theorem market2_liq_denom_pos : liqDenomPos market2_tston_ton := by
  unfold liqDenomPos market2_tston_ton WAD
  decide

theorem market0_oracle_drag_below_hf_target : oracleDragBelowTarget market0_ton_usdt := by
  unfold oracleDragBelowTarget market0_ton_usdt WAD
  decide

theorem market1_oracle_drag_below_hf_target : oracleDragBelowTarget market1_tston_usdt := by
  unfold oracleDragBelowTarget market1_tston_usdt WAD
  decide

theorem market2_oracle_drag_below_hf_target : oracleDragBelowTarget market2_tston_ton := by
  unfold oracleDragBelowTarget market2_tston_ton WAD
  decide

/-! ### Strict Post-Liquidation Health Factor Improvement (`spec/03` §3.3) -/

/-- Exact `WAD`-scaled strict HF improvement lemma:
    If `HF > LIF * LLTV` (cross-multiplied: `VC * LLTV * WAD > LIF * LLTV * VD`),
    `0 < dD < VD`, and collateral suffices (`LIF * dD ≤ VC * WAD`), then
    post-liquidation health factor strictly exceeds pre-liquidation health factor. -/
theorem hf_strictly_improves_wad (VC VD LLTV LIF dD : Nat)
    (hCrit : VC * LLTV * WAD > LIF * LLTV * VD)
    (hdD_pos : 0 < dD) (hdD_lt : dD < VD)
    (hCol : LIF * dD ≤ VC * WAD) :
    ((VC * WAD - LIF * dD) * LLTV) * VD > (VC * WAD * LLTV) * (VD - dD) := by
  have hSubL : (VC * WAD - LIF * dD) * LLTV * VD + LIF * dD * LLTV * VD =
      VC * WAD * LLTV * VD := by
    rw [← Nat.add_mul, ← Nat.add_mul]
    congr 2
    omega
  have hSubR : VC * WAD * LLTV * (VD - dD) + VC * WAD * LLTV * dD =
      VC * WAD * LLTV * VD := by
    rw [← Nat.mul_add]
    congr 1
    omega
  have hCmp : LIF * dD * LLTV * VD < VC * WAD * LLTV * dD := by
    have hL : LIF * dD * LLTV * VD = (LIF * LLTV * VD) * dD := by
      rw [Nat.mul_right_comm LIF dD LLTV, Nat.mul_right_comm (LIF * LLTV) dD VD]
    have hR : VC * WAD * LLTV * dD = (VC * LLTV * WAD) * dD := by
      rw [Nat.mul_right_comm VC WAD LLTV]
    rw [hL, hR]
    exact Nat.mul_lt_mul_of_pos_right hCrit hdD_pos
  omega

/-- Unscaled cross-multiplied strict HF improvement lemma:
    Given `0 < LLTV`, `VC > LIF * VD`, `0 < dD < VD`, and `LIF * dD ≤ VC`,
    `(VC * LLTV - LIF * LLTV * dD) * VD > VC * LLTV * (VD - dD)`. -/
theorem hf_strictly_improves (VC VD LLTV LIF dD : Nat)
    (hLLTV_pos : 0 < LLTV)
    (hCrit : VC > LIF * VD)
    (hdD_pos : 0 < dD) (hdD_lt : dD < VD)
    (hCol : LIF * dD ≤ VC) :
    (VC * LLTV - LIF * LLTV * dD) * VD > VC * LLTV * (VD - dD) := by
  have hSub1 : LIF * LLTV * dD ≤ VC * LLTV := by
    have : LIF * LLTV * dD = (LIF * dD) * LLTV := by
      rw [Nat.mul_right_comm LIF LLTV dD]
    rw [this]
    exact Nat.mul_le_mul_right LLTV hCol
  have hSubL : (VC * LLTV - LIF * LLTV * dD) * VD + LIF * LLTV * dD * VD =
      VC * LLTV * VD := by
    rw [← Nat.add_mul]
    congr 1
    omega
  have hSubR : VC * LLTV * (VD - dD) + VC * LLTV * dD = VC * LLTV * VD := by
    rw [← Nat.mul_add]
    congr 1
    omega
  have hCritMul : LIF * VD * (LLTV * dD) < VC * (LLTV * dD) :=
    Nat.mul_lt_mul_of_pos_right hCrit (Nat.mul_pos hLLTV_pos hdD_pos)
  have hL : LIF * LLTV * dD * VD = LIF * VD * (LLTV * dD) := by
    calc LIF * LLTV * dD * VD
        = LIF * (LLTV * dD) * VD := by rw [Nat.mul_assoc LIF LLTV dD]
      _ = LIF * VD * (LLTV * dD) := by rw [Nat.mul_right_comm LIF (LLTV * dD) VD]
  have hR : VC * LLTV * dD = VC * (LLTV * dD) := Nat.mul_assoc VC LLTV dD
  rw [← hL, ← hR] at hCritMul
  omega

/-- Corollary connecting `WAD`-scaled `LLTV ≤ WAD` condition `VC * LLTV > LIF * VD * WAD`
    directly to `hf_strictly_improves`. -/
theorem hf_strictly_improves_from_lltv_bound (VC VD LLTV LIF dD : Nat)
    (hLLTV_pos : 0 < LLTV) (hLLTV_le : LLTV ≤ WAD)
    (hCrit : VC * LLTV > LIF * VD * WAD)
    (hdD_pos : 0 < dD) (hdD_lt : dD < VD)
    (hCol : LIF * dD ≤ VC) :
    (VC * LLTV - LIF * LLTV * dD) * VD > VC * LLTV * (VD - dD) := by
  have h1 : LIF * VD * WAD < VC * WAD :=
    Nat.lt_of_lt_of_le hCrit (Nat.mul_le_mul_left VC hLLTV_le)
  have hVC : LIF * VD < VC := Nat.lt_of_mul_lt_mul_right h1
  exact hf_strictly_improves VC VD LLTV LIF dD hLLTV_pos hVC hdD_pos hdD_lt hCol

/-! ### `AEGIS-L1` Parameter-Update Guard & Oracle-Drag Safety -/

/-- Lower bound on `lltv` enforced by `OP_POOL_UPDATE_PARAMS` (`10%`). -/
def minUpdateLltv : Nat := 100000000000000000

/-- Upper bound on `lltv` enforced by `OP_POOL_UPDATE_PARAMS` (`96%`). -/
def maxUpdateLltv : Nat := 960000000000000000

/-- Upper bound on `lifMax` enforced by `OP_POOL_UPDATE_PARAMS` (`125%`). -/
def maxUpdateLifMax : Nat := 1250000000000000000

/-- Combined `AEGIS-L1` guard for market parameter updates: absolute `lltv`
    bounds, absolute `lifMax` bound, positive liquidation denominator, and the
    oracle-drag-below-HF-target condition. -/
def aegisL1UpdateGuard (m : MarketConfig) : Prop :=
  minUpdateLltv ≤ m.lltv ∧
  m.lltv ≤ maxUpdateLltv ∧
  m.lif_max ≤ maxUpdateLifMax ∧
  liqDenomPos m ∧
  oracleDragBelowTarget m

/-- Headline Theorem (`AEGIS-L1`): tying the parameter-update bounds
    `newLltv ∈ [0.10, 0.96]`, `newLifMax ≤ 1.25`, and `oracleDragBelowTarget`
    directly to a positive liquidation denominator, a positive oracle-drag
    denominator `WAD - deltaMaxLiq`, and zero false liquidation: any position
    whose undragged health factor `hf ≥ hf_target` remains strictly above `1.0`
    (`WAD`) after the worst-case oracle down-drag
    `(WAD - deltaMaxLiq) / (WAD + deltaMaxLiq)`. -/
theorem oracle_drag_bounds_param_update (m : MarketConfig)
    (hGuard : aegisL1UpdateGuard m) :
    minUpdateLltv ≤ m.lltv ∧
    m.lltv ≤ maxUpdateLltv ∧
    m.lif_max ≤ maxUpdateLifMax ∧
    liqDenomPos m ∧
    0 < m.hf_target * WAD - m.lif_max * m.lltv ∧
    0 < WAD - m.delta_max_liq ∧
    (∀ hf : Nat, m.hf_target ≤ hf →
      (WAD + m.delta_max_liq) * WAD < hf * (WAD - m.delta_max_liq)) := by
  unfold aegisL1UpdateGuard at hGuard
  rcases hGuard with ⟨hLltvLo, hLltvHi, hLifMax, hDen, hDrag⟩
  unfold oracleDragBelowTarget at hDrag
  have hWadPos : 0 < WAD := WAD_pos
  have hSumPos : 0 < WAD + m.delta_max_liq := by omega
  have hLhsPos : 0 < (WAD + m.delta_max_liq) * WAD :=
    Nat.mul_pos hSumPos hWadPos
  have hDragDenNe : WAD - m.delta_max_liq ≠ 0 := by
    intro hZero
    rw [hZero, Nat.mul_zero] at hDrag
    omega
  have hDragDenPos : 0 < WAD - m.delta_max_liq := Nat.pos_of_ne_zero hDragDenNe
  have hLiqDenPosNat : 0 < m.hf_target * WAD - m.lif_max * m.lltv := by
    unfold liqDenomPos at hDen
    omega
  refine ⟨hLltvLo, hLltvHi, hLifMax, hDen, hLiqDenPosNat, hDragDenPos, ?_⟩
  intro hf hhf
  exact Nat.lt_of_lt_of_le hDrag
    (Nat.mul_le_mul_right (WAD - m.delta_max_liq) hhf)

end AegisFormal.MathBounds
