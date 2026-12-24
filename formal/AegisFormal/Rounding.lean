/-!
# Aegis TON-PQ Formal Verification — Directed Rounding & Virtual Shares

Matches `spec/03-math-and-invariants.md` §1:
- Virtual offsets: `S0 = 1_000_000`, `A0 = 1`.
- Cross-multiplied share-price monotonicity (`rateLe`) without floating point.
- Exact TVM `MULDIV` (floor) and `MULDIVC` (ceil) operations.
- Multi-step no-profit theorems for supply/withdraw and borrow/repay traces.
- First-depositor inflation attack cost bound (`> S0 * V`).
-/

namespace AegisFormal.Rounding

/-- Virtual share offset matching `spec/03` §1. -/
def S0 : Nat := 1000000

/-- Virtual asset offset matching `spec/03` §1. -/
def A0 : Nat := 1

theorem S0_pos : 0 < S0 := by decide
theorem A0_pos : 0 < A0 := by decide

theorem eff_shares_pos (S : Nat) : 0 < S + S0 := by
  unfold S0
  omega

theorem eff_assets_pos (A : Nat) : 0 < A + A0 := by
  unfold A0
  omega

/-- Cross-multiplied representation of `(A + A0) / (S + S0)`. -/
structure PoolRatio (A S : Nat) where
  assets : Nat := A + A0
  shares : Nat := S + S0

/-- Cross-multiplied exchange-rate ordering: `(A1 + A0)/(S1 + S0) ≤ (A2 + A0)/(S2 + S0)`. -/
def rateLe (A1 S1 A2 S2 : Nat) : Prop :=
  (A1 + A0) * (S2 + S0) ≤ (A2 + A0) * (S1 + S0)

theorem rateLe_refl (A S : Nat) : rateLe A S A S :=
  Nat.le_refl _

theorem rateLe_trans {A1 S1 A2 S2 A3 S3 : Nat}
    (h12 : rateLe A1 S1 A2 S2) (h23 : rateLe A2 S2 A3 S3) :
    rateLe A1 S1 A3 S3 := by
  unfold rateLe at *
  have h1 : (A1 + A0) * (S2 + S0) * (S3 + S0) ≤ (A2 + A0) * (S1 + S0) * (S3 + S0) :=
    Nat.mul_le_mul_right (S3 + S0) h12
  have h2 : (A2 + A0) * (S3 + S0) * (S1 + S0) ≤ (A3 + A0) * (S2 + S0) * (S1 + S0) :=
    Nat.mul_le_mul_right (S1 + S0) h23
  have hL : (A1 + A0) * (S3 + S0) * (S2 + S0) = (A1 + A0) * (S2 + S0) * (S3 + S0) := by
    rw [Nat.mul_assoc, Nat.mul_comm (S3 + S0) (S2 + S0), ← Nat.mul_assoc]
  have hM : (A2 + A0) * (S1 + S0) * (S3 + S0) = (A2 + A0) * (S3 + S0) * (S1 + S0) := by
    rw [Nat.mul_assoc, Nat.mul_comm (S1 + S0) (S3 + S0), ← Nat.mul_assoc]
  have hR : (A3 + A0) * (S2 + S0) * (S1 + S0) = (A3 + A0) * (S1 + S0) * (S2 + S0) := by
    rw [Nat.mul_assoc, Nat.mul_comm (S2 + S0) (S1 + S0), ← Nat.mul_assoc]
  have hcomb : (A1 + A0) * (S3 + S0) * (S2 + S0) ≤ (A3 + A0) * (S1 + S0) * (S2 + S0) := by
    calc (A1 + A0) * (S3 + S0) * (S2 + S0)
        = (A1 + A0) * (S2 + S0) * (S3 + S0) := hL
      _ ≤ (A2 + A0) * (S1 + S0) * (S3 + S0) := h1
      _ = (A2 + A0) * (S3 + S0) * (S1 + S0) := hM
      _ ≤ (A3 + A0) * (S2 + S0) * (S1 + S0) := h2
      _ = (A3 + A0) * (S1 + S0) * (S2 + S0) := hR
  exact Nat.le_of_mul_le_mul_right hcomb (eff_shares_pos S2)

/-! ### Exact Integer Floor/Ceil Helper Lemmas -/

theorem mul_div_le_self_left (x d : Nat) : d * (x / d) ≤ x :=
  Nat.mul_div_le x d

theorem mul_div_le_self_right (x d : Nat) : (x / d) * d ≤ x := by
  rw [Nat.mul_comm]
  exact Nat.mul_div_le x d

theorem le_mul_ceil_div (x d : Nat) (hd : 0 < d) : x ≤ d * ((x + d - 1) / d) := by
  have hmod : (x + d - 1) % d < d := Nat.mod_lt (x + d - 1) hd
  have hdm : d * ((x + d - 1) / d) + (x + d - 1) % d = x + d - 1 := Nat.div_add_mod (x + d - 1) d
  omega

theorem le_ceil_div_mul (x d : Nat) (hd : 0 < d) : x ≤ ((x + d - 1) / d) * d := by
  rw [Nat.mul_comm]
  exact le_mul_ceil_div x d hd

/-! ### Directed Rounding Operations (`spec/03` §1) -/

def supplyShares (a A S : Nat) : Nat :=
  a * (S + S0) / (A + A0)

def withdrawAssets (s A S : Nat) : Nat :=
  s * (A + A0) / (S + S0)

def withdrawSharesCeil (a A S : Nat) : Nat :=
  (a * (S + S0) + (A + A0) - 1) / (A + A0)

def borrowSharesCeil (a B Sb : Nat) : Nat :=
  (a * (Sb + S0) + (B + A0) - 1) / (B + A0)

def repayAssets (a B Sb : Nat) : Nat :=
  a * (Sb + S0) / (B + A0)

def repaySharesCeil (sb B Sb : Nat) : Nat :=
  (sb * (B + A0) + (Sb + S0) - 1) / (Sb + S0)

/-- Withdrawing at most `S` shares never yields more than `A` assets (no asset underflow). -/
theorem withdrawAssets_le_assets (s A S : Nat) (hs : s ≤ S) :
    withdrawAssets s A S ≤ A := by
  unfold withdrawAssets
  have hlt : s * (A + A0) < (S + S0) * (A + A0) := by
    apply Nat.mul_lt_mul_of_pos_right _ (eff_assets_pos A)
    unfold S0
    omega
  have hq : s * (A + A0) / (S + S0) < A + A0 :=
    Nat.div_lt_of_lt_mul hlt
  change s * (A + A0) / (S + S0) ≤ A
  have hA0 : A0 = 1 := rfl
  rw [hA0] at hq ⊢
  omega

/-! ### Single-Step Rate Monotonicity Theorems -/

theorem supply_rate_monotone (a A S : Nat) :
    rateLe A S (A + a) (S + supplyShares a A S) := by
  unfold rateLe supplyShares
  have hmul : (A + A0) * (a * (S + S0) / (A + A0)) ≤ a * (S + S0) :=
    mul_div_le_self_left (a * (S + S0)) (A + A0)
  have hL : (A + A0) * (S + a * (S + S0) / (A + A0) + S0) =
      (A + A0) * (S + S0) + (A + A0) * (a * (S + S0) / (A + A0)) := by
    have : S + a * (S + S0) / (A + A0) + S0 = (S + S0) + a * (S + S0) / (A + A0) := by omega
    rw [this, Nat.mul_add]
  have hR : (A + a + A0) * (S + S0) = (A + A0) * (S + S0) + a * (S + S0) := by
    have : A + a + A0 = (A + A0) + a := by omega
    rw [this, Nat.add_mul]
  rw [hL, hR]
  exact Nat.add_le_add_left hmul _

theorem withdraw_by_shares_rate_monotone (s A S : Nat) (hs : s ≤ S) :
    rateLe A S (A - withdrawAssets s A S) (S - s) := by
  unfold rateLe
  let da := withdrawAssets s A S
  have hda : da ≤ A := withdrawAssets_le_assets s A S hs
  have hmul : da * (S + S0) ≤ s * (A + A0) := by
    change (s * (A + A0) / (S + S0)) * (S + S0) ≤ s * (A + A0)
    exact mul_div_le_self_right (s * (A + A0)) (S + S0)
  have hL : (A + A0) * (S - s + S0) + (A + A0) * s = (A + A0) * (S + S0) := by
    rw [← Nat.mul_add]
    congr 1
    omega
  have hR : (A - da + A0) * (S + S0) + da * (S + S0) = (A + A0) * (S + S0) := by
    rw [← Nat.add_mul]
    congr 1
    omega
  have hmul' : da * (S + S0) ≤ (A + A0) * s := by
    rwa [Nat.mul_comm s (A + A0)] at hmul
  change (A + A0) * (S - s + S0) ≤ (A - da + A0) * (S + S0)
  omega

theorem withdraw_by_assets_rate_monotone (a A S : Nat)
    (ha : a ≤ A) (hds : withdrawSharesCeil a A S ≤ S) :
    rateLe A S (A - a) (S - withdrawSharesCeil a A S) := by
  unfold rateLe
  let ds := withdrawSharesCeil a A S
  have hmul : a * (S + S0) ≤ (A + A0) * ds := by
    change a * (S + S0) ≤ (A + A0) * ((a * (S + S0) + (A + A0) - 1) / (A + A0))
    exact le_mul_ceil_div (a * (S + S0)) (A + A0) (eff_assets_pos A)
  have hL : (A + A0) * (S - ds + S0) + (A + A0) * ds = (A + A0) * (S + S0) := by
    rw [← Nat.mul_add]
    congr 1
    omega
  have hR : (A - a + A0) * (S + S0) + a * (S + S0) = (A + A0) * (S + S0) := by
    rw [← Nat.add_mul]
    congr 1
    omega
  change (A + A0) * (S - ds + S0) ≤ (A - a + A0) * (S + S0)
  omega

theorem borrow_rate_antitone (a B Sb : Nat) :
    rateLe (B + a) (Sb + borrowSharesCeil a B Sb) B Sb := by
  unfold rateLe borrowSharesCeil
  have hmul : a * (Sb + S0) ≤ (B + A0) * ((a * (Sb + S0) + (B + A0) - 1) / (B + A0)) :=
    le_mul_ceil_div (a * (Sb + S0)) (B + A0) (eff_assets_pos B)
  have hL : (B + a + A0) * (Sb + S0) = (B + A0) * (Sb + S0) + a * (Sb + S0) := by
    have : B + a + A0 = (B + A0) + a := by omega
    rw [this, Nat.add_mul]
  have hR : (B + A0) * (Sb + (a * (Sb + S0) + (B + A0) - 1) / (B + A0) + S0) =
      (B + A0) * (Sb + S0) + (B + A0) * ((a * (Sb + S0) + (B + A0) - 1) / (B + A0)) := by
    have : Sb + (a * (Sb + S0) + (B + A0) - 1) / (B + A0) + S0 =
        (Sb + S0) + (a * (Sb + S0) + (B + A0) - 1) / (B + A0) := by omega
    rw [this, Nat.mul_add]
  rw [hL, hR]
  exact Nat.add_le_add_left hmul _

theorem repay_by_assets_rate_antitone (a B Sb : Nat)
    (ha : a ≤ B) (hdsb : repayAssets a B Sb ≤ Sb) :
    rateLe (B - a) (Sb - repayAssets a B Sb) B Sb := by
  unfold rateLe
  let dsb := repayAssets a B Sb
  have hmul : (B + A0) * dsb ≤ a * (Sb + S0) := by
    change (B + A0) * (a * (Sb + S0) / (B + A0)) ≤ a * (Sb + S0)
    exact mul_div_le_self_left (a * (Sb + S0)) (B + A0)
  have hL : (B - a + A0) * (Sb + S0) + a * (Sb + S0) = (B + A0) * (Sb + S0) := by
    rw [← Nat.add_mul]
    congr 1
    omega
  have hR : (B + A0) * (Sb - dsb + S0) + (B + A0) * dsb = (B + A0) * (Sb + S0) := by
    rw [← Nat.mul_add]
    congr 1
    omega
  change (B - a + A0) * (Sb + S0) ≤ (B + A0) * (Sb - dsb + S0)
  omega

theorem repay_by_shares_rate_antitone (sb B Sb : Nat)
    (hsb : sb ≤ Sb) (hda : repaySharesCeil sb B Sb ≤ B) :
    rateLe (B - repaySharesCeil sb B Sb) (Sb - sb) B Sb := by
  unfold rateLe
  let da := repaySharesCeil sb B Sb
  have hmul : sb * (B + A0) ≤ da * (Sb + S0) := by
    change sb * (B + A0) ≤ ((sb * (B + A0) + (Sb + S0) - 1) / (Sb + S0)) * (Sb + S0)
    exact le_ceil_div_mul (sb * (B + A0)) (Sb + S0) (eff_shares_pos Sb)
  have hL : (B - da + A0) * (Sb + S0) + da * (Sb + S0) = (B + A0) * (Sb + S0) := by
    rw [← Nat.add_mul]
    congr 1
    omega
  have hR : (B + A0) * (Sb - sb + S0) + (B + A0) * sb = (B + A0) * (Sb + S0) := by
    rw [← Nat.mul_add]
    congr 1
    omega
  have hmul' : (B + A0) * sb ≤ da * (Sb + S0) := by
    rwa [Nat.mul_comm sb (B + A0)] at hmul
  change (B - da + A0) * (Sb + S0) ≤ (B + A0) * (Sb - sb + S0)
  omega

/-! ### Multi-Step Supply/Withdraw Trace & No-Profit Theorem -/

inductive SupplyOp where
  | supply (amount : Nat)
  | withdrawByShares (shares : Nat)
  | withdrawByAssets (amount : Nat)
  deriving Repr, DecidableEq

structure SupplyTraceState where
  A : Nat
  S : Nat
  attShares : Nat
  supplied : Nat
  withdrawn : Nat
  deriving Repr, DecidableEq

def applySupplyOp (st : SupplyTraceState) : SupplyOp → Option SupplyTraceState
  | .supply a =>
    let ds := supplyShares a st.A st.S
    some {
      A := st.A + a
      S := st.S + ds
      attShares := st.attShares + ds
      supplied := st.supplied + a
      withdrawn := st.withdrawn
    }
  | .withdrawByShares s =>
    if s ≤ st.attShares then
      let da := withdrawAssets s st.A st.S
      some {
        A := st.A - da
        S := st.S - s
        attShares := st.attShares - s
        supplied := st.supplied
        withdrawn := st.withdrawn + da
      }
    else none
  | .withdrawByAssets a =>
    let ds := withdrawSharesCeil a st.A st.S
    if a ≤ st.A ∧ ds ≤ st.attShares then
      some {
        A := st.A - a
        S := st.S - ds
        attShares := st.attShares - ds
        supplied := st.supplied
        withdrawn := st.withdrawn + a
      }
    else none

def runSupplyTrace (st : SupplyTraceState) : List SupplyOp → Option SupplyTraceState
  | [] => some st
  | op :: ops =>
    match applySupplyOp st op with
    | none => none
    | some st' => runSupplyTrace st' ops

def SupplyInv (A_init S_init : Nat) (st : SupplyTraceState) : Prop :=
  rateLe A_init S_init st.A st.S ∧
  st.A + st.withdrawn = A_init + st.supplied ∧
  st.S = S_init + st.attShares

theorem applySupplyOp_preserves_inv {A_init S_init : Nat}
    {st st' : SupplyTraceState} {op : SupplyOp}
    (hInv : SupplyInv A_init S_init st)
    (hStep : applySupplyOp st op = some st') :
    SupplyInv A_init S_init st' := by
  rcases hInv with ⟨hRate, hCons, hShares⟩
  cases op with
  | supply a =>
    simp only [applySupplyOp, Option.some.injEq] at hStep
    subst hStep
    refine ⟨rateLe_trans hRate (supply_rate_monotone a st.A st.S), ?_, ?_⟩
    · dsimp; omega
    · dsimp; omega
  | withdrawByShares s =>
    simp only [applySupplyOp] at hStep
    split at hStep
    next hs =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      have hsS : s ≤ st.S := by omega
      have hda : withdrawAssets s st.A st.S ≤ st.A := withdrawAssets_le_assets s st.A st.S hsS
      refine ⟨rateLe_trans hRate (withdraw_by_shares_rate_monotone s st.A st.S hsS), ?_, ?_⟩
      · dsimp; omega
      · dsimp; omega
    next => cases hStep
  | withdrawByAssets a =>
    simp only [applySupplyOp] at hStep
    split at hStep
    next h =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      have hdsS : withdrawSharesCeil a st.A st.S ≤ st.S := by omega
      refine ⟨rateLe_trans hRate (withdraw_by_assets_rate_monotone a st.A st.S h.1 hdsS), ?_, ?_⟩
      · dsimp; omega
      · dsimp; omega
    next => cases hStep

theorem runSupplyTrace_preserves_inv {A_init S_init : Nat}
    {ops : List SupplyOp} {st st' : SupplyTraceState}
    (hInv : SupplyInv A_init S_init st)
    (hRun : runSupplyTrace st ops = some st') :
    SupplyInv A_init S_init st' := by
  induction ops generalizing st with
  | nil =>
    simp only [runSupplyTrace, Option.some.injEq] at hRun
    subst hRun
    exact hInv
  | cons op ops ih =>
    simp only [runSupplyTrace] at hRun
    cases h : applySupplyOp st op with
    | none =>
      rw [h] at hRun
      cases hRun
    | some mid =>
      rw [h] at hRun
      exact ih (applySupplyOp_preserves_inv hInv h) hRun

/-- Headline Theorem 1: No rounding profit from any supply/withdraw trace.
    Honest + virtual shares `S_init + S0 > 0` remain untouched, and the attacker
    starts and ends with `0` shares. -/
theorem no_profit_from_rounding_supply (A_init S_init : Nat)
    (ops : List SupplyOp) (st' : SupplyTraceState)
    (hRun : runSupplyTrace ⟨A_init, S_init, 0, 0, 0⟩ ops = some st')
    (hExit : st'.attShares = 0) :
    st'.withdrawn ≤ st'.supplied := by
  have hInit : SupplyInv A_init S_init ⟨A_init, S_init, 0, 0, 0⟩ :=
    ⟨rateLe_refl A_init S_init, by dsimp, by dsimp⟩
  have ⟨hRate, hCons, hShares⟩ := runSupplyTrace_preserves_inv hInit hRun
  have hS : st'.S = S_init := by omega
  rw [hS] at hRate
  unfold rateLe at hRate
  have hA_eff : A_init + A0 ≤ st'.A + A0 :=
    Nat.le_of_mul_le_mul_right hRate (eff_shares_pos S_init)
  omega

/-! ### Multi-Step Borrow/Repay Trace & No-Profit Theorem -/

inductive BorrowOp where
  | borrow (amount : Nat)
  | repayByAssets (amount : Nat)
  | repayByShares (shares : Nat)
  deriving Repr, DecidableEq

structure BorrowTraceState where
  B : Nat
  Sb : Nat
  attDebtShares : Nat
  borrowed : Nat
  repaid : Nat
  deriving Repr, DecidableEq

def applyBorrowOp (st : BorrowTraceState) : BorrowOp → Option BorrowTraceState
  | .borrow a =>
    let dsb := borrowSharesCeil a st.B st.Sb
    some {
      B := st.B + a
      Sb := st.Sb + dsb
      attDebtShares := st.attDebtShares + dsb
      borrowed := st.borrowed + a
      repaid := st.repaid
    }
  | .repayByAssets a =>
    let dsb := repayAssets a st.B st.Sb
    if a ≤ st.B ∧ dsb ≤ st.attDebtShares then
      some {
        B := st.B - a
        Sb := st.Sb - dsb
        attDebtShares := st.attDebtShares - dsb
        borrowed := st.borrowed
        repaid := st.repaid + a
      }
    else none
  | .repayByShares sb =>
    let da := repaySharesCeil sb st.B st.Sb
    if sb ≤ st.attDebtShares ∧ da ≤ st.B then
      some {
        B := st.B - da
        Sb := st.Sb - sb
        attDebtShares := st.attDebtShares - sb
        borrowed := st.borrowed
        repaid := st.repaid + da
      }
    else none

def runBorrowTrace (st : BorrowTraceState) : List BorrowOp → Option BorrowTraceState
  | [] => some st
  | op :: ops =>
    match applyBorrowOp st op with
    | none => none
    | some st' => runBorrowTrace st' ops

def BorrowInv (B_init Sb_init : Nat) (st : BorrowTraceState) : Prop :=
  rateLe st.B st.Sb B_init Sb_init ∧
  st.B + st.repaid = B_init + st.borrowed ∧
  st.Sb = Sb_init + st.attDebtShares

theorem applyBorrowOp_preserves_inv {B_init Sb_init : Nat}
    {st st' : BorrowTraceState} {op : BorrowOp}
    (hInv : BorrowInv B_init Sb_init st)
    (hStep : applyBorrowOp st op = some st') :
    BorrowInv B_init Sb_init st' := by
  rcases hInv with ⟨hRate, hCons, hShares⟩
  cases op with
  | borrow a =>
    simp only [applyBorrowOp, Option.some.injEq] at hStep
    subst hStep
    refine ⟨rateLe_trans (borrow_rate_antitone a st.B st.Sb) hRate, ?_, ?_⟩
    · dsimp; omega
    · dsimp; omega
  | repayByAssets a =>
    simp only [applyBorrowOp] at hStep
    split at hStep
    next h =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      have hdsb : repayAssets a st.B st.Sb ≤ st.Sb := by omega
      refine ⟨rateLe_trans (repay_by_assets_rate_antitone a st.B st.Sb h.1 hdsb) hRate, ?_, ?_⟩
      · dsimp; omega
      · dsimp; omega
    next => cases hStep
  | repayByShares sb =>
    simp only [applyBorrowOp] at hStep
    split at hStep
    next h =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      have hsb : sb ≤ st.Sb := by omega
      refine ⟨rateLe_trans (repay_by_shares_rate_antitone sb st.B st.Sb hsb h.2) hRate, ?_, ?_⟩
      · dsimp; omega
      · dsimp; omega
    next => cases hStep

theorem runBorrowTrace_preserves_inv {B_init Sb_init : Nat}
    {ops : List BorrowOp} {st st' : BorrowTraceState}
    (hInv : BorrowInv B_init Sb_init st)
    (hRun : runBorrowTrace st ops = some st') :
    BorrowInv B_init Sb_init st' := by
  induction ops generalizing st with
  | nil =>
    simp only [runBorrowTrace, Option.some.injEq] at hRun
    subst hRun
    exact hInv
  | cons op ops ih =>
    simp only [runBorrowTrace] at hRun
    cases h : applyBorrowOp st op with
    | none =>
      rw [h] at hRun
      cases hRun
    | some mid =>
      rw [h] at hRun
      exact ih (applyBorrowOp_preserves_inv hInv h) hRun

/-- Headline Theorem 2: No rounding profit from any borrow/repay trace.
    Any attacker starting and ending with `0` debt shares must repay at least
    as much as they borrowed. -/
theorem no_profit_from_rounding_borrow (B_init Sb_init : Nat)
    (ops : List BorrowOp) (st' : BorrowTraceState)
    (hRun : runBorrowTrace ⟨B_init, Sb_init, 0, 0, 0⟩ ops = some st')
    (hExit : st'.attDebtShares = 0) :
    st'.borrowed ≤ st'.repaid := by
  have hInit : BorrowInv B_init Sb_init ⟨B_init, Sb_init, 0, 0, 0⟩ :=
    ⟨rateLe_refl B_init Sb_init, by dsimp, by dsimp⟩
  have ⟨hRate, hCons, hShares⟩ := runBorrowTrace_preserves_inv hInit hRun
  have hSb : st'.Sb = Sb_init := by omega
  rw [hSb] at hRate
  unfold rateLe at hRate
  have hB_eff : st'.B + A0 ≤ B_init + A0 :=
    Nat.le_of_mul_le_mul_right hRate (eff_shares_pos Sb_init)
  omega

/-! ### First-Depositor Inflation Attack Cost Bound -/

/-- Headline Theorem 3: Forcing victim deposit `V` to mint `0` shares against a
    single attacker share (`S = 1`) after donations `A = D0 + D1` requires
    `A + A0 > V * S0` (over `1,000,000 × V` in irrecoverable capital). -/
theorem first_depositor_inflation_cost (D0 D1 V : Nat)
    (hZero : supplyShares V (D0 + D1) 1 = 0) :
    (D0 + D1) + A0 > V * S0 := by
  unfold supplyShares at hZero
  have hlt : V * (1 + S0) < (D0 + D1) + A0 := by
    match Nat.lt_or_ge (V * (1 + S0)) ((D0 + D1) + A0) with
    | .inl h => exact h
    | .inr hle =>
      have hpos : 0 < V * (1 + S0) / ((D0 + D1) + A0) :=
        Nat.div_pos hle (eff_assets_pos (D0 + D1))
      omega
  have hvs : V * S0 ≤ V * (1 + S0) :=
    Nat.mul_le_mul_left V (by omega)
  omega

/-- Strengthened corollary: for any positive victim deposit `V ≥ 1`, `D0 + D1 ≥ V * S0`. -/
theorem first_depositor_inflation_donation_ge (D0 D1 V : Nat)
    (hV : 1 ≤ V)
    (hZero : supplyShares V (D0 + D1) 1 = 0) :
    D0 + D1 ≥ V * S0 := by
  unfold supplyShares at hZero
  have hlt : V * (1 + S0) < (D0 + D1) + A0 := by
    match Nat.lt_or_ge (V * (1 + S0)) ((D0 + D1) + A0) with
    | .inl h => exact h
    | .inr hle =>
      have hpos : 0 < V * (1 + S0) / ((D0 + D1) + A0) :=
        Nat.div_pos hle (eff_assets_pos (D0 + D1))
      omega
  have hexp : V * (1 + S0) = V + V * S0 := by
    rw [Nat.mul_add, Nat.mul_one]
  unfold A0 at hlt
  omega

/-! ### Directed Rounding & Liquidation Formulas (`OP_LIQ_EXEC`) -/

/-- Fixed-point WAD used by the liquidation fee/bonus formulas. -/
def WAD : Nat := 10 ^ 18

theorem WAD_pos : 0 < WAD := by decide

def mulDivFloor (x y z : Nat) : Nat := x * y / z

def mulDivCeil (x y z : Nat) : Nat := (x * y + z - 1) / z

/-- `toSharesFloor(assets, totalAssets, totalShares)` using virtual offsets. -/
def toSharesFloor (assets totalAssets totalShares : Nat) : Nat :=
  mulDivFloor assets (totalShares + S0) (totalAssets + A0)

/-- `toSharesCeil(assets, totalAssets, totalShares)` using virtual offsets. -/
def toSharesCeil (assets totalAssets totalShares : Nat) : Nat :=
  mulDivCeil assets (totalShares + S0) (totalAssets + A0)

/-- `toAssetsFloor(shares, totalAssets, totalShares)` using virtual offsets. -/
def toAssetsFloor (shares totalAssets totalShares : Nat) : Nat :=
  mulDivFloor shares (totalAssets + A0) (totalShares + S0)

/-- `toAssetsCeil(shares, totalAssets, totalShares)` using virtual offsets. -/
def toAssetsCeil (shares totalAssets totalShares : Nat) : Nat :=
  mulDivCeil shares (totalAssets + A0) (totalShares + S0)

/-- `valueInWad(amount, priceWad, 10^decimals)` = floor(`amount * price / 10^dec`). -/
def valueInWad (amount priceWad decimalsPow : Nat) : Nat :=
  mulDivFloor amount priceWad decimalsPow

/-- Exact on-chain `maxDebtPaidByCol`:
    `mulDivCeil(mulDivFloor(colValWad, WAD, lifWad), loanScale, loanPriceHighWad)`. -/
def maxDebtPaidByCol
    (colValWad lifWad loanScale loanPriceHighWad : Nat) : Nat :=
  mulDivCeil (mulDivFloor colValWad WAD lifWad) loanScale loanPriceHighWad

/-- On-chain collateral-seizure asset chain from `candRepay`:
    `repayValWad → seizeValWad → candSeizeAmt`. -/
def candSeizeAmt
    (candRepay loanPriceHighWad loanDecimalsPow lifWad
     colScale colPriceLowWad : Nat) : Nat :=
  mulDivFloor
    (mulDivFloor
      (mulDivFloor candRepay loanPriceHighWad loanDecimalsPow)
      lifWad WAD)
    colScale colPriceLowWad

/-- Exact on-chain `candSeizeCs = toSharesCeil(candSeizeAmt, totalCol, totalColShares)`. -/
def seizeCs
    (candRepay loanPriceHighWad loanDecimalsPow lifWad
     colScale colPriceLowWad totalCol totalColShares : Nat) : Nat :=
  toSharesCeil
    (candSeizeAmt candRepay loanPriceHighWad loanDecimalsPow
      lifWad colScale colPriceLowWad)
    totalCol totalColShares

/-- Insolvency dust fix: `seizeCs_capped = min(seizeCs, colShares)`. -/
def seizeCs_capped (seizeShares colShares : Nat) : Nat :=
  min seizeShares colShares

def bonusCol (seizeAmt repayInCol : Nat) : Nat :=
  seizeAmt - repayInCol

def feeCol (bonus phiLiqWad : Nat) : Nat :=
  mulDivFloor bonus phiLiqWad WAD

theorem mulDivFloor_mul_le (x y z : Nat) :
    mulDivFloor x y z * z ≤ x * y := by
  unfold mulDivFloor
  rw [Nat.mul_comm]
  exact Nat.mul_div_le (x * y) z

theorem mulDivCeil_covers (x y z : Nat) (hz : 0 < z) :
    x * y ≤ mulDivCeil x y z * z := by
  unfold mulDivCeil
  have h := le_mul_ceil_div (x * y) z hz
  rwa [Nat.mul_comm z ((x * y + z - 1) / z)] at h

theorem mulDivCeil_mul_lt (x y z : Nat) (hz : 0 < z) :
    mulDivCeil x y z * z < x * y + z := by
  unfold mulDivCeil
  have hle : ((x * y + z - 1) / z) * z ≤ x * y + z - 1 := by
    rw [Nat.mul_comm]
    exact Nat.mul_div_le (x * y + z - 1) z
  omega

theorem mulDivFloor_le_mulDivCeil (x y z : Nat) (hz : 0 < z) :
    mulDivFloor x y z ≤ mulDivCeil x y z := by
  unfold mulDivFloor mulDivCeil
  exact Nat.div_le_div_right (by omega : x * y ≤ x * y + z - 1)

theorem mulDivCeil_le_floor_add_one (x y z : Nat) (hz : 0 < z) :
    mulDivCeil x y z ≤ mulDivFloor x y z + 1 := by
  unfold mulDivFloor mulDivCeil
  have hdiv : (x * y / z) * z + x * y % z = x * y := by
    have h := Nat.div_add_mod (x * y) z
    rwa [Nat.mul_comm z (x * y / z)] at h
  have hrem : x * y % z < z := Nat.mod_lt (x * y) hz
  rw [Nat.div_le_iff_le_mul hz]
  have hrew : (x * y / z + 1) * z + z - 1 = (x * y / z) * z + z + z - 1 := by
    rw [Nat.add_mul, Nat.one_mul]
  rw [hrew]
  omega

theorem toSharesCeil_covers (assets totalAssets totalShares : Nat) :
    assets * (totalShares + S0) ≤
      toSharesCeil assets totalAssets totalShares * (totalAssets + A0) := by
  unfold toSharesCeil mulDivCeil
  have h := le_mul_ceil_div
    (assets * (totalShares + S0)) (totalAssets + A0) (eff_assets_pos totalAssets)
  rwa [Nat.mul_comm (totalAssets + A0)] at h

theorem toSharesFloor_le_ceil (assets totalAssets totalShares : Nat) :
    toSharesFloor assets totalAssets totalShares ≤
      toSharesCeil assets totalAssets totalShares := by
  unfold toSharesFloor toSharesCeil
  exact mulDivFloor_le_mulDivCeil _ _ _ (eff_assets_pos totalAssets)

theorem toSharesCeil_le_floor_add_one (assets totalAssets totalShares : Nat) :
    toSharesCeil assets totalAssets totalShares ≤
      toSharesFloor assets totalAssets totalShares + 1 := by
  unfold toSharesFloor toSharesCeil
  exact mulDivCeil_le_floor_add_one _ _ _ (eff_assets_pos totalAssets)

/-- Directed ceiling rounding for `maxDebtPaidByCol`: the ceil result covers the
    floored collateral value times `loanScale`, stays strictly within one
    `loanPriceHighWad` quantum above it, and dominates the floor result. -/
theorem maxDebtPaidByCol_rounding_bounds
    (colValWad lifWad loanScale loanPriceHighWad : Nat)
    (hPrice : 0 < loanPriceHighWad) :
    mulDivFloor colValWad WAD lifWad * loanScale ≤
        maxDebtPaidByCol colValWad lifWad loanScale loanPriceHighWad * loanPriceHighWad ∧
    maxDebtPaidByCol colValWad lifWad loanScale loanPriceHighWad * loanPriceHighWad <
        mulDivFloor colValWad WAD lifWad * loanScale + loanPriceHighWad ∧
    mulDivFloor (mulDivFloor colValWad WAD lifWad) loanScale loanPriceHighWad ≤
        maxDebtPaidByCol colValWad lifWad loanScale loanPriceHighWad := by
  unfold maxDebtPaidByCol
  refine ⟨?_, ?_, ?_⟩
  · exact mulDivCeil_covers _ _ _ hPrice
  · exact mulDivCeil_mul_lt _ _ _ hPrice
  · exact mulDivFloor_le_mulDivCeil _ _ _ hPrice

/-- Directed `toSharesCeil` rounding for `seizeCs`: it covers `candSeizeAmt` in
    effective-share units, and differs from floor by at most one share. -/
theorem seizeCs_rounding_bounds
    (candRepay loanPriceHighWad loanDecimalsPow lifWad
     colScale colPriceLowWad totalCol totalColShares : Nat) :
    candSeizeAmt candRepay loanPriceHighWad loanDecimalsPow
        lifWad colScale colPriceLowWad * (totalColShares + S0) ≤
      seizeCs candRepay loanPriceHighWad loanDecimalsPow
        lifWad colScale colPriceLowWad totalCol totalColShares * (totalCol + A0) ∧
    toSharesFloor
        (candSeizeAmt candRepay loanPriceHighWad loanDecimalsPow
          lifWad colScale colPriceLowWad) totalCol totalColShares ≤
      seizeCs candRepay loanPriceHighWad loanDecimalsPow
        lifWad colScale colPriceLowWad totalCol totalColShares ∧
    seizeCs candRepay loanPriceHighWad loanDecimalsPow
        lifWad colScale colPriceLowWad totalCol totalColShares ≤
      toSharesFloor
        (candSeizeAmt candRepay loanPriceHighWad loanDecimalsPow
          lifWad colScale colPriceLowWad) totalCol totalColShares + 1 := by
  unfold seizeCs
  refine ⟨?_, ?_, ?_⟩
  · exact toSharesCeil_covers _ totalCol totalColShares
  · exact toSharesFloor_le_ceil _ totalCol totalColShares
  · exact toSharesCeil_le_floor_add_one _ totalCol totalColShares

theorem seizeCs_capped_eq_min (seizeShares colShares : Nat) :
    seizeCs_capped seizeShares colShares = min seizeShares colShares := rfl

theorem seizeCs_capped_le_colShares (seizeShares colShares : Nat) :
    seizeCs_capped seizeShares colShares ≤ colShares :=
  Nat.min_le_right _ _

theorem seizeCs_capped_le_seizeCs (seizeShares colShares : Nat) :
    seizeCs_capped seizeShares colShares ≤ seizeShares :=
  Nat.min_le_left _ _

theorem seizeCs_capped_eq_left {seizeShares colShares : Nat}
    (h : seizeShares ≤ colShares) :
    seizeCs_capped seizeShares colShares = seizeShares :=
  Nat.min_eq_left h

theorem seizeCs_capped_eq_right {seizeShares colShares : Nat}
    (h : colShares ≤ seizeShares) :
    seizeCs_capped seizeShares colShares = colShares :=
  Nat.min_eq_right h

/-- Protocol liquidation fee is bounded by the bonus from which it is cut. -/
theorem feeCol_le_bonusCol {bonus phiLiqWad : Nat} (hPhi : phiLiqWad ≤ WAD) :
    feeCol bonus phiLiqWad ≤ bonus := by
  unfold feeCol mulDivFloor
  have hmul : bonus * phiLiqWad ≤ bonus * WAD := Nat.mul_le_mul_left bonus hPhi
  calc bonus * phiLiqWad / WAD
      ≤ bonus * WAD / WAD := Nat.div_le_div_right hmul
    _ = bonus := Nat.mul_div_cancel bonus WAD_pos

/-- Repaid-in-collateral value plus protocol fee never exceeds the seized amount. -/
theorem liquidation_fee_cut_bounded {seizeAmt repayInCol phiLiqWad : Nat}
    (hRepay : repayInCol ≤ seizeAmt) (hPhi : phiLiqWad ≤ WAD) :
    repayInCol + feeCol (bonusCol seizeAmt repayInCol) phiLiqWad ≤ seizeAmt := by
  have hFee := feeCol_le_bonusCol (bonus := seizeAmt - repayInCol) hPhi
  unfold bonusCol at hFee ⊢
  omega

theorem liquidation_remaining_plus_seized (colShares seizeShares : Nat) :
    (colShares - seizeCs_capped seizeShares colShares) +
      seizeCs_capped seizeShares colShares = colShares :=
  Nat.sub_add_cancel (seizeCs_capped_le_colShares seizeShares colShares)

theorem liquidation_remaining_collateral_nonneg (colShares seizeShares : Nat) :
    colShares - seizeCs_capped seizeShares colShares ≤ colShares ∧
    colShares ≤ (colShares - seizeCs_capped seizeShares colShares) +
      seizeCs_capped seizeShares colShares := by
  refine ⟨Nat.sub_le _ _, ?_⟩
  rw [liquidation_remaining_plus_seized]
  exact Nat.le_refl _

theorem toAssetsFloor_mono {s1 s2 totalCol totalColShares : Nat}
    (h : s1 ≤ s2) :
    toAssetsFloor s1 totalCol totalColShares ≤
      toAssetsFloor s2 totalCol totalColShares := by
  unfold toAssetsFloor mulDivFloor
  exact Nat.div_le_div_right (Nat.mul_le_mul_right (totalCol + A0) h)

theorem mulDivFloor_add_le_div (x y z : Nat) (hz : 0 < z) :
    x / z + y / z ≤ (x + y) / z := by
  rw [Nat.le_div_iff_mul_le hz]
  rw [Nat.add_mul]
  have hx : (x / z) * z ≤ x := by
    rw [Nat.mul_comm]
    exact Nat.mul_div_le x z
  have hy : (y / z) * z ≤ y := by
    rw [Nat.mul_comm]
    exact Nat.mul_div_le y z
  exact Nat.add_le_add hx hy

theorem toAssetsFloor_remaining_add_seized_le
    (remaining seized totalCol totalColShares : Nat) :
    toAssetsFloor remaining totalCol totalColShares +
        toAssetsFloor seized totalCol totalColShares ≤
      toAssetsFloor (remaining + seized) totalCol totalColShares := by
  unfold toAssetsFloor mulDivFloor
  have hden : 0 < totalColShares + S0 := eff_shares_pos totalColShares
  have hAdd := mulDivFloor_add_le_div
    (remaining * (totalCol + A0)) (seized * (totalCol + A0))
    (totalColShares + S0) hden
  have hsum : remaining * (totalCol + A0) + seized * (totalCol + A0) =
      (remaining + seized) * (totalCol + A0) := by
    rw [Nat.add_mul]
  rwa [hsum] at hAdd

theorem liquidation_seized_value_le_collateral
    (colShares seizeShares totalCol totalColShares : Nat) :
    toAssetsFloor (seizeCs_capped seizeShares colShares) totalCol totalColShares ≤
      toAssetsFloor colShares totalCol totalColShares :=
  toAssetsFloor_mono (seizeCs_capped_le_colShares seizeShares colShares)

/-- Floor-rounded value conservation: remaining-share value plus seized-share value
    never exceeds the pre-liquidation value of all shares. -/
theorem liquidation_remaining_value_conservation
    (colShares seizeShares totalCol totalColShares : Nat) :
    toAssetsFloor (colShares - seizeCs_capped seizeShares colShares)
        totalCol totalColShares +
      toAssetsFloor (seizeCs_capped seizeShares colShares)
        totalCol totalColShares ≤
      toAssetsFloor colShares totalCol totalColShares := by
  have hEq := liquidation_remaining_plus_seized colShares seizeShares
  calc toAssetsFloor (colShares - seizeCs_capped seizeShares colShares)
          totalCol totalColShares +
        toAssetsFloor (seizeCs_capped seizeShares colShares) totalCol totalColShares
      ≤ toAssetsFloor ((colShares - seizeCs_capped seizeShares colShares) +
          seizeCs_capped seizeShares colShares) totalCol totalColShares :=
        toAssetsFloor_remaining_add_seized_le _ _ totalCol totalColShares
    _ = toAssetsFloor colShares totalCol totalColShares := by rw [hEq]

/-- Headline liquidation bound bundle: capped seizure shares, non-negative remaining
    collateral, floor-rounded value conservation, and bounded protocol fee cut. -/
theorem liquidation_bounded_value_conservation
    (colShares seizeShares totalCol totalColShares repayInCol phiLiqWad : Nat)
    (hRepay :
      repayInCol ≤
        toAssetsFloor (seizeCs_capped seizeShares colShares) totalCol totalColShares)
    (hPhi : phiLiqWad ≤ WAD) :
    let capped := seizeCs_capped seizeShares colShares
    let seizedAssets := toAssetsFloor capped totalCol totalColShares
    capped ≤ colShares ∧
    seizedAssets ≤ toAssetsFloor colShares totalCol totalColShares ∧
    (colShares - capped) + capped = colShares ∧
    toAssetsFloor (colShares - capped) totalCol totalColShares + seizedAssets ≤
      toAssetsFloor colShares totalCol totalColShares ∧
    repayInCol + feeCol (bonusCol seizedAssets repayInCol) phiLiqWad ≤ seizedAssets ∧
    feeCol (bonusCol seizedAssets repayInCol) phiLiqWad ≤
      bonusCol seizedAssets repayInCol := by
  dsimp only
  refine ⟨seizeCs_capped_le_colShares seizeShares colShares,
          liquidation_seized_value_le_collateral colShares seizeShares totalCol totalColShares,
          liquidation_remaining_plus_seized colShares seizeShares, ?_, ?_, ?_⟩
  · exact liquidation_remaining_value_conservation colShares seizeShares totalCol totalColShares
  · exact liquidation_fee_cut_bounded hRepay hPhi
  · exact feeCol_le_bonusCol hPhi

end AegisFormal.Rounding
