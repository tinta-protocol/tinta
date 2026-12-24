import AegisFormal.AsyncFSM

/-!
# Aegis TON-PQ Formal Verification — Upgrade / Sunset / wTON / Oracle Guards

Covers four security-critical surfaces without Mathlib:

1. **Guarded TVL caps & `sunsetMode` safety**:
   - Supply/collateral deposits blocked by a nonzero cap or by `sunsetMode`
     leave `S_total`, `C_total`, and `B_total` unchanged and credit a clean refund,
     preserving `GlobalInvariant` and `GeneralizedGlobalInvariant`.
   - During `sunsetMode`, Supply, Deposit Collateral, and Borrow are rejected while
     Repay, Withdraw, Liquidate, and Emergency Exit remain enabled, preserve
     generalized solvency `B_total ≤ S_total + R_reserve`, and never increase
     `B_total`.
   - A separate full-gate model (`gateAllows`) captures oracle freshness, HF,
     EWMA circuit breaker, pause/halted state, and sunset flags, and proves that
     sunset never adds a new block on Repay, Withdraw, Liquidate, or Emergency Exit.

2. **Immutable V1 → V2 `ProtocolRegistry` upgrade & migration conservation**:
   - A timelocked registry mapping `(marketId, version)` to
     `RegistryEntry(poolId, status, successor, codeHash)` with zero code-hash
     mutation of existing pools.
   - Upgrading V1 → V2 keeps V1's `codeHash` untouched, marks V1 `Sunset` with
     `successor = V2`, registers V2 `Active`, and conserves user assets across a
     V1-withdraw → V2-deposit migration with zero admin seizure.
   - A concrete mutable-code backdoor counterexample shows how arbitrary code
     replacement can seize user assets and break exit conservation.
   - An extended multi-version registry model tracks `versions`, `latest`
     (`activeVersion`, `hasSunset`, `sunsetVersion`), globally unique
     `usedPools`, `processedOps`, statuses, and `migrationDeadline`, with
     single-active, global-pool-uniqueness, sunset-before-next-upgrade, future
     deadline, and replay-rejection theorems.

3. **`wTON` 1:1 native TON backing conservation**:
   - `wrap`, `burn`, and the legacy `sweepExcess` transition preserve
     `backingTon ≥ totalSupply + minReserve`, inductively across every reachable
     operation trace.
   - `wton_master.tolk` has no arbitrary `sweepExcess` operation; real fee-bounded
     wrap, top-up, burn-reserve, mint-bounce refund, and burn-bounce restoration
     paths are modeled with per-wallet balance accounting.

4. **Oracle price-jump circuit breaker, liquidation/emergency-exit liveness & caps**:
   - Crash and spike outside the configured basis-point band are rejected for
     risk-increasing borrow, including a concrete 2000× crash example, and the
     rejected borrow leaves anchors unchanged.
   - A fresh valid signed dual-oracle proof keeps `SUBOP_LIQUIDATE` live and
     advancing anchors regardless of crash/spike magnitude; emergency exit
     bypasses `maxSingleWithdraw` and the price-jump band while preserving
     generalized solvency.
   - Hard per-transaction borrow and withdraw caps bound single-transaction
     outflow independently of EWMA window lag.
-/

namespace AegisFormal.UpgradeSafety

open AegisFormal.AsyncFSM
open Classical

/-! ## 1. Guarded TVL Caps & `sunsetMode` Safety -/

/-- Per-market cap and sunset configuration. A cap of `0` means unlimited. -/
structure CapConfig where
  maxSupplyCap : Nat
  maxColCap : Nat
  sunsetMode : Bool
  deriving Repr, DecidableEq

/-- A positive cap is exceeded when the post-deposit total would exceed it. -/
def capExceeded (cap total amount : Nat) : Prop :=
  cap > 0 ∧ total + amount > cap

/-- Supply is blocked by sunset mode or by the supply cap. -/
def supplyBlocked (cfg : CapConfig) (s : SystemState) (amount : Nat) : Prop :=
  cfg.sunsetMode = true ∨ capExceeded cfg.maxSupplyCap s.S_total amount

/-- Collateral deposit is blocked by sunset mode or by the collateral cap. -/
def colDepositBlocked (cfg : CapConfig) (s : SystemState) (amount : Nat) : Prop :=
  cfg.sunsetMode = true ∨ capExceeded cfg.maxColCap s.C_total amount

instance instDecidableCapExceeded (cap total amount : Nat) :
    Decidable (capExceeded cap total amount) := by
  unfold capExceeded
  infer_instance

instance instDecidableSupplyBlocked (cfg : CapConfig) (s : SystemState) (amount : Nat) :
    Decidable (supplyBlocked cfg s amount) := by
  unfold supplyBlocked
  infer_instance

instance instDecidableColDepositBlocked (cfg : CapConfig) (s : SystemState) (amount : Nat) :
    Decidable (colDepositBlocked cfg s amount) := by
  unfold colDepositBlocked
  infer_instance

/-- Guarded supply transition. Blocked attempts leave `S_total`, `C_total`, and
    `B_total` unchanged and credit the full incoming amount to `refund_L`. -/
def guardedSupply (cfg : CapConfig) (s : SystemState) (amount shares : Nat) : Option SystemState :=
  if supplyBlocked cfg s amount ∨ shares = 0 then
    some { s with
      actual_L := s.actual_L + amount
      refund_L := s.refund_L + amount }
  else
    some { s with
      actual_L := s.actual_L + amount
      S_total := s.S_total + amount
      S_shares := s.S_shares + shares }

/-- Guarded collateral deposit transition. Blocked attempts leave `S_total`,
    `C_total`, and `B_total` unchanged and credit the full incoming amount to
    `refund_C`. -/
def guardedColDeposit (cfg : CapConfig) (s : SystemState) (amount shares : Nat) : Option SystemState :=
  if colDepositBlocked cfg s amount ∨ shares = 0 then
    some { s with
      actual_C := s.actual_C + amount
      refund_C := s.refund_C + amount }
  else
    some { s with
      actual_C := s.actual_C + amount
      C_total := s.C_total + amount
      C_shares := s.C_shares + shares }

theorem guarded_supply_preserves_global_invariant
    (cfg : CapConfig) (s s' : SystemState) (amount shares : Nat)
    (hInv : GlobalInvariant s)
    (hStep : guardedSupply cfg s amount shares = some s') :
    GlobalInvariant s' := by
  unfold guardedSupply at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    rcases hInv with ⟨hSolv, hGross, hCashL, hCashC, hCol, hSup, hDebt, hEsc⟩
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (try dsimp at *) <;> omega
  · simp only [Option.some.injEq] at hStep
    subst hStep
    rcases hInv with ⟨hSolv, hGross, hCashL, hCashC, hCol, hSup, hDebt, hEsc⟩
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (try dsimp at *) <;> omega

theorem guarded_supply_preserves_generalized_invariant
    (cfg : CapConfig) (s s' : SystemState) (amount shares : Nat)
    (hInv : GeneralizedGlobalInvariant s)
    (hStep : guardedSupply cfg s amount shares = some s') :
    GeneralizedGlobalInvariant s' := by
  unfold guardedSupply at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    rcases hInv with ⟨hSolv, hLin, hCashC, hCol, hSup, hDebt, hEsc⟩
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (try dsimp at *) <;>
      simp only [LinearCashLCoverage] at * <;> omega
  · simp only [Option.some.injEq] at hStep
    subst hStep
    rcases hInv with ⟨hSolv, hLin, hCashC, hCol, hSup, hDebt, hEsc⟩
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (try dsimp at *) <;>
      simp only [LinearCashLCoverage] at * <;> omega

theorem guarded_col_deposit_preserves_global_invariant
    (cfg : CapConfig) (s s' : SystemState) (amount shares : Nat)
    (hInv : GlobalInvariant s)
    (hStep : guardedColDeposit cfg s amount shares = some s') :
    GlobalInvariant s' := by
  unfold guardedColDeposit at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    rcases hInv with ⟨hSolv, hGross, hCashL, hCashC, hCol, hSup, hDebt, hEsc⟩
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (try dsimp at *) <;> omega
  · simp only [Option.some.injEq] at hStep
    subst hStep
    rcases hInv with ⟨hSolv, hGross, hCashL, hCashC, hCol, hSup, hDebt, hEsc⟩
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (try dsimp at *) <;> omega

theorem guarded_col_deposit_preserves_generalized_invariant
    (cfg : CapConfig) (s s' : SystemState) (amount shares : Nat)
    (hInv : GeneralizedGlobalInvariant s)
    (hStep : guardedColDeposit cfg s amount shares = some s') :
    GeneralizedGlobalInvariant s' := by
  unfold guardedColDeposit at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    rcases hInv with ⟨hSolv, hLin, hCashC, hCol, hSup, hDebt, hEsc⟩
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (try dsimp at *) <;>
      simp only [LinearCashLCoverage] at * <;> omega
  · simp only [Option.some.injEq] at hStep
    subst hStep
    rcases hInv with ⟨hSolv, hLin, hCashC, hCol, hSup, hDebt, hEsc⟩
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (try dsimp at *) <;>
      simp only [LinearCashLCoverage] at * <;> omega

theorem supply_blocked_leaves_totals_unchanged_and_refunds
    (cfg : CapConfig) (s : SystemState) (amount shares : Nat)
    (hBlocked : supplyBlocked cfg s amount) :
    ∃ s', guardedSupply cfg s amount shares = some s' ∧
      s'.S_total = s.S_total ∧
      s'.C_total = s.C_total ∧
      s'.B_total = s.B_total ∧
      s'.refund_L = s.refund_L + amount := by
  refine ⟨{ s with
      actual_L := s.actual_L + amount
      refund_L := s.refund_L + amount }, ?_, rfl, rfl, rfl, rfl⟩
  unfold guardedSupply
  rw [ite_eq_left (Or.inl hBlocked)]

theorem col_deposit_blocked_leaves_totals_unchanged_and_refunds
    (cfg : CapConfig) (s : SystemState) (amount shares : Nat)
    (hBlocked : colDepositBlocked cfg s amount) :
    ∃ s', guardedColDeposit cfg s amount shares = some s' ∧
      s'.S_total = s.S_total ∧
      s'.C_total = s.C_total ∧
      s'.B_total = s.B_total ∧
      s'.refund_C = s.refund_C + amount := by
  refine ⟨{ s with
      actual_C := s.actual_C + amount
      refund_C := s.refund_C + amount }, ?_, rfl, rfl, rfl, rfl⟩
  unfold guardedColDeposit
  rw [ite_eq_left (Or.inl hBlocked)]

/-- Borrow is rejected during sunset mode and otherwise requires free liquidity. -/
def borrowOp (cfg : CapConfig) (s : SystemState) (amount debtShares : Nat) : Option SystemState :=
  if cfg.sunsetMode = true then
    none
  else if amount ≤ s.S_total - s.B_total then
    some { s with
      B_total := s.B_total + amount
      B_shares := s.B_shares + debtShares }
  else none

/-- Debt repayment remains available in sunset mode. -/
def repayOp (s : SystemState) (amount debtShares : Nat) : Option SystemState :=
  if amount ≤ s.B_total ∧ debtShares ≤ s.B_shares then
    some { s with
      B_total := s.B_total - amount
      B_shares := s.B_shares - debtShares }
  else none

/-- Supply withdrawal remains available in sunset mode when backed by free liquidity. -/
def withdrawSupplyOp (s : SystemState) (amount shares : Nat) : Option SystemState :=
  if shares ≤ s.S_shares ∧ amount ≤ s.S_total - s.B_total then
    some { s with
      S_total := s.S_total - amount
      S_shares := s.S_shares - shares }
  else none

/-- Collateral withdrawal remains available in sunset mode. -/
def withdrawColOp (s : SystemState) (amount shares : Nat) : Option SystemState :=
  if shares ≤ s.C_shares ∧ amount ≤ s.C_total then
    some { s with
      C_total := s.C_total - amount
      C_shares := s.C_shares - shares }
  else none

/-- Liquidation remains available in sunset mode; it repays debt and seizes collateral. -/
def liquidateOp (s : SystemState) (repayAmount debtShares colSeize : Nat) : Option SystemState :=
  if repayAmount ≤ s.B_total ∧ debtShares ≤ s.B_shares ∧ colSeize ≤ s.C_total then
    some { s with
      B_total := s.B_total - repayAmount
      B_shares := s.B_shares - debtShares
      C_total := s.C_total - colSeize }
  else none

/-- Emergency exit remains available in sunset mode: repay debt, withdraw free supply,
    and withdraw collateral in one transition. -/
def emergencyExitOp
    (s : SystemState) (repayAmount debtShares withdrawSupplyAmt withdrawShares
      colWithdraw colShares : Nat) : Option SystemState :=
  if repayAmount ≤ s.B_total ∧
     debtShares ≤ s.B_shares ∧
     withdrawSupplyAmt ≤ s.S_total - s.B_total ∧
     withdrawShares ≤ s.S_shares ∧
     colWithdraw ≤ s.C_total ∧
     colShares ≤ s.C_shares then
    some { s with
      B_total := s.B_total - repayAmount
      B_shares := s.B_shares - debtShares
      S_total := s.S_total - withdrawSupplyAmt
      S_shares := s.S_shares - withdrawShares
      C_total := s.C_total - colWithdraw
      C_shares := s.C_shares - colShares }
  else none

/-- Operations available to a user or liquidator. -/
inductive Action where
  | supply (amount shares : Nat)
  | depositCol (amount shares : Nat)
  | borrow (amount debtShares : Nat)
  | repay (amount debtShares : Nat)
  | withdrawSupply (amount shares : Nat)
  | withdrawCol (amount shares : Nat)
  | liquidate (repayAmount debtShares colSeize : Nat)
  | emergencyExit
      (repayAmount debtShares withdrawSupplyAmt withdrawShares colWithdraw colShares : Nat)
  deriving Repr, DecidableEq

/-- Dispatch under the market's caps and sunset configuration. -/
def applyAction (cfg : CapConfig) (s : SystemState) : Action → Option SystemState
  | .supply amount shares => guardedSupply cfg s amount shares
  | .depositCol amount shares => guardedColDeposit cfg s amount shares
  | .borrow amount debtShares => borrowOp cfg s amount debtShares
  | .repay amount debtShares => repayOp s amount debtShares
  | .withdrawSupply amount shares => withdrawSupplyOp s amount shares
  | .withdrawCol amount shares => withdrawColOp s amount shares
  | .liquidate repayAmount debtShares colSeize =>
      liquidateOp s repayAmount debtShares colSeize
  | .emergencyExit repayAmount debtShares withdrawSupplyAmt withdrawShares
      colWithdraw colShares =>
      emergencyExitOp s repayAmount debtShares withdrawSupplyAmt withdrawShares
        colWithdraw colShares

theorem repay_op_preserves_generalized_solvency_and_debt
    {s s' : SystemState} {amount debtShares : Nat}
    (hSolv : GeneralizedSolvency s)
    (hStep : repayOp s amount debtShares = some s') :
    GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total := by
  unfold repayOp at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    unfold GeneralizedSolvency at *
    dsimp
    omega
  · cases hStep

theorem withdraw_supply_op_preserves_generalized_solvency_and_debt
    {s s' : SystemState} {amount shares : Nat}
    (hSolv : GeneralizedSolvency s)
    (hStep : withdrawSupplyOp s amount shares = some s') :
    GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total := by
  unfold withdrawSupplyOp at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    unfold GeneralizedSolvency at *
    dsimp
    omega
  · cases hStep

theorem withdraw_col_op_preserves_generalized_solvency_and_debt
    {s s' : SystemState} {amount shares : Nat}
    (hSolv : GeneralizedSolvency s)
    (hStep : withdrawColOp s amount shares = some s') :
    GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total := by
  unfold withdrawColOp at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    unfold GeneralizedSolvency at *
    dsimp
    omega
  · cases hStep

theorem liquidate_op_preserves_generalized_solvency_and_debt
    {s s' : SystemState} {repayAmount debtShares colSeize : Nat}
    (hSolv : GeneralizedSolvency s)
    (hStep : liquidateOp s repayAmount debtShares colSeize = some s') :
    GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total := by
  unfold liquidateOp at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    unfold GeneralizedSolvency at *
    dsimp
    omega
  · cases hStep

theorem emergency_exit_op_preserves_generalized_solvency_and_debt
    {s s' : SystemState}
    {repayAmount debtShares withdrawSupplyAmt withdrawShares colWithdraw colShares : Nat}
    (hSolv : GeneralizedSolvency s)
    (hStep : emergencyExitOp s repayAmount debtShares withdrawSupplyAmt
      withdrawShares colWithdraw colShares = some s') :
    GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total := by
  unfold emergencyExitOp at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    unfold GeneralizedSolvency at *
    dsimp
    omega
  · cases hStep

theorem sunset_blocks_supply_deposit_and_borrow
    (cfg : CapConfig) (hSunset : cfg.sunsetMode = true)
    (s : SystemState) (amount shares debtShares : Nat) :
    (∃ s', applyAction cfg s (.supply amount shares) = some s' ∧
      s'.S_total = s.S_total ∧ s'.C_total = s.C_total ∧
      s'.B_total = s.B_total ∧ s'.refund_L = s.refund_L + amount) ∧
    (∃ s', applyAction cfg s (.depositCol amount shares) = some s' ∧
      s'.S_total = s.S_total ∧ s'.C_total = s.C_total ∧
      s'.B_total = s.B_total ∧ s'.refund_C = s.refund_C + amount) ∧
    applyAction cfg s (.borrow amount debtShares) = none := by
  refine ⟨?_, ?_, ?_⟩
  · obtain ⟨s', hStep, hS, hC, hB, hRef⟩ :=
      supply_blocked_leaves_totals_unchanged_and_refunds cfg s amount shares (Or.inl hSunset)
    exact ⟨s', by simpa [applyAction] using hStep, hS, hC, hB, hRef⟩
  · obtain ⟨s', hStep, hS, hC, hB, hRef⟩ :=
      col_deposit_blocked_leaves_totals_unchanged_and_refunds cfg s amount shares (Or.inl hSunset)
    exact ⟨s', by simpa [applyAction] using hStep, hS, hC, hB, hRef⟩
  · simp [applyAction, borrowOp, hSunset]

/-- Cap/sunset-only model theorem: this idealized statement assumes the core ledger
    bounds are the only gates. Full protocol gates (oracle freshness, HF, EWMA CB,
    pause/halted state, and sunset) are modeled by `gateAllows` and
    `sunset_never_adds_block_on_exit_ops` below. -/
theorem sunset_enabled_ops_remain_enabled_and_safe
    (cfg : CapConfig) (_hSunset : cfg.sunsetMode = true)
    (s : SystemState) (hSolv : GeneralizedSolvency s) :
    (∀ amount debtShares, amount ≤ s.B_total → debtShares ≤ s.B_shares →
      ∃ s', applyAction cfg s (.repay amount debtShares) = some s' ∧
        GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total) ∧
    (∀ amount shares, shares ≤ s.S_shares → amount ≤ s.S_total - s.B_total →
      ∃ s', applyAction cfg s (.withdrawSupply amount shares) = some s' ∧
        GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total) ∧
    (∀ amount shares, shares ≤ s.C_shares → amount ≤ s.C_total →
      ∃ s', applyAction cfg s (.withdrawCol amount shares) = some s' ∧
        GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total) ∧
    (∀ repayAmount debtShares colSeize,
      repayAmount ≤ s.B_total → debtShares ≤ s.B_shares → colSeize ≤ s.C_total →
      ∃ s', applyAction cfg s (.liquidate repayAmount debtShares colSeize) = some s' ∧
        GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total) ∧
    (∀ repayAmount debtShares withdrawSupplyAmt withdrawShares colWithdraw colShares,
      repayAmount ≤ s.B_total →
      debtShares ≤ s.B_shares →
      withdrawSupplyAmt ≤ s.S_total - s.B_total →
      withdrawShares ≤ s.S_shares →
      colWithdraw ≤ s.C_total →
      colShares ≤ s.C_shares →
      ∃ s', applyAction cfg s (.emergencyExit repayAmount debtShares
          withdrawSupplyAmt withdrawShares colWithdraw colShares) = some s' ∧
        GeneralizedSolvency s' ∧ s'.B_total ≤ s.B_total) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro amount debtShares hAmt hShares
    have hStep : repayOp s amount debtShares =
        some { s with
          B_total := s.B_total - amount
          B_shares := s.B_shares - debtShares } := by
      simp [repayOp, hAmt, hShares]
    have hSafe := repay_op_preserves_generalized_solvency_and_debt hSolv hStep
    exact ⟨_, by simpa [applyAction] using hStep, hSafe.1, hSafe.2⟩
  · intro amount shares hShares hAmt
    have hStep : withdrawSupplyOp s amount shares =
        some { s with
          S_total := s.S_total - amount
          S_shares := s.S_shares - shares } := by
      simp [withdrawSupplyOp, hShares, hAmt]
    have hSafe := withdraw_supply_op_preserves_generalized_solvency_and_debt hSolv hStep
    exact ⟨_, by simpa [applyAction] using hStep, hSafe.1, hSafe.2⟩
  · intro amount shares hShares hAmt
    have hStep : withdrawColOp s amount shares =
        some { s with
          C_total := s.C_total - amount
          C_shares := s.C_shares - shares } := by
      simp [withdrawColOp, hShares, hAmt]
    have hSafe := withdraw_col_op_preserves_generalized_solvency_and_debt hSolv hStep
    exact ⟨_, by simpa [applyAction] using hStep, hSafe.1, hSafe.2⟩
  · intro repayAmount debtShares colSeize hRepay hDebt hCol
    have hStep : liquidateOp s repayAmount debtShares colSeize =
        some { s with
          B_total := s.B_total - repayAmount
          B_shares := s.B_shares - debtShares
          C_total := s.C_total - colSeize } := by
      simp [liquidateOp, hRepay, hDebt, hCol]
    have hSafe :=
      liquidate_op_preserves_generalized_solvency_and_debt hSolv hStep
    exact ⟨_, by simpa [applyAction] using hStep, hSafe.1, hSafe.2⟩
  · intro repayAmount debtShares withdrawSupplyAmt withdrawShares
      colWithdraw colShares hRepay hDebt hWithdrawSup hWithdrawShares hColWithdraw hColShares
    have hStep : emergencyExitOp s repayAmount debtShares withdrawSupplyAmt
        withdrawShares colWithdraw colShares =
        some { s with
          B_total := s.B_total - repayAmount
          B_shares := s.B_shares - debtShares
          S_total := s.S_total - withdrawSupplyAmt
          S_shares := s.S_shares - withdrawShares
          C_total := s.C_total - colWithdraw
          C_shares := s.C_shares - colShares } := by
      simp [emergencyExitOp, hRepay, hDebt, hWithdrawSup, hWithdrawShares,
        hColWithdraw, hColShares]
    have hSafe :=
      emergency_exit_op_preserves_generalized_solvency_and_debt hSolv hStep
    exact ⟨_, by simpa [applyAction] using hStep, hSafe.1, hSafe.2⟩

/-! ### Full Protocol-Gate Model for Sunset Accuracy -/

/-- Absolute difference on `Nat` used by the EWMA and price-jump guards. -/
def natAbsDiff (a b : Nat) : Nat :=
  if a ≤ b then b - a else a - b

/-- Oracle freshness inputs: proof validity, proof epoch, and stored epoch. -/
structure OracleGateState where
  proofValid : Bool
  proofEpoch : Nat
  storedEpoch : Nat
  deriving Repr, DecidableEq

def OracleGateState.isFresh (g : OracleGateState) : Bool :=
  g.proofValid && decide (g.storedEpoch < g.proofEpoch)

/-- Health-factor inputs in WAD scale: collateral value, debt value, LLTV. -/
structure HfGateState where
  collateralValueWad : Nat
  debtValueWad : Nat
  lltvWad : Nat
  deriving Repr, DecidableEq

def GATE_WAD : Nat := 1000000000000000000

def HfGateState.isHealthy (g : HfGateState) : Bool :=
  decide (g.debtValueWad = 0 ∨
    g.collateralValueWad * g.lltvWad ≥ g.debtValueWad * GATE_WAD)

def HfGateState.isLiquidatable (g : HfGateState) : Bool :=
  decide (g.debtValueWad > 0 ∧
    g.collateralValueWad * g.lltvWad < g.debtValueWad * GATE_WAD)

/-- EWMA circuit-breaker inputs: EWMA price, spot price, deviation band in bps. -/
structure EwmaGateState where
  ewmaPrice : Nat
  spotPrice : Nat
  maxDeviationBps : Nat
  deriving Repr, DecidableEq

def EwmaGateState.isOk (g : EwmaGateState) : Bool :=
  decide (natAbsDiff g.ewmaPrice g.spotPrice * 10000 ≤
    g.ewmaPrice * g.maxDeviationBps)

/-- Full gate snapshot for the sunset-accuracy model. -/
structure GatedPoolState where
  system : SystemState
  oracle : OracleGateState
  hf : HfGateState
  ewma : EwmaGateState
  paused : Bool
  haltedInsolvent : Bool
  sunset : Bool
  deriving Repr, DecidableEq

/-- Operations whose protocol gates are modeled. -/
inductive GatedOp where
  | repay
  | withdrawSupply
  | withdrawCol
  | withdrawColWithDebt
  | liquidate
  | emergencyExit
  | supply
  | borrow
  deriving Repr, DecidableEq

/-- Protocol safety gates matching `isolated_pool.tolk`:
    - Repay has no oracle/HF/EWMA/pause/sunset gate.
    - Supply withdrawal is gated by pause (unless sunset), halted-insolvent, and EWMA CB.
    - Collateral withdrawal is gated by pause (unless sunset) and EWMA CB; when debt is
      present it additionally requires oracle freshness and HF `≥ WAD`.
    - Liquidation and emergency exit require fresh oracle, HF, and EWMA CB; liquidation
      math and emergency-exit solvency are checked by their transitions.
    - Supply and borrow are the only operations blocked by sunset. -/
def gateAllows (st : GatedPoolState) : GatedOp → Bool
  | .repay => true
  | .withdrawSupply =>
      (!st.paused || st.sunset) && !st.haltedInsolvent && st.ewma.isOk
  | .withdrawCol =>
      (!st.paused || st.sunset) && st.ewma.isOk
  | .withdrawColWithDebt =>
      (!st.paused || st.sunset) && st.oracle.isFresh && st.hf.isHealthy && st.ewma.isOk
  | .liquidate => st.oracle.isFresh && st.hf.isLiquidatable && st.ewma.isOk
  | .emergencyExit => st.oracle.isFresh && st.hf.isHealthy && st.ewma.isOk
  | .supply => !st.sunset && !st.paused && !st.haltedInsolvent
  | .borrow =>
      !st.sunset && !st.paused && !st.haltedInsolvent &&
        st.oracle.isFresh && st.hf.isHealthy && st.ewma.isOk

/-- Sunset never adds a new block on Repay, Withdraw, Liquidate, or EmergencyExit:
    every operation that passes the protocol safety gates without sunset also passes
    with sunset enabled. -/
theorem sunset_never_adds_block_on_exit_ops (st : GatedPoolState) :
    (gateAllows { st with sunset := false } .repay = true →
      gateAllows st .repay = true) ∧
    (gateAllows { st with sunset := false } .withdrawSupply = true →
      gateAllows st .withdrawSupply = true) ∧
    (gateAllows { st with sunset := false } .withdrawCol = true →
      gateAllows st .withdrawCol = true) ∧
    (gateAllows { st with sunset := false } .withdrawColWithDebt = true →
      gateAllows st .withdrawColWithDebt = true) ∧
    (gateAllows { st with sunset := false } .liquidate = true →
      gateAllows st .liquidate = true) ∧
    (gateAllows { st with sunset := false } .emergencyExit = true →
      gateAllows st .emergencyExit = true) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> intro h <;>
    simp only [gateAllows] at h ⊢ <;> simp_all

/-- Conversely, sunset itself blocks new supply and borrow in the full gate model. -/
theorem sunset_blocks_supply_and_borrow_in_gated_model
    (st : GatedPoolState) (hSunset : st.sunset = true) :
    gateAllows st .supply = false ∧ gateAllows st .borrow = false := by
  simp [gateAllows, hSunset]

/-! ## 2. Immutable V1 → V2 `ProtocolRegistry` Upgrade & Migration Conservation -/

inductive RegistryStatus where
  | Active
  | Sunset
  | Deprecated
  deriving Repr, DecidableEq

structure RegistryKey where
  marketId : Nat
  version : Nat
  deriving Repr, DecidableEq

structure RegistryEntry where
  poolId : Nat
  status : RegistryStatus
  successor : Option Nat
  codeHash : Nat
  deriving Repr, DecidableEq

/-- Registry lookup keyed by `(marketId, version)`. -/
structure ProtocolRegistry where
  lookup : RegistryKey → Option RegistryEntry

def v1Key (marketId : Nat) : RegistryKey :=
  { marketId := marketId, version := 1 }

def v2Key (marketId : Nat) : RegistryKey :=
  { marketId := marketId, version := 2 }

/-- Insert or update a single registry key. -/
def ProtocolRegistry.insert
    (reg : ProtocolRegistry) (key : RegistryKey) (entry : RegistryEntry) : ProtocolRegistry :=
  { lookup := fun k => if k = key then some entry else reg.lookup k }

/-- Immutable V1 → V2 migration: V1's entry keeps its `poolId` and `codeHash`,
    transitions to `Sunset` with `successor = V2`, and V2 is registered `Active`.
    No existing entry's `codeHash` is mutated by this transition. -/
def upgradeV1ToV2
    (reg : ProtocolRegistry) (marketId : Nat) (v2Pool : Nat) (v2CodeHash : Nat) :
    Option ProtocolRegistry :=
  match reg.lookup (v1Key marketId) with
  | none => none
  | some oldV1 =>
      if oldV1.status = RegistryStatus.Active then
        let v1Sunset : RegistryEntry :=
          { oldV1 with status := RegistryStatus.Sunset, successor := some v2Pool }
        let v2Entry : RegistryEntry :=
          { poolId := v2Pool
            status := RegistryStatus.Active
            successor := none
            codeHash := v2CodeHash }
        some ((reg.insert (v1Key marketId) v1Sunset).insert (v2Key marketId) v2Entry)
      else none

/-- Timelock bounds matching the on-chain governance delay range. -/
def MIN_TIMELOCK_DELAY : Nat := 86400
def MAX_TIMELOCK_DELAY : Nat := 172800

structure PendingV1ToV2 where
  marketId : Nat
  v2Pool : Nat
  v2CodeHash : Nat
  queuedAt : Nat
  delay : Nat
  deriving Repr, DecidableEq

def timelockSatisfied (now : Nat) (p : PendingV1ToV2) : Prop :=
  MIN_TIMELOCK_DELAY ≤ p.delay ∧
  p.delay ≤ MAX_TIMELOCK_DELAY ∧
  p.queuedAt + p.delay ≤ now

instance instDecidableTimelockSatisfied (now : Nat) (p : PendingV1ToV2) :
    Decidable (timelockSatisfied now p) := by
  unfold timelockSatisfied
  infer_instance

def executeTimelockedV1ToV2
    (reg : ProtocolRegistry) (now : Nat) (p : PendingV1ToV2) : Option ProtocolRegistry :=
  if timelockSatisfied now p then
    upgradeV1ToV2 reg p.marketId p.v2Pool p.v2CodeHash
  else none

theorem registry_upgrade_rejected_early_timelock
    (reg : ProtocolRegistry) (now : Nat) (p : PendingV1ToV2)
    (hEarly : now < p.queuedAt + p.delay ∨
      p.delay < MIN_TIMELOCK_DELAY ∨ p.delay > MAX_TIMELOCK_DELAY) :
    executeTimelockedV1ToV2 reg now p = none := by
  unfold executeTimelockedV1ToV2 timelockSatisfied
  have hNot : ¬ (MIN_TIMELOCK_DELAY ≤ p.delay ∧
      p.delay ≤ MAX_TIMELOCK_DELAY ∧ p.queuedAt + p.delay ≤ now) := by
    omega
  rw [ite_eq_right hNot]

/-- User-initiated V1-withdraw → V2-deposit migration state. -/
structure MigrationState where
  v1Assets : Nat
  v2Assets : Nat
  adminSeized : Nat
  deriving Repr, DecidableEq

def migrateV1ToV2 (m : MigrationState) (amount : Nat) : Option MigrationState :=
  if amount ≤ m.v1Assets then
    some { m with
      v1Assets := m.v1Assets - amount
      v2Assets := m.v2Assets + amount }
  else none

theorem registry_upgrade_preserves_codehash_and_exits
    (reg reg' : ProtocolRegistry) (marketId v2Pool v2CodeHash : Nat)
    (hUpgrade : upgradeV1ToV2 reg marketId v2Pool v2CodeHash = some reg')
    (m m' : MigrationState) (amount : Nat)
    (hMigrate : migrateV1ToV2 m amount = some m') :
    (∀ oldV1, reg.lookup (v1Key marketId) = some oldV1 →
      ∃ e1, reg'.lookup (v1Key marketId) = some e1 ∧
        e1.poolId = oldV1.poolId ∧
        e1.codeHash = oldV1.codeHash ∧
        e1.status = RegistryStatus.Sunset ∧
        e1.successor = some v2Pool) ∧
    (∃ e2, reg'.lookup (v2Key marketId) = some e2 ∧
      e2.poolId = v2Pool ∧
      e2.status = RegistryStatus.Active ∧
      e2.successor = none ∧
      e2.codeHash = v2CodeHash) ∧
    (∀ k, k ≠ v1Key marketId → k ≠ v2Key marketId →
      reg'.lookup k = reg.lookup k) ∧
    m'.v1Assets + m'.v2Assets = m.v1Assets + m.v2Assets ∧
    m'.adminSeized = m.adminSeized := by
  unfold upgradeV1ToV2 at hUpgrade
  cases hLookup : reg.lookup (v1Key marketId) with
  | none => simp [hLookup] at hUpgrade
  | some oldV1 =>
    simp only [hLookup] at hUpgrade
    by_cases hActive : oldV1.status = RegistryStatus.Active
    · rw [ite_eq_left hActive] at hUpgrade
      simp only [Option.some.injEq] at hUpgrade
      subst hUpgrade
      have hKeyNe : v1Key marketId ≠ v2Key marketId := by
        intro hEq
        have hVer : (v1Key marketId).version = (v2Key marketId).version :=
          congrArg RegistryKey.version hEq
        simp [v1Key, v2Key] at hVer
      have hMig : m'.v1Assets + m'.v2Assets = m.v1Assets + m.v2Assets ∧
          m'.adminSeized = m.adminSeized := by
        unfold migrateV1ToV2 at hMigrate
        by_cases hAmt : amount ≤ m.v1Assets
        · rw [ite_eq_left hAmt] at hMigrate
          simp only [Option.some.injEq] at hMigrate
          rw [← hMigrate]
          constructor
          · dsimp
            omega
          · rfl
        · rw [ite_eq_right hAmt] at hMigrate
          cases hMigrate
      refine ⟨?_, ?_, ?_, hMig.1, hMig.2⟩
      · intro oldV1' hOld
        have hEq : oldV1' = oldV1 := (Option.some.inj hOld).symm
        rw [hEq]
        let e1 : RegistryEntry :=
          { oldV1 with status := RegistryStatus.Sunset, successor := some v2Pool }
        refine ⟨e1, ?_, rfl, rfl, rfl, rfl⟩
        simp [ProtocolRegistry.insert, hKeyNe, e1]
      · let e2 : RegistryEntry :=
          { poolId := v2Pool
            status := RegistryStatus.Active
            successor := none
            codeHash := v2CodeHash }
        refine ⟨e2, ?_, rfl, rfl, rfl, rfl⟩
        simp [ProtocolRegistry.insert, e2]
      · intro k hk1 hk2
        simp [ProtocolRegistry.insert, hk1, hk2]
    · rw [ite_eq_right hActive] at hUpgrade
      cases hUpgrade

/-- Mutable-code pool state used for the Radiant-class counterexample. -/
structure MutablePoolState where
  userAssets : Nat
  userWithdrawn : Nat
  seizedByAdmin : Nat
  codeHash : Nat
  deriving Repr, DecidableEq

def userWithdraw (s : MutablePoolState) (amount : Nat) : Option MutablePoolState :=
  if amount ≤ s.userAssets then
    some { s with
      userAssets := s.userAssets - amount
      userWithdrawn := s.userWithdrawn + amount }
  else none

/-- Arbitrary `SETCODE`-style upgrade replaced by backdoor code that can move
    user assets to an admin-controlled sink. -/
def setcodeBackdoorDrain
    (s : MutablePoolState) (newCodeHash drain : Nat) : Option MutablePoolState :=
  if drain ≤ s.userAssets then
    some { s with
      userAssets := s.userAssets - drain
      seizedByAdmin := s.seizedByAdmin + drain
      codeHash := newCodeHash }
  else none

theorem setcode_backdoor_violates_conservation :
    ∃ (s0 s1 : MutablePoolState) (newCodeHash : Nat),
      s0.userAssets = 1000 ∧
      s0.userWithdrawn = 0 ∧
      s0.seizedByAdmin = 0 ∧
      s0.userAssets + s0.userWithdrawn = 1000 ∧
      s0.codeHash ≠ newCodeHash ∧
      setcodeBackdoorDrain s0 newCodeHash 1000 = some s1 ∧
      s1.codeHash = newCodeHash ∧
      s1.userAssets = 0 ∧
      s1.seizedByAdmin = 1000 ∧
      s1.userAssets + s1.userWithdrawn ≠ s0.userAssets + s0.userWithdrawn ∧
      userWithdraw s1 1000 = none := by
  let s0 : MutablePoolState :=
    { userAssets := 1000, userWithdrawn := 0, seizedByAdmin := 0, codeHash := 1 }
  let s1 : MutablePoolState :=
    { userAssets := 0, userWithdrawn := 0, seizedByAdmin := 1000, codeHash := 2 }
  refine ⟨s0, s1, 2, ?_⟩
  simp [s0, s1, setcodeBackdoorDrain, userWithdraw]

/-! ### Multi-Version Registry: Uniqueness, Sunset Ordering & Replay Protection -/

structure VersionRecord where
  poolId : Nat
  status : RegistryStatus
  successor : Option Nat
  codeHash : Nat
  migrationDeadline : Nat
  deriving Repr, DecidableEq

structure LatestRecord where
  activeVersion : Nat
  hasSunset : Bool
  sunsetVersion : Nat
  migrationDeadline : Nat
  deriving Repr, DecidableEq

structure MultiRegistry where
  versions : RegistryKey → Option VersionRecord
  latest : Nat → Option LatestRecord
  usedPools : Nat → Option RegistryKey
  processedOps : Nat → Bool

def mkey (marketId version : Nat) : RegistryKey :=
  { marketId := marketId, version := version }

def statusRank : RegistryStatus → Nat
  | .Active => 0
  | .Sunset => 1
  | .Deprecated => 2

def emptyMultiRegistry : MultiRegistry :=
  { versions := fun _ => none
    latest := fun _ => none
    usedPools := fun _ => none
    processedOps := fun _ => false }

def GlobalUniquePoolAddr (st : MultiRegistry) : Prop :=
  ∀ k1 k2 e1 e2,
    st.versions k1 = some e1 →
    st.versions k2 = some e2 →
    e1.poolId = e2.poolId →
    k1 = k2

def SingleActivePerMarket (st : MultiRegistry) : Prop :=
  ∀ m v1 v2 e1 e2,
    st.versions (mkey m v1) = some e1 →
    st.versions (mkey m v2) = some e2 →
    e1.status = RegistryStatus.Active →
    e2.status = RegistryStatus.Active →
    v1 = v2

def priorVersionsDeprecated (st : MultiRegistry) (marketId oldVersion : Nat) : Prop :=
  ∀ v e, v < oldVersion →
    st.versions (mkey marketId v) = some e →
    e.status = RegistryStatus.Deprecated

structure RegistryInvariant (st : MultiRegistry) : Prop where
  singleActive : SingleActivePerMarket st
  uniquePoolAddr : GlobalUniquePoolAddr st
  poolMapSound :
    ∀ k e, st.versions k = some e → st.usedPools e.poolId = some k
  latestCoversVersions :
    ∀ m v e, st.versions (mkey m v) = some e → ∃ l, st.latest m = some l
  latestActive :
    ∀ m l, st.latest m = some l →
      ∃ e, st.versions (mkey m l.activeVersion) = some e ∧
        e.status = RegistryStatus.Active
  latestSunset :
    ∀ m l, st.latest m = some l → l.hasSunset = true →
      ∃ se, st.versions (mkey m l.sunsetVersion) = some se ∧
        (se.status = RegistryStatus.Sunset ∨ se.status = RegistryStatus.Deprecated)

def registerMarketState
    (st : MultiRegistry) (opId marketId version poolId codeHash : Nat) : MultiRegistry :=
  { st with
    versions := fun k =>
      if k = mkey marketId version then
        some { poolId := poolId
               status := RegistryStatus.Active
               successor := none
               codeHash := codeHash
               migrationDeadline := 0 }
      else st.versions k
    latest := fun m =>
      if m = marketId then
        some { activeVersion := version
               hasSunset := false
               sunsetVersion := 0
               migrationDeadline := 0 }
      else st.latest m
    usedPools := fun p =>
      if p = poolId then some (mkey marketId version) else st.usedPools p
    processedOps := fun id => if id = opId then true else st.processedOps id }

def registryRegisterMarket
    (st : MultiRegistry) (opId marketId version poolId codeHash : Nat) :
    Option MultiRegistry :=
  if _hG : st.processedOps opId = false ∧
          version ≠ 0 ∧ poolId ≠ 0 ∧ codeHash ≠ 0 ∧
          st.versions (mkey marketId version) = none ∧
          st.usedPools poolId = none ∧
          st.latest marketId = none then
    some (registerMarketState st opId marketId version poolId codeHash)
  else none

def upgradeMarketState
    (st : MultiRegistry) (opId marketId oldVersion newVersion newPoolId
      codeHash deadline : Nat) (oldEntry : VersionRecord) : MultiRegistry :=
  { st with
    versions := fun k =>
      if k = mkey marketId oldVersion then
        some { oldEntry with
               status := RegistryStatus.Sunset
               successor := some newPoolId
               migrationDeadline := deadline }
      else if k = mkey marketId newVersion then
        some { poolId := newPoolId
               status := RegistryStatus.Active
               successor := none
               codeHash := codeHash
               migrationDeadline := deadline }
      else st.versions k
    latest := fun m =>
      if m = marketId then
        some { activeVersion := newVersion
               hasSunset := true
               sunsetVersion := oldVersion
               migrationDeadline := deadline }
      else st.latest m
    usedPools := fun p =>
      if p = newPoolId then some (mkey marketId newVersion) else st.usedPools p
    processedOps := fun id => if id = opId then true else st.processedOps id }

noncomputable def registryProposeUpgrade
    (st : MultiRegistry) (opId marketId oldVersion newVersion newPoolId
      codeHash deadline now : Nat) : Option MultiRegistry :=
  if deadline ≤ now then none
  else
    match st.versions (mkey marketId oldVersion) with
    | none => none
    | some oldEntry =>
      match st.latest marketId with
      | none => none
      | some lat =>
        if _hG : st.processedOps opId = false ∧
                oldEntry.status = RegistryStatus.Active ∧
                lat.activeVersion = oldVersion ∧
                newVersion = oldVersion + 1 ∧
                newPoolId ≠ 0 ∧ codeHash ≠ 0 ∧
                st.versions (mkey marketId newVersion) = none ∧
                newPoolId ≠ oldEntry.poolId ∧
                st.usedPools newPoolId = none ∧
                priorVersionsDeprecated st marketId oldVersion then
          some (upgradeMarketState st opId marketId oldVersion newVersion
            newPoolId codeHash deadline oldEntry)
        else none

def notLatestActive (st : MultiRegistry) (marketId version : Nat) : Prop :=
  match st.latest marketId with
  | some l => l.activeVersion ≠ version
  | none => True

def setStatusState
    (st : MultiRegistry) (opId marketId version : Nat)
    (entry : VersionRecord) (newStatus : RegistryStatus) : MultiRegistry :=
  { st with
    versions := fun k =>
      if k = mkey marketId version then some { entry with status := newStatus }
      else st.versions k
    processedOps := fun id => if id = opId then true else st.processedOps id }

noncomputable def registrySetStatus
    (st : MultiRegistry) (opId marketId version : Nat)
    (newStatus : RegistryStatus) : Option MultiRegistry :=
  match st.versions (mkey marketId version) with
  | none => none
  | some entry =>
    if _hG : st.processedOps opId = false ∧
            statusRank entry.status < statusRank newStatus ∧
            notLatestActive st marketId version then
      some (setStatusState st opId marketId version entry newStatus)
    else none

inductive MultiRegistryOp where
  | registerMarket (opId marketId version poolId codeHash : Nat)
  | proposeUpgrade (opId marketId oldVersion newVersion newPoolId codeHash deadline now : Nat)
  | setStatus (opId marketId version : Nat) (newStatus : RegistryStatus)
  deriving Repr, DecidableEq

def MultiRegistryOp.opId : MultiRegistryOp → Nat
  | .registerMarket opId _ _ _ _ => opId
  | .proposeUpgrade opId _ _ _ _ _ _ _ => opId
  | .setStatus opId _ _ _ => opId

noncomputable def applyMultiRegistryOp (st : MultiRegistry) :
    MultiRegistryOp → Option MultiRegistry
  | .registerMarket opId marketId version poolId codeHash =>
      registryRegisterMarket st opId marketId version poolId codeHash
  | .proposeUpgrade opId marketId oldVersion newVersion newPoolId codeHash deadline now =>
      registryProposeUpgrade st opId marketId oldVersion newVersion newPoolId
        codeHash deadline now
  | .setStatus opId marketId version newStatus =>
      registrySetStatus st opId marketId version newStatus

theorem registerMarketState_invariant
    (st : MultiRegistry) (opId marketId version poolId codeHash : Nat)
    (hInv : RegistryInvariant st)
    (hG : st.processedOps opId = false ∧
          version ≠ 0 ∧ poolId ≠ 0 ∧ codeHash ≠ 0 ∧
          st.versions (mkey marketId version) = none ∧
          st.usedPools poolId = none ∧
          st.latest marketId = none) :
    RegistryInvariant (registerMarketState st opId marketId version poolId codeHash) := by
  obtain ⟨hProc, hVer, hPool, hCode, hKeyVacant, hPoolFree, hLatestNone⟩ := hG
  let stNew := registerMarketState st opId marketId version poolId codeHash
  change RegistryInvariant stNew
  have hNewVersion : stNew.versions (mkey marketId version) =
      some { poolId := poolId, status := RegistryStatus.Active, successor := none,
             codeHash := codeHash, migrationDeadline := 0 } := by
    simp [stNew, registerMarketState]
  have hOldVersion : ∀ k, k ≠ mkey marketId version →
      stNew.versions k = st.versions k := by
    intro k hk
    simp [stNew, registerMarketState, hk]
  have hNewLatest : stNew.latest marketId =
      some { activeVersion := version, hasSunset := false, sunsetVersion := 0,
             migrationDeadline := 0 } := by
    simp [stNew, registerMarketState]
  have hOldLatest : ∀ m, m ≠ marketId → stNew.latest m = st.latest m := by
    intro m hm
    simp [stNew, registerMarketState, hm]
  have hNewPool : stNew.usedPools poolId = some (mkey marketId version) := by
    simp [stNew, registerMarketState]
  have hOldPools : ∀ p, p ≠ poolId → stNew.usedPools p = st.usedPools p := by
    intro p hp
    simp [stNew, registerMarketState, hp]
  have hPoolSound' : ∀ k e, stNew.versions k = some e →
      stNew.usedPools e.poolId = some k := by
    intro k e hk
    by_cases hkKey : k = mkey marketId version
    · subst hkKey
      rw [hNewVersion] at hk
      simp only [Option.some.injEq] at hk
      subst hk
      exact hNewPool
    · rw [hOldVersion k hkKey] at hk
      have hSound := hInv.poolMapSound k e hk
      have hPoolNe : e.poolId ≠ poolId := by
        intro hEq
        rw [hEq] at hSound
        rw [hPoolFree] at hSound
        cases hSound
      rw [hOldPools e.poolId hPoolNe]
      exact hSound
  have hUnique' : GlobalUniquePoolAddr stNew := by
    intro k1 k2 e1 e2 h1 h2 hEq
    have hs1 := hPoolSound' k1 e1 h1
    have hs2 := hPoolSound' k2 e2 h2
    rw [hEq] at hs1
    rw [hs1] at hs2
    exact Option.some.inj hs2
  have hKeyMarketNe : ∀ m v, m ≠ marketId →
      mkey m v ≠ mkey marketId version := by
    intro m v hm hEq
    exact hm (congrArg RegistryKey.marketId hEq)
  have hKeyVerNe : ∀ v, v ≠ version →
      mkey marketId v ≠ mkey marketId version := by
    intro v hv hEq
    exact hv (congrArg RegistryKey.version hEq)
  have hSingle' : SingleActivePerMarket stNew := by
    intro m v1 v2 e1 e2 h1 h2 ha1 ha2
    by_cases hm : m = marketId
    · subst m
      by_cases hv1 : v1 = version
      · subst v1
        by_cases hv2 : v2 = version
        · exact hv2.symm
        · rw [hOldVersion _ (hKeyVerNe v2 hv2)] at h2
          obtain ⟨l, hl⟩ := hInv.latestCoversVersions marketId v2 e2 h2
          rw [hLatestNone] at hl
          cases hl
      · by_cases hv2 : v2 = version
        · subst v2
          rw [hOldVersion _ (hKeyVerNe v1 hv1)] at h1
          obtain ⟨l, hl⟩ := hInv.latestCoversVersions marketId v1 e1 h1
          rw [hLatestNone] at hl
          cases hl
        · rw [hOldVersion _ (hKeyVerNe v1 hv1)] at h1
          rw [hOldVersion _ (hKeyVerNe v2 hv2)] at h2
          exact hInv.singleActive marketId v1 v2 e1 e2 h1 h2 ha1 ha2
    · rw [hOldVersion _ (hKeyMarketNe m v1 hm)] at h1
      rw [hOldVersion _ (hKeyMarketNe m v2 hm)] at h2
      exact hInv.singleActive m v1 v2 e1 e2 h1 h2 ha1 ha2
  have hCovers' : ∀ m v e, stNew.versions (mkey m v) = some e →
      ∃ l, stNew.latest m = some l := by
    intro m v e hk
    by_cases hm : m = marketId
    · subst m
      exact ⟨_, hNewLatest⟩
    · rw [hOldVersion _ (hKeyMarketNe m v hm)] at hk
      obtain ⟨l, hl⟩ := hInv.latestCoversVersions m v e hk
      exact ⟨l, by rw [hOldLatest m hm]; exact hl⟩
  have hActive' : ∀ m l, stNew.latest m = some l →
      ∃ e, stNew.versions (mkey m l.activeVersion) = some e ∧
        e.status = RegistryStatus.Active := by
    intro m l hl
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      refine ⟨{ poolId := poolId, status := RegistryStatus.Active, successor := none,
                codeHash := codeHash, migrationDeadline := 0 }, ?_, rfl⟩
      simpa using hNewVersion
    · rw [hOldLatest m hm] at hl
      obtain ⟨e, he, hst⟩ := hInv.latestActive m l hl
      have hKeyNe : mkey m l.activeVersion ≠ mkey marketId version :=
        hKeyMarketNe m l.activeVersion hm
      refine ⟨e, ?_, hst⟩
      rwa [hOldVersion _ hKeyNe]
  have hSunset' : ∀ m l, stNew.latest m = some l → l.hasSunset = true →
      ∃ se, stNew.versions (mkey m l.sunsetVersion) = some se ∧
        (se.status = RegistryStatus.Sunset ∨ se.status = RegistryStatus.Deprecated) := by
    intro m l hl hHas
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      simp at hHas
    · rw [hOldLatest m hm] at hl
      obtain ⟨se, hse, hstat⟩ := hInv.latestSunset m l hl hHas
      have hKeyNe : mkey m l.sunsetVersion ≠ mkey marketId version :=
        hKeyMarketNe m l.sunsetVersion hm
      refine ⟨se, ?_, hstat⟩
      rwa [hOldVersion _ hKeyNe]
  exact ⟨hSingle', hUnique', hPoolSound', hCovers', hActive', hSunset'⟩

theorem upgradeMarketState_invariant
    (st : MultiRegistry) (opId marketId oldVersion newVersion newPoolId
      codeHash deadline : Nat) (oldEntry : VersionRecord) (lat : LatestRecord)
    (hInv : RegistryInvariant st)
    (hOldLook : st.versions (mkey marketId oldVersion) = some oldEntry)
    (_hLatLook : st.latest marketId = some lat)
    (hG : st.processedOps opId = false ∧
          oldEntry.status = RegistryStatus.Active ∧
          lat.activeVersion = oldVersion ∧
          newVersion = oldVersion + 1 ∧
          newPoolId ≠ 0 ∧ codeHash ≠ 0 ∧
          st.versions (mkey marketId newVersion) = none ∧
          newPoolId ≠ oldEntry.poolId ∧
          st.usedPools newPoolId = none ∧
          priorVersionsDeprecated st marketId oldVersion) :
    RegistryInvariant (upgradeMarketState st opId marketId oldVersion newVersion
      newPoolId codeHash deadline oldEntry) := by
  obtain ⟨hProc, hOldActive, hLatActive, hNewEq, hNewPoolNe, hCode,
    hNewVacant, hPoolDiff, hNewPoolFree, hPriorDep⟩ := hG
  let stNew := upgradeMarketState st opId marketId oldVersion newVersion
    newPoolId codeHash deadline oldEntry
  change RegistryInvariant stNew
  have hOldKeyNeNew : mkey marketId oldVersion ≠ mkey marketId newVersion := by
    intro hEq
    have hv := congrArg RegistryKey.version hEq
    simp [mkey] at hv
    omega
  have hNewKeyNeOld : mkey marketId newVersion ≠ mkey marketId oldVersion :=
    fun h => hOldKeyNeNew h.symm
  have hNewVersion : stNew.versions (mkey marketId oldVersion) =
      some { oldEntry with
             status := RegistryStatus.Sunset
             successor := some newPoolId
             migrationDeadline := deadline } := by
    simp [stNew, upgradeMarketState]
  have hAddedVersion : stNew.versions (mkey marketId newVersion) =
      some { poolId := newPoolId, status := RegistryStatus.Active, successor := none,
             codeHash := codeHash, migrationDeadline := deadline } := by
    simp [stNew, upgradeMarketState, hNewKeyNeOld]
  have hOldVersion : ∀ k, k ≠ mkey marketId oldVersion →
      k ≠ mkey marketId newVersion → stNew.versions k = st.versions k := by
    intro k hko hkn
    simp [stNew, upgradeMarketState, hko, hkn]
  have hNewLatest : stNew.latest marketId =
      some { activeVersion := newVersion, hasSunset := true,
             sunsetVersion := oldVersion, migrationDeadline := deadline } := by
    simp [stNew, upgradeMarketState]
  have hOldLatest : ∀ m, m ≠ marketId → stNew.latest m = st.latest m := by
    intro m hm
    simp [stNew, upgradeMarketState, hm]
  have hNewPool : stNew.usedPools newPoolId = some (mkey marketId newVersion) := by
    simp [stNew, upgradeMarketState]
  have hOldPools : ∀ p, p ≠ newPoolId → stNew.usedPools p = st.usedPools p := by
    intro p hp
    simp [stNew, upgradeMarketState, hp]
  have hKeyMarketNe : ∀ m v, m ≠ marketId →
      mkey m v ≠ mkey marketId oldVersion ∧
      mkey m v ≠ mkey marketId newVersion := by
    intro m v hm
    constructor <;> intro hEq <;>
      exact hm (congrArg RegistryKey.marketId hEq)
  have hPoolSound' : ∀ k e, stNew.versions k = some e →
      stNew.usedPools e.poolId = some k := by
    intro k e hk
    by_cases hkOld : k = mkey marketId oldVersion
    · subst hkOld
      rw [hNewVersion] at hk
      simp only [Option.some.injEq] at hk
      subst hk
      have hSound := hInv.poolMapSound _ oldEntry hOldLook
      have hPoolNe : oldEntry.poolId ≠ newPoolId := fun h => hPoolDiff h.symm
      rw [hOldPools oldEntry.poolId hPoolNe]
      exact hSound
    · by_cases hkNew : k = mkey marketId newVersion
      · subst hkNew
        rw [hAddedVersion] at hk
        simp only [Option.some.injEq] at hk
        subst hk
        exact hNewPool
      · rw [hOldVersion k hkOld hkNew] at hk
        have hSound := hInv.poolMapSound k e hk
        have hPoolNe : e.poolId ≠ newPoolId := by
          intro hEq
          rw [hEq] at hSound
          rw [hNewPoolFree] at hSound
          cases hSound
        rw [hOldPools e.poolId hPoolNe]
        exact hSound
  have hUnique' : GlobalUniquePoolAddr stNew := by
    intro k1 k2 e1 e2 h1 h2 hEq
    have hs1 := hPoolSound' k1 e1 h1
    have hs2 := hPoolSound' k2 e2 h2
    rw [hEq] at hs1
    rw [hs1] at hs2
    exact Option.some.inj hs2
  have hSingle' : SingleActivePerMarket stNew := by
    intro m v1 v2 e1 e2 h1 h2 ha1 ha2
    by_cases hm : m = marketId
    · subst m
      by_cases hv1Old : v1 = oldVersion
      · subst v1
        rw [hNewVersion] at h1
        simp only [Option.some.injEq] at h1
        subst h1
        simp at ha1
      · by_cases hv1New : v1 = newVersion
        · subst v1
          by_cases hv2Old : v2 = oldVersion
          · subst v2
            rw [hNewVersion] at h2
            simp only [Option.some.injEq] at h2
            subst h2
            simp at ha2
          · by_cases hv2New : v2 = newVersion
            · subst v2
              rfl
            · have hKey1OldNe : mkey marketId newVersion ≠ mkey marketId oldVersion :=
                hNewKeyNeOld
              have hKey2OldNe : mkey marketId v2 ≠ mkey marketId oldVersion := by
                intro hEq
                exact hv2Old (congrArg RegistryKey.version hEq)
              have hKey2NewNe : mkey marketId v2 ≠ mkey marketId newVersion := by
                intro hEq
                exact hv2New (congrArg RegistryKey.version hEq)
              rw [hOldVersion _ hKey2OldNe hKey2NewNe] at h2
              have hEq := hInv.singleActive marketId oldVersion v2 oldEntry e2
                hOldLook h2 hOldActive ha2
              exact False.elim (hv2Old hEq.symm)
        · by_cases hv2Old : v2 = oldVersion
          · subst v2
            rw [hNewVersion] at h2
            simp only [Option.some.injEq] at h2
            subst h2
            simp at ha2
          · by_cases hv2New : v2 = newVersion
            · subst v2
              have hKey1OldNe : mkey marketId v1 ≠ mkey marketId oldVersion := by
                intro hEq
                exact hv1Old (congrArg RegistryKey.version hEq)
              have hKey1NewNe : mkey marketId v1 ≠ mkey marketId newVersion := by
                intro hEq
                exact hv1New (congrArg RegistryKey.version hEq)
              rw [hOldVersion _ hKey1OldNe hKey1NewNe] at h1
              have hEq := hInv.singleActive marketId v1 oldVersion e1 oldEntry
                h1 hOldLook ha1 hOldActive
              exact False.elim (hv1Old hEq)
            · have hKey1OldNe : mkey marketId v1 ≠ mkey marketId oldVersion := by
                intro hEq
                exact hv1Old (congrArg RegistryKey.version hEq)
              have hKey1NewNe : mkey marketId v1 ≠ mkey marketId newVersion := by
                intro hEq
                exact hv1New (congrArg RegistryKey.version hEq)
              have hKey2OldNe : mkey marketId v2 ≠ mkey marketId oldVersion := by
                intro hEq
                exact hv2Old (congrArg RegistryKey.version hEq)
              have hKey2NewNe : mkey marketId v2 ≠ mkey marketId newVersion := by
                intro hEq
                exact hv2New (congrArg RegistryKey.version hEq)
              rw [hOldVersion _ hKey1OldNe hKey1NewNe] at h1
              rw [hOldVersion _ hKey2OldNe hKey2NewNe] at h2
              exact hInv.singleActive marketId v1 v2 e1 e2 h1 h2 ha1 ha2
    · have hKeyNe1 := hKeyMarketNe m v1 hm
      have hKeyNe2 := hKeyMarketNe m v2 hm
      rw [hOldVersion _ hKeyNe1.1 hKeyNe1.2] at h1
      rw [hOldVersion _ hKeyNe2.1 hKeyNe2.2] at h2
      exact hInv.singleActive m v1 v2 e1 e2 h1 h2 ha1 ha2
  have hCovers' : ∀ m v e, stNew.versions (mkey m v) = some e →
      ∃ l, stNew.latest m = some l := by
    intro m v e hk
    by_cases hm : m = marketId
    · subst m
      exact ⟨_, hNewLatest⟩
    · have hKeyNe := hKeyMarketNe m v hm
      rw [hOldVersion _ hKeyNe.1 hKeyNe.2] at hk
      obtain ⟨l, hl⟩ := hInv.latestCoversVersions m v e hk
      exact ⟨l, by rw [hOldLatest m hm]; exact hl⟩
  have hActive' : ∀ m l, stNew.latest m = some l →
      ∃ e, stNew.versions (mkey m l.activeVersion) = some e ∧
        e.status = RegistryStatus.Active := by
    intro m l hl
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      refine ⟨{ poolId := newPoolId, status := RegistryStatus.Active, successor := none,
                codeHash := codeHash, migrationDeadline := deadline }, ?_, rfl⟩
      simpa using hAddedVersion
    · rw [hOldLatest m hm] at hl
      obtain ⟨e, he, hst⟩ := hInv.latestActive m l hl
      have hKeyNe := hKeyMarketNe m l.activeVersion hm
      refine ⟨e, ?_, hst⟩
      rwa [hOldVersion _ hKeyNe.1 hKeyNe.2]
  have hSunset' : ∀ m l, stNew.latest m = some l → l.hasSunset = true →
      ∃ se, stNew.versions (mkey m l.sunsetVersion) = some se ∧
        (se.status = RegistryStatus.Sunset ∨ se.status = RegistryStatus.Deprecated) := by
    intro m l hl hHas
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      refine ⟨{ oldEntry with
                status := RegistryStatus.Sunset
                successor := some newPoolId
                migrationDeadline := deadline }, ?_, Or.inl rfl⟩
      simpa using hNewVersion
    · rw [hOldLatest m hm] at hl
      obtain ⟨se, hse, hstat⟩ := hInv.latestSunset m l hl hHas
      have hKeyNe := hKeyMarketNe m l.sunsetVersion hm
      refine ⟨se, ?_, hstat⟩
      rwa [hOldVersion _ hKeyNe.1 hKeyNe.2]
  exact ⟨hSingle', hUnique', hPoolSound', hCovers', hActive', hSunset'⟩

theorem setStatusState_invariant
    (st : MultiRegistry) (opId marketId version : Nat)
    (entry : VersionRecord) (newStatus : RegistryStatus)
    (hInv : RegistryInvariant st)
    (hLook : st.versions (mkey marketId version) = some entry)
    (hG : st.processedOps opId = false ∧
          statusRank entry.status < statusRank newStatus ∧
          notLatestActive st marketId version) :
    RegistryInvariant (setStatusState st opId marketId version entry newStatus) := by
  obtain ⟨hProc, hRank, hNotLatest⟩ := hG
  let stNew := setStatusState st opId marketId version entry newStatus
  change RegistryInvariant stNew
  have hNewVersion : stNew.versions (mkey marketId version) =
      some { entry with status := newStatus } := by
    simp [stNew, setStatusState]
  have hOldVersion : ∀ k, k ≠ mkey marketId version →
      stNew.versions k = st.versions k := by
    intro k hk
    simp [stNew, setStatusState, hk]
  have hSameLatest : ∀ m, stNew.latest m = st.latest m := by
    intro m
    simp [stNew, setStatusState]
  have hSamePools : ∀ p, stNew.usedPools p = st.usedPools p := by
    intro p
    simp [stNew, setStatusState]
  have hKeyMarketNe : ∀ m v, m ≠ marketId →
      mkey m v ≠ mkey marketId version := by
    intro m v hm hEq
    exact hm (congrArg RegistryKey.marketId hEq)
  have hNewNotActive : newStatus ≠ RegistryStatus.Active := by
    intro hAct
    subst hAct
    simp [statusRank] at hRank
  have hPoolSound' : ∀ k e, stNew.versions k = some e →
      stNew.usedPools e.poolId = some k := by
    intro k e hk
    by_cases hkKey : k = mkey marketId version
    · subst hkKey
      rw [hNewVersion] at hk
      simp only [Option.some.injEq] at hk
      subst hk
      have hSound := hInv.poolMapSound _ entry hLook
      rw [hSamePools]
      exact hSound
    · rw [hOldVersion k hkKey] at hk
      have hSound := hInv.poolMapSound k e hk
      rw [hSamePools]
      exact hSound
  have hUnique' : GlobalUniquePoolAddr stNew := by
    intro k1 k2 e1 e2 h1 h2 hEq
    have hs1 := hPoolSound' k1 e1 h1
    have hs2 := hPoolSound' k2 e2 h2
    rw [hEq] at hs1
    rw [hs1] at hs2
    exact Option.some.inj hs2
  have hSingle' : SingleActivePerMarket stNew := by
    intro m v1 v2 e1 e2 h1 h2 ha1 ha2
    by_cases hv1 : mkey m v1 = mkey marketId version
    · rw [hv1] at h1
      rw [hNewVersion] at h1
      simp only [Option.some.injEq] at h1
      rw [← h1] at ha1
      exact False.elim (hNewNotActive ha1)
    · by_cases hv2 : mkey m v2 = mkey marketId version
      · rw [hv2] at h2
        rw [hNewVersion] at h2
        simp only [Option.some.injEq] at h2
        rw [← h2] at ha2
        exact False.elim (hNewNotActive ha2)
      · rw [hOldVersion _ hv1] at h1
        rw [hOldVersion _ hv2] at h2
        exact hInv.singleActive m v1 v2 e1 e2 h1 h2 ha1 ha2
  have hCovers' : ∀ m v e, stNew.versions (mkey m v) = some e →
      ∃ l, stNew.latest m = some l := by
    intro m v e hk
    by_cases hv : mkey m v = mkey marketId version
    · have hm : m = marketId := congrArg RegistryKey.marketId hv
      subst m
      rw [hv] at hk
      rw [hNewVersion] at hk
      simp only [Option.some.injEq] at hk
      subst hk
      obtain ⟨l, hl⟩ := hInv.latestCoversVersions marketId version entry hLook
      exact ⟨l, by rw [hSameLatest]; exact hl⟩
    · rw [hOldVersion _ hv] at hk
      obtain ⟨l, hl⟩ := hInv.latestCoversVersions m v e hk
      exact ⟨l, by rw [hSameLatest]; exact hl⟩
  have hActive' : ∀ m l, stNew.latest m = some l →
      ∃ e, stNew.versions (mkey m l.activeVersion) = some e ∧
        e.status = RegistryStatus.Active := by
    intro m l hl
    rw [hSameLatest] at hl
    obtain ⟨e, he, hst⟩ := hInv.latestActive m l hl
    have hKeyNe : mkey m l.activeVersion ≠ mkey marketId version := by
      intro hEq
      have hm : m = marketId := congrArg RegistryKey.marketId hEq
      have hv : l.activeVersion = version := congrArg RegistryKey.version hEq
      subst m
      unfold notLatestActive at hNotLatest
      rw [hl] at hNotLatest
      simp at hNotLatest
      exact hNotLatest hv
    refine ⟨e, ?_, hst⟩
    rw [hOldVersion _ hKeyNe]
    exact he
  have hSunset' : ∀ m l, stNew.latest m = some l → l.hasSunset = true →
      ∃ se, stNew.versions (mkey m l.sunsetVersion) = some se ∧
        (se.status = RegistryStatus.Sunset ∨ se.status = RegistryStatus.Deprecated) := by
    intro m l hl hHas
    rw [hSameLatest] at hl
    obtain ⟨se, hse, hstat⟩ := hInv.latestSunset m l hl hHas
    by_cases hk : mkey m l.sunsetVersion = mkey marketId version
    · have hSeEq : se = entry := by
        rw [hk] at hse
        rw [hLook] at hse
        exact (Option.some.inj hse).symm
      refine ⟨{ entry with status := newStatus }, ?_, ?_⟩
      · rw [hk]
        exact hNewVersion
      · rw [hSeEq] at hstat
        rcases hstat with hSun | hDep
        · cases newStatus with
          | Active => simp [statusRank, hSun] at hRank
          | Sunset => simp [statusRank, hSun] at hRank
          | Deprecated => exact Or.inr rfl
        · rw [hDep] at hRank
          cases newStatus <;> simp [statusRank] at hRank
    · refine ⟨se, ?_, hstat⟩
      rw [hOldVersion _ hk]
      exact hse
  exact ⟨hSingle', hUnique', hPoolSound', hCovers', hActive', hSunset'⟩

theorem applyMultiRegistryOp_preserves_invariant
    {st st' : MultiRegistry} {op : MultiRegistryOp}
    (hInv : RegistryInvariant st)
    (hStep : applyMultiRegistryOp st op = some st') :
    RegistryInvariant st' := by
  cases op with
  | registerMarket opId marketId version poolId codeHash =>
    simp only [applyMultiRegistryOp, registryRegisterMarket] at hStep
    split at hStep
    next hG =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      exact registerMarketState_invariant st opId marketId version poolId codeHash hInv hG
    next => cases hStep
  | proposeUpgrade opId marketId oldVersion newVersion newPoolId codeHash deadline now =>
    simp only [applyMultiRegistryOp, registryProposeUpgrade] at hStep
    split at hStep
    next => cases hStep
    next =>
      cases hOld : st.versions (mkey marketId oldVersion) with
      | none => simp [hOld] at hStep
      | some oldEntry =>
        cases hLat : st.latest marketId with
        | none => simp [hOld, hLat] at hStep
        | some lat =>
          simp only [hOld, hLat] at hStep
          split at hStep
          next hG =>
            simp only [Option.some.injEq] at hStep
            subst hStep
            exact upgradeMarketState_invariant st opId marketId oldVersion newVersion
              newPoolId codeHash deadline oldEntry lat hInv hOld hLat hG
          next => cases hStep
  | setStatus opId marketId version newStatus =>
    simp only [applyMultiRegistryOp, registrySetStatus] at hStep
    cases hOld : st.versions (mkey marketId version) with
    | none => simp [hOld] at hStep
    | some entry =>
      simp only [hOld] at hStep
      split at hStep
      next hG =>
        simp only [Option.some.injEq] at hStep
        subst hStep
        exact setStatusState_invariant st opId marketId version entry newStatus
          hInv hOld hG
      next => cases hStep

theorem emptyMultiRegistry_invariant : RegistryInvariant emptyMultiRegistry := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro m v1 v2 e1 e2 h1 h2 ha1 ha2
    simp [emptyMultiRegistry] at h1
  · intro k1 k2 e1 e2 h1 h2 hEq
    simp [emptyMultiRegistry] at h1
  · intro k e hk
    simp [emptyMultiRegistry] at hk
  · intro m v e hk
    simp [emptyMultiRegistry] at hk
  · intro m l hl
    simp [emptyMultiRegistry] at hl
  · intro m l hl hHas
    simp [emptyMultiRegistry] at hl

theorem registry_single_active_per_market
    {st st' : MultiRegistry} {op : MultiRegistryOp}
    (hInv : RegistryInvariant st)
    (hStep : applyMultiRegistryOp st op = some st') :
    SingleActivePerMarket st' :=
  (applyMultiRegistryOp_preserves_invariant hInv hStep).singleActive

theorem registry_global_unique_pool_addr
    {st st' : MultiRegistry} {op : MultiRegistryOp}
    (hInv : RegistryInvariant st)
    (hStep : applyMultiRegistryOp st op = some st') :
    GlobalUniquePoolAddr st' :=
  (applyMultiRegistryOp_preserves_invariant hInv hStep).uniquePoolAddr

theorem registry_upgrade_requires_prior_sunset_deprecated
    {st st' : MultiRegistry}
    {opId marketId oldVersion newVersion newPoolId codeHash deadline now : Nat}
    (hStep : registryProposeUpgrade st opId marketId oldVersion newVersion
      newPoolId codeHash deadline now = some st') :
    priorVersionsDeprecated st marketId oldVersion := by
  unfold registryProposeUpgrade at hStep
  split at hStep
  next => cases hStep
  next =>
    cases hOld : st.versions (mkey marketId oldVersion) with
    | none => simp [hOld] at hStep
    | some oldEntry =>
      cases hLat : st.latest marketId with
      | none => simp [hOld, hLat] at hStep
      | some lat =>
        simp only [hOld, hLat] at hStep
        split at hStep
        next hG =>
          exact hG.2.2.2.2.2.2.2.2.2
        next => cases hStep

theorem registry_upgrade_rejects_past_deadline
    (st : MultiRegistry) (opId marketId oldVersion newVersion newPoolId
      codeHash deadline now : Nat)
    (hPast : deadline ≤ now) :
    registryProposeUpgrade st opId marketId oldVersion newVersion newPoolId
      codeHash deadline now = none := by
  unfold registryProposeUpgrade
  simp [hPast]

theorem registry_rejects_replayed_opId
    (st : MultiRegistry) (op : MultiRegistryOp)
    (hReplay : st.processedOps op.opId = true) :
    applyMultiRegistryOp st op = none := by
  cases op with
  | registerMarket opId marketId version poolId codeHash =>
    simp [applyMultiRegistryOp, registryRegisterMarket, MultiRegistryOp.opId] at hReplay ⊢
    simp [hReplay]
  | proposeUpgrade opId marketId oldVersion newVersion newPoolId codeHash deadline now =>
    simp only [applyMultiRegistryOp, registryProposeUpgrade, MultiRegistryOp.opId] at hReplay ⊢
    split
    · rfl
    · cases hOld : st.versions (mkey marketId oldVersion) with
      | none => rfl
      | some oldEntry =>
        cases hLat : st.latest marketId with
        | none => rfl
        | some lat =>
          have hNotG : ¬ (st.processedOps opId = false ∧
              oldEntry.status = RegistryStatus.Active ∧
              lat.activeVersion = oldVersion ∧
              newVersion = oldVersion + 1 ∧
              newPoolId ≠ 0 ∧ codeHash ≠ 0 ∧
              st.versions (mkey marketId newVersion) = none ∧
              newPoolId ≠ oldEntry.poolId ∧
              st.usedPools newPoolId = none ∧
              priorVersionsDeprecated st marketId oldVersion) := by
            intro hg
            rw [hReplay] at hg
            cases hg.1
          simp [hNotG]
  | setStatus opId marketId version newStatus =>
    simp [applyMultiRegistryOp, registrySetStatus, MultiRegistryOp.opId] at hReplay ⊢
    cases st.versions (mkey marketId version) with
    | none => rfl
    | some entry =>
      simp [hReplay]

/-! ### PARITY-2: Exact Tolk `ProtocolRegistry` Transition Model -/

/-- Exact Tolk-matching upgrade transition (`protocol_registry.tolk:167-236`):
    requires only `oldVersion < newVersion` (not `newVersion = oldVersion + 1`)
    and, when a market already has a sunset pointer, requires that prior sunset
    entry to be `Deprecated` (no universal `priorVersionsDeprecated`
    precondition). -/
noncomputable def registryProposeUpgradeTolk
    (st : MultiRegistry) (opId marketId oldVersion newVersion newPoolId
      codeHash deadline now : Nat) : Option MultiRegistry :=
  if deadline ≤ now then none
  else
    match st.versions (mkey marketId oldVersion) with
    | none => none
    | some oldEntry =>
      match st.latest marketId with
      | none => none
      | some lat =>
        if _hG : st.processedOps opId = false ∧
                oldEntry.status = RegistryStatus.Active ∧
                lat.activeVersion = oldVersion ∧
                oldVersion < newVersion ∧
                newPoolId ≠ 0 ∧ codeHash ≠ 0 ∧
                st.versions (mkey marketId newVersion) = none ∧
                newPoolId ≠ oldEntry.poolId ∧
                st.usedPools newPoolId = none ∧
                (lat.hasSunset = true →
                  ∃ se, st.versions (mkey marketId lat.sunsetVersion) = some se ∧
                    se.status = RegistryStatus.Deprecated) then
          some (upgradeMarketState st opId marketId oldVersion newVersion
            newPoolId codeHash deadline oldEntry)
        else none

noncomputable def registrySetStatusTolk
    (st : MultiRegistry) (opId marketId version : Nat)
    (newStatus : RegistryStatus) : Option MultiRegistry :=
  match st.versions (mkey marketId version) with
  | none => none
  | some entry =>
    if _hG : st.processedOps opId = false ∧
            statusRank entry.status < statusRank newStatus ∧
            notLatestActive st marketId version then
      some (setStatusState st opId marketId version entry newStatus)
    else none

noncomputable def applyMultiRegistryOpTolk (st : MultiRegistry) :
    MultiRegistryOp → Option MultiRegistry
  | .registerMarket opId marketId version poolId codeHash =>
      registryRegisterMarket st opId marketId version poolId codeHash
  | .proposeUpgrade opId marketId oldVersion newVersion newPoolId codeHash deadline now =>
      registryProposeUpgradeTolk st opId marketId oldVersion newVersion newPoolId
        codeHash deadline now
  | .setStatus opId marketId version newStatus =>
      registrySetStatusTolk st opId marketId version newStatus

/-- Every version strictly below a market's active version, except the single
    latest sunset pointer, must already be `Deprecated`. -/
def PriorVersionsDeprecatedExceptSunset (st : MultiRegistry) : Prop :=
  ∀ m l v e, st.latest m = some l → v < l.activeVersion →
    v ≠ l.sunsetVersion → st.versions (mkey m v) = some e →
    e.status = RegistryStatus.Deprecated

/-- Every existing version of a market is at most the latest active version. -/
def VersionsBoundedByActive (st : MultiRegistry) : Prop :=
  ∀ m l v e, st.latest m = some l →
    st.versions (mkey m v) = some e → v ≤ l.activeVersion

/-- Existing version keys are always positive. -/
def VersionKeysPositive (st : MultiRegistry) : Prop :=
  ∀ m v e, st.versions (mkey m v) = some e → v > 0

/-- When no sunset has occurred yet, the sunset pointer is the zero sentinel. -/
def SunsetZeroWhenNone (st : MultiRegistry) : Prop :=
  ∀ m l, st.latest m = some l → l.hasSunset = false → l.sunsetVersion = 0

/-- When a sunset pointer exists, it points strictly below the active version. -/
def SunsetBelowActive (st : MultiRegistry) : Prop :=
  ∀ m l, st.latest m = some l → l.hasSunset = true →
    l.sunsetVersion < l.activeVersion

/-- Inductive invariant for the exact Tolk registry transition system. The
    prior-deprecation ordering is a derived field, not an assumed precondition. -/
structure TolkRegistryInvariant (st : MultiRegistry) : Prop where
  base : RegistryInvariant st
  priorExceptSunset : PriorVersionsDeprecatedExceptSunset st
  versionsBounded : VersionsBoundedByActive st
  versionsPositive : VersionKeysPositive st
  sunsetZeroWhenNone : SunsetZeroWhenNone st
  sunsetBelowActive : SunsetBelowActive st

theorem upgradeMarketStateTolk_invariant
    (st : MultiRegistry) (opId marketId oldVersion newVersion newPoolId
      codeHash deadline : Nat) (oldEntry : VersionRecord) (lat : LatestRecord)
    (hInv : RegistryInvariant st)
    (hOldLook : st.versions (mkey marketId oldVersion) = some oldEntry)
    (_hLatLook : st.latest marketId = some lat)
    (hG : st.processedOps opId = false ∧
          oldEntry.status = RegistryStatus.Active ∧
          lat.activeVersion = oldVersion ∧
          oldVersion < newVersion ∧
          newPoolId ≠ 0 ∧ codeHash ≠ 0 ∧
          st.versions (mkey marketId newVersion) = none ∧
          newPoolId ≠ oldEntry.poolId ∧
          st.usedPools newPoolId = none) :
    RegistryInvariant (upgradeMarketState st opId marketId oldVersion newVersion
      newPoolId codeHash deadline oldEntry) := by
  obtain ⟨hProc, hOldActive, hLatActive, hLt, hNewPoolNe, hCode,
    hNewVacant, hPoolDiff, hNewPoolFree⟩ := hG
  let stNew := upgradeMarketState st opId marketId oldVersion newVersion
    newPoolId codeHash deadline oldEntry
  change RegistryInvariant stNew
  have hOldKeyNeNew : mkey marketId oldVersion ≠ mkey marketId newVersion := by
    intro hEq
    have hv := congrArg RegistryKey.version hEq
    simp [mkey] at hv
    omega
  have hNewKeyNeOld : mkey marketId newVersion ≠ mkey marketId oldVersion :=
    fun h => hOldKeyNeNew h.symm
  have hNewVersion : stNew.versions (mkey marketId oldVersion) =
      some { oldEntry with
             status := RegistryStatus.Sunset
             successor := some newPoolId
             migrationDeadline := deadline } := by
    simp [stNew, upgradeMarketState]
  have hAddedVersion : stNew.versions (mkey marketId newVersion) =
      some { poolId := newPoolId, status := RegistryStatus.Active, successor := none,
             codeHash := codeHash, migrationDeadline := deadline } := by
    simp [stNew, upgradeMarketState, hNewKeyNeOld]
  have hOldVersion : ∀ k, k ≠ mkey marketId oldVersion →
      k ≠ mkey marketId newVersion → stNew.versions k = st.versions k := by
    intro k hko hkn
    simp [stNew, upgradeMarketState, hko, hkn]
  have hNewLatest : stNew.latest marketId =
      some { activeVersion := newVersion, hasSunset := true,
             sunsetVersion := oldVersion, migrationDeadline := deadline } := by
    simp [stNew, upgradeMarketState]
  have hOldLatest : ∀ m, m ≠ marketId → stNew.latest m = st.latest m := by
    intro m hm
    simp [stNew, upgradeMarketState, hm]
  have hNewPool : stNew.usedPools newPoolId = some (mkey marketId newVersion) := by
    simp [stNew, upgradeMarketState]
  have hOldPools : ∀ p, p ≠ newPoolId → stNew.usedPools p = st.usedPools p := by
    intro p hp
    simp [stNew, upgradeMarketState, hp]
  have hKeyMarketNe : ∀ m v, m ≠ marketId →
      mkey m v ≠ mkey marketId oldVersion ∧
      mkey m v ≠ mkey marketId newVersion := by
    intro m v hm
    constructor <;> intro hEq <;>
      exact hm (congrArg RegistryKey.marketId hEq)
  have hPoolSound' : ∀ k e, stNew.versions k = some e →
      stNew.usedPools e.poolId = some k := by
    intro k e hk
    by_cases hkOld : k = mkey marketId oldVersion
    · subst hkOld
      rw [hNewVersion] at hk
      simp only [Option.some.injEq] at hk
      subst hk
      have hSound := hInv.poolMapSound _ oldEntry hOldLook
      have hPoolNe : oldEntry.poolId ≠ newPoolId := fun h => hPoolDiff h.symm
      rw [hOldPools oldEntry.poolId hPoolNe]
      exact hSound
    · by_cases hkNew : k = mkey marketId newVersion
      · subst hkNew
        rw [hAddedVersion] at hk
        simp only [Option.some.injEq] at hk
        subst hk
        exact hNewPool
      · rw [hOldVersion k hkOld hkNew] at hk
        have hSound := hInv.poolMapSound k e hk
        have hPoolNe : e.poolId ≠ newPoolId := by
          intro hEq
          rw [hEq] at hSound
          rw [hNewPoolFree] at hSound
          cases hSound
        rw [hOldPools e.poolId hPoolNe]
        exact hSound
  have hUnique' : GlobalUniquePoolAddr stNew := by
    intro k1 k2 e1 e2 h1 h2 hEq
    have hs1 := hPoolSound' k1 e1 h1
    have hs2 := hPoolSound' k2 e2 h2
    rw [hEq] at hs1
    rw [hs1] at hs2
    exact Option.some.inj hs2
  have hSingle' : SingleActivePerMarket stNew := by
    intro m v1 v2 e1 e2 h1 h2 ha1 ha2
    by_cases hm : m = marketId
    · subst m
      by_cases hv1Old : v1 = oldVersion
      · subst v1
        rw [hNewVersion] at h1
        simp only [Option.some.injEq] at h1
        subst h1
        simp at ha1
      · by_cases hv1New : v1 = newVersion
        · subst v1
          by_cases hv2Old : v2 = oldVersion
          · subst v2
            rw [hNewVersion] at h2
            simp only [Option.some.injEq] at h2
            subst h2
            simp at ha2
          · by_cases hv2New : v2 = newVersion
            · subst v2
              rfl
            · have hKey2OldNe : mkey marketId v2 ≠ mkey marketId oldVersion := by
                intro hEq
                exact hv2Old (congrArg RegistryKey.version hEq)
              have hKey2NewNe : mkey marketId v2 ≠ mkey marketId newVersion := by
                intro hEq
                exact hv2New (congrArg RegistryKey.version hEq)
              rw [hOldVersion _ hKey2OldNe hKey2NewNe] at h2
              have hEq := hInv.singleActive marketId oldVersion v2 oldEntry e2
                hOldLook h2 hOldActive ha2
              exact False.elim (hv2Old hEq.symm)
        · by_cases hv2Old : v2 = oldVersion
          · subst v2
            rw [hNewVersion] at h2
            simp only [Option.some.injEq] at h2
            subst h2
            simp at ha2
          · by_cases hv2New : v2 = newVersion
            · subst v2
              have hKey1OldNe : mkey marketId v1 ≠ mkey marketId oldVersion := by
                intro hEq
                exact hv1Old (congrArg RegistryKey.version hEq)
              have hKey1NewNe : mkey marketId v1 ≠ mkey marketId newVersion := by
                intro hEq
                exact hv1New (congrArg RegistryKey.version hEq)
              rw [hOldVersion _ hKey1OldNe hKey1NewNe] at h1
              have hEq := hInv.singleActive marketId v1 oldVersion e1 oldEntry
                h1 hOldLook ha1 hOldActive
              exact False.elim (hv1Old hEq)
            · have hKey1OldNe : mkey marketId v1 ≠ mkey marketId oldVersion := by
                intro hEq
                exact hv1Old (congrArg RegistryKey.version hEq)
              have hKey1NewNe : mkey marketId v1 ≠ mkey marketId newVersion := by
                intro hEq
                exact hv1New (congrArg RegistryKey.version hEq)
              have hKey2OldNe : mkey marketId v2 ≠ mkey marketId oldVersion := by
                intro hEq
                exact hv2Old (congrArg RegistryKey.version hEq)
              have hKey2NewNe : mkey marketId v2 ≠ mkey marketId newVersion := by
                intro hEq
                exact hv2New (congrArg RegistryKey.version hEq)
              rw [hOldVersion _ hKey1OldNe hKey1NewNe] at h1
              rw [hOldVersion _ hKey2OldNe hKey2NewNe] at h2
              exact hInv.singleActive marketId v1 v2 e1 e2 h1 h2 ha1 ha2
    · have hKeyNe1 := hKeyMarketNe m v1 hm
      have hKeyNe2 := hKeyMarketNe m v2 hm
      rw [hOldVersion _ hKeyNe1.1 hKeyNe1.2] at h1
      rw [hOldVersion _ hKeyNe2.1 hKeyNe2.2] at h2
      exact hInv.singleActive m v1 v2 e1 e2 h1 h2 ha1 ha2
  have hCovers' : ∀ m v e, stNew.versions (mkey m v) = some e →
      ∃ l, stNew.latest m = some l := by
    intro m v e hk
    by_cases hm : m = marketId
    · subst m
      exact ⟨_, hNewLatest⟩
    · have hKeyNe := hKeyMarketNe m v hm
      rw [hOldVersion _ hKeyNe.1 hKeyNe.2] at hk
      obtain ⟨l, hl⟩ := hInv.latestCoversVersions m v e hk
      exact ⟨l, by rw [hOldLatest m hm]; exact hl⟩
  have hActive' : ∀ m l, stNew.latest m = some l →
      ∃ e, stNew.versions (mkey m l.activeVersion) = some e ∧
        e.status = RegistryStatus.Active := by
    intro m l hl
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      refine ⟨{ poolId := newPoolId, status := RegistryStatus.Active, successor := none,
                codeHash := codeHash, migrationDeadline := deadline }, ?_, rfl⟩
      simpa using hAddedVersion
    · rw [hOldLatest m hm] at hl
      obtain ⟨e, he, hst⟩ := hInv.latestActive m l hl
      have hKeyNe := hKeyMarketNe m l.activeVersion hm
      refine ⟨e, ?_, hst⟩
      rwa [hOldVersion _ hKeyNe.1 hKeyNe.2]
  have hSunset' : ∀ m l, stNew.latest m = some l → l.hasSunset = true →
      ∃ se, stNew.versions (mkey m l.sunsetVersion) = some se ∧
        (se.status = RegistryStatus.Sunset ∨ se.status = RegistryStatus.Deprecated) := by
    intro m l hl hHas
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      refine ⟨{ oldEntry with
                status := RegistryStatus.Sunset
                successor := some newPoolId
                migrationDeadline := deadline }, ?_, Or.inl rfl⟩
      simpa using hNewVersion
    · rw [hOldLatest m hm] at hl
      obtain ⟨se, hse, hstat⟩ := hInv.latestSunset m l hl hHas
      have hKeyNe := hKeyMarketNe m l.sunsetVersion hm
      refine ⟨se, ?_, hstat⟩
      rwa [hOldVersion _ hKeyNe.1 hKeyNe.2]
  exact ⟨hSingle', hUnique', hPoolSound', hCovers', hActive', hSunset'⟩

theorem registerMarketState_tolkInvariant
    (st : MultiRegistry) (opId marketId version poolId codeHash : Nat)
    (hInv : TolkRegistryInvariant st)
    (hG : st.processedOps opId = false ∧
          version ≠ 0 ∧ poolId ≠ 0 ∧ codeHash ≠ 0 ∧
          st.versions (mkey marketId version) = none ∧
          st.usedPools poolId = none ∧
          st.latest marketId = none) :
    TolkRegistryInvariant (registerMarketState st opId marketId version poolId codeHash) := by
  obtain ⟨hProc, hVer, hPool, hCode, hKeyVacant, hPoolFree, hLatestNone⟩ := hG
  let stNew := registerMarketState st opId marketId version poolId codeHash
  change TolkRegistryInvariant stNew
  have hBase : RegistryInvariant stNew :=
    registerMarketState_invariant st opId marketId version poolId codeHash hInv.base
      ⟨hProc, hVer, hPool, hCode, hKeyVacant, hPoolFree, hLatestNone⟩
  have hNewVersion : stNew.versions (mkey marketId version) =
      some { poolId := poolId, status := RegistryStatus.Active, successor := none,
             codeHash := codeHash, migrationDeadline := 0 } := by
    simp [stNew, registerMarketState]
  have hOldVersion : ∀ k, k ≠ mkey marketId version →
      stNew.versions k = st.versions k := by
    intro k hk
    simp [stNew, registerMarketState, hk]
  have hNewLatest : stNew.latest marketId =
      some { activeVersion := version, hasSunset := false, sunsetVersion := 0,
             migrationDeadline := 0 } := by
    simp [stNew, registerMarketState]
  have hOldLatest : ∀ m, m ≠ marketId → stNew.latest m = st.latest m := by
    intro m hm
    simp [stNew, registerMarketState, hm]
  have hKeyMarketNe : ∀ m v, m ≠ marketId →
      mkey m v ≠ mkey marketId version := by
    intro m v hm hEq
    exact hm (congrArg RegistryKey.marketId hEq)
  have hKeyVerNe : ∀ v, v ≠ version →
      mkey marketId v ≠ mkey marketId version := by
    intro v hv hEq
    exact hv (congrArg RegistryKey.version hEq)
  have hPrior : PriorVersionsDeprecatedExceptSunset stNew := by
    intro m l v e hl hv hne he
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      by_cases hvEq : v = version
      · subst v
        rw [hNewVersion] at he
        simp only [Option.some.injEq] at he
        subst he
        simp at hv
      · have hKeyNe : mkey marketId v ≠ mkey marketId version :=
          hKeyVerNe v hvEq
        rw [hOldVersion _ hKeyNe] at he
        obtain ⟨l0, hl0⟩ := hInv.base.latestCoversVersions marketId v e he
        rw [hLatestNone] at hl0
        cases hl0
    · have hKeyNe := hKeyMarketNe m v hm
      rw [hOldVersion _ hKeyNe] at he
      rw [hOldLatest m hm] at hl
      exact hInv.priorExceptSunset m l v e hl hv hne he
  have hBounded : VersionsBoundedByActive stNew := by
    intro m l v e hl he
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      by_cases hvEq : v = version
      · subst v
        exact Nat.le_refl version
      · rw [hOldVersion _ (hKeyVerNe v hvEq)] at he
        obtain ⟨l0, hl0⟩ := hInv.base.latestCoversVersions marketId v e he
        rw [hLatestNone] at hl0
        cases hl0
    · rw [hOldLatest m hm] at hl
      have hKeyNe := hKeyMarketNe m v hm
      rw [hOldVersion _ hKeyNe] at he
      exact hInv.versionsBounded m l v e hl he
  have hPos : VersionKeysPositive stNew := by
    intro m v e he
    by_cases hmv : mkey m v = mkey marketId version
    · have hvEq : v = version := congrArg RegistryKey.version hmv
      subst v
      exact Nat.pos_of_ne_zero hVer
    · rw [hOldVersion _ hmv] at he
      exact hInv.versionsPositive m v e he
  have hZero : SunsetZeroWhenNone stNew := by
    intro m l hl hNone
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      rfl
    · rw [hOldLatest m hm] at hl
      exact hInv.sunsetZeroWhenNone m l hl hNone
  have hBelow : SunsetBelowActive stNew := by
    intro m l hl hHas
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      simp at hHas
    · rw [hOldLatest m hm] at hl
      exact hInv.sunsetBelowActive m l hl hHas
  exact ⟨hBase, hPrior, hBounded, hPos, hZero, hBelow⟩

theorem upgradeMarketState_tolkInvariant
    (st : MultiRegistry) (opId marketId oldVersion newVersion newPoolId
      codeHash deadline : Nat) (oldEntry : VersionRecord) (lat : LatestRecord)
    (hInv : TolkRegistryInvariant st)
    (hOldLook : st.versions (mkey marketId oldVersion) = some oldEntry)
    (hLatLook : st.latest marketId = some lat)
    (hG : st.processedOps opId = false ∧
          oldEntry.status = RegistryStatus.Active ∧
          lat.activeVersion = oldVersion ∧
          oldVersion < newVersion ∧
          newPoolId ≠ 0 ∧ codeHash ≠ 0 ∧
          st.versions (mkey marketId newVersion) = none ∧
          newPoolId ≠ oldEntry.poolId ∧
          st.usedPools newPoolId = none ∧
          (lat.hasSunset = true →
            ∃ se, st.versions (mkey marketId lat.sunsetVersion) = some se ∧
              se.status = RegistryStatus.Deprecated)) :
    TolkRegistryInvariant (upgradeMarketState st opId marketId oldVersion newVersion
      newPoolId codeHash deadline oldEntry) := by
  obtain ⟨hProc, hOldActive, hLatActive, hLt, hNewPoolNe, hCode,
    hNewVacant, hPoolDiff, hNewPoolFree, hPriorSunsetDep⟩ := hG
  let stNew := upgradeMarketState st opId marketId oldVersion newVersion
    newPoolId codeHash deadline oldEntry
  change TolkRegistryInvariant stNew
  have hBase : RegistryInvariant stNew :=
    upgradeMarketStateTolk_invariant st opId marketId oldVersion newVersion
      newPoolId codeHash deadline oldEntry lat hInv.base hOldLook hLatLook
      ⟨hProc, hOldActive, hLatActive, hLt, hNewPoolNe, hCode, hNewVacant,
        hPoolDiff, hNewPoolFree⟩
  have hNewVersion : stNew.versions (mkey marketId oldVersion) =
      some { oldEntry with
             status := RegistryStatus.Sunset
             successor := some newPoolId
             migrationDeadline := deadline } := by
    simp [stNew, upgradeMarketState]
  have hNewKeyNeOld : mkey marketId newVersion ≠ mkey marketId oldVersion := by
    intro hEq
    have hv := congrArg RegistryKey.version hEq
    simp [mkey] at hv
    omega
  have hAddedVersion : stNew.versions (mkey marketId newVersion) =
      some { poolId := newPoolId, status := RegistryStatus.Active, successor := none,
             codeHash := codeHash, migrationDeadline := deadline } := by
    simp [stNew, upgradeMarketState, hNewKeyNeOld]
  have hOldVersion : ∀ k, k ≠ mkey marketId oldVersion →
      k ≠ mkey marketId newVersion → stNew.versions k = st.versions k := by
    intro k hko hkn
    simp [stNew, upgradeMarketState, hko, hkn]
  have hNewLatest : stNew.latest marketId =
      some { activeVersion := newVersion, hasSunset := true,
             sunsetVersion := oldVersion, migrationDeadline := deadline } := by
    simp [stNew, upgradeMarketState]
  have hOldLatest : ∀ m, m ≠ marketId → stNew.latest m = st.latest m := by
    intro m hm
    simp [stNew, upgradeMarketState, hm]
  have hKeyMarketNe : ∀ m v, m ≠ marketId →
      mkey m v ≠ mkey marketId oldVersion ∧
      mkey m v ≠ mkey marketId newVersion := by
    intro m v hm
    constructor <;> intro hEq <;>
      exact hm (congrArg RegistryKey.marketId hEq)
  have hPrior : PriorVersionsDeprecatedExceptSunset stNew := by
    intro m l v e hl hv hne he
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      by_cases hvOld : v = oldVersion
      · exact False.elim (hne hvOld)
      by_cases hvNew : v = newVersion
      · subst v
        exact False.elim (Nat.lt_irrefl newVersion hv)
      have hKeyNeOld : mkey marketId v ≠ mkey marketId oldVersion := by
        intro hEq
        exact hvOld (congrArg RegistryKey.version hEq)
      have hKeyNeNew : mkey marketId v ≠ mkey marketId newVersion := by
        intro hEq
        exact hvNew (congrArg RegistryKey.version hEq)
      rw [hOldVersion _ hKeyNeOld hKeyNeNew] at he
      have hLeOld : v ≤ oldVersion := by
        have hb := hInv.versionsBounded marketId lat v e hLatLook he
        rwa [hLatActive] at hb
      have hLtOld : v < oldVersion := Nat.lt_of_le_of_ne hLeOld hvOld
      have hLtLat : v < lat.activeVersion := by
        rw [hLatActive]
        exact hLtOld
      by_cases hHas : lat.hasSunset = true
      · by_cases hvSun : v = lat.sunsetVersion
        · subst v
          obtain ⟨se, hse, hseDep⟩ := hPriorSunsetDep hHas
          rw [hse] at he
          have hEq := Option.some.inj he
          rw [← hEq]
          exact hseDep
        · exact hInv.priorExceptSunset marketId lat v e hLatLook hLtLat hvSun he
      · have hFalse : lat.hasSunset = false := by
          cases h : lat.hasSunset <;> simp_all
        have hZero := hInv.sunsetZeroWhenNone marketId lat hLatLook hFalse
        have hPos := hInv.versionsPositive marketId v e he
        have hvSun : v ≠ lat.sunsetVersion := by
          intro hEq
          rw [hZero] at hEq
          omega
        exact hInv.priorExceptSunset marketId lat v e hLatLook hLtLat hvSun he
    · have hKeyNe := hKeyMarketNe m v hm
      rw [hOldLatest m hm] at hl
      rw [hOldVersion _ hKeyNe.1 hKeyNe.2] at he
      exact hInv.priorExceptSunset m l v e hl hv hne he
  have hBounded : VersionsBoundedByActive stNew := by
    intro m l v e hl he
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      by_cases hvOld : v = oldVersion
      · subst v
        dsimp
        omega
      by_cases hvNew : v = newVersion
      · subst v
        exact Nat.le_refl newVersion
      have hKeyNeOld : mkey marketId v ≠ mkey marketId oldVersion := by
        intro hEq
        exact hvOld (congrArg RegistryKey.version hEq)
      have hKeyNeNew : mkey marketId v ≠ mkey marketId newVersion := by
        intro hEq
        exact hvNew (congrArg RegistryKey.version hEq)
      rw [hOldVersion _ hKeyNeOld hKeyNeNew] at he
      have hb := hInv.versionsBounded marketId lat v e hLatLook he
      rw [hLatActive] at hb
      dsimp
      omega
    · rw [hOldLatest m hm] at hl
      have hKeyNe := hKeyMarketNe m v hm
      rw [hOldVersion _ hKeyNe.1 hKeyNe.2] at he
      exact hInv.versionsBounded m l v e hl he
  have hPos : VersionKeysPositive stNew := by
    intro m v e he
    by_cases hmvOld : mkey m v = mkey marketId oldVersion
    · have hvEq : v = oldVersion := congrArg RegistryKey.version hmvOld
      subst v
      have hOldPos := hInv.versionsPositive marketId oldVersion oldEntry hOldLook
      omega
    · by_cases hmvNew : mkey m v = mkey marketId newVersion
      · have hvEq : v = newVersion := congrArg RegistryKey.version hmvNew
        subst v
        have hOldPos := hInv.versionsPositive marketId oldVersion oldEntry hOldLook
        omega
      · rw [hOldVersion _ hmvOld hmvNew] at he
        exact hInv.versionsPositive m v e he
  have hZero : SunsetZeroWhenNone stNew := by
    intro m l hl hNone
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      simp at hNone
    · rw [hOldLatest m hm] at hl
      exact hInv.sunsetZeroWhenNone m l hl hNone
  have hBelow : SunsetBelowActive stNew := by
    intro m l hl hHas
    by_cases hm : m = marketId
    · subst m
      rw [hNewLatest] at hl
      simp only [Option.some.injEq] at hl
      subst hl
      exact hLt
    · rw [hOldLatest m hm] at hl
      exact hInv.sunsetBelowActive m l hl hHas
  exact ⟨hBase, hPrior, hBounded, hPos, hZero, hBelow⟩

theorem setStatusState_tolkInvariant
    (st : MultiRegistry) (opId marketId version : Nat)
    (entry : VersionRecord) (newStatus : RegistryStatus)
    (hInv : TolkRegistryInvariant st)
    (hLook : st.versions (mkey marketId version) = some entry)
    (hG : st.processedOps opId = false ∧
          statusRank entry.status < statusRank newStatus ∧
          notLatestActive st marketId version) :
    TolkRegistryInvariant (setStatusState st opId marketId version entry newStatus) := by
  let stNew := setStatusState st opId marketId version entry newStatus
  change TolkRegistryInvariant stNew
  have hBase : RegistryInvariant stNew :=
    setStatusState_invariant st opId marketId version entry newStatus
      hInv.base hLook hG
  have hNewVersion : stNew.versions (mkey marketId version) =
      some { entry with status := newStatus } := by
    simp [stNew, setStatusState]
  have hOldVersion : ∀ k, k ≠ mkey marketId version →
      stNew.versions k = st.versions k := by
    intro k hk
    simp [stNew, setStatusState, hk]
  have hSameLatest : ∀ m, stNew.latest m = st.latest m := by
    intro m
    simp [stNew, setStatusState]
  have hPrior : PriorVersionsDeprecatedExceptSunset stNew := by
    intro m l v e hl hv hne he
    by_cases hKey : mkey m v = mkey marketId version
    · have hm : m = marketId := congrArg RegistryKey.marketId hKey
      have hvEq : v = version := congrArg RegistryKey.version hKey
      subst m
      subst v
      have hlOld : st.latest marketId = some l := by
        rw [← hSameLatest marketId]
        exact hl
      have hDep := hInv.priorExceptSunset marketId l version entry
        hlOld hv hne hLook
      have hRank := hG.2.1
      rw [hDep] at hRank
      cases newStatus <;> simp [statusRank] at hRank
    · have hlOld : st.latest m = some l := by
        rw [← hSameLatest m]
        exact hl
      rw [hOldVersion _ hKey] at he
      exact hInv.priorExceptSunset m l v e hlOld hv hne he
  have hBounded : VersionsBoundedByActive stNew := by
    intro m l v e hl he
    have hlOld : st.latest m = some l := by
      rw [← hSameLatest m]
      exact hl
    by_cases hKey : mkey m v = mkey marketId version
    · have hm : m = marketId := congrArg RegistryKey.marketId hKey
      have hvEq : v = version := congrArg RegistryKey.version hKey
      subst m
      subst v
      exact hInv.versionsBounded marketId l version entry hlOld hLook
    · rw [hOldVersion _ hKey] at he
      exact hInv.versionsBounded m l v e hlOld he
  have hPos : VersionKeysPositive stNew := by
    intro m v e he
    by_cases hKey : mkey m v = mkey marketId version
    · have hm : m = marketId := congrArg RegistryKey.marketId hKey
      have hvEq : v = version := congrArg RegistryKey.version hKey
      subst m
      subst v
      exact hInv.versionsPositive marketId version entry hLook
    · rw [hOldVersion _ hKey] at he
      exact hInv.versionsPositive m v e he
  have hZero : SunsetZeroWhenNone stNew := by
    intro m l hl hNone
    rw [hSameLatest m] at hl
    exact hInv.sunsetZeroWhenNone m l hl hNone
  have hBelow : SunsetBelowActive stNew := by
    intro m l hl hHas
    rw [hSameLatest m] at hl
    exact hInv.sunsetBelowActive m l hl hHas
  exact ⟨hBase, hPrior, hBounded, hPos, hZero, hBelow⟩

theorem emptyMultiRegistry_tolkInvariant :
    TolkRegistryInvariant emptyMultiRegistry := by
  refine ⟨emptyMultiRegistry_invariant, ?_, ?_, ?_, ?_, ?_⟩
  · intro m l v e hl
    simp [emptyMultiRegistry] at hl
  · intro m l v e hl
    simp [emptyMultiRegistry] at hl
  · intro m v e he
    simp [emptyMultiRegistry] at he
  · intro m l hl
    simp [emptyMultiRegistry] at hl
  · intro m l hl
    simp [emptyMultiRegistry] at hl

theorem applyMultiRegistryOpTolk_preserves_tolkInvariant
    {st st' : MultiRegistry} {op : MultiRegistryOp}
    (hInv : TolkRegistryInvariant st)
    (hStep : applyMultiRegistryOpTolk st op = some st') :
    TolkRegistryInvariant st' := by
  cases op with
  | registerMarket opId marketId version poolId codeHash =>
    simp only [applyMultiRegistryOpTolk, registryRegisterMarket] at hStep
    split at hStep
    next hG =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      exact registerMarketState_tolkInvariant st opId marketId version
        poolId codeHash hInv hG
    next => cases hStep
  | proposeUpgrade opId marketId oldVersion newVersion newPoolId codeHash deadline now =>
    simp only [applyMultiRegistryOpTolk, registryProposeUpgradeTolk] at hStep
    split at hStep
    next => cases hStep
    next =>
      cases hOld : st.versions (mkey marketId oldVersion) with
      | none => simp [hOld] at hStep
      | some oldEntry =>
        cases hLat : st.latest marketId with
        | none => simp [hOld, hLat] at hStep
        | some lat =>
          simp only [hOld, hLat] at hStep
          split at hStep
          next hG =>
            simp only [Option.some.injEq] at hStep
            subst hStep
            exact upgradeMarketState_tolkInvariant st opId marketId oldVersion
              newVersion newPoolId codeHash deadline oldEntry lat hInv hOld hLat hG
          next => cases hStep
  | setStatus opId marketId version newStatus =>
    simp only [applyMultiRegistryOpTolk, registrySetStatusTolk] at hStep
    cases hOld : st.versions (mkey marketId version) with
    | none => simp [hOld] at hStep
    | some entry =>
      simp only [hOld] at hStep
      split at hStep
      next hG =>
        simp only [Option.some.injEq] at hStep
        subst hStep
        exact setStatusState_tolkInvariant st opId marketId version entry
          newStatus hInv hOld hG
      next => cases hStep

/-- Reachability from the empty registry under the exact Tolk transition system. -/
inductive ReachableTolk : MultiRegistry → Prop where
  | empty : ReachableTolk emptyMultiRegistry
  | step : ∀ {st st' : MultiRegistry} {op : MultiRegistryOp},
      ReachableTolk st →
      applyMultiRegistryOpTolk st op = some st' →
      ReachableTolk st'

theorem reachableTolk_tolkInvariant
    {st : MultiRegistry} (hReach : ReachableTolk st) :
    TolkRegistryInvariant st := by
  induction hReach with
  | empty => exact emptyMultiRegistry_tolkInvariant
  | step _ hStep ih => exact applyMultiRegistryOpTolk_preserves_tolkInvariant ih hStep

/-- Every state reachable from `emptyMultiRegistry` under the exact Tolk
    transitions satisfies all six `RegistryInvariant` fields. -/
theorem reachableTolk_registryInvariant
    {st : MultiRegistry} (hReach : ReachableTolk st) :
    RegistryInvariant st :=
  (reachableTolk_tolkInvariant hReach).base

/-- Inductively derived prior-deprecation ordering: in every reachable state,
    every version below `activeVersion` other than `sunsetVersion` is
    `Deprecated` — never assumed as an upgrade precondition. -/
theorem reachableTolk_priorVersionsDeprecatedExceptSunset
    {st : MultiRegistry} (hReach : ReachableTolk st)
    {m : Nat} {l : LatestRecord} (hLat : st.latest m = some l)
    {v : Nat} {e : VersionRecord}
    (hv : v < l.activeVersion) (hne : v ≠ l.sunsetVersion)
    (he : st.versions (mkey m v) = some e) :
    e.status = RegistryStatus.Deprecated :=
  (reachableTolk_tolkInvariant hReach).priorExceptSunset m l v e hLat hv hne he

theorem registryProposeUpgradeTolk_requires_prior_versions_deprecated
    {st st' : MultiRegistry}
    {opId marketId oldVersion newVersion newPoolId codeHash deadline now : Nat}
    (hInv : TolkRegistryInvariant st)
    (hStep : registryProposeUpgradeTolk st opId marketId oldVersion newVersion
      newPoolId codeHash deadline now = some st') :
    priorVersionsDeprecated st marketId oldVersion := by
  unfold registryProposeUpgradeTolk at hStep
  split at hStep
  next => cases hStep
  next =>
    cases hOld : st.versions (mkey marketId oldVersion) with
    | none => simp [hOld] at hStep
    | some oldEntry =>
      cases hLat : st.latest marketId with
      | none => simp [hOld, hLat] at hStep
      | some lat =>
        simp only [hOld, hLat] at hStep
        split at hStep
        next hG =>
          have hLatActive : lat.activeVersion = oldVersion := hG.2.2.1
          have hHas : lat.hasSunset = true →
              ∃ se, st.versions (mkey marketId lat.sunsetVersion) = some se ∧
                se.status = RegistryStatus.Deprecated := hG.2.2.2.2.2.2.2.2.2
          intro v e hv he
          by_cases hSun : v = lat.sunsetVersion
          · subst v
            by_cases hHasTrue : lat.hasSunset = true
            · obtain ⟨se, hse, hseDep⟩ := hHas hHasTrue
              rw [hse] at he
              have hEq := Option.some.inj he
              rw [← hEq]
              exact hseDep
            · have hFalse : lat.hasSunset = false := by
                cases h : lat.hasSunset <;> simp_all
              have hZero := hInv.sunsetZeroWhenNone marketId lat hLat hFalse
              have hPos := hInv.versionsPositive marketId lat.sunsetVersion e he
              omega
          · exact hInv.priorExceptSunset marketId lat v e hLat
              (by omega) hSun he
        next => cases hStep

/-- From any reachable state, a successful exact-Tolk upgrade proves all
    versions below `oldVersion` were already `Deprecated` before the upgrade. -/
theorem reachableTolk_upgrade_requires_prior_versions_deprecated
    {st st' : MultiRegistry} (hReach : ReachableTolk st)
    {opId marketId oldVersion newVersion newPoolId codeHash deadline now : Nat}
    (hStep : registryProposeUpgradeTolk st opId marketId oldVersion newVersion
      newPoolId codeHash deadline now = some st') :
    priorVersionsDeprecated st marketId oldVersion :=
  registryProposeUpgradeTolk_requires_prior_versions_deprecated
    (reachableTolk_tolkInvariant hReach) hStep

/-! ## 3. `wTON` 1:1 Native TON Backing Conservation -/

structure WtonState where
  totalSupply : Nat
  backingTon : Nat
  minReserve : Nat
  balances : Nat → Nat

def walletBalance (s : WtonState) (owner : Nat) : Nat :=
  s.balances owner

def totalWalletBalances (s : WtonState) : List Nat → Nat
  | [] => 0
  | o :: os => s.balances o + totalWalletBalances s os

def SupplyConservation (s : WtonState) (owners : List Nat) : Prop :=
  s.totalSupply = totalWalletBalances s owners

theorem totalWalletBalances_congr
    {s t : WtonState} (hBal : ∀ o, s.balances o = t.balances o) :
    ∀ owners, totalWalletBalances s owners = totalWalletBalances t owners
  | [] => rfl
  | o :: os => by
      simp [totalWalletBalances, hBal o, totalWalletBalances_congr hBal os]

theorem totalWalletBalances_update_other
    (s : WtonState) (ts bt : Nat) (owners : List Nat) :
    totalWalletBalances { s with
      totalSupply := ts
      backingTon := bt } owners = totalWalletBalances s owners := by
  apply totalWalletBalances_congr
  intro o
  rfl

def FullBacking (s : WtonState) : Prop :=
  s.backingTon ≥ s.totalSupply + s.minReserve

/-- Legacy aggregate wrap transition (retained for compatibility). -/
def wrap (s : WtonState) (amount : Nat) : Option WtonState :=
  some { s with
    totalSupply := s.totalSupply + amount
    backingTon := s.backingTon + amount }

/-- Legacy aggregate burn transition (retained for compatibility). -/
def burn (s : WtonState) (amount : Nat) : Option WtonState :=
  if amount ≤ s.totalSupply then
    some { s with
      totalSupply := s.totalSupply - amount
      backingTon := s.backingTon - amount }
  else none

/-- Legacy surplus-sweep model. Note: `wton_master.tolk` has NO arbitrary
    `sweepExcess` operation; this transition exists only for backward-compatible
    naming. Its own guard permits removing only surplus above full backing, so
    preservation does not need an external invariant hypothesis. -/
def sweepExcess (s : WtonState) (amount : Nat) : Option WtonState :=
  if amount ≤ s.backingTon ∧
     s.backingTon - amount ≥ s.totalSupply + s.minReserve then
    some { s with backingTon := s.backingTon - amount }
  else none

theorem wton_wrap_preserves_backing
    {s s' : WtonState} {amount : Nat}
    (hInv : FullBacking s)
    (hStep : wrap s amount = some s') :
    FullBacking s' := by
  unfold wrap at hStep
  simp only [Option.some.injEq] at hStep
  subst hStep
  unfold FullBacking at *
  dsimp
  omega

theorem wton_burn_preserves_backing
    {s s' : WtonState} {amount : Nat}
    (hInv : FullBacking s)
    (hStep : burn s amount = some s') :
    FullBacking s' := by
  unfold burn at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    unfold FullBacking at *
    dsimp
    omega
  · cases hStep

/-- Legacy sweep theorem with the unused `_hInv` hypothesis removed; see the
    `sweepExcess` docstring: the real contract has no arbitrary sweep operation. -/
theorem wton_sweep_preserves_backing
    {s s' : WtonState} {amount : Nat}
    (hStep : sweepExcess s amount = some s') :
    FullBacking s' := by
  unfold sweepExcess at hStep
  split at hStep
  · simp only [Option.some.injEq] at hStep
    subst hStep
    unfold FullBacking at *
    dsimp
    omega
  · cases hStep

/-- Real contract plain-TON top-up path (empty body accepts native TON). -/
def wtonTopUp (s : WtonState) (amount : Nat) : Option WtonState :=
  some { s with backingTon := s.backingTon + amount }

theorem wton_top_up_preserves_backing
    {s s' : WtonState} {amount : Nat}
    (hInv : FullBacking s)
    (hStep : wtonTopUp s amount = some s') :
    FullBacking s' ∧
    s'.totalSupply = s.totalSupply ∧
    (∀ o, s'.balances o = s.balances o) := by
  unfold wtonTopUp at hStep
  simp only [Option.some.injEq] at hStep
  subst hStep
  refine ⟨?_, rfl, fun _ => rfl⟩
  unfold FullBacking at *
  dsimp
  omega

/-- Wrap mint pending delivery: master increments `totalSupply` and `backingTon`
    before the wallet internal transfer is confirmed (wallet balance not yet credited). -/
def wtonWrapMintPending (s : WtonState) (amount : Nat) : Option WtonState :=
  if amount > 0 then
    some { s with
      totalSupply := s.totalSupply + amount
      backingTon := s.backingTon + amount }
  else none

/-- Mint internal-transfer bounce: decrement phantom `totalSupply`, refund TON
    from backing (bounded by the minted amount), and leave wallet balances untouched. -/
def wtonWrapMintBounce
    (s : WtonState) (_recipient amount refund : Nat) : Option WtonState :=
  if amount ≤ s.totalSupply ∧ refund ≤ amount then
    some { s with
      totalSupply := s.totalSupply - amount
      backingTon := s.backingTon - refund }
  else none

theorem wton_wrap_bounce_preserves_backing
    {s s' : WtonState} {recipient amount refund : Nat}
    (hInv : FullBacking s)
    (hBounce : wtonWrapMintBounce s recipient amount refund = some s') :
    FullBacking s' ∧
    s'.totalSupply = s.totalSupply - amount ∧
    s'.backingTon = s.backingTon - refund ∧
    s'.balances recipient = s.balances recipient ∧
    (∀ owners, s.totalSupply = totalWalletBalances s owners + amount →
      SupplyConservation s' owners) := by
  unfold wtonWrapMintBounce at hBounce
  split at hBounce
  · simp only [Option.some.injEq] at hBounce
    subst hBounce
    refine ⟨?_, rfl, rfl, rfl, ?_⟩
    · unfold FullBacking at *
      dsimp
      omega
    · intro owners hPending
      unfold SupplyConservation at *
      have hBal := totalWalletBalances_update_other s
        (s.totalSupply - amount) (s.backingTon - refund) owners
      rw [hBal]
      dsimp only
      omega
  · cases hBounce

/-- Wallet-side burn request: debits the owner balance before sending notification. -/
def wtonBurnRequest (s : WtonState) (owner amount : Nat) : Option WtonState :=
  if amount ≤ s.balances owner then
    some { s with
      balances := fun o =>
        if o = owner then s.balances o - amount else s.balances o }
  else none

/-- Bounced burn notification: restores the debited owner balance with zero loss. -/
def wtonBurnNotificationBounce (s : WtonState) (owner amount : Nat) :
    Option WtonState :=
  some { s with
    balances := fun o =>
      if o = owner then s.balances o + amount else s.balances o }

theorem wton_burn_bounce_preserves_user_balance
    {s0 s1 s2 : WtonState} {owner amount : Nat}
    (hInv : FullBacking s0)
    (hRequest : wtonBurnRequest s0 owner amount = some s1)
    (hBounce : wtonBurnNotificationBounce s1 owner amount = some s2) :
    s2.balances owner = s0.balances owner ∧
    (∀ o, s2.balances o = s0.balances o) ∧
    s2.totalSupply = s0.totalSupply ∧
    s2.backingTon = s0.backingTon ∧
    FullBacking s2 := by
  unfold wtonBurnRequest at hRequest
  split at hRequest
  next hLe =>
    simp only [Option.some.injEq] at hRequest
    subst hRequest
    unfold wtonBurnNotificationBounce at hBounce
    simp only [Option.some.injEq] at hBounce
    subst hBounce
    refine ⟨?_, ?_, rfl, rfl, ?_⟩
    · simp [hLe]
    · intro o
      by_cases ho : o = owner
      · subst ho
        simp [hLe]
      · simp [ho]
    · unfold FullBacking at *
      dsimp
      exact hInv
  next => cases hRequest

/-- Exact contract burn reserve check: `newTotal + MIN_STORAGE_RESERVE + amount
    + WTON_BURN_FEE_RESERVE` must be available before unlocking TON. -/
def WTON_BURN_FEE_RESERVE : Nat := 5000000

def wtonBurnWithFeeReserve (s : WtonState) (amount : Nat) : Option WtonState :=
  if amount > 0 ∧ amount ≤ s.totalSupply ∧
     s.backingTon ≥ (s.totalSupply - amount) + s.minReserve + amount +
       WTON_BURN_FEE_RESERVE then
    some { s with
      totalSupply := s.totalSupply - amount
      backingTon := s.backingTon - amount }
  else none

theorem wton_burn_with_fee_reserve_preserves_backing
    {s s' : WtonState} {amount : Nat}
    (hStep : wtonBurnWithFeeReserve s amount = some s') :
    FullBacking s' ∧
    s'.totalSupply = s.totalSupply - amount ∧
    s'.backingTon = s.backingTon - amount := by
  unfold wtonBurnWithFeeReserve at hStep
  split at hStep
  next hG =>
    simp only [Option.some.injEq] at hStep
    subst hStep
    refine ⟨?_, rfl, rfl⟩
    unfold FullBacking
    dsimp
    omega
  next => cases hStep

/-- Fee-bounded wrap: incoming value covers 1:1 backing plus `feeMargin`, and
    actual outbound forward/storage fees stay within `feeMargin`, so backing
    surplus cannot be eroded. -/
def wtonWrapFeeBounded
    (s : WtonState) (recipient mintAmount forwardTonAmount inValue feeMargin
      actualFee : Nat) : Option WtonState :=
  if mintAmount > 0 ∧
     actualFee ≤ feeMargin ∧
     mintAmount + forwardTonAmount + feeMargin ≤ inValue then
    some { s with
      totalSupply := s.totalSupply + mintAmount
      backingTon := s.backingTon + (inValue - forwardTonAmount - actualFee)
      balances := fun o =>
        if o = recipient then s.balances o + mintAmount else s.balances o }
  else none

theorem wton_wrap_fee_bounded_preserves_backing
    {s s' : WtonState}
    {recipient mintAmount forwardTonAmount inValue feeMargin actualFee : Nat}
    (hInv : FullBacking s)
    (hStep : wtonWrapFeeBounded s recipient mintAmount forwardTonAmount
      inValue feeMargin actualFee = some s') :
    FullBacking s' ∧
    s'.totalSupply = s.totalSupply + mintAmount ∧
    s'.balances recipient = s.balances recipient + mintAmount ∧
    (∀ o, o ≠ recipient → s'.balances o = s.balances o) := by
  unfold wtonWrapFeeBounded at hStep
  split at hStep
  next hG =>
    obtain ⟨hMint, hFee, hCover⟩ := hG
    simp only [Option.some.injEq] at hStep
    subst hStep
    refine ⟨?_, rfl, ?_, ?_⟩
    · unfold FullBacking at *
      dsimp
      omega
    · simp
    · intro o ho
      simp [ho]
  next => cases hStep

inductive WtonOp where
  | wrap (amount : Nat)
  | burn (amount : Nat)
  | sweepExcess (amount : Nat)
  | topUp (amount : Nat)
  deriving Repr, DecidableEq

def applyWtonOp (s : WtonState) : WtonOp → Option WtonState
  | .wrap amount => wrap s amount
  | .burn amount => burn s amount
  | .sweepExcess amount => sweepExcess s amount
  | .topUp amount => wtonTopUp s amount

def runWtonOps (s : WtonState) : List WtonOp → Option WtonState
  | [] => some s
  | op :: rest =>
      match applyWtonOp s op with
      | none => none
      | some s' => runWtonOps s' rest

theorem wton_op_preserves_backing
    {s s' : WtonState} {op : WtonOp}
    (hInv : FullBacking s)
    (hStep : applyWtonOp s op = some s') :
    FullBacking s' := by
  cases op with
  | wrap amount => exact wton_wrap_preserves_backing hInv hStep
  | burn amount => exact wton_burn_preserves_backing hInv hStep
  | sweepExcess amount => exact wton_sweep_preserves_backing hStep
  | topUp amount => exact (wton_top_up_preserves_backing hInv hStep).1

theorem wton_trace_preserves_full_backing :
    ∀ (ops : List WtonOp) (s s' : WtonState),
      FullBacking s → runWtonOps s ops = some s' → FullBacking s' := by
  intro ops
  induction ops with
  | nil =>
      intro s s' hInv hRun
      simp [runWtonOps] at hRun
      subst hRun
      exact hInv
  | cons op rest ih =>
      intro s s' hInv hRun
      unfold runWtonOps at hRun
      cases hStep : applyWtonOp s op with
      | none => simp [hStep] at hRun
      | some s1 =>
          simp [hStep] at hRun
          exact ih s1 s' (wton_op_preserves_backing hInv hStep) hRun

/-! ### PARITY-3: Exact Post-AUD1-M4 Two-Branch Burn Reserve -/

/-- Result of the exact two-branch `burn_notification` path. -/
structure WtonBurnExactResult where
  state : WtonState
  userReceived : Nat
  outboundFee : Nat
  paidFeesSeparately : Bool

/-- Exact Tolk burn transition (`wton_master.tolk:225-257`):
    - precondition `amount > 0`, `amount ≤ totalSupply`, and
      `backingTon ≥ (totalSupply - amount) + minReserve + amount`;
    - branch A when `backingTon ≥ required + amount + WTON_BURN_FEE_RESERVE`:
      `SEND_MODE_PAY_FEES_SEPARATELY` delivers exact `amount` while the fee is
      paid from the unlocked headroom (`fee ≤ WTON_BURN_FEE_RESERVE`), so the
      master retains at least `required`;
    - branch B otherwise: `send(0)` deducts `min fee amount` from the unlocked
      message value, so the recipient receives `amount - min fee amount` and
      the master still retains at least `required`. -/
def wtonBurnExactReserve (s : WtonState) (amount fee : Nat) :
    Option WtonBurnExactResult :=
  if amount > 0 ∧ amount ≤ s.totalSupply ∧
     s.backingTon ≥ (s.totalSupply - amount) + s.minReserve + amount then
    let required := (s.totalSupply - amount) + s.minReserve
    let newTotal := s.totalSupply - amount
    if s.backingTon ≥ required + amount + WTON_BURN_FEE_RESERVE then
      if fee ≤ WTON_BURN_FEE_RESERVE then
        some { state := { s with
                            totalSupply := newTotal
                            backingTon := s.backingTon - amount - fee }
               userReceived := amount
               outboundFee := fee
               paidFeesSeparately := true }
      else none
    else
      let feePaid := min fee amount
      some { state := { s with
                          totalSupply := newTotal
                          backingTon := s.backingTon - amount }
             userReceived := amount - feePaid
             outboundFee := feePaid
             paidFeesSeparately := false }
  else none

theorem wton_burn_exact_reserve_preserves_backing
    {s : WtonState} {amount fee : Nat} {r : WtonBurnExactResult}
    (hStep : wtonBurnExactReserve s amount fee = some r) :
    FullBacking r.state ∧
    r.state.totalSupply = s.totalSupply - amount ∧
    r.state.backingTon ≥ (s.totalSupply - amount) + s.minReserve ∧
    (r.paidFeesSeparately = true →
      r.userReceived = amount ∧
      r.outboundFee ≤ WTON_BURN_FEE_RESERVE ∧
      r.state.backingTon = s.backingTon - amount - r.outboundFee) ∧
    (r.paidFeesSeparately = false →
      r.outboundFee = min fee amount ∧
      r.outboundFee ≤ min fee amount ∧
      r.userReceived = amount - r.outboundFee ∧
      r.state.backingTon = s.backingTon - amount) := by
  unfold wtonBurnExactReserve at hStep
  split at hStep
  next hG =>
    obtain ⟨hAmtPos, hAmtLe, hBal⟩ := hG
    dsimp only at hStep
    split at hStep
    next hHead =>
      split at hStep
      next hFee =>
        simp only [Option.some.injEq] at hStep
        subst hStep
        refine ⟨?_, ?_, ?_, ?_, ?_⟩
        · unfold FullBacking
          dsimp
          omega
        · rfl
        · dsimp
          omega
        · intro _
          exact ⟨rfl, hFee, rfl⟩
        · intro hFalse
          cases hFalse
      next => cases hStep
    next hNoHead =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      refine ⟨?_, ?_, ?_, ?_, ?_⟩
      · unfold FullBacking
        dsimp
        omega
      · rfl
      · dsimp
        omega
      · intro hTrue
        cases hTrue
      · intro _
        exact ⟨rfl, Nat.le_refl _, rfl, rfl⟩
  next => cases hStep

/-! ## 4. Oracle Price-Jump Circuit Breaker & Per-Tx Outflow Caps -/

/-- Basis-point price-jump guard: `|price - anchor| * 10000 ≤ anchor * maxJumpBps`. -/
def priceJumpOk (anchor price maxJumpBps : Nat) : Bool :=
  decide (natAbsDiff anchor price * 10000 ≤ anchor * maxJumpBps)

theorem price_jump_cb_blocks_crash
    (anchor price maxJumpBps : Nat)
    (hMax : maxJumpBps ≤ 10000)
    (hCrash : price * 10000 < anchor * (10000 - maxJumpBps)) :
    priceJumpOk anchor price maxJumpBps = false := by
  have hLeAnchor : anchor * (10000 - maxJumpBps) ≤ anchor * 10000 :=
    Nat.mul_le_mul_left anchor (Nat.sub_le 10000 maxJumpBps)
  have hlt1 : price * 10000 < anchor * 10000 := Nat.lt_of_lt_of_le hCrash hLeAnchor
  have hPriceLt : price < anchor := Nat.lt_of_mul_lt_mul_right hlt1
  have hSplit : anchor * 10000 =
      anchor * (10000 - maxJumpBps) + anchor * maxJumpBps := by
    rw [← Nat.mul_add]
    congr 1
    omega
  have h1 : price * 10000 + anchor * maxJumpBps < anchor * 10000 := by
    rw [hSplit]
    exact Nat.add_lt_add_right hCrash (anchor * maxJumpBps)
  have hSplit2 : anchor * 10000 = (anchor - price) * 10000 + price * 10000 := by
    rw [← Nat.add_mul]
    congr 1
    omega
  have hBD : anchor * maxJumpBps < (anchor - price) * 10000 := by
    rw [hSplit2] at h1
    rw [Nat.add_comm (price * 10000) (anchor * maxJumpBps)] at h1
    exact Nat.lt_of_add_lt_add_right h1
  have hNot : ¬ ((anchor - price) * 10000 ≤ anchor * maxJumpBps) :=
    Nat.not_le_of_gt hBD
  have hDiff : natAbsDiff anchor price = anchor - price := by
    unfold natAbsDiff
    rw [ite_eq_right (Nat.not_le_of_gt hPriceLt)]
  unfold priceJumpOk
  rw [hDiff, decide_eq_false_iff_not]
  exact hNot

theorem price_jump_cb_blocks_crash_2000x_example :
    priceJumpOk 2000 1 1000 = false := by
  decide

theorem price_jump_cb_blocks_spike
    (anchor price maxJumpBps : Nat)
    (hSpike : price * 10000 > anchor * (10000 + maxJumpBps)) :
    priceJumpOk anchor price maxJumpBps = false := by
  have hLeAnchor : anchor * 10000 ≤ anchor * (10000 + maxJumpBps) :=
    Nat.mul_le_mul_left anchor (Nat.le_add_right 10000 maxJumpBps)
  have hlt1 : anchor * 10000 < price * 10000 := Nat.lt_of_le_of_lt hLeAnchor hSpike
  have hPriceGt : anchor < price := Nat.lt_of_mul_lt_mul_right hlt1
  have hAnchorSplit : anchor * (10000 + maxJumpBps) =
      anchor * 10000 + anchor * maxJumpBps := Nat.mul_add anchor 10000 maxJumpBps
  have hSplit : price * 10000 = (price - anchor) * 10000 + anchor * 10000 := by
    rw [← Nat.add_mul]
    congr 1
    omega
  have hSpike' : anchor * 10000 + anchor * maxJumpBps < price * 10000 := by
    rw [← hAnchorSplit]
    exact hSpike
  have hBD : anchor * maxJumpBps < (price - anchor) * 10000 := by
    rw [hSplit] at hSpike'
    rw [Nat.add_comm (anchor * 10000) (anchor * maxJumpBps)] at hSpike'
    exact Nat.lt_of_add_lt_add_right hSpike'
  have hNot : ¬ ((price - anchor) * 10000 ≤ anchor * maxJumpBps) :=
    Nat.not_le_of_gt hBD
  have hDiff : natAbsDiff anchor price = price - anchor := by
    unfold natAbsDiff
    rw [ite_eq_left (Nat.le_of_lt hPriceGt)]
  unfold priceJumpOk
  rw [hDiff, decide_eq_false_iff_not]
  exact hNot

/-- EWMA state is carried as context; window lag cannot weaken hard per-tx caps. -/
structure EwmaState where
  outflow : Nat
  limit : Nat
  windowLagSec : Nat
  deriving Repr, DecidableEq

def borrowGuardOk (borrowAmt maxSingleBorrow : Nat) : Bool :=
  decide (borrowAmt ≤ maxSingleBorrow)

def withdrawGuardOk (withdrawAmt maxSingleWithdraw : Nat) : Bool :=
  decide (withdrawAmt ≤ maxSingleWithdraw)

/-- Hard per-transaction outflow guard, independent of the EWMA state. -/
def singleTxAllowed
    (borrowAmt withdrawAmt maxSingleBorrow maxSingleWithdraw : Nat)
    (_ewma : EwmaState) : Bool :=
  borrowGuardOk borrowAmt maxSingleBorrow &&
    withdrawGuardOk withdrawAmt maxSingleWithdraw

theorem per_tx_cap_bounds_drain
    (borrowAmt withdrawAmt maxSingleBorrow maxSingleWithdraw : Nat)
    (ewma : EwmaState)
    (hAllowed : singleTxAllowed borrowAmt withdrawAmt maxSingleBorrow
      maxSingleWithdraw ewma = true) :
    borrowAmt ≤ maxSingleBorrow ∧
    withdrawAmt ≤ maxSingleWithdraw ∧
    borrowAmt + withdrawAmt ≤ maxSingleBorrow + maxSingleWithdraw := by
  unfold singleTxAllowed borrowGuardOk withdrawGuardOk at hAllowed
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hAllowed
  rcases hAllowed with ⟨hBorrow, hWithdraw⟩
  exact ⟨hBorrow, hWithdraw, Nat.add_le_add hBorrow hWithdraw⟩

/-! ### Signed Dual-Oracle Proofs, Liquidation Liveness & Guard Bypass -/

/-- Guard configuration for the price-jump and per-transaction caps. -/
structure GuardConfig where
  maxPriceJumpBps : Nat
  maxSingleBorrow : Nat
  maxSingleWithdraw : Nat
  deriving Repr, DecidableEq

/-- Stored oracle epoch and price anchors. -/
structure OracleAnchors where
  epoch : Nat
  colAnchor : Nat
  loanAnchor : Nat
  deriving Repr, DecidableEq

/-- Fresh signed dual-oracle proof. -/
structure SignedDualOracleProof where
  epoch : Nat
  colPrice : Nat
  loanPrice : Nat
  quorumSigned : Bool
  rootValid : Bool
  deriving Repr, DecidableEq

def ProofFreshValid (a : OracleAnchors) (p : SignedDualOracleProof) : Prop :=
  p.quorumSigned = true ∧ p.rootValid = true ∧ a.epoch < p.epoch

def verifySignedDualOracle (a : OracleAnchors) (p : SignedDualOracleProof) :
    Option (Nat × Nat) :=
  if p.quorumSigned = true ∧ p.rootValid = true ∧ a.epoch < p.epoch then
    some (p.colPrice, p.loanPrice)
  else none

theorem verifySignedDualOracle_eq_some_of_fresh
    {a : OracleAnchors} {p : SignedDualOracleProof}
    (hFresh : ProofFreshValid a p) :
    verifySignedDualOracle a p = some (p.colPrice, p.loanPrice) := by
  unfold verifySignedDualOracle ProofFreshValid at *
  rcases hFresh with ⟨h1, h2, h3⟩
  simp [h1, h2, h3]

/-- Price-jump band guard: both collateral and loan anchors must be inside band. -/
def applyPriceJumpGuards (cfg : GuardConfig) (a : OracleAnchors)
    (colPrice loanPrice : Nat) : Option OracleAnchors :=
  if priceJumpOk a.colAnchor colPrice cfg.maxPriceJumpBps &&
     priceJumpOk a.loanAnchor loanPrice cfg.maxPriceJumpBps then
    some { a with colAnchor := colPrice, loanAnchor := loanPrice }
  else none

theorem applyPriceJumpGuards_rejects_crash
    (cfg : GuardConfig) (a : OracleAnchors) (colPrice loanPrice : Nat)
    (hMax : cfg.maxPriceJumpBps ≤ 10000)
    (hCrash : colPrice * 10000 <
      a.colAnchor * (10000 - cfg.maxPriceJumpBps)) :
    applyPriceJumpGuards cfg a colPrice loanPrice = none := by
  have hFalse := price_jump_cb_blocks_crash a.colAnchor colPrice
    cfg.maxPriceJumpBps hMax hCrash
  unfold applyPriceJumpGuards
  simp [hFalse]

/-- Guarded pool state carrying the core ledger, guard config, and anchors. -/
structure GuardedState where
  system : SystemState
  cfg : GuardConfig
  anchors : OracleAnchors
  deriving Repr, DecidableEq

/-- Borrow outcome: `(accepted, newState)`. A rejected attempt returns the exact
    input state, so oracle anchors cannot be poisoned. -/
def guardedBorrowOutcome (st : GuardedState) (p : SignedDualOracleProof)
    (amount debtShares : Nat) : Bool × GuardedState :=
  match verifySignedDualOracle st.anchors p with
  | none => (false, st)
  | some (col, loan) =>
      match applyPriceJumpGuards st.cfg st.anchors col loan with
      | none => (false, st)
      | some nextAnchors =>
          if borrowGuardOk amount st.cfg.maxSingleBorrow &&
             decide (amount ≤ st.system.S_total - st.system.B_total) then
            (true, { st with
              system := { st.system with
                B_total := st.system.B_total + amount
                B_shares := st.system.B_shares + debtShares }
              anchors := { nextAnchors with epoch := p.epoch } })
          else (false, st)

theorem borrow_blocked_under_price_jump_without_anchor_poison
    (st : GuardedState) (p : SignedDualOracleProof) (amount debtShares : Nat)
    (hFresh : ProofFreshValid st.anchors p)
    (hMax : st.cfg.maxPriceJumpBps ≤ 10000)
    (hCrash : p.colPrice * 10000 <
      st.anchors.colAnchor * (10000 - st.cfg.maxPriceJumpBps)) :
    (guardedBorrowOutcome st p amount debtShares).1 = false ∧
    (guardedBorrowOutcome st p amount debtShares).2 = st := by
  have hVerify := verifySignedDualOracle_eq_some_of_fresh hFresh
  have hReject := applyPriceJumpGuards_rejects_crash st.cfg st.anchors
    p.colPrice p.loanPrice hMax hCrash
  simp [guardedBorrowOutcome, hVerify, hReject]

/-- Liquidation outcome: fresh valid signed dual-oracle proof bypasses the
    price-jump band and advances anchors to the verified prices. -/
def guardedLiquidateOutcome (st : GuardedState) (p : SignedDualOracleProof)
    (repayAmount debtShares colSeize : Nat) : Bool × GuardedState :=
  match verifySignedDualOracle st.anchors p with
  | none => (false, st)
  | some (col, loan) =>
      match liquidateOp st.system repayAmount debtShares colSeize with
      | none => (false, st)
      | some sys' =>
          (true, { st with
            system := sys'
            anchors := { epoch := p.epoch, colAnchor := col, loanAnchor := loan } })

/-- Liquidation liveness under an arbitrary-magnitude crash: with a fresh valid
    signed dual-oracle proof, `SUBOP_LIQUIDATE` remains enabled even though the
    price-jump band would reject the move, and anchors advance to the verified
    prices. The transition never consults the jump band, so any spike magnitude
    is equally irrelevant. -/
theorem liquidate_live_under_price_crash
    (st : GuardedState) (p : SignedDualOracleProof)
    (repayAmount debtShares colSeize : Nat)
    (hFresh : ProofFreshValid st.anchors p)
    (hSolv : GeneralizedSolvency st.system)
    (hRepay : repayAmount ≤ st.system.B_total)
    (hDebtShares : debtShares ≤ st.system.B_shares)
    (hCol : colSeize ≤ st.system.C_total)
    (hMax : st.cfg.maxPriceJumpBps ≤ 10000)
    (hCrash : p.colPrice * 10000 <
      st.anchors.colAnchor * (10000 - st.cfg.maxPriceJumpBps)) :
    ∃ st', guardedLiquidateOutcome st p repayAmount debtShares colSeize =
        (true, st') ∧
      GeneralizedSolvency st'.system ∧
      st'.system.B_total ≤ st.system.B_total ∧
      st'.anchors.colAnchor = p.colPrice ∧
      st'.anchors.loanAnchor = p.loanPrice ∧
      st'.anchors.epoch = p.epoch ∧
      priceJumpOk st.anchors.colAnchor p.colPrice
        st.cfg.maxPriceJumpBps = false := by
  have hVerify := verifySignedDualOracle_eq_some_of_fresh hFresh
  have hGuardFalse := price_jump_cb_blocks_crash st.anchors.colAnchor
    p.colPrice st.cfg.maxPriceJumpBps hMax hCrash
  have hStep : liquidateOp st.system repayAmount debtShares colSeize =
      some { st.system with
        B_total := st.system.B_total - repayAmount
        B_shares := st.system.B_shares - debtShares
        C_total := st.system.C_total - colSeize } := by
    simp [liquidateOp, hRepay, hDebtShares, hCol]
  have hSafe := liquidate_op_preserves_generalized_solvency_and_debt hSolv hStep
  refine ⟨{ st with
      system := { st.system with
        B_total := st.system.B_total - repayAmount
        B_shares := st.system.B_shares - debtShares
        C_total := st.system.C_total - colSeize }
      anchors := { epoch := p.epoch, colAnchor := p.colPrice,
                   loanAnchor := p.loanPrice } }, ?_, hSafe.1, hSafe.2,
      rfl, rfl, rfl, hGuardFalse⟩
  simp [guardedLiquidateOutcome, hVerify, hStep]

theorem liquidate_live_under_price_spike
    (st : GuardedState) (p : SignedDualOracleProof)
    (repayAmount debtShares colSeize : Nat)
    (hFresh : ProofFreshValid st.anchors p)
    (hSolv : GeneralizedSolvency st.system)
    (hRepay : repayAmount ≤ st.system.B_total)
    (hDebtShares : debtShares ≤ st.system.B_shares)
    (hCol : colSeize ≤ st.system.C_total)
    (hSpike : p.colPrice * 10000 >
      st.anchors.colAnchor * (10000 + st.cfg.maxPriceJumpBps)) :
    ∃ st', guardedLiquidateOutcome st p repayAmount debtShares colSeize =
        (true, st') ∧
      GeneralizedSolvency st'.system ∧
      st'.system.B_total ≤ st.system.B_total ∧
      st'.anchors.colAnchor = p.colPrice ∧
      st'.anchors.loanAnchor = p.loanPrice ∧
      st'.anchors.epoch = p.epoch ∧
      priceJumpOk st.anchors.colAnchor p.colPrice
        st.cfg.maxPriceJumpBps = false := by
  have hVerify := verifySignedDualOracle_eq_some_of_fresh hFresh
  have hGuardFalse := price_jump_cb_blocks_spike st.anchors.colAnchor
    p.colPrice st.cfg.maxPriceJumpBps hSpike
  have hStep : liquidateOp st.system repayAmount debtShares colSeize =
      some { st.system with
        B_total := st.system.B_total - repayAmount
        B_shares := st.system.B_shares - debtShares
        C_total := st.system.C_total - colSeize } := by
    simp [liquidateOp, hRepay, hDebtShares, hCol]
  have hSafe := liquidate_op_preserves_generalized_solvency_and_debt hSolv hStep
  refine ⟨{ st with
      system := { st.system with
        B_total := st.system.B_total - repayAmount
        B_shares := st.system.B_shares - debtShares
        C_total := st.system.C_total - colSeize }
      anchors := { epoch := p.epoch, colAnchor := p.colPrice,
                   loanAnchor := p.loanPrice } }, ?_, hSafe.1, hSafe.2,
      rfl, rfl, rfl, hGuardFalse⟩
  simp [guardedLiquidateOutcome, hVerify, hStep]

/-- Emergency-exit outcome: fresh valid signed dual-oracle proof bypasses
    `maxSingleWithdraw` and the price-jump band while preserving solvency. -/
def guardedEmergencyExitOutcome (st : GuardedState) (p : SignedDualOracleProof)
    (repayAmount debtShares withdrawSupplyAmt withdrawShares colWithdraw
      colShares : Nat) : Bool × GuardedState :=
  match verifySignedDualOracle st.anchors p with
  | none => (false, st)
  | some (col, loan) =>
      match emergencyExitOp st.system repayAmount debtShares withdrawSupplyAmt
          withdrawShares colWithdraw colShares with
      | none => (false, st)
      | some sys' =>
          (true, { st with
            system := sys'
            anchors := { epoch := p.epoch, colAnchor := col, loanAnchor := loan } })

theorem emergency_exit_live_under_price_crash
    (st : GuardedState) (p : SignedDualOracleProof)
    (repayAmount debtShares withdrawSupplyAmt withdrawShares colWithdraw
      colShares : Nat)
    (hFresh : ProofFreshValid st.anchors p)
    (hSolv : GeneralizedSolvency st.system)
    (hRepay : repayAmount ≤ st.system.B_total)
    (hDebtShares : debtShares ≤ st.system.B_shares)
    (hWithdrawSup : withdrawSupplyAmt ≤ st.system.S_total - st.system.B_total)
    (hWithdrawShares : withdrawShares ≤ st.system.S_shares)
    (hColWithdraw : colWithdraw ≤ st.system.C_total)
    (hColShares : colShares ≤ st.system.C_shares)
    (hMax : st.cfg.maxPriceJumpBps ≤ 10000)
    (hCrash : p.colPrice * 10000 <
      st.anchors.colAnchor * (10000 - st.cfg.maxPriceJumpBps))
    (hOverCap : st.cfg.maxSingleWithdraw < withdrawSupplyAmt) :
    ∃ st', guardedEmergencyExitOutcome st p repayAmount debtShares
        withdrawSupplyAmt withdrawShares colWithdraw colShares = (true, st') ∧
      GeneralizedSolvency st'.system ∧
      st'.system.B_total ≤ st.system.B_total ∧
      st'.anchors.colAnchor = p.colPrice ∧
      st'.anchors.loanAnchor = p.loanPrice ∧
      priceJumpOk st.anchors.colAnchor p.colPrice
        st.cfg.maxPriceJumpBps = false ∧
      withdrawGuardOk withdrawSupplyAmt st.cfg.maxSingleWithdraw = false := by
  have hVerify := verifySignedDualOracle_eq_some_of_fresh hFresh
  have hGuardFalse := price_jump_cb_blocks_crash st.anchors.colAnchor
    p.colPrice st.cfg.maxPriceJumpBps hMax hCrash
  have hCapFalse : withdrawGuardOk withdrawSupplyAmt
      st.cfg.maxSingleWithdraw = false := by
    unfold withdrawGuardOk
    rw [decide_eq_false_iff_not]
    exact Nat.not_le_of_gt hOverCap
  have hStep : emergencyExitOp st.system repayAmount debtShares
      withdrawSupplyAmt withdrawShares colWithdraw colShares =
      some { st.system with
        B_total := st.system.B_total - repayAmount
        B_shares := st.system.B_shares - debtShares
        S_total := st.system.S_total - withdrawSupplyAmt
        S_shares := st.system.S_shares - withdrawShares
        C_total := st.system.C_total - colWithdraw
        C_shares := st.system.C_shares - colShares } := by
    simp [emergencyExitOp, hRepay, hDebtShares, hWithdrawSup, hWithdrawShares,
      hColWithdraw, hColShares]
  have hSafe := emergency_exit_op_preserves_generalized_solvency_and_debt hSolv hStep
  refine ⟨{ st with
      system := { st.system with
        B_total := st.system.B_total - repayAmount
        B_shares := st.system.B_shares - debtShares
        S_total := st.system.S_total - withdrawSupplyAmt
        S_shares := st.system.S_shares - withdrawShares
        C_total := st.system.C_total - colWithdraw
        C_shares := st.system.C_shares - colShares }
      anchors := { epoch := p.epoch, colAnchor := p.colPrice,
                   loanAnchor := p.loanPrice } }, ?_, hSafe.1, hSafe.2,
      rfl, rfl, hGuardFalse, hCapFalse⟩
  simp [guardedEmergencyExitOutcome, hVerify, hStep]

/-! ### PARITY-4: Exact `isolated_pool.tolk` Gate & Same-Epoch Oracle Accuracy -/

/-- Same-epoch oracle freshness: a proof from the stored epoch is valid when
    `a.epoch ≤ p.epoch` (equality is allowed so multiple operations can reuse
    one fresh epoch) and the stored epoch age is at most `tMax`. -/
def SameEpochFreshValid (a : OracleAnchors) (p : SignedDualOracleProof)
    (epochAge tMax : Nat) : Prop :=
  p.quorumSigned = true ∧ p.rootValid = true ∧
    a.epoch ≤ p.epoch ∧ epochAge ≤ tMax

def verifySignedDualOracleSameEpoch (a : OracleAnchors)
    (p : SignedDualOracleProof) (epochAge tMax : Nat) :
    Option (Nat × Nat) :=
  if p.quorumSigned = true ∧ p.rootValid = true ∧
      a.epoch ≤ p.epoch ∧ epochAge ≤ tMax then
    some (p.colPrice, p.loanPrice)
  else none

theorem verifySignedDualOracleSameEpoch_eq_some_of_fresh
    {a : OracleAnchors} {p : SignedDualOracleProof} {epochAge tMax : Nat}
    (hFresh : SameEpochFreshValid a p epochAge tMax) :
    verifySignedDualOracleSameEpoch a p epochAge tMax =
      some (p.colPrice, p.loanPrice) := by
  unfold verifySignedDualOracleSameEpoch SameEpochFreshValid at *
  rcases hFresh with ⟨h1, h2, h3, h4⟩
  simp [h1, h2, h3, h4]

/-- One verified oracle operation advances anchors to the signed proof prices
    and epoch (same-epoch reuse is permitted by `a.epoch ≤ p.epoch`). -/
def advanceSameEpochOracle (a : OracleAnchors) (p : SignedDualOracleProof)
    (epochAge tMax : Nat) : Option OracleAnchors :=
  match verifySignedDualOracleSameEpoch a p epochAge tMax with
  | none => none
  | some (col, loan) =>
      some { epoch := p.epoch, colAnchor := col, loanAnchor := loan }

def advanceSameEpochOracleN (n : Nat) (a : OracleAnchors)
    (p : SignedDualOracleProof) (epochAge tMax : Nat) : Option OracleAnchors :=
  match n with
  | 0 => some a
  | n + 1 =>
      match advanceSameEpochOracleN n a p epochAge tMax with
      | none => none
      | some a' => advanceSameEpochOracle a' p epochAge tMax

/-- Multiple operations in the same fresh oracle epoch all succeed: for every
    `n`, `n + 1` sequential operations reusing the same proof/epoch complete and
    leave anchors equal to the quorum-signed prices and proof epoch. -/
theorem same_epoch_oracle_multiple_ops_succeed
    {a : OracleAnchors} {p : SignedDualOracleProof} {epochAge tMax : Nat}
    (hFresh : SameEpochFreshValid a p epochAge tMax) :
    ∀ n : Nat, ∃ aFinal : OracleAnchors,
      advanceSameEpochOracleN (n + 1) a p epochAge tMax = some aFinal ∧
      aFinal.epoch = p.epoch ∧
      aFinal.colAnchor = p.colPrice ∧
      aFinal.loanAnchor = p.loanPrice := by
  intro n
  induction n with
  | zero =>
      have hVerify := verifySignedDualOracleSameEpoch_eq_some_of_fresh hFresh
      refine ⟨{ epoch := p.epoch, colAnchor := p.colPrice,
                loanAnchor := p.loanPrice }, ?_, rfl, rfl, rfl⟩
      simp [advanceSameEpochOracleN, advanceSameEpochOracle, hVerify]
  | succ n ih =>
      obtain ⟨aN, hN, hEpoch, hCol, hLoan⟩ := ih
      have hFresh' : SameEpochFreshValid aN p epochAge tMax := by
        rcases hFresh with ⟨hq, hr, hLe, hAge⟩
        refine ⟨hq, hr, ?_, hAge⟩
        rw [hEpoch]
        exact Nat.le_refl p.epoch
      have hVerify := verifySignedDualOracleSameEpoch_eq_some_of_fresh hFresh'
      refine ⟨{ epoch := p.epoch, colAnchor := p.colPrice,
                loanAnchor := p.loanPrice }, ?_, rfl, rfl, rfl⟩
      change (match advanceSameEpochOracleN (n + 1) a p epochAge tMax with
        | none => none
        | some a' => advanceSameEpochOracle a' p epochAge tMax) =
          some { epoch := p.epoch, colAnchor := p.colPrice,
                 loanAnchor := p.loanPrice }
      rw [hN]
      simp [advanceSameEpochOracle, hVerify]

/-- Exact isolated-pool oracle gate snapshot with same-epoch freshness
    (`storedEpoch ≤ proofEpoch`) and per-operation `tMax` epoch age. -/
structure IsolatedOracleGateState where
  proofValid : Bool
  rootValid : Bool
  spreadOk : Bool
  storedEpoch : Nat
  proofEpoch : Nat
  epochAge : Nat
  tMaxBw : Nat
  tMaxLiq : Nat
  deriving Repr, DecidableEq

def IsolatedOracleGateState.freshBw (o : IsolatedOracleGateState) : Bool :=
  o.proofValid && o.rootValid &&
    decide (o.storedEpoch ≤ o.proofEpoch) &&
    decide (o.epochAge ≤ o.tMaxBw)

def IsolatedOracleGateState.freshLiq (o : IsolatedOracleGateState) : Bool :=
  o.proofValid && o.rootValid && o.spreadOk &&
    decide (o.storedEpoch ≤ o.proofEpoch) &&
    decide (o.epochAge ≤ o.tMaxLiq)

theorem isolated_oracle_freshBw_allows_same_epoch
    (o : IsolatedOracleGateState)
    (hProof : o.proofValid = true) (hRoot : o.rootValid = true)
    (hEpoch : o.storedEpoch = o.proofEpoch)
    (hAge : o.epochAge ≤ o.tMaxBw) :
    o.freshBw = true := by
  simp [IsolatedOracleGateState.freshBw, hProof, hRoot, hEpoch, hAge]

/-- Exact gate snapshot for withdraw/exit and liquidation paths. -/
structure IsolatedPoolGateState where
  oracle : IsolatedOracleGateState
  hf : HfGateState
  ewma : EwmaGateState
  paused : Bool
  haltedInsolvent : Bool
  sunset : Bool
  deriving Repr, DecidableEq

inductive IsolatedPoolOp where
  | repay
  | supply
  | borrow
  | withdrawSupply
  | withdrawCol (hasDebt oracleProofPresent : Bool)
  | emergencyExit (isCol hasDebt oracleProofPresent : Bool)
  | liquidate
  deriving Repr, DecidableEq

/-- Contract oracle block at `isolated_pool.tolk:2220-2251`: entered only when
    `isCol && (debtShares > 0 || oracleProof != null)`; inside it a missing
    proof rejects, and HF is checked only when `debtShares > 0`. -/
def IsolatedPoolGateState.colOracleGate (st : IsolatedPoolGateState)
    (hasDebt proofPresent : Bool) : Bool :=
  if hasDebt || proofPresent then
    proofPresent && st.oracle.freshBw
  else true

def IsolatedPoolGateState.colHfGate (st : IsolatedPoolGateState)
    (hasDebt : Bool) : Bool :=
  if hasDebt then st.hf.isHealthy else true

/-- Exact gate model for `isolated_pool.tolk` withdraw/exit (`2166-2265`) and
    liquidation (`2002-2085`):
    - `SUBOP_LIQUIDATE` never checks the EWMA circuit breaker (`ewma.isOk` is
      deliberately omitted);
    - supply emergency exit (`isCol = false`) still checks `!haltedInsolvent`;
    - zero-debt collateral withdraw and supply exits skip oracle proof checks. -/
def isolatedPoolGateAllows (st : IsolatedPoolGateState) :
    IsolatedPoolOp → Bool
  | .repay => true
  | .supply =>
      !st.sunset && !st.paused && !st.haltedInsolvent && st.ewma.isOk
  | .borrow =>
      !st.sunset && !st.paused && !st.haltedInsolvent &&
        st.oracle.freshBw && st.hf.isHealthy && st.ewma.isOk
  | .withdrawSupply =>
      (!st.paused || st.sunset) && !st.haltedInsolvent && st.ewma.isOk
  | .withdrawCol hasDebt proofPresent =>
      (!st.paused || st.sunset) &&
        st.colOracleGate hasDebt proofPresent &&
        st.colHfGate hasDebt &&
        st.ewma.isOk
  | .emergencyExit isCol hasDebt proofPresent =>
      (if isCol then true else !st.haltedInsolvent) &&
        (if isCol then
           st.colOracleGate hasDebt proofPresent && st.colHfGate hasDebt
         else true) &&
        st.ewma.isOk
  | .liquidate => st.oracle.freshLiq

theorem isolated_pool_sunset_never_blocks_exit_or_liquidation
    (st : IsolatedPoolGateState) :
    (isolatedPoolGateAllows { st with sunset := false } .repay = true →
      isolatedPoolGateAllows st .repay = true) ∧
    (isolatedPoolGateAllows { st with sunset := false } .withdrawSupply = true →
      isolatedPoolGateAllows st .withdrawSupply = true) ∧
    (∀ hasDebt proofPresent,
      isolatedPoolGateAllows { st with sunset := false }
          (.withdrawCol hasDebt proofPresent) = true →
      isolatedPoolGateAllows st (.withdrawCol hasDebt proofPresent) = true) ∧
    (∀ isCol hasDebt proofPresent,
      isolatedPoolGateAllows { st with sunset := false }
          (.emergencyExit isCol hasDebt proofPresent) = true →
      isolatedPoolGateAllows st (.emergencyExit isCol hasDebt proofPresent) = true) ∧
    (isolatedPoolGateAllows { st with sunset := false } .liquidate = true →
      isolatedPoolGateAllows st .liquidate = true) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro h
    exact h
  · intro h
    cases hSun : st.sunset <;> simp_all [isolatedPoolGateAllows]
  · intro hasDebt proofPresent h
    cases hSun : st.sunset <;>
      simp_all [isolatedPoolGateAllows, IsolatedPoolGateState.colOracleGate,
        IsolatedPoolGateState.colHfGate]
  · intro isCol hasDebt proofPresent h
    simpa [isolatedPoolGateAllows, IsolatedPoolGateState.colOracleGate,
      IsolatedPoolGateState.colHfGate] using h
  · intro h
    exact h

theorem liquidate_live_under_ewma_cb_trip
    (st : IsolatedPoolGateState)
    (hOracle : st.oracle.freshLiq = true)
    (_hEwmaTrip : st.ewma.isOk = false) :
    isolatedPoolGateAllows st .liquidate = true := by
  simp [isolatedPoolGateAllows, hOracle]

theorem zero_debt_col_withdraw_skips_oracle_proof
    (st : IsolatedPoolGateState)
    (hPause : (!st.paused || st.sunset) = true)
    (hEwma : st.ewma.isOk = true) :
    isolatedPoolGateAllows st (.withdrawCol false false) = true := by
  simp [isolatedPoolGateAllows, IsolatedPoolGateState.colOracleGate,
    IsolatedPoolGateState.colHfGate, hPause, hEwma]

theorem emergency_exit_supply_skips_oracle_proof
    (st : IsolatedPoolGateState)
    (hHalted : st.haltedInsolvent = false)
    (hEwma : st.ewma.isOk = true) :
    isolatedPoolGateAllows st (.emergencyExit false false false) = true := by
  simp [isolatedPoolGateAllows, hHalted, hEwma]

theorem emergency_exit_supply_blocked_when_halted_insolvent
    (st : IsolatedPoolGateState)
    (hHalted : st.haltedInsolvent = true) :
    isolatedPoolGateAllows st (.emergencyExit false false false) = false := by
  simp [isolatedPoolGateAllows, hHalted]

/-- Mirrors `isolated_pool.tolk:2224-2264` / `2348-2385`: a valid fresh
    proof passes the price-jump band and persists anchors to config before the
    later HF and EWMA-CB checks; if either later check rejects, the operation
    is rejected but the persisted anchors remain the verified in-band prices. -/
def persistVerifiedAnchorsThenGate
    (st : GuardedState) (p : SignedDualOracleProof)
    (epochAge tMax : Nat) (hfOk cbOk : Bool) : Bool × GuardedState :=
  match verifySignedDualOracleSameEpoch st.anchors p epochAge tMax with
  | none => (false, st)
  | some (col, loan) =>
      match applyPriceJumpGuards st.cfg st.anchors col loan with
      | none => (false, st)
      | some nextAnchors =>
          let stPersist : GuardedState :=
            { st with
              anchors := { nextAnchors with epoch := p.epoch } }
          if hfOk && cbOk then (true, stPersist) else (false, stPersist)

theorem persisted_anchors_preserve_verified_in_band_validity
    (st : GuardedState) (p : SignedDualOracleProof)
    (epochAge tMax : Nat) (hfOk cbOk : Bool)
    (hFresh : SameEpochFreshValid st.anchors p epochAge tMax)
    (hColBand : priceJumpOk st.anchors.colAnchor p.colPrice
      st.cfg.maxPriceJumpBps = true)
    (hLoanBand : priceJumpOk st.anchors.loanAnchor p.loanPrice
      st.cfg.maxPriceJumpBps = true)
    (hLaterReject : (hfOk && cbOk) = false) :
    (persistVerifiedAnchorsThenGate st p epochAge tMax hfOk cbOk).1 = false ∧
    (persistVerifiedAnchorsThenGate st p epochAge tMax hfOk cbOk).2.anchors.colAnchor =
      p.colPrice ∧
    (persistVerifiedAnchorsThenGate st p epochAge tMax hfOk cbOk).2.anchors.loanAnchor =
      p.loanPrice ∧
    (persistVerifiedAnchorsThenGate st p epochAge tMax hfOk cbOk).2.anchors.epoch =
      p.epoch ∧
    p.quorumSigned = true ∧
    p.rootValid = true ∧
    st.anchors.epoch ≤ p.epoch ∧
    epochAge ≤ tMax ∧
    priceJumpOk st.anchors.colAnchor p.colPrice st.cfg.maxPriceJumpBps = true ∧
    priceJumpOk st.anchors.loanAnchor p.loanPrice st.cfg.maxPriceJumpBps = true := by
  have hVerify := verifySignedDualOracleSameEpoch_eq_some_of_fresh hFresh
  rcases hFresh with ⟨hq, hr, hLe, hAge⟩
  unfold persistVerifiedAnchorsThenGate
  rw [hVerify]
  unfold applyPriceJumpGuards
  simp [hColBand, hLoanBand, hLaterReject, hq, hr, hLe, hAge]

end AegisFormal.UpgradeSafety
