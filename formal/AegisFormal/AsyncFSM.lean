/-!
# Aegis TON-PQ Formal Verification — Asynchronous 2PC FSM & Invariants

Models `IsolatedPool` ↔ `UserPosition` asynchronous 2PC transitions matching
`spec/02-async-fsm-and-wire.md` §3–§4 and `spec/03-math-and-invariants.md` §5,
including:
- Global solvency, donation-safe cash coverage, and share conservation invariants.
- Full preservation across supply, withdraw (incl. H2/H3 bounces, excesses, quarantine),
  borrow (incl. abort, release, H3b bounce/retry, H3 bounce), repay, 2-tier bad-debt
  socialization, and direct 1-wei/arbitrary Jetton donations.
- Structural proof that no withdraw transition modifies `user_debt_shares` or `B_total`.
- Cross-market isolation of Tier 2 bad-debt socialization.
- AlphaProof-style mutation testing re-injecting the Dec 19, 2026 EVAA rollback bug.
- Security audit synchronization (`AEGIS-C1`, `AEGIS-C2`, `AEGIS-C3`, `AEGIS-H1`):
  * `pending_wd_col = 0` guard on bad-debt socialization + free-collateral mutation test.
  * `pos_committed` / `jw_sent` outbound-escrow tracking + guarded `excesses`
    transitions + premature-excesses mutation test.
  * Checked `skim_excess` with empty-escrow + surplus guards and unchecked-skim
    mutation test.
  * `borrow_uncommitted_timeout_rollback` for uncommitted borrow timeout.
-/

namespace AegisFormal.AsyncFSM

/-- Kind of active 2PC escrow matching `spec/02` §3.1. -/
inductive EscrowKind where
  | supplyIn
  | depositColIn
  | withdrawColOut
  | withdrawSupOut
  | borrowOut
  | repayLiq
  | quarantineHold
  deriving Repr, DecidableEq

/-- `IsolatedPool` ledger projection matching `spec/02` §3.1. -/
structure PoolState where
  S_total : Nat
  S_shares : Nat
  B_total : Nat
  B_shares : Nat
  R_reserve : Nat
  C_total : Nat
  C_shares : Nat
  bad_debt_socialized : Nat
  actual_L : Nat
  actual_C : Nat
  escrow_in : Nat
  escrow_out_L : Nat
  escrow_out_C : Nat
  escrow_liq_L : Nat
  refund_L : Nat
  refund_C : Nat
  quarantine_L : Nat
  quarantine_C : Nat
  pos_committed : Bool
  jw_sent : Bool
  deriving Repr, DecidableEq

/-- `UserPosition` share & lock projection matching `spec/02` §3.2. -/
structure UserPosState where
  user_sup_shares : Nat
  user_col_shares : Nat
  user_debt_shares : Nat
  pending_wd_col : Nat
  pending_wd_sup : Nat
  locked : Bool
  pending_release_L : Nat
  deriving Repr, DecidableEq

/-- Full isolated-market system state plus sibling market supply for isolation proof. -/
structure SystemState where
  S_total : Nat
  S_shares : Nat
  B_total : Nat
  B_shares : Nat
  R_reserve : Nat
  C_total : Nat
  C_shares : Nat
  bad_debt_socialized : Nat
  actual_L : Nat
  actual_C : Nat
  escrow_in : Nat
  escrow_out_L : Nat
  escrow_out_C : Nat
  escrow_liq_L : Nat
  refund_L : Nat
  refund_C : Nat
  quarantine_L : Nat
  quarantine_C : Nat
  user_sup_shares : Nat
  user_col_shares : Nat
  user_debt_shares : Nat
  pending_wd_col : Nat
  pending_wd_sup : Nat
  locked : Bool
  pending_release_L : Nat
  pos_committed : Bool
  jw_sent : Bool
  other_market_S : Nat
  deriving Repr, DecidableEq

def SystemState.pool (s : SystemState) : PoolState := {
  S_total := s.S_total
  S_shares := s.S_shares
  B_total := s.B_total
  B_shares := s.B_shares
  R_reserve := s.R_reserve
  C_total := s.C_total
  C_shares := s.C_shares
  bad_debt_socialized := s.bad_debt_socialized
  actual_L := s.actual_L
  actual_C := s.actual_C
  escrow_in := s.escrow_in
  escrow_out_L := s.escrow_out_L
  escrow_out_C := s.escrow_out_C
  escrow_liq_L := s.escrow_liq_L
  refund_L := s.refund_L
  refund_C := s.refund_C
  quarantine_L := s.quarantine_L
  quarantine_C := s.quarantine_C
  pos_committed := s.pos_committed
  jw_sent := s.jw_sent
}

def SystemState.userPos (s : SystemState) : UserPosState := {
  user_sup_shares := s.user_sup_shares
  user_col_shares := s.user_col_shares
  user_debt_shares := s.user_debt_shares
  pending_wd_col := s.pending_wd_col
  pending_wd_sup := s.pending_wd_sup
  locked := s.locked
  pending_release_L := s.pending_release_L
}

/-- Global formal invariant matching `spec/03` §5.
    Note on redundancy: `gross_conservation` is algebraically identical to
    `solvency` (`B_total ≤ S_total`) because the same `bad_debt_socialized`
    term appears on both sides; it is kept as a compatibility field rather than
    an independent constraint. -/
structure GlobalInvariant (s : SystemState) : Prop where
  solvency : s.B_total ≤ s.S_total
  /-- Redundant compatibility copy of `solvency` (same term added to both sides). -/
  gross_conservation : s.B_total + s.bad_debt_socialized ≤ s.S_total + s.bad_debt_socialized
  cash_L_coverage :
    s.actual_L ≥
      (s.S_total - s.B_total) + s.R_reserve + s.escrow_liq_L +
      s.refund_L + s.escrow_out_L + s.quarantine_L
  cash_C_coverage :
    s.actual_C ≥ s.C_total + s.refund_C + s.escrow_out_C + s.quarantine_C
  shares_match_col : s.user_col_shares + s.pending_wd_col ≤ s.C_shares
  shares_match_sup : s.user_sup_shares + s.pending_wd_sup ≤ s.S_shares
  shares_match_debt : s.user_debt_shares ≤ s.B_shares
  -- AEGIS-C2: committed pending-release amounts must stay backed by an
  -- outbound borrow escrow until `borrow_excesses` confirms the transfer.
  pending_release_backed : s.pending_release_L ≤ s.escrow_out_L

/-! ### Concrete 2PC Transition Functions (with Explicit Guards) -/

def supply_start (s : SystemState) (amount shares : Nat) : Option SystemState :=
  if shares > 0 then
    some { s with
      actual_L := s.actual_L + amount
      S_total := s.S_total + amount
      S_shares := s.S_shares + shares
      escrow_in := s.escrow_in + shares
    }
  else none

def credit_ack (s : SystemState) (shares : Nat) : Option SystemState :=
  if shares ≤ s.escrow_in ∧ s.user_sup_shares + s.pending_wd_sup + shares ≤ s.S_shares then
    some { s with
      escrow_in := s.escrow_in - shares
      user_sup_shares := s.user_sup_shares + shares
    }
  else none

def supply_bounce_h3 (s : SystemState) (amount shares : Nat) : Option SystemState :=
  if shares ≤ s.escrow_in ∧
     amount ≤ s.S_total - s.B_total ∧
     shares ≤ s.S_shares ∧
     s.user_sup_shares + s.pending_wd_sup ≤ s.S_shares - shares then
    some { s with
      escrow_in := s.escrow_in - shares
      S_total := s.S_total - amount
      S_shares := s.S_shares - shares
      refund_L := s.refund_L + amount
    }
  else none

def withdraw_col_start (s : SystemState) (shares : Nat) : Option SystemState :=
  if !s.locked ∧ shares ≤ s.user_col_shares then
    some { s with
      user_col_shares := s.user_col_shares - shares
      pending_wd_col := s.pending_wd_col + shares
      locked := true
      pos_committed := false
      jw_sent := false
    }
  else none

def withdraw_col_ack (s : SystemState) (amount shares : Nat) : Option SystemState :=
  if s.locked ∧ shares ≤ s.pending_wd_col ∧ shares ≤ s.C_shares ∧ amount ≤ s.C_total then
    some { s with
      C_total := s.C_total - amount
      C_shares := s.C_shares - shares
      escrow_out_C := s.escrow_out_C + amount
      pending_wd_col := s.pending_wd_col - shares
      locked := false
      pos_committed := true
      jw_sent := true
    }
  else none

def withdraw_col_nack (s : SystemState) (shares : Nat) : Option SystemState :=
  if s.locked ∧ shares ≤ s.pending_wd_col then
    some { s with
      pending_wd_col := s.pending_wd_col - shares
      user_col_shares := s.user_col_shares + shares
      locked := false
      pos_committed := false
      jw_sent := false
    }
  else none

def withdraw_col_bounce_h2 (s : SystemState) (shares : Nat) : Option SystemState :=
  if s.locked ∧ shares ≤ s.pending_wd_col then
    some { s with
      pending_wd_col := s.pending_wd_col - shares
      user_col_shares := s.user_col_shares + shares
      locked := false
      pos_committed := false
      jw_sent := false
    }
  else none

def withdraw_col_bounce_h3 (s : SystemState) (amount : Nat) : Option SystemState :=
  if amount ≤ s.escrow_out_C then
    some { s with
      escrow_out_C := s.escrow_out_C - amount
      refund_C := s.refund_C + amount
      pos_committed := false
      jw_sent := false
    }
  else none

/-- AEGIS-C2 fix: excesses may only clear an outbound withdraw escrow once the
    position committed and the Jetton wallet transfer was actually sent. -/
def withdraw_col_excesses (s : SystemState) (amount : Nat) : Option SystemState :=
  if s.pos_committed = true ∧ s.jw_sent = true ∧
     amount ≤ s.escrow_out_C ∧ amount ≤ s.actual_C then
    some { s with
      escrow_out_C := s.escrow_out_C - amount
      actual_C := s.actual_C - amount
      pos_committed := false
      jw_sent := false
    }
  else none

def withdraw_col_quarantine (s : SystemState) (amount : Nat) : Option SystemState :=
  if amount ≤ s.escrow_out_C then
    some { s with
      escrow_out_C := s.escrow_out_C - amount
      quarantine_C := s.quarantine_C + amount
      locked := false
      pos_committed := false
      jw_sent := false
    }
  else none

def reconcile_quarantine (s : SystemState) (amount : Nat) : Option SystemState :=
  if amount ≤ s.quarantine_C then
    some { s with
      quarantine_C := s.quarantine_C - amount
      refund_C := s.refund_C + amount
    }
  else none

def borrow_start (s : SystemState) : Option SystemState :=
  if !s.locked then
    some { s with
      locked := true
      pos_committed := false
      jw_sent := false
    }
  else none

def borrow_commit_ok (s : SystemState) (amount debtShares : Nat) : Option SystemState :=
  if s.locked ∧ amount ≤ s.S_total - s.B_total then
    some { s with
      B_total := s.B_total + amount
      B_shares := s.B_shares + debtShares
      escrow_out_L := s.escrow_out_L + amount
      user_debt_shares := s.user_debt_shares + debtShares
      locked := false
      pending_release_L := s.pending_release_L + amount
      pos_committed := true
      jw_sent := false
    }
  else none

def borrow_abort (s : SystemState) (amount debtShares : Nat) : Option SystemState :=
  if s.locked ∧
     s.pending_release_L + amount ≤ s.escrow_out_L ∧
     amount ≤ s.escrow_out_L ∧
     amount ≤ s.B_total ∧
     debtShares ≤ s.B_shares ∧
     s.user_debt_shares ≤ s.B_shares - debtShares then
    some { s with
      B_total := s.B_total - amount
      B_shares := s.B_shares - debtShares
      escrow_out_L := s.escrow_out_L - amount
      locked := false
      pos_committed := false
      jw_sent := false
    }
  else none

/-- `OP_BRW_RELEASE` marks the outbound Jetton transfer as sent; completion of the
    escrow and balance decrement is confirmed by the guarded `borrow_excesses`. -/
def borrow_release (s : SystemState) (amount : Nat) : Option SystemState :=
  if s.pos_committed = true ∧
     amount ≤ s.pending_release_L ∧
     amount ≤ s.escrow_out_L ∧
     amount ≤ s.actual_L then
    some { s with jw_sent := true }
  else none

/-- H3b bounce on `OP_BRW_RELEASE`: escrow stays intact for permissionless retry. -/
def borrow_release_bounce_retry (s : SystemState) (amount : Nat) : Option SystemState :=
  if amount ≤ s.pending_release_L ∧ amount ≤ s.escrow_out_L then
    some s
  else none

/-- AEGIS-C2 fix: borrower outbound `excesses` are only accepted after the
    position committed (`pos_committed`) and the Jetton transfer was sent (`jw_sent`). -/
def borrow_excesses (s : SystemState) (amount : Nat) : Option SystemState :=
  if s.pos_committed = true ∧ s.jw_sent = true ∧
     amount ≤ s.pending_release_L ∧ amount ≤ s.escrow_out_L ∧
     amount ≤ s.actual_L then
    some { s with
      pending_release_L := s.pending_release_L - amount
      escrow_out_L := s.escrow_out_L - amount
      actual_L := s.actual_L - amount
      pos_committed := false
      jw_sent := false
    }
  else none

/-- AEGIS-H1 fix: uncommitted borrow timeout rolls back `B_total`, `B_shares`,
    and `escrow_out_L` without creating a phantom `quarantine`/`refund` entry. -/
def borrow_uncommitted_timeout_rollback
    (s : SystemState) (amt dsb : Nat) : Option SystemState :=
  if s.escrow_out_L ≥ amt ∧
     s.B_total ≥ amt ∧
     s.B_shares ≥ dsb ∧
     s.user_debt_shares ≤ s.B_shares - dsb ∧
     s.pending_release_L + amt ≤ s.escrow_out_L ∧
     s.pos_committed = false then
    some { s with
      B_total := s.B_total - amt
      B_shares := s.B_shares - dsb
      escrow_out_L := s.escrow_out_L - amt
      locked := false
      pos_committed := false
      jw_sent := false
    }
  else none

def borrow_bounce_h3 (s : SystemState) (amount debtShares : Nat) : Option SystemState :=
  if s.pending_release_L + amount ≤ s.escrow_out_L ∧
     amount ≤ s.escrow_out_L ∧
     amount ≤ s.B_total ∧
     debtShares ≤ s.B_shares ∧
     s.user_debt_shares ≤ s.B_shares - debtShares then
    some { s with
      B_total := s.B_total - amount
      B_shares := s.B_shares - debtShares
      escrow_out_L := s.escrow_out_L - amount
      locked := false
      pos_committed := false
      jw_sent := false
    }
  else none

def repay_start (s : SystemState) (amount : Nat) : Option SystemState :=
  some { s with
    actual_L := s.actual_L + amount
    escrow_liq_L := s.escrow_liq_L + amount
  }

def repay_settle (s : SystemState) (amount debtShares excessRefund : Nat) : Option SystemState :=
  if amount + excessRefund ≤ s.escrow_liq_L ∧
     debtShares ≤ s.user_debt_shares ∧
     debtShares ≤ s.B_shares then
    let bDrop := min s.B_total amount
    some { s with
      escrow_liq_L := s.escrow_liq_L - (amount + excessRefund)
      B_total := s.B_total - bDrop
      R_reserve := s.R_reserve + (amount - bDrop)
      B_shares := s.B_shares - debtShares
      user_debt_shares := s.user_debt_shares - debtShares
      refund_L := s.refund_L + excessRefund
    }
  else none

def repay_bounce_h3 (s : SystemState) (amount : Nat) : Option SystemState :=
  if amount ≤ s.escrow_liq_L then
    some { s with
      escrow_liq_L := s.escrow_liq_L - amount
      refund_L := s.refund_L + amount
    }
  else none

/-- AEGIS-C1 fix: bad-debt socialization is forbidden while a collateral
    withdrawal is pending (`pending_wd_col = 0` guard). -/
def liquidate_bad_debt_tier1_tier2 (s : SystemState) (d debtShares : Nat) : Option SystemState :=
  if s.pending_wd_col = 0 ∧
     d ≤ s.B_total ∧ debtShares ≤ s.user_debt_shares ∧ debtShares ≤ s.B_shares then
    let dR := min d s.R_reserve
    let dS := d - dR
    some { s with
      B_total := s.B_total - d
      R_reserve := s.R_reserve - dR
      S_total := s.S_total - dS
      bad_debt_socialized := s.bad_debt_socialized + dS
      B_shares := s.B_shares - debtShares
      user_debt_shares := s.user_debt_shares - debtShares
    }
  else none

/-- AEGIS-C3 fix: `OP_POOL_SKIM_EXCESS` is only valid with all escrows/quarantine
    empty and a verified surplus above all liabilities (`refund_L = 0` is required
    for formal `cash_L_coverage`, which includes `refund_L`). -/
def skim_excess (s : SystemState) (excess_L : Nat) : Option SystemState :=
  if s.escrow_in = 0 ∧
     s.escrow_out_L = 0 ∧
     s.escrow_out_C = 0 ∧
     s.escrow_liq_L = 0 ∧
     s.quarantine_L = 0 ∧
     s.quarantine_C = 0 ∧
     s.refund_L = 0 ∧
     s.actual_L ≥ (s.S_total - s.B_total) + s.R_reserve + excess_L then
    some { s with R_reserve := s.R_reserve + excess_L }
  else none

def direct_donation_L (s : SystemState) (wei : Nat) : Option SystemState :=
  some { s with actual_L := s.actual_L + wei }

def direct_donation_C (s : SystemState) (wei : Nat) : Option SystemState :=
  some { s with actual_C := s.actual_C + wei }

/-- Tagged union of every valid 2PC transition. -/
inductive Transition where
  | supplyStart (amount shares : Nat)
  | creditAck (shares : Nat)
  | supplyBounceH3 (amount shares : Nat)
  | withdrawColStart (shares : Nat)
  | withdrawColAck (amount shares : Nat)
  | withdrawColNack (shares : Nat)
  | withdrawColBounceH2 (shares : Nat)
  | withdrawColBounceH3 (amount : Nat)
  | withdrawColExcesses (amount : Nat)
  | withdrawColQuarantine (amount : Nat)
  | reconcileQuarantine (amount : Nat)
  | borrowStart
  | borrowCommitOk (amount debtShares : Nat)
  | borrowAbort (amount debtShares : Nat)
  | borrowRelease (amount : Nat)
  | borrowReleaseBounceRetry (amount : Nat)
  | borrowExcesses (amount : Nat)
  | borrowUncommittedTimeoutRollback (amt dsb : Nat)
  | borrowBounceH3 (amount debtShares : Nat)
  | repayStart (amount : Nat)
  | repaySettle (amount debtShares excessRefund : Nat)
  | repayBounceH3 (amount : Nat)
  | liquidateBadDebt (d debtShares : Nat)
  | skimExcess (excess_L : Nat)
  | directDonationL (wei : Nat)
  | directDonationC (wei : Nat)
  deriving Repr, DecidableEq

def step (s : SystemState) : Transition → Option SystemState
  | .supplyStart a sh => supply_start s a sh
  | .creditAck sh => credit_ack s sh
  | .supplyBounceH3 a sh => supply_bounce_h3 s a sh
  | .withdrawColStart sh => withdraw_col_start s sh
  | .withdrawColAck a sh => withdraw_col_ack s a sh
  | .withdrawColNack sh => withdraw_col_nack s sh
  | .withdrawColBounceH2 sh => withdraw_col_bounce_h2 s sh
  | .withdrawColBounceH3 a => withdraw_col_bounce_h3 s a
  | .withdrawColExcesses a => withdraw_col_excesses s a
  | .withdrawColQuarantine a => withdraw_col_quarantine s a
  | .reconcileQuarantine a => reconcile_quarantine s a
  | .borrowStart => borrow_start s
  | .borrowCommitOk a ds => borrow_commit_ok s a ds
  | .borrowAbort a ds => borrow_abort s a ds
  | .borrowRelease a => borrow_release s a
  | .borrowReleaseBounceRetry a => borrow_release_bounce_retry s a
  | .borrowExcesses a => borrow_excesses s a
  | .borrowUncommittedTimeoutRollback amt dsb =>
      borrow_uncommitted_timeout_rollback s amt dsb
  | .borrowBounceH3 a ds => borrow_bounce_h3 s a ds
  | .repayStart a => repay_start s a
  | .repaySettle a ds ex => repay_settle s a ds ex
  | .repayBounceH3 a => repay_bounce_h3 s a
  | .liquidateBadDebt d ds => liquidate_bad_debt_tier1_tier2 s d ds
  | .skimExcess e => skim_excess s e
  | .directDonationL w => direct_donation_L s w
  | .directDonationC w => direct_donation_C s w

def runSteps (s : SystemState) : List Transition → Option SystemState
  | [] => some s
  | t :: ts =>
    match step s t with
    | none => none
    | some s' => runSteps s' ts

/-! ### Per-Transition & Global Preservation Proofs -/

theorem step_preserves_invariant {s s' : SystemState} {t : Transition}
    (hInv : GlobalInvariant s) (hStep : step s t = some s') :
    GlobalInvariant s' := by
  rcases hInv with ⟨hSolv, hGross, hCashL, hCashC, hCol, hSup, hDebt, hEsc⟩
  cases t with
  | supplyStart a sh =>
    simp only [step, supply_start] at hStep
    split at hStep
    next =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | creditAck sh =>
    simp only [step, credit_ack] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | supplyBounceH3 a sh =>
    simp only [step, supply_bounce_h3] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | withdrawColStart sh =>
    simp only [step, withdraw_col_start] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | withdrawColAck a sh =>
    simp only [step, withdraw_col_ack] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | withdrawColNack sh =>
    simp only [step, withdraw_col_nack] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | withdrawColBounceH2 sh =>
    simp only [step, withdraw_col_bounce_h2] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | withdrawColBounceH3 a =>
    simp only [step, withdraw_col_bounce_h3] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | withdrawColExcesses a =>
    simp only [step, withdraw_col_excesses] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | withdrawColQuarantine a =>
    simp only [step, withdraw_col_quarantine] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | reconcileQuarantine a =>
    simp only [step, reconcile_quarantine] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | borrowStart =>
    simp only [step, borrow_start] at hStep
    split at hStep
    next =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨hSolv, hGross, hCashL, hCashC, hCol, hSup, hDebt, hEsc⟩
    next => cases hStep
  | borrowCommitOk a ds =>
    simp only [step, borrow_commit_ok] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | borrowAbort a ds =>
    simp only [step, borrow_abort] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | borrowRelease a =>
    simp only [step, borrow_release] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | borrowReleaseBounceRetry a =>
    simp only [step, borrow_release_bounce_retry] at hStep
    split at hStep
    next =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨hSolv, hGross, hCashL, hCashC, hCol, hSup, hDebt, hEsc⟩
    next => cases hStep
  | borrowExcesses a =>
    simp only [step, borrow_excesses] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | borrowUncommittedTimeoutRollback amt dsb =>
    simp only [step, borrow_uncommitted_timeout_rollback] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | borrowBounceH3 a ds =>
    simp only [step, borrow_bounce_h3] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | repayStart a =>
    simp only [step, repay_start, Option.some.injEq] at hStep
    subst hStep
    exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
           by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
  | repaySettle a ds ex =>
    simp only [step, repay_settle] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | repayBounceH3 a =>
    simp only [step, repay_bounce_h3] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | liquidateBadDebt d ds =>
    simp only [step, liquidate_bad_debt_tier1_tier2] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | skimExcess e =>
    simp only [step, skim_excess] at hStep
    split at hStep
    next hg =>
      simp only [Option.some.injEq] at hStep; subst hStep
      exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
             by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next => cases hStep
  | directDonationL w =>
    simp only [step, direct_donation_L, Option.some.injEq] at hStep
    subst hStep
    exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
           by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
  | directDonationC w =>
    simp only [step, direct_donation_C, Option.some.injEq] at hStep
    subst hStep
    exact ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
           by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩

theorem trace_preserves_invariant {s s' : SystemState} {ts : List Transition}
    (hInv : GlobalInvariant s) (hRun : runSteps s ts = some s') :
    GlobalInvariant s' := by
  induction ts generalizing s with
  | nil =>
    simp only [runSteps, Option.some.injEq] at hRun
    subst hRun
    exact hInv
  | cons t ts ih =>
    simp only [runSteps] at hRun
    cases h : step s t with
    | none =>
      rw [h] at hRun
      cases hRun
    | some mid =>
      rw [h] at hRun
      exact ih (step_preserves_invariant hInv h) hRun

/-- Explicit corollary: checked `skim_excess` preserves `GlobalInvariant`. -/
theorem skim_excess_preserves_invariant {s s' : SystemState} {excess_L : Nat}
    (hInv : GlobalInvariant s) (hStep : skim_excess s excess_L = some s') :
    GlobalInvariant s' :=
  step_preserves_invariant (t := .skimExcess excess_L) hInv hStep

/-- Explicit corollary: uncommitted borrow timeout rollback preserves `GlobalInvariant`. -/
theorem borrow_uncommitted_timeout_rollback_preserves_invariant
    {s s' : SystemState} {amt dsb : Nat}
    (hInv : GlobalInvariant s)
    (hStep : borrow_uncommitted_timeout_rollback s amt dsb = some s') :
    GlobalInvariant s' :=
  step_preserves_invariant (t := .borrowUncommittedTimeoutRollback amt dsb) hInv hStep

/-! ### Structural Non-Interference & Isolation Theorems -/

inductive WithdrawTransition where
  | start (shares : Nat)
  | ack (amount shares : Nat)
  | nack (shares : Nat)
  | bounceH2 (shares : Nat)
  | bounceH3 (amount : Nat)
  | quarantine (amount : Nat)
  deriving Repr, DecidableEq

def applyWithdraw (s : SystemState) : WithdrawTransition → Option SystemState
  | .start sh => withdraw_col_start s sh
  | .ack a sh => withdraw_col_ack s a sh
  | .nack sh => withdraw_col_nack s sh
  | .bounceH2 sh => withdraw_col_bounce_h2 s sh
  | .bounceH3 a => withdraw_col_bounce_h3 s a
  | .quarantine a => withdraw_col_quarantine s a

/-- Headline Theorem: No withdraw path (start, ack, nack, H2/H3 bounce, quarantine)
    can ever modify `user_debt_shares` or `B_total`. -/
theorem withdraw_never_touches_debt {s s' : SystemState} {w : WithdrawTransition}
    (hStep : applyWithdraw s w = some s') :
    s'.user_debt_shares = s.user_debt_shares ∧ s'.B_total = s.B_total := by
  cases w with
  | start sh =>
    simp only [applyWithdraw, withdraw_col_start] at hStep
    split at hStep
    next => simp only [Option.some.injEq] at hStep; subst hStep; exact ⟨rfl, rfl⟩
    next => cases hStep
  | ack a sh =>
    simp only [applyWithdraw, withdraw_col_ack] at hStep
    split at hStep
    next => simp only [Option.some.injEq] at hStep; subst hStep; exact ⟨rfl, rfl⟩
    next => cases hStep
  | nack sh =>
    simp only [applyWithdraw, withdraw_col_nack] at hStep
    split at hStep
    next => simp only [Option.some.injEq] at hStep; subst hStep; exact ⟨rfl, rfl⟩
    next => cases hStep
  | bounceH2 sh =>
    simp only [applyWithdraw, withdraw_col_bounce_h2] at hStep
    split at hStep
    next => simp only [Option.some.injEq] at hStep; subst hStep; exact ⟨rfl, rfl⟩
    next => cases hStep
  | bounceH3 a =>
    simp only [applyWithdraw, withdraw_col_bounce_h3] at hStep
    split at hStep
    next => simp only [Option.some.injEq] at hStep; subst hStep; exact ⟨rfl, rfl⟩
    next => cases hStep
  | quarantine a =>
    simp only [applyWithdraw, withdraw_col_quarantine] at hStep
    split at hStep
    next => simp only [Option.some.injEq] at hStep; subst hStep; exact ⟨rfl, rfl⟩
    next => cases hStep

/-- Headline Theorem: Bad-debt socialization never touches `other_market_S` or `S_shares`. -/
theorem bad_debt_cross_market_isolation {s s' : SystemState} {d debtShares : Nat}
    (hStep : liquidate_bad_debt_tier1_tier2 s d debtShares = some s') :
    s'.other_market_S = s.other_market_S ∧ s'.S_shares = s.S_shares := by
  simp only [liquidate_bad_debt_tier1_tier2] at hStep
  split at hStep
  next => simp only [Option.some.injEq] at hStep; subst hStep; exact ⟨rfl, rfl⟩
  next => cases hStep

/-! ### AlphaProof Code Mutation Testing (EVAA Dec 19, 2026 Bug) -/

/-- Re-injected EVAA defect: a failed withdraw rollback spuriously mints phantom debt. -/
def evaa_buggy_withdraw_rollback (s : SystemState) : SystemState :=
  { s with
    user_debt_shares := s.user_debt_shares + 1
    locked := false
  }

/-- Headline Mutation Theorem: Re-injecting EVAA's withdraw-to-debt defect breaks
    `GlobalInvariant`. -/
theorem evaa_bug_violates_invariant :
    ∃ s, GlobalInvariant s ∧ ¬ GlobalInvariant (evaa_buggy_withdraw_rollback s) := by
  let s0 : SystemState := {
    S_total := 1000
    S_shares := 1000
    B_total := 0
    B_shares := 0
    R_reserve := 0
    C_total := 1000
    C_shares := 1000
    bad_debt_socialized := 0
    actual_L := 1000
    actual_C := 1000
    escrow_in := 0
    escrow_out_L := 0
    escrow_out_C := 0
    escrow_liq_L := 0
    refund_L := 0
    refund_C := 0
    quarantine_L := 0
    quarantine_C := 0
    user_sup_shares := 1000
    user_col_shares := 500
    user_debt_shares := 0
    pending_wd_col := 500
    pending_wd_sup := 0
    locked := true
    pending_release_L := 0
    pos_committed := false
    jw_sent := false
    other_market_S := 5000
  }
  refine ⟨s0, ?_, ?_⟩
  · exact ⟨by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega⟩
  · intro hBad
    have hDebt := hBad.shares_match_debt
    simp [evaa_buggy_withdraw_rollback, s0] at hDebt

/-! ### Security Audit Mutation Counterexamples (`AEGIS-C1`, `AEGIS-C2`, `AEGIS-C3`) -/

/-- AEGIS-C1 mutation: wipe debt via bad-debt socialization while a collateral
    withdrawal is still pending (`pending_wd_col > 0`), bypassing the fixed guard
    in `liquidate_bad_debt_tier1_tier2`. -/
def c1_buggy_bad_debt_while_pending_wd
    (s : SystemState) (d debtShares : Nat) : Option SystemState :=
  if 0 < s.pending_wd_col ∧
     d ≤ s.B_total ∧ debtShares ≤ s.user_debt_shares ∧ debtShares ≤ s.B_shares then
    let dR := min d s.R_reserve
    let dS := d - dR
    some { s with
      B_total := s.B_total - d
      R_reserve := s.R_reserve - dR
      S_total := s.S_total - dS
      bad_debt_socialized := s.bad_debt_socialized + dS
      B_shares := s.B_shares - debtShares
      user_debt_shares := s.user_debt_shares - debtShares
    }
  else none

/-- Headline Mutation Theorem (`AEGIS-C1`): applying the buggy bad-debt wipe while
    a withdrawal is pending, followed by `OP_WD_NACK` restoring `pending_wd_col`
    into `user_col_shares`, drains `R_reserve` / `S_total`, socializes the entire
    debt, and leaves the borrower with positive collateral and zero debt. -/
theorem c1_bug_violates_invariant :
    ∃ s s1 s2,
      GlobalInvariant s ∧
      s.pending_wd_col > 0 ∧
      c1_buggy_bad_debt_while_pending_wd s 700 700 = some s1 ∧
      withdraw_col_nack s1 900 = some s2 ∧
      s2.user_col_shares > 0 ∧
      s2.user_debt_shares = 0 ∧
      s2.R_reserve = 0 ∧
      s2.bad_debt_socialized > 0 ∧
      s2.S_total < s.S_total ∧
      s2.user_col_shares + s2.pending_wd_col ≤ s2.C_shares ∧
      ¬ (s2.user_col_shares = 0 ∨ s2.bad_debt_socialized = 0) := by
  let s0 : SystemState := {
    S_total := 1000
    S_shares := 1000
    B_total := 700
    B_shares := 700
    R_reserve := 100
    C_total := 1000
    C_shares := 1000
    bad_debt_socialized := 0
    actual_L := 1000
    actual_C := 1000
    escrow_in := 0
    escrow_out_L := 0
    escrow_out_C := 0
    escrow_liq_L := 0
    refund_L := 0
    refund_C := 0
    quarantine_L := 0
    quarantine_C := 0
    user_sup_shares := 1000
    user_col_shares := 100
    user_debt_shares := 700
    pending_wd_col := 900
    pending_wd_sup := 0
    locked := true
    pending_release_L := 0
    pos_committed := false
    jw_sent := false
    other_market_S := 5000
  }
  let s1 : SystemState := {
    s0 with
    B_total := 0
    R_reserve := 0
    S_total := 400
    bad_debt_socialized := 600
    B_shares := 0
    user_debt_shares := 0
  }
  let s2 : SystemState := {
    s1 with
    pending_wd_col := 0
    user_col_shares := 1000
    locked := false
  }
  refine ⟨s0, s1, s2, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact ⟨by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega⟩
  · simp [s0]
  · simp [c1_buggy_bad_debt_while_pending_wd, s0, s1]
  · simp [withdraw_col_nack, s0, s1, s2]
  · simp [s2]
  · simp [s1, s2]
  · simp [s1, s2]
  · simp [s1, s2]
  · simp [s0, s1, s2]
  · simp [s0, s1, s2]
  · simp [s1, s2]

/-- AEGIS-C2 mutation: the vulnerable `OP_JETTON_EXCESSES` path deletes/clears
    `escrow_out_L` without checking `pos_committed` and `jw_sent`. -/
def c2_buggy_premature_borrow_excesses
    (s : SystemState) (amount : Nat) : Option SystemState :=
  if amount ≤ s.escrow_out_L then
    some { s with
      escrow_out_L := s.escrow_out_L - amount
      pos_committed := false
      jw_sent := false
    }
  else none

/-- Headline Mutation Theorem (`AEGIS-C2`): clearing `escrow_out_L` before
    `pos_committed` breaks `GlobalInvariant.pending_release_backed` and strands
    committed borrow debt (`pending_release_L`, `user_debt_shares > 0`) with zero
    escrow, so neither guarded `borrow_excesses` nor `borrow_release` can complete. -/
theorem c2_premature_excesses_violates_invariant :
    ∃ s s',
      GlobalInvariant s ∧
      s.pos_committed = false ∧
      c2_buggy_premature_borrow_excesses s 700 = some s' ∧
      s'.escrow_out_L = 0 ∧
      s'.pending_release_L = 700 ∧
      s'.user_debt_shares = 700 ∧
      ¬ GlobalInvariant s' ∧
      borrow_excesses s' 700 = none ∧
      borrow_release s' 700 = none := by
  let s0 : SystemState := {
    S_total := 1000
    S_shares := 1000
    B_total := 700
    B_shares := 700
    R_reserve := 0
    C_total := 0
    C_shares := 0
    bad_debt_socialized := 0
    actual_L := 1000
    actual_C := 0
    escrow_in := 0
    escrow_out_L := 700
    escrow_out_C := 0
    escrow_liq_L := 0
    refund_L := 0
    refund_C := 0
    quarantine_L := 0
    quarantine_C := 0
    user_sup_shares := 1000
    user_col_shares := 0
    user_debt_shares := 700
    pending_wd_col := 0
    pending_wd_sup := 0
    locked := true
    pending_release_L := 700
    pos_committed := false
    jw_sent := false
    other_market_S := 1000
  }
  let s1 : SystemState := {
    s0 with
    escrow_out_L := 0
    pos_committed := false
    jw_sent := false
  }
  refine ⟨s0, s1, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact ⟨by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega⟩
  · simp [s0]
  · simp [c2_buggy_premature_borrow_excesses, s0, s1]
  · simp [s1]
  · simp [s0, s1]
  · simp [s0, s1]
  · intro hBad
    have hBacked := hBad.pending_release_backed
    simp [s0, s1] at hBacked
  · simp [borrow_excesses, s0, s1]
  · simp [borrow_release, s0, s1]

/-- AEGIS-C3 mutation: unconditionally credit `excess_L > 0` into `R_reserve`
    without checking empty escrows or the actual surplus. -/
def c3_unchecked_skim_excess (s : SystemState) (excess_L : Nat) : SystemState :=
  { s with R_reserve := s.R_reserve + excess_L }

/-- Headline Mutation Theorem (`AEGIS-C3`): blindly adding `excess_L > 0` without
    the surplus check breaks `GlobalInvariant.cash_L_coverage`. -/
theorem c3_unchecked_skim_violates_invariant :
    ∃ s excess_L,
      0 < excess_L ∧
      GlobalInvariant s ∧
      ¬ GlobalInvariant (c3_unchecked_skim_excess s excess_L) := by
  let s0 : SystemState := {
    S_total := 1000
    S_shares := 1000
    B_total := 500
    B_shares := 500
    R_reserve := 100
    C_total := 500
    C_shares := 500
    bad_debt_socialized := 0
    actual_L := 600
    actual_C := 500
    escrow_in := 0
    escrow_out_L := 0
    escrow_out_C := 0
    escrow_liq_L := 0
    refund_L := 0
    refund_C := 0
    quarantine_L := 0
    quarantine_C := 0
    user_sup_shares := 1000
    user_col_shares := 500
    user_debt_shares := 500
    pending_wd_col := 0
    pending_wd_sup := 0
    locked := false
    pending_release_L := 0
    pos_committed := false
    jw_sent := false
    other_market_S := 5000
  }
  refine ⟨s0, 100, ?_, ?_, ?_⟩
  · decide
  · exact ⟨by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega⟩
  · intro hBad
    have hCash := hBad.cash_L_coverage
    simp [c3_unchecked_skim_excess, s0] at hCash

/-! ### Reserve-Accrual Generalized Solvency (`accrueIrm`, `spec/03` §2.3) -/

/-- Generalized solvency including the protocol reserve backstop:
    `B_total ≤ S_total + R_reserve`. Interest-accrual reserve fee retention can
    make `B_total > S_total` while this remains true. -/
def GeneralizedSolvency (s : SystemState) : Prop :=
  s.B_total ≤ s.S_total + s.R_reserve

/-- Linearized form of `cash_L_coverage` valid even when `B_total > S_total`:
    `actual_L + B_total ≥ S_total + R_reserve + global_L_escrows`. -/
def LinearCashLCoverage (s : SystemState) : Prop :=
  s.actual_L + s.B_total ≥
    s.S_total + s.R_reserve + s.escrow_liq_L +
    s.refund_L + s.escrow_out_L + s.quarantine_L

/-- Reserve-aware global invariant extending `GlobalInvariant` by allowing the
    protocol reserve `R_reserve` to back `B_total` after reserve-factor accrual. -/
structure GeneralizedGlobalInvariant (s : SystemState) : Prop where
  solvency : s.B_total ≤ s.S_total + s.R_reserve
  linear_cash_L_coverage : LinearCashLCoverage s
  cash_C_coverage :
    s.actual_C ≥ s.C_total + s.refund_C + s.escrow_out_C + s.quarantine_C
  shares_match_col : s.user_col_shares + s.pending_wd_col ≤ s.C_shares
  shares_match_sup : s.user_sup_shares + s.pending_wd_sup ≤ s.S_shares
  shares_match_debt : s.user_debt_shares ≤ s.B_shares
  pending_release_backed : s.pending_release_L ≤ s.escrow_out_L

/-- IRM interest accrual with positive reserve factor (`deltaReserve ≤ deltaBorrow`):
    `S_total' = S_total + (deltaBorrow - deltaReserve)`,
    `B_total' = B_total + deltaBorrow`,
    `R_reserve' = R_reserve + deltaReserve`. -/
def accrue_irm (s : SystemState) (deltaBorrow deltaReserve : Nat) : Option SystemState :=
  if deltaReserve ≤ deltaBorrow then
    some { s with
      S_total := s.S_total + (deltaBorrow - deltaReserve)
      B_total := s.B_total + deltaBorrow
      R_reserve := s.R_reserve + deltaReserve
    }
  else none

theorem accrue_irm_preserves_generalized_solvency
    {s s' : SystemState} {deltaBorrow deltaReserve : Nat}
    (hSolv : GeneralizedSolvency s)
    (hStep : accrue_irm s deltaBorrow deltaReserve = some s') :
    GeneralizedSolvency s' := by
  unfold accrue_irm at hStep
  split at hStep
  next hrf =>
    simp only [Option.some.injEq] at hStep
    subst hStep
    unfold GeneralizedSolvency at *
    dsimp
    omega
  next => cases hStep

theorem accrue_irm_preserves_linear_cash_l_coverage
    {s s' : SystemState} {deltaBorrow deltaReserve : Nat}
    (hCov : LinearCashLCoverage s)
    (hStep : accrue_irm s deltaBorrow deltaReserve = some s') :
    LinearCashLCoverage s' := by
  unfold accrue_irm at hStep
  split at hStep
  next hrf =>
    simp only [Option.some.injEq] at hStep
    subst hStep
    unfold LinearCashLCoverage at *
    dsimp
    omega
  next => cases hStep

theorem generalized_invariant_of_global_invariant {s : SystemState}
    (hInv : GlobalInvariant s) :
    GeneralizedGlobalInvariant s := by
  rcases hInv with ⟨hSolv, _, hCashL, hCashC, hCol, hSup, hDebt, hEsc⟩
  refine ⟨by omega, ?_, hCashC, hCol, hSup, hDebt, hEsc⟩
  unfold LinearCashLCoverage
  omega

theorem linear_cash_l_coverage_of_global_invariant {s : SystemState}
    (hInv : GlobalInvariant s) :
    LinearCashLCoverage s :=
  (generalized_invariant_of_global_invariant hInv).linear_cash_L_coverage

theorem global_cash_l_coverage_iff_linear (s : SystemState)
    (hSolv : s.B_total ≤ s.S_total) :
    (s.actual_L ≥
        (s.S_total - s.B_total) + s.R_reserve + s.escrow_liq_L +
        s.refund_L + s.escrow_out_L + s.quarantine_L) ↔
      LinearCashLCoverage s := by
  unfold LinearCashLCoverage
  constructor <;> intro h <;> omega

theorem accrue_irm_preserves_generalized_invariant
    {s s' : SystemState} {deltaBorrow deltaReserve : Nat}
    (hInv : GeneralizedGlobalInvariant s)
    (hStep : accrue_irm s deltaBorrow deltaReserve = some s') :
    GeneralizedGlobalInvariant s' := by
  rcases hInv with ⟨hSolv, hLin, hCashC, hCol, hSup, hDebt, hEsc⟩
  unfold accrue_irm at hStep
  split at hStep
  next hrf =>
    simp only [Option.some.injEq] at hStep
    subst hStep
    refine ⟨?_, ?_, hCashC, hCol, hSup, hDebt, hEsc⟩
    · dsimp
      omega
    · unfold LinearCashLCoverage at *
      dsimp
      omega
  next => cases hStep

/-- Concrete counterexample: reserve-factor accrual alone (zero bad debt) can
    drive `B_total > S_total`, breaking the naive `B_total ≤ S_total` solvency
    invariant while generalized solvency `B_total ≤ S_total + R_reserve` and
    linearized cash coverage both remain intact. -/
theorem reserve_accrual_breaks_naive_solvency :
    ∃ s s' deltaBorrow deltaReserve,
      deltaReserve ≤ deltaBorrow ∧
      0 < deltaReserve ∧
      s.bad_debt_socialized = 0 ∧
      GlobalInvariant s ∧
      accrue_irm s deltaBorrow deltaReserve = some s' ∧
      s'.bad_debt_socialized = 0 ∧
      s'.B_total > s'.S_total ∧
      GeneralizedSolvency s' ∧
      LinearCashLCoverage s' ∧
      ¬ GlobalInvariant s' := by
  let s0 : SystemState := {
    S_total := 1000
    S_shares := 1000
    B_total := 900
    B_shares := 900
    R_reserve := 0
    C_total := 0
    C_shares := 0
    bad_debt_socialized := 0
    actual_L := 1000
    actual_C := 0
    escrow_in := 0
    escrow_out_L := 0
    escrow_out_C := 0
    escrow_liq_L := 0
    refund_L := 0
    refund_C := 0
    quarantine_L := 0
    quarantine_C := 0
    user_sup_shares := 1000
    user_col_shares := 0
    user_debt_shares := 900
    pending_wd_col := 0
    pending_wd_sup := 0
    locked := false
    pending_release_L := 0
    pos_committed := false
    jw_sent := false
    other_market_S := 0
  }
  let s' : SystemState := {
    s0 with
    S_total := 1050
    B_total := 1100
    R_reserve := 150
  }
  refine ⟨s0, s', 200, 150, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · decide
  · decide
  · rfl
  · exact ⟨by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega⟩
  · simp [accrue_irm, s0, s']
  · rfl
  · dsimp [s']
    omega
  · unfold GeneralizedSolvency
    dsimp [s']
    omega
  · unfold LinearCashLCoverage
    dsimp [s', s0]
    omega
  · intro hBad
    have hSolv := hBad.solvency
    dsimp [s'] at hSolv
    omega

/-! ### H-1 Cross-Actor `opId` Escrow Isolation -/

/-- Escrow record binding the payment recipient, target position and op identifier. -/
structure EscrowEntry where
  targetOwnerHash : Nat
  payerHash : Nat
  opId : Nat
  amount : Nat
  collateral : Nat
  deriving Repr, DecidableEq

/-- Vulnerable unscoped map keyed only by `opId`. -/
abbrev UnscopedEscrowTable := Nat → Option EscrowEntry

def unscopedInsert (t : UnscopedEscrowTable) (e : EscrowEntry) : UnscopedEscrowTable :=
  fun k => if k = e.opId then some e else t k

def unscopedSettleRecipient (t : UnscopedEscrowTable) (opId : Nat) : Option Nat :=
  match t opId with
  | some e => some e.payerHash
  | none => none

def unscopedSettleCollateral (t : UnscopedEscrowTable) (opId : Nat) : Option Nat :=
  match t opId with
  | some e => some e.collateral
  | none => none

/-- Scoped map keyed by `(ownerHash, opId)`. -/
abbrev ScopedEscrowKey := Nat × Nat
abbrev ScopedEscrowTable := ScopedEscrowKey → Option EscrowEntry

/-- Insert-if-absent keyed by `(targetOwnerHash, opId)`: never overwrites an
    existing entry (even from another actor reusing the same `opId`). -/
def scopedInsertIfAbsent (t : ScopedEscrowTable) (e : EscrowEntry) : Option ScopedEscrowTable :=
  match t (e.targetOwnerHash, e.opId) with
  | none =>
    some (fun k => if k = (e.targetOwnerHash, e.opId) then some e else t k)
  | some _ => none

/-- Settlement lookup requires the actor's own scoped slot and verifies
    `entry.targetOwnerHash == actorOwnerHash` before returning the payer. -/
def scopedAuthorizedSettle
    (t : ScopedEscrowTable) (actorOwnerHash opId : Nat) : Option Nat :=
  match t (actorOwnerHash, opId) with
  | none => none
  | some e =>
    if e.targetOwnerHash = actorOwnerHash then some e.payerHash else none

/-- Well-formedness of a scoped table: every entry stored at key `(owner, opId)`
    binds `targetOwnerHash = owner` and `opId = opId`. -/
def ScopedTableWellFormed (t : ScopedEscrowTable) : Prop :=
  ∀ owner opId e, t (owner, opId) = some e →
    e.targetOwnerHash = owner ∧ e.opId = opId

/-- H-1 vulnerable behavior: an unscoped `opId -> entry` map allows Actor B's tiny
    repay with the same `opId` to overwrite Actor A's larger in-flight liquidation
    escrow and redirect victim collateral/payer to Actor B. -/
theorem h1_bug_violates_actor_isolation :
    ∃ (m1 m2 : UnscopedEscrowTable) (eA eB : EscrowEntry),
      eA.opId = eB.opId ∧
      eA.targetOwnerHash ≠ eB.targetOwnerHash ∧
      eA.payerHash ≠ eB.payerHash ∧
      0 < eA.collateral ∧
      eB.collateral < eA.collateral ∧
      m1 eA.opId = some eA ∧
      m2 = unscopedInsert m1 eB ∧
      m2 eA.opId = some eB ∧
      unscopedSettleRecipient m2 eA.opId = some eB.payerHash ∧
      unscopedSettleCollateral m2 eA.opId = some eB.collateral := by
  let eA : EscrowEntry := {
    targetOwnerHash := 100
    payerHash := 101
    opId := 7
    amount := 100
    collateral := 1000
  }
  let eB : EscrowEntry := {
    targetOwnerHash := 200
    payerHash := 201
    opId := 7
    amount := 1
    collateral := 1
  }
  let m1 : UnscopedEscrowTable := fun k => if k = 7 then some eA else none
  let m2 : UnscopedEscrowTable := unscopedInsert m1 eB
  refine ⟨m1, m2, eA, eB, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [m1, m2, eA, eB, unscopedInsert, unscopedSettleRecipient, unscopedSettleCollateral]

theorem scoped_insert_if_absent_rejects_overwrite
    {t : ScopedEscrowTable} {e e0 : EscrowEntry}
    (hOcc : t (e.targetOwnerHash, e.opId) = some e0) :
    scopedInsertIfAbsent t e = none := by
  simp [scopedInsertIfAbsent, hOcc]

theorem scoped_insert_spec
    {t t' : ScopedEscrowTable} {e : EscrowEntry}
    (hIns : scopedInsertIfAbsent t e = some t') :
    t (e.targetOwnerHash, e.opId) = none ∧
    t' (e.targetOwnerHash, e.opId) = some e ∧
    (∀ k, k ≠ (e.targetOwnerHash, e.opId) → t' k = t k) := by
  cases hkey : t (e.targetOwnerHash, e.opId) with
  | some e0 =>
    simp [scopedInsertIfAbsent, hkey] at hIns
  | none =>
    simp [scopedInsertIfAbsent, hkey] at hIns
    subst hIns
    refine ⟨rfl, ?_, ?_⟩
    · simp
    · intro k hk
      simp [hk]

theorem scoped_insert_preserves_wellformed
    {t t' : ScopedEscrowTable} {e : EscrowEntry}
    (hWF : ScopedTableWellFormed t)
    (hIns : scopedInsertIfAbsent t e = some t') :
    ScopedTableWellFormed t' := by
  obtain ⟨_, hNew, hOther⟩ := scoped_insert_spec hIns
  intro owner opId e0 hLook
  by_cases hk : (owner, opId) = (e.targetOwnerHash, e.opId)
  · have hLookKey : t' (e.targetOwnerHash, e.opId) = some e0 := by
      simpa [← hk] using hLook
    rw [hNew] at hLookKey
    simp only [Option.some.injEq] at hLookKey
    subst hLookKey
    exact ⟨(congrArg Prod.fst hk).symm, (congrArg Prod.snd hk).symm⟩
  · rw [hOther (owner, opId) hk] at hLook
    exact hWF owner opId e0 hLook

theorem scoped_authorized_settle_rejects_mismatch
    {t : ScopedEscrowTable} {actorOwnerHash opId : Nat} {e : EscrowEntry}
    (hLook : t (actorOwnerHash, opId) = some e)
    (hNe : e.targetOwnerHash ≠ actorOwnerHash) :
    scopedAuthorizedSettle t actorOwnerHash opId = none := by
  unfold scopedAuthorizedSettle
  simp [hLook, hNe]

theorem scoped_authorized_settle_binds_actor
    {t : ScopedEscrowTable}
    (hWF : ScopedTableWellFormed t)
    {actorOwnerHash opId payerHash : Nat}
    (hSettle : scopedAuthorizedSettle t actorOwnerHash opId = some payerHash) :
    ∃ e, t (actorOwnerHash, opId) = some e ∧
      e.targetOwnerHash = actorOwnerHash ∧
      e.opId = opId ∧
      e.payerHash = payerHash := by
  unfold scopedAuthorizedSettle at hSettle
  cases hLook : t (actorOwnerHash, opId) with
  | none =>
    simp [hLook] at hSettle
  | some e =>
    simp only [hLook] at hSettle
    split at hSettle
    next hEq =>
      simp only [Option.some.injEq] at hSettle
      subst hSettle
      obtain ⟨hT, hOp⟩ := hWF actorOwnerHash opId e hLook
      exact ⟨e, rfl, hT, hOp, rfl⟩
    next => cases hSettle

/-- H-1 fixed-model theorem: scoped `(ownerHash, opId)` keying + insert-if-absent
    + `targetOwnerHash` verification strictly prevents cross-actor overwrite and
    preserves target/payer binding across transitions. -/
theorem h1_scoped_escrow_preserves_isolation
    {t t' : ScopedEscrowTable} {eA eB : EscrowEntry}
    (hWF : ScopedTableWellFormed t)
    (hA : t (eA.targetOwnerHash, eA.opId) = some eA)
    (hOp : eA.opId = eB.opId)
    (hOwnerNe : eA.targetOwnerHash ≠ eB.targetOwnerHash)
    (hIns : scopedInsertIfAbsent t eB = some t') :
    t (eB.targetOwnerHash, eB.opId) = none ∧
    ScopedTableWellFormed t' ∧
    t' (eA.targetOwnerHash, eA.opId) = some eA ∧
    t' (eB.targetOwnerHash, eB.opId) = some eB ∧
    scopedAuthorizedSettle t' eA.targetOwnerHash eA.opId = some eA.payerHash ∧
    scopedAuthorizedSettle t' eB.targetOwnerHash eB.opId = some eB.payerHash ∧
    (∀ payerHash,
      scopedAuthorizedSettle t' eB.targetOwnerHash eA.opId = some payerHash →
        payerHash = eB.payerHash) := by
  have hWF' := scoped_insert_preserves_wellformed hWF hIns
  obtain ⟨hEmpty, hNew, hOther⟩ := scoped_insert_spec hIns
  have hKeyNe : (eA.targetOwnerHash, eA.opId) ≠ (eB.targetOwnerHash, eB.opId) := by
    intro hEq
    exact hOwnerNe (congrArg Prod.fst hEq)
  have hA' : t' (eA.targetOwnerHash, eA.opId) = some eA := by
    rw [hOther _ hKeyNe]
    exact hA
  have hB' : t' (eB.targetOwnerHash, eB.opId) = some eB := by
    simpa using hNew
  have hSettleA : scopedAuthorizedSettle t' eA.targetOwnerHash eA.opId = some eA.payerHash := by
    unfold scopedAuthorizedSettle
    simp [hA']
  have hSettleB : scopedAuthorizedSettle t' eB.targetOwnerHash eB.opId = some eB.payerHash := by
    unfold scopedAuthorizedSettle
    simp [hB']
  have hAttackerSettle :
      ∀ payerHash,
        scopedAuthorizedSettle t' eB.targetOwnerHash eA.opId = some payerHash →
          payerHash = eB.payerHash := by
    intro payerHash hSettle
    rw [hOp] at hSettle
    rw [hSettleB] at hSettle
    simp only [Option.some.injEq] at hSettle
    exact hSettle.symm
  exact ⟨hEmpty, hWF', hA', hB', hSettleA, hSettleB, hAttackerSettle⟩

/-! ### H-4 Credit-Bounce Quarantine Fallback -/

/-- Vulnerable `OP_CREDIT_SUP` bounce handler: refunds the full supplied `amount`
    without checking `amount ≤ S_total - B_total`. -/
def credit_bounce_unchecked (s : SystemState) (amount : Nat) : Option SystemState :=
  if amount ≤ s.S_total then
    some { s with
      S_total := s.S_total - amount
      refund_L := s.refund_L + amount
    }
  else none

/-- Safe H-4 fallback with quarantine when supplied liquidity was lent out:
    - if `amount ≤ S_total - B_total`, refund in full;
    - otherwise refund only the unleant surplus `S_total - B_total` and leave the
      un-refundable remainder `amount - (S_total - B_total)` quarantined in place
      as a backed supply claim inside `S_total` (no unbacked cash payout). -/
def credit_bounce_quarantine
    (s : SystemState) (amount shares : Nat) : Option SystemState :=
  if shares ≤ s.escrow_in ∧
     shares ≤ s.S_shares ∧
     amount ≤ s.S_total ∧
     s.user_sup_shares + s.pending_wd_sup + shares ≤ s.S_shares then
    if amount ≤ s.S_total - s.B_total then
      some { s with
        S_total := s.S_total - amount
        S_shares := s.S_shares - shares
        escrow_in := s.escrow_in - shares
        refund_L := s.refund_L + amount
      }
    else
      some { s with
        S_total := s.S_total - (s.S_total - s.B_total)
        refund_L := s.refund_L + (s.S_total - s.B_total)
      }
  else none

def unrefundableCreditClaim (s : SystemState) (amount : Nat) : Nat :=
  amount - (s.S_total - s.B_total)

/-- H-4 vulnerable behavior: refunding full bounced supply `amount > S_total - B_total`
    after liquidity was borrowed/lent out breaks solvency (`B_total > S_total`). -/
theorem h4_unchecked_credit_bounce_violates_solvency :
    ∃ s s' amount,
      GlobalInvariant s ∧
      s.B_total = 700 ∧
      s.S_total = 1000 ∧
      amount = 700 ∧
      s.S_total - s.B_total < amount ∧
      credit_bounce_unchecked s amount = some s' ∧
      s'.B_total > s'.S_total ∧
      ¬ GlobalInvariant s' := by
  let s0 : SystemState := {
    S_total := 1000
    S_shares := 1000
    B_total := 700
    B_shares := 700
    R_reserve := 0
    C_total := 0
    C_shares := 0
    bad_debt_socialized := 0
    actual_L := 1000
    actual_C := 0
    escrow_in := 0
    escrow_out_L := 0
    escrow_out_C := 0
    escrow_liq_L := 0
    refund_L := 0
    refund_C := 0
    quarantine_L := 0
    quarantine_C := 0
    user_sup_shares := 1000
    user_col_shares := 0
    user_debt_shares := 700
    pending_wd_col := 0
    pending_wd_sup := 0
    locked := false
    pending_release_L := 0
    pos_committed := false
    jw_sent := false
    other_market_S := 0
  }
  let s1 : SystemState := {
    s0 with
    S_total := 300
    refund_L := 700
  }
  refine ⟨s0, s1, 700, ?_, rfl, rfl, rfl, ?_, ?_, ?_, ?_⟩
  · exact ⟨by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega, by dsimp [s0]; omega,
           by dsimp [s0]; omega, by dsimp [s0]; omega⟩
  · decide
  · simp [credit_bounce_unchecked, s0, s1]
  · dsimp [s1, s0]
    omega
  · intro hBad
    have hSolv := hBad.solvency
    dsimp [s1, s0] at hSolv
    omega

/-- H-4 fixed-model theorem: checking `amount ≤ S_total - B_total` and quarantining
    the un-refundable claim preserves `GlobalInvariant` unconditionally. -/
theorem h4_quarantine_credit_bounce_preserves_invariant
    {s s' : SystemState} {amount shares : Nat}
    (hInv : GlobalInvariant s)
    (hStep : credit_bounce_quarantine s amount shares = some s') :
    GlobalInvariant s' := by
  rcases hInv with ⟨hSolv, hGross, hCashL, hCashC, hCol, hSup, hDebt, hEsc⟩
  unfold credit_bounce_quarantine at hStep
  split at hStep
  next hg =>
    obtain ⟨_, hShS, hAmtS, hSupGuard⟩ := hg
    split at hStep
    next hRef =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      refine ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
              by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
    next hNoRef =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      refine ⟨by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega,
              by dsimp; omega, by dsimp; omega, by dsimp; omega, by dsimp; omega⟩
  next => cases hStep

/-- Lent-out branch of the H-4 fallback: only the unleashable surplus is refunded;
    the positive un-refundable remainder is quarantined as a backed supply claim. -/
theorem h4_quarantine_claim_when_lent_out
    {s s' : SystemState} {amount shares : Nat}
    (hStep : credit_bounce_quarantine s amount shares = some s')
    (hLent : s.S_total - s.B_total < amount) :
    s'.S_total = s.S_total - (s.S_total - s.B_total) ∧
    s'.refund_L = s.refund_L + (s.S_total - s.B_total) ∧
    0 < unrefundableCreditClaim s amount := by
  unfold credit_bounce_quarantine at hStep
  split at hStep
  next _ =>
    split at hStep
    next hRef => omega
    next =>
      simp only [Option.some.injEq] at hStep
      subst hStep
      refine ⟨rfl, rfl, ?_⟩
      unfold unrefundableCreditClaim
      omega
  next => cases hStep

end AegisFormal.AsyncFSM
