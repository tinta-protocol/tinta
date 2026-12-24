/-!
# Aegis TON-PQ Formal Verification — `WOTS+C-256-Fast` & 4-Slot Sliding Replay Window

Matches `spec/04-full-pq-wotsc256.md` §1 & §4:
- Constant-work verification chain count: `136 * 3 - 254 = 154`.
- 4 disjoint device subtree slots covering `[0, 2^H)` for any `H ≥ 2`.
- Exact 64-bit sliding replay window (`nextLeaf`, `bitmap`, `MASK64 = 2^64 - 1`).
- Permanence / non-reusability across arbitrary sequences of accepted leaves.
-/

namespace AegisFormal.WotsPQ

def L : Nat := 136
def W_MAX : Nat := 3
def TARGET_SUM : Nat := 254
def VERIFY_STEPS : Nat := 154
def MASK64 : Nat := 2 ^ 64 - 1

/-! ### Constant-Work Verification Chain Count -/

def sumNat : (n : Nat) → (Fin n → Nat) → Nat
  | 0, _ => 0
  | n + 1, f => sumNat n (fun i => f i.castSucc) + f ⟨n, Nat.lt_succ_self n⟩

theorem sumNat_add_compl :
    ∀ (n : Nat) (f : Fin n → Nat),
      (∀ i, f i ≤ W_MAX) →
      sumNat n f + sumNat n (fun i => W_MAX - f i) = n * W_MAX
  | 0, _, _ => by simp [sumNat]
  | n + 1, f, hBound => by
    simp only [sumNat]
    have hIH := sumNat_add_compl n (fun i => f i.castSucc) (fun i => hBound i.castSucc)
    have hLast : f ⟨n, Nat.lt_succ_self n⟩ ≤ W_MAX := hBound ⟨n, Nat.lt_succ_self n⟩
    have hMul : (n + 1) * W_MAX = n * W_MAX + W_MAX := Nat.add_mul n 1 W_MAX |>.trans (by simp)
    omega

/-- Headline Theorem: Exact target-sum `Σ d_i = 254` forces constant verification work
    `Σ (3 - d_i) = 154` hashes. -/
theorem target_sum_chain_work (d : Fin L → Nat)
    (hBound : ∀ i, d i ≤ W_MAX)
    (hSum : sumNat L d = TARGET_SUM) :
    sumNat L (fun i => W_MAX - d i) = VERIFY_STEPS := by
  have hTot := sumNat_add_compl L d hBound
  unfold L W_MAX TARGET_SUM VERIFY_STEPS at *
  omega

/-! ### 4-Device Subtree Slot Partitioning (`spec/04` §4) -/

def slotOf (H leaf : Nat) : Nat :=
  leaf / (2 ^ (H - 2))

def slotRange (H s leaf : Nat) : Prop :=
  s * 2 ^ (H - 2) ≤ leaf ∧ leaf < (s + 1) * 2 ^ (H - 2)

theorem device_slots_disjoint (H s1 s2 leaf : Nat) (hne : s1 ≠ s2) :
    ¬ (slotRange H s1 leaf ∧ slotRange H s2 leaf) := by
  intro ⟨⟨h1lo, h1hi⟩, ⟨h2lo, h2hi⟩⟩
  have hCases : s1 + 1 ≤ s2 ∨ s2 + 1 ≤ s1 := by omega
  cases hCases with
  | inl hlt =>
    have hmul : (s1 + 1) * 2 ^ (H - 2) ≤ s2 * 2 ^ (H - 2) :=
      Nat.mul_le_mul_right (2 ^ (H - 2)) hlt
    omega
  | inr hgt =>
    have hmul : (s2 + 1) * 2 ^ (H - 2) ≤ s1 * 2 ^ (H - 2) :=
      Nat.mul_le_mul_right (2 ^ (H - 2)) hgt
    omega

theorem slot_covers_tree (H leaf : Nat) (hH : 2 ≤ H) (hLeaf : leaf < 2 ^ H) :
    slotOf H leaf < 4 ∧ slotRange H (slotOf H leaf) leaf := by
  let b := 2 ^ (H - 2)
  have hb_pos : 0 < b := Nat.pow_pos (by decide)
  have h4b : 2 ^ H = 4 * b := by
    have hHeq : H = 2 + (H - 2) := by omega
    exact (congrArg (2 ^ ·) hHeq).trans (Nat.pow_add 2 2 (H - 2))
  have hlt : slotOf H leaf < 4 := by
    unfold slotOf
    apply Nat.div_lt_of_lt_mul
    rw [Nat.mul_comm]
    exact h4b ▸ hLeaf
  have hlo : slotOf H leaf * b ≤ leaf := by
    unfold slotOf
    exact Nat.div_mul_le_self leaf b
  have hhi : leaf < (slotOf H leaf + 1) * b := by
    unfold slotOf
    rw [Nat.mul_comm]
    exact Nat.lt_mul_div_succ leaf hb_pos
  exact ⟨hlt, hlo, hhi⟩

/-! ### 64-Bit Sliding Replay Window (`spec/04` §4) -/

structure SlotState where
  nextLeaf : Nat
  bitmap : Nat
  deriving Repr, DecidableEq

def isUsed (st : SlotState) (offset : Nat) : Bool :=
  if offset < st.nextLeaf then
    let back := st.nextLeaf - 1 - offset
    if back ≥ 64 then true
    else ((st.bitmap >>> back) &&& 1) != 0
  else
    false

def accept (st : SlotState) (offset : Nat) : Option SlotState :=
  if offset ≥ st.nextLeaf then
    let shift := offset + 1 - st.nextLeaf
    let bm := if shift ≥ 64 then 1 else ((st.bitmap <<< shift) &&& MASK64) ||| 1
    some { nextLeaf := offset + 1, bitmap := bm }
  else
    let back := st.nextLeaf - 1 - offset
    if back ≥ 64 then none
    else if (st.bitmap &&& (1 <<< back)) != 0 then none
    else some { nextLeaf := st.nextLeaf, bitmap := st.bitmap ||| (1 <<< back) }

/-- Equivalence between `((bm >>> k) &&& 1) != 0` and `bm.testBit k`. -/
theorem shift_and_one_bne_zero_iff_testBit (bm k : Nat) :
    (((bm >>> k) &&& 1) != 0) = bm.testBit k := by
  unfold Nat.testBit
  rw [Nat.and_comm 1 (bm >>> k)]

/-- Equivalence between `(bm &&& (1 <<< k)) != 0` and `bm.testBit k`. -/
theorem and_shift_one_bne_zero_iff_testBit (bm k : Nat) :
    ((bm &&& (1 <<< k)) != 0) = bm.testBit k := by
  apply Bool.eq_iff_iff.mpr
  rw [bne_iff_ne]
  constructor
  · intro hne
    cases htb : bm.testBit k with
    | true => rfl
    | false =>
      have hzero : bm &&& (1 <<< k) = 0 := by
        apply Nat.eq_of_testBit_eq
        intro i
        rw [Nat.testBit_and, Nat.zero_testBit, Nat.shiftLeft_eq, Nat.one_mul, Nat.testBit_two_pow]
        by_cases hki : k = i
        · subst hki; simp [htb]
        · simp [hki]
      exact False.elim (hne hzero)
  · intro htrue hzero
    have := congrArg (fun x => x.testBit k) hzero
    rw [Nat.testBit_and, Nat.zero_testBit, Nat.shiftLeft_eq, Nat.one_mul, Nat.testBit_two_pow] at this
    simp [htrue] at this

theorem testBit_mask64 (x k : Nat) (hk : k < 64) :
    (x &&& MASK64).testBit k = x.testBit k := by
  unfold MASK64
  rw [Nat.testBit_and, Nat.testBit_two_pow_sub_one, decide_eq_true hk, Bool.and_true]

theorem accept_rejects_used (st : SlotState) (offset : Nat)
    (hUsed : isUsed st offset = true) :
    accept st offset = none := by
  unfold isUsed at hUsed
  unfold accept
  split at hUsed
  next hlt =>
    have hnotge : ¬ offset ≥ st.nextLeaf := by omega
    rw [ite_eq_right hnotge]
    dsimp only at hUsed ⊢
    split at hUsed
    next hback => rw [ite_eq_left hback]
    next hback =>
      rw [ite_eq_right hback]
      rw [shift_and_one_bne_zero_iff_testBit] at hUsed
      rw [and_shift_one_bne_zero_iff_testBit, hUsed]
      rfl
  next => cases hUsed

theorem accept_marks_used (st st' : SlotState) (offset : Nat)
    (hAcc : accept st offset = some st') :
    isUsed st' offset = true := by
  unfold accept at hAcc
  split at hAcc
  next hge =>
    simp only [Option.some.injEq] at hAcc
    subst hAcc
    unfold isUsed
    have hlt : offset < offset + 1 := by omega
    rw [ite_eq_left hlt]
    dsimp only
    have hback0 : offset + 1 - 1 - offset = 0 := by omega
    rw [hback0, ite_eq_right (by decide : ¬ 0 ≥ 64)]
    rw [shift_and_one_bne_zero_iff_testBit]
    split
    · decide
    · rw [Nat.testBit_or]
      simp [show (1 : Nat).testBit 0 = true by decide]
  next hnge =>
    dsimp only at hAcc
    split at hAcc
    next => cases hAcc
    next hback =>
      split at hAcc
      next => cases hAcc
      next =>
        simp only [Option.some.injEq] at hAcc
        subst hAcc
        unfold isUsed
        have hlt : offset < st.nextLeaf := by omega
        rw [ite_eq_left hlt]
        dsimp only
        rw [ite_eq_right hback]
        rw [shift_and_one_bne_zero_iff_testBit, Nat.testBit_or,
            Nat.shiftLeft_eq, Nat.one_mul, Nat.testBit_two_pow]
        simp

/-- Headline Theorem: Once a leaf is consumed, no future accepted offset can ever clear
    or roll back its used status. -/
theorem accept_monotone_used (st st' : SlotState) (offset prev : Nat)
    (hAcc : accept st offset = some st')
    (hUsed : isUsed st prev = true) :
    isUsed st' prev = true := by
  unfold isUsed at hUsed
  split at hUsed
  next hprevLt =>
    unfold accept at hAcc
    split at hAcc
    next hge =>
      simp only [Option.some.injEq] at hAcc
      subst hAcc
      unfold isUsed
      have hprevLt' : prev < offset + 1 := by omega
      rw [ite_eq_left hprevLt']
      dsimp only at hUsed ⊢
      match Nat.lt_or_ge (offset + 1 - 1 - prev) 64 with
      | .inr hback'64 =>
        rw [ite_eq_left hback'64]
      | .inl hback'lt =>
        rw [ite_eq_right (by omega : ¬ offset + 1 - 1 - prev ≥ 64)]
        have hback_lt : ¬ st.nextLeaf - 1 - prev ≥ 64 := by omega
        rw [ite_eq_right hback_lt, shift_and_one_bne_zero_iff_testBit] at hUsed
        rw [ite_eq_right (by omega : ¬ offset + 1 - st.nextLeaf ≥ 64)]
        rw [shift_and_one_bne_zero_iff_testBit, Nat.testBit_or,
            testBit_mask64 _ _ hback'lt, Nat.testBit_shiftLeft]
        have hsub_ge : offset + 1 - st.nextLeaf ≤ offset + 1 - 1 - prev := by omega
        have hsub_eq :
            offset + 1 - 1 - prev - (offset + 1 - st.nextLeaf) = st.nextLeaf - 1 - prev := by
          omega
        rw [decide_eq_true hsub_ge, hsub_eq, hUsed]
        rfl
    next hnge =>
      dsimp only at hAcc
      split at hAcc
      next => cases hAcc
      next =>
        split at hAcc
        next => cases hAcc
        next =>
          simp only [Option.some.injEq] at hAcc
          subst hAcc
          unfold isUsed
          rw [ite_eq_left hprevLt]
          dsimp only at hUsed ⊢
          split at hUsed
          next hb64 => rw [ite_eq_left hb64]
          next hb64 =>
            rw [ite_eq_right hb64]
            rw [shift_and_one_bne_zero_iff_testBit] at hUsed ⊢
            rw [Nat.testBit_or, hUsed]
            rfl
  next => cases hUsed

theorem accept_idempotent_reject (st st' : SlotState) (offset : Nat)
    (hAcc : accept st offset = some st') :
    accept st' offset = none :=
  accept_rejects_used st' offset (accept_marks_used st st' offset hAcc)

/-! ### Multi-Step Replay Permanence -/

def acceptList (st : SlotState) : List Nat → Option SlotState
  | [] => some st
  | x :: xs =>
    match accept st x with
    | none => none
    | some st' => acceptList st' xs

theorem acceptList_monotone_used {st st' : SlotState} {xs : List Nat} {prev : Nat}
    (hRun : acceptList st xs = some st')
    (hUsed : isUsed st prev = true) :
    isUsed st' prev = true := by
  induction xs generalizing st with
  | nil =>
    simp only [acceptList, Option.some.injEq] at hRun
    subst hRun
    exact hUsed
  | cons x xs ih =>
    simp only [acceptList] at hRun
    cases h : accept st x with
    | none =>
      rw [h] at hRun
      cases hRun
    | some mid =>
      rw [h] at hRun
      exact ih hRun (accept_monotone_used st mid x prev h hUsed)

/-- Headline Theorem: Every offset accepted in any valid sequence stays permanently
    marked used and permanently rejected afterward. -/
theorem accept_list_no_reuse {st st' : SlotState} {xs : List Nat}
    (hRun : acceptList st xs = some st') :
    ∀ x ∈ xs, isUsed st' x = true ∧ accept st' x = none := by
  induction xs generalizing st with
  | nil =>
    intro x hx
    cases hx
  | cons y ys ih =>
    simp only [acceptList] at hRun
    cases h : accept st y with
    | none =>
      rw [h] at hRun
      cases hRun
    | some mid =>
      rw [h] at hRun
      intro x hx
      cases hx with
      | head =>
        have hUsedMid : isUsed mid y = true := accept_marks_used st mid y h
        have hUsedEnd : isUsed st' y = true := acceptList_monotone_used hRun hUsedMid
        exact ⟨hUsedEnd, accept_rejects_used st' y hUsedEnd⟩
      | tail _ hmem =>
        exact ih hRun x hmem

theorem acceptList_used_not_mem {st st' : SlotState} {xs : List Nat} {y : Nat}
    (hRun : acceptList st xs = some st')
    (hUsed : isUsed st y = true) :
    y ∉ xs := by
  induction xs generalizing st with
  | nil => intro hMem; cases hMem
  | cons z zs ih =>
    simp only [acceptList] at hRun
    cases hz : accept st z with
    | none =>
      rw [hz] at hRun
      cases hRun
    | some mid =>
      rw [hz] at hRun
      intro hMem
      cases hMem with
      | head =>
        have hNone := accept_rejects_used st y hUsed
        rw [hNone] at hz
        cases hz
      | tail _ hmem' =>
        exact ih hRun (accept_monotone_used st mid z y hz hUsed) hmem'

/-- Corollary: Every sequence accepted by `acceptList` contains zero duplicate offsets. -/
theorem accept_list_nodup {st st' : SlotState} {xs : List Nat}
    (hRun : acceptList st xs = some st') :
    xs.Nodup := by
  induction xs generalizing st with
  | nil => exact List.nodup_nil
  | cons y ys ih =>
    simp only [acceptList] at hRun
    cases h : accept st y with
    | none =>
      rw [h] at hRun
      cases hRun
    | some mid =>
      rw [h] at hRun
      have hTailNodup : ys.Nodup := ih hRun
      have hNotMem : y ∉ ys :=
        acceptList_used_not_mem hRun (accept_marks_used st mid y h)
      exact List.nodup_cons.mpr ⟨hNotMem, hTailNodup⟩

/-! ### H-6 Stateful PQ Retired-Root & Same-Root Rotation Safety -/

/-- Stateful PQ device-root tracker: one active root, a permanent `retiredRoots`
    set, and the exact set of consumed `(root, leafIdx)` pairs. -/
structure PQRootState where
  activeRoot : Nat
  retiredRoots : List Nat
  usedLeaves : List (Nat × Nat)
  deriving Repr, DecidableEq

def pqIsLeafUsed (st : PQRootState) (root leaf : Nat) : Bool :=
  st.usedLeaves.contains (root, leaf)

def pqIsRootRetired (st : PQRootState) (root : Nat) : Bool :=
  st.retiredRoots.contains root

/-- Sign a WOTS leaf: only under the active root, and only if this exact
    `(root, leafIdx)` was never consumed before. -/
def signLeaf (st : PQRootState) (root leaf : Nat) : Option PQRootState :=
  if root = st.activeRoot ∧ pqIsLeafUsed st root leaf = false then
    some { st with usedLeaves := (root, leaf) :: st.usedLeaves }
  else none

/-- Rotate the active root: reject same-root rotation and any previously retired
    root; permanently retire the outgoing active root. -/
def rotateRoot (st : PQRootState) (newRoot : Nat) : Option PQRootState :=
  if newRoot ≠ st.activeRoot ∧ pqIsRootRetired st newRoot = false then
    some { st with
      activeRoot := newRoot
      retiredRoots := st.activeRoot :: st.retiredRoots
    }
  else none

inductive PQOp where
  | sign (root leaf : Nat)
  | rotate (newRoot : Nat)
  deriving Repr, DecidableEq

def applyPQOp (st : PQRootState) : PQOp → Option PQRootState
  | .sign r l => signLeaf st r l
  | .rotate nr => rotateRoot st nr

def runPQOps (st : PQRootState) : List PQOp → Option PQRootState
  | [] => some st
  | op :: ops =>
    match applyPQOp st op with
    | none => none
    | some st' => runPQOps st' ops

/-- Trace invariant: consumed leaves are duplicate-free, retired roots are
    duplicate-free, the active root is not retired, and every consumed leaf's
    root is either currently active or retired (never forgotten). -/
def PQStateInvariant (st : PQRootState) : Prop :=
  st.usedLeaves.Nodup ∧
  st.retiredRoots.Nodup ∧
  st.activeRoot ∉ st.retiredRoots ∧
  (∀ r l, (r, l) ∈ st.usedLeaves → r = st.activeRoot ∨ r ∈ st.retiredRoots)

theorem pqContains_false_iff_not_mem {α : Type} [BEq α] [LawfulBEq α]
    (xs : List α) (x : α) : xs.contains x = false ↔ x ∉ xs := by
  constructor
  · intro h hMem
    have hTrue : xs.contains x = true := (List.contains_iff_mem).2 hMem
    rw [h] at hTrue
    cases hTrue
  · intro hNot
    cases h : xs.contains x with
    | false => rfl
    | true => exact False.elim (hNot ((List.contains_iff_mem).1 h))

theorem pq_sign_leaf_rejects_used
    {st : PQRootState} {root leaf : Nat}
    (hUsed : pqIsLeafUsed st root leaf = true) :
    signLeaf st root leaf = none := by
  unfold signLeaf
  simp [hUsed]

theorem pq_sign_leaf_rejects_wrong_root
    {st : PQRootState} {root leaf : Nat}
    (hNe : root ≠ st.activeRoot) :
    signLeaf st root leaf = none := by
  unfold signLeaf
  simp [hNe]

theorem pq_rotate_rejects_same_root (st : PQRootState) :
    rotateRoot st st.activeRoot = none := by
  unfold rotateRoot
  simp

theorem pq_rotate_rejects_retired_root
    {st : PQRootState} {newRoot : Nat}
    (hMem : newRoot ∈ st.retiredRoots) :
    rotateRoot st newRoot = none := by
  have hBool : pqIsRootRetired st newRoot = true := by
    unfold pqIsRootRetired
    exact (List.contains_iff_mem).2 hMem
  unfold rotateRoot
  simp [hBool]

theorem pq_sign_leaf_marks_used
    {st st' : PQRootState} {root leaf : Nat}
    (hStep : signLeaf st root leaf = some st') :
    pqIsLeafUsed st' root leaf = true ∧ root = st.activeRoot := by
  unfold signLeaf at hStep
  split at hStep
  next hg =>
    simp only [Option.some.injEq] at hStep
    subst hStep
    refine ⟨?_, hg.1⟩
    unfold pqIsLeafUsed
    exact (List.contains_iff_mem).2 (by simp)
  next => cases hStep

theorem pq_sign_leaf_preserves_invariant
    {st st' : PQRootState} {root leaf : Nat}
    (hInv : PQStateInvariant st)
    (hStep : signLeaf st root leaf = some st') :
    PQStateInvariant st' := by
  rcases hInv with ⟨hUsedNodup, hRetNodup, hActiveNotRet, hRoots⟩
  unfold signLeaf at hStep
  split at hStep
  next hg =>
    obtain ⟨hRoot, hUnused⟩ := hg
    simp only [Option.some.injEq] at hStep
    subst hStep
    have hNotMem : (root, leaf) ∉ st.usedLeaves :=
      (pqContains_false_iff_not_mem st.usedLeaves (root, leaf)).1 hUnused
    refine ⟨List.nodup_cons.mpr ⟨hNotMem, hUsedNodup⟩, hRetNodup, hActiveNotRet, ?_⟩
    intro r l hMem
    rcases List.mem_cons.mp hMem with hEq | hOld
    · left
      have hr : r = root := congrArg Prod.fst hEq
      exact hr.trans hRoot
    · exact hRoots r l hOld
  next => cases hStep

theorem pq_rotate_root_preserves_invariant
    {st st' : PQRootState} {newRoot : Nat}
    (hInv : PQStateInvariant st)
    (hStep : rotateRoot st newRoot = some st') :
    PQStateInvariant st' := by
  rcases hInv with ⟨hUsedNodup, hRetNodup, hActiveNotRet, hRoots⟩
  unfold rotateRoot at hStep
  split at hStep
  next hg =>
    obtain ⟨hNe, hNotRetiredBool⟩ := hg
    simp only [Option.some.injEq] at hStep
    subst hStep
    have hNotRetired : newRoot ∉ st.retiredRoots :=
      (pqContains_false_iff_not_mem st.retiredRoots newRoot).1 hNotRetiredBool
    refine ⟨hUsedNodup, List.nodup_cons.mpr ⟨hActiveNotRet, hRetNodup⟩, ?_, ?_⟩
    · intro hMem
      rcases List.mem_cons.mp hMem with hEq | hMem'
      · exact hNe hEq
      · exact hNotRetired hMem'
    · intro r l hMem
      rcases hRoots r l hMem with hEqActive | hRet
      · right
        rw [hEqActive]
        exact List.mem_cons.mpr (Or.inl rfl)
      · right
        exact List.mem_cons.mpr (Or.inr hRet)
  next => cases hStep

theorem pq_apply_op_preserves_invariant
    {st st' : PQRootState} {op : PQOp}
    (hInv : PQStateInvariant st)
    (hStep : applyPQOp st op = some st') :
    PQStateInvariant st' := by
  cases op with
  | sign r l =>
    simp only [applyPQOp] at hStep
    exact pq_sign_leaf_preserves_invariant hInv hStep
  | rotate nr =>
    simp only [applyPQOp] at hStep
    exact pq_rotate_root_preserves_invariant hInv hStep

theorem pq_run_preserves_invariant
    {st st' : PQRootState} {ops : List PQOp}
    (hInv : PQStateInvariant st)
    (hRun : runPQOps st ops = some st') :
    PQStateInvariant st' := by
  induction ops generalizing st with
  | nil =>
    simp only [runPQOps, Option.some.injEq] at hRun
    subst hRun
    exact hInv
  | cons op ops ih =>
    simp only [runPQOps] at hRun
    cases h : applyPQOp st op with
    | none =>
      rw [h] at hRun
      cases hRun
    | some mid =>
      rw [h] at hRun
      exact ih (pq_apply_op_preserves_invariant hInv h) hRun

/-- A retired root can never produce a signature. -/
theorem pq_retired_root_cannot_sign
    {st : PQRootState} {r l : Nat}
    (hInv : PQStateInvariant st) (hRet : r ∈ st.retiredRoots) :
    signLeaf st r l = none := by
  have hNotActive : r ≠ st.activeRoot := by
    intro hEq
    rw [hEq] at hRet
    exact hInv.2.2.1 hRet
  exact pq_sign_leaf_rejects_wrong_root hNotActive

/-- Headline H-6 theorem: enforcing a `retiredRoots` set, rejecting same-root and
    retired-root rotations, and checking per-`(root, leafIdx)` consumption guarantees
    strict one-time `(root, leafIdx)` disjointness across arbitrary accepted root
    rotations and never permits reuse under a previously active or retired root. -/
theorem h6_retired_root_rotation_safety
    {st st' : PQRootState} {ops : List PQOp}
    (hInv : PQStateInvariant st)
    (hRun : runPQOps st ops = some st') :
    PQStateInvariant st' ∧
    (∀ r l, pqIsLeafUsed st' r l = true → signLeaf st' r l = none) ∧
    (∀ r, r ∈ st'.retiredRoots →
      (∀ l, signLeaf st' r l = none) ∧ rotateRoot st' r = none) ∧
    rotateRoot st' st'.activeRoot = none := by
  have hInv' := pq_run_preserves_invariant hInv hRun
  refine ⟨hInv', ?_, ?_, ?_⟩
  · intro r l hUsed
    exact pq_sign_leaf_rejects_used hUsed
  · intro r hMem
    exact ⟨fun l => pq_retired_root_cannot_sign hInv' hMem,
           pq_rotate_rejects_retired_root hMem⟩
  · exact pq_rotate_rejects_same_root st'

/-- Vulnerable variant: allowing same-root rotation and resetting the slot tracker,
    which permits re-signing an already consumed `(root, leafIdx)` pair. -/
def buggySameRootReset (st : PQRootState) (newRoot : Nat) : Option PQRootState :=
  if newRoot = st.activeRoot then
    some { st with usedLeaves := [] }
  else rotateRoot st newRoot

theorem h6_same_root_reset_violates_no_leaf_reuse :
    ∃ st1 st2 st3 : PQRootState,
      signLeaf { activeRoot := 7, retiredRoots := [], usedLeaves := [] } 7 5 = some st1 ∧
      buggySameRootReset st1 7 = some st2 ∧
      signLeaf st2 7 5 = some st3 ∧
      (7, 5) ∈ st1.usedLeaves ∧
      (7, 5) ∈ st3.usedLeaves ∧
      st2.usedLeaves = [] := by
  let st1 : PQRootState := { activeRoot := 7, retiredRoots := [], usedLeaves := [(7, 5)] }
  let st2 : PQRootState := { activeRoot := 7, retiredRoots := [], usedLeaves := [] }
  let st3 : PQRootState := { activeRoot := 7, retiredRoots := [], usedLeaves := [(7, 5)] }
  refine ⟨st1, st2, st3, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [st1, st2, st3, signLeaf, pqIsLeafUsed, buggySameRootReset]

end AegisFormal.WotsPQ
