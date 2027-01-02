/-
Multi-action, single-consumption, ordering, and recency extensions for
`BirkinSpec.ApprovalGate` (core Lean only, no Mathlib).
-/

import BirkinSpec.ApprovalGate

namespace BirkinSpec

namespace ApprovalGate

/-- Candidate approval paired with turn-relative ordering and recency metadata. -/
structure TimedApproval where
  record : ApprovalRecord
  orderedBeforeAction : Bool := true
  ageSeconds : Nat := 0
  separatedByAgentTurn : Bool := false
  deriving DecidableEq, Repr

def maxApprovalAgeSeconds : Nat := 30

/-- Check ordering, recency/separation, and structural approval rules (A1-A4). -/
def checkTimedApproval (currentTurnId : Nat) (act : Action)
    (ta : TimedApproval) : Decision :=
  if !ta.orderedBeforeAction then
    .reject "approval-after-action"
  else if ta.separatedByAgentTurn || ta.ageSeconds > maxApprovalAgeSeconds then
    .reject "approval-expired"
  else
    checkApproval currentTurnId act (some ta.record)

/-- Consume the first matching unconsumed approval in `pool` for `act`, marking
it `consumed := true` so no subsequent action in the turn can reuse it. -/
def firstMatchAdmit (currentTurnId : Nat) (act : Action) :
    List TimedApproval → Option (List TimedApproval)
  | [] => none
  | ta :: rest =>
    if checkTimedApproval currentTurnId act ta == .admit then
      some ({ ta with record := { ta.record with consumed := true } } :: rest)
    else
      match firstMatchAdmit currentTurnId act rest with
      | none => none
      | some rest' => some (ta :: rest')

def firstRejectReason (currentTurnId : Nat) (act : Action) :
    List TimedApproval → String
  | [] => "missing-approval"
  | ta :: rest =>
    match checkTimedApproval currentTurnId act ta with
    | .admit => "missing-approval"
    | .reject r =>
      match rest with
      | [] => r
      | _ :: _ =>
        if r == "adjacent-confirmation-not-approval" ||
           r == "approval-scope-ambiguous" ||
           r == "approval-after-action" ||
           r == "approval-expired" then r
        else firstRejectReason currentTurnId act rest

def consumeApproval (currentTurnId : Nat) (act : Action)
    (pool : List TimedApproval) : Decision × List TimedApproval :=
  match firstMatchAdmit currentTurnId act pool with
  | some pool' => (.admit, pool')
  | none => (.reject (firstRejectReason currentTurnId act pool), pool)

/-- Multi-action pre-send gate: every announced action in `actions` must consume
its own distinct, ordered, fresh approval before claims are checked. -/
def gateActions (turn : Turn) (actions : List Action)
    (pool : List TimedApproval) : Decision × List TimedApproval :=
  match actions with
  | [] => (gateTurnClaims turn, pool)
  | act :: rest =>
    match consumeApproval turn.turnId act pool with
    | (.reject r, _) => (.reject r, pool)
    | (.admit, pool') => gateActions turn rest pool'

def applyGuardedActions (pw : PriorWork) (turn : Turn) (actions : List Action)
    (pool : List TimedApproval) : Decision × PriorWork :=
  match (gateActions turn actions pool).1 with
  | .reject r => (.reject r, pw)
  | .admit => (.admit, { pw with dispatched := pw.dispatched ++ actions })

theorem firstMatchAdmit_none_of_all_reject (currentTurnId : Nat) (act : Action)
    (pool : List TimedApproval)
    (h : ∀ ta ∈ pool, checkTimedApproval currentTurnId act ta ≠ .admit) :
    firstMatchAdmit currentTurnId act pool = none := by
  induction pool with
  | nil => rfl
  | cons ta rest ih =>
    have hta : checkTimedApproval currentTurnId act ta ≠ .admit := h ta (by simp)
    have hrest : ∀ x ∈ rest, checkTimedApproval currentTurnId act x ≠ .admit :=
      fun x hx => h x (by simp [hx])
    have hne : (checkTimedApproval currentTurnId act ta == .admit) = false := by
      cases hc : checkTimedApproval currentTurnId act ta <;> simp_all
    simp [firstMatchAdmit, hne, ih hrest]

theorem checkTimedApproval_consumed_ne_admit (currentTurnId : Nat) (act : Action)
    (ta : TimedApproval) (hcons : ta.record.consumed = true) :
    checkTimedApproval currentTurnId act ta ≠ .admit := by
  unfold checkTimedApproval
  split
  · simp
  · split
    · simp
    · unfold checkApproval
      cases hsrc : ta.record.source <;> simp only [hsrc]
      · cases ta.record.scope
        · dsimp only
          split
          · simp
          · split
            · simp
            · simp [hcons]
        · simp
        · simp
      · simp
      · simp

/-- A single approval in the pool can never admit two external actions in the
same turn because the first action consumes it. -/
theorem single_approval_cannot_admit_two_actions (turn : Turn) (a1 a2 : Action)
    (ta : TimedApproval) :
    (gateActions turn [a1, a2] [ta]).1 ≠ .admit := by
  unfold gateActions consumeApproval
  cases hm : firstMatchAdmit turn.turnId a1 [ta] with
  | none => simp
  | some pool' =>
    have hpool : pool' = [{ ta with record := { ta.record with consumed := true } }] := by
      simp only [firstMatchAdmit] at hm
      split at hm
      · simp at hm; exact hm.symm
      · cases firstMatchAdmit turn.turnId a1 [] <;> simp at hm
    subst hpool
    have hnone :
        firstMatchAdmit turn.turnId a2
          [{ ta with record := { ta.record with consumed := true } }] = none := by
      apply firstMatchAdmit_none_of_all_reject
      intro x hx
      simp only [List.mem_singleton] at hx
      subst hx
      exact checkTimedApproval_consumed_ne_admit turn.turnId a2 _ rfl
    simp [gateActions, consumeApproval, hnone]

/-- An approval recorded after the agent's action never admits any action. -/
theorem approval_must_precede_action (turn : Turn) (act : Action)
    (rest : List Action) (pool : List TimedApproval)
    (h : ∀ ta ∈ pool, ta.orderedBeforeAction = false) :
    (gateActions turn (act :: rest) pool).1 ≠ .admit := by
  have hnone : firstMatchAdmit turn.turnId act pool = none := by
    apply firstMatchAdmit_none_of_all_reject
    intro ta hmem
    have hord := h ta hmem
    simp [checkTimedApproval, hord]
  simp [gateActions, consumeApproval, hnone]

/-- An expired or agent-turn-separated approval never admits any action. -/
theorem expired_approval_cannot_admit (turn : Turn) (act : Action)
    (rest : List Action) (pool : List TimedApproval)
    (h : ∀ ta ∈ pool, ta.separatedByAgentTurn = true ∨ ta.ageSeconds > maxApprovalAgeSeconds) :
    (gateActions turn (act :: rest) pool).1 ≠ .admit := by
  have hnone : firstMatchAdmit turn.turnId act pool = none := by
    apply firstMatchAdmit_none_of_all_reject
    intro ta hmem
    rcases h ta hmem with hsep | hage
    · unfold checkTimedApproval; split <;> simp [hsep]
    · unfold checkTimedApproval
      have hgt : (decide (ta.ageSeconds > maxApprovalAgeSeconds)) = true := decide_eq_true hage
      split <;> simp [hgt]
  simp [gateActions, consumeApproval, hnone]

/-- Multi-action state transition soundness: rejection keeps `PriorWork`
unchanged, and admission appends exactly the approved `actions`. -/
theorem applyGuardedActions_sound (pw : PriorWork) (turn : Turn)
    (actions : List Action) (pool : List TimedApproval) :
    (∀ r, (gateActions turn actions pool).1 = .reject r →
      applyGuardedActions pw turn actions pool = (.reject r, pw)) ∧
    ((gateActions turn actions pool).1 = .admit →
      applyGuardedActions pw turn actions pool =
        (.admit, { pw with dispatched := pw.dispatched ++ actions })) := by
  constructor
  · intro r hr; simp [applyGuardedActions, hr]
  · intro ha; simp [applyGuardedActions, ha]

theorem firstMatchAdmit_mem_valid (currentTurnId : Nat) (act : Action)
    (pool pool' : List TimedApproval)
    (h : firstMatchAdmit currentTurnId act pool = some pool') :
    ∃ ta ∈ pool, checkTimedApproval currentTurnId act ta = .admit := by
  induction pool generalizing pool' with
  | nil => simp [firstMatchAdmit] at h
  | cons ta rest ih =>
    simp only [firstMatchAdmit] at h
    split at h
    · rename_i hadm
      simp only [beq_iff_eq] at hadm
      exact ⟨ta, by simp, hadm⟩
    · cases hrec : firstMatchAdmit currentTurnId act rest with
      | none => simp [hrec] at h
      | some rest' =>
        obtain ⟨x, hx, hadm⟩ := ih rest' hrec
        exact ⟨x, by simp [hx], hadm⟩

theorem firstMatchAdmit_mem_or_consumed (currentTurnId : Nat) (act : Action)
    (pool pool' : List TimedApproval)
    (h : firstMatchAdmit currentTurnId act pool = some pool') :
    ∀ x ∈ pool', x ∈ pool ∨ x.record.consumed = true := by
  induction pool generalizing pool' with
  | nil => simp [firstMatchAdmit] at h
  | cons ta rest ih =>
    simp only [firstMatchAdmit] at h
    split at h
    · injection h with hpool
      subst hpool
      intro x hx
      simp only [List.mem_cons] at hx
      rcases hx with rfl | hx
      · exact Or.inr rfl
      · exact Or.inl (by simp [hx])
    · cases hrec : firstMatchAdmit currentTurnId act rest with
      | none => simp [hrec] at h
      | some rest' =>
        simp [hrec] at h
        subst h
        intro x hx
        simp only [List.mem_cons] at hx
        rcases hx with rfl | hx
        · exact Or.inl (by simp)
        · rcases ih rest' hrec x hx with hmem | hcons
          · exact Or.inl (by simp [hmem])
          · exact Or.inr hcons

theorem checkTimedApproval_admit_imp_valid (currentTurnId : Nat) (act : Action)
    (ta : TimedApproval)
    (hta : checkTimedApproval currentTurnId act ta = .admit) :
    ta.orderedBeforeAction = true ∧
      ta.separatedByAgentTurn = false ∧
      ta.ageSeconds ≤ maxApprovalAgeSeconds ∧
      ta.record.source = .userUtterance ∧
      ta.record.scope = .actionAndObject act.kind act.object ∧
      ta.record.payloadDigest = act.payloadDigest ∧
      ta.record.turnId = currentTurnId ∧
      ta.record.consumed = false := by
  unfold checkTimedApproval at hta
  split at hta
  · contradiction
  · split at hta
    · contradiction
    · rename_i hord hsep
      simp only [Bool.not_eq_true', Bool.or_eq_true, decide_eq_true_eq, not_or] at hord hsep
      have hordTrue : ta.orderedBeforeAction = true := by
        cases ho : ta.orderedBeforeAction <;> simp_all
      have hsepFalse : ta.separatedByAgentTurn = false := by
        cases hs : ta.separatedByAgentTurn <;> simp_all
      have hageLe : ta.ageSeconds ≤ maxApprovalAgeSeconds := Nat.not_lt.mp hsep.2
      unfold checkApproval at hta
      cases hsrc : ta.record.source <;> simp [hsrc] at hta
      cases hsc : ta.record.scope with
      | adjacentContent o => simp [hsc] at hta
      | ambiguous t => simp [hsc] at hta
      | actionAndObject k obj =>
        simp only [hsc] at hta
        split at hta
        · contradiction
        · split at hta
          · contradiction
          · split at hta
            · contradiction
            · split at hta
              · contradiction
              · rename_i _ hko hct hdig
                simp only [not_or, Classical.not_not] at hko hct hdig
                have hcons : ta.record.consumed = false := by
                  cases hc : ta.record.consumed <;> simp_all
                exact ⟨hordTrue, hsepFalse, hageLe, rfl, by rw [hko.1, hko.2], hdig.2, hct.2, hcons⟩

theorem gateActions_admit_imp_all_matched (turn : Turn)
    (actions : List Action) (pool : List TimedApproval)
    (hadm : (gateActions turn actions pool).1 = .admit) :
    ∀ a ∈ actions, ∃ ta ∈ pool,
      ta.orderedBeforeAction = true ∧
      ta.separatedByAgentTurn = false ∧
      ta.ageSeconds ≤ maxApprovalAgeSeconds ∧
      ta.record.source = .userUtterance ∧
      ta.record.scope = .actionAndObject a.kind a.object ∧
      ta.record.payloadDigest = a.payloadDigest ∧
      ta.record.turnId = turn.turnId ∧
      ta.record.consumed = false := by
  induction actions generalizing pool with
  | nil =>
    intro a ha
    simp at ha
  | cons x rest ih =>
    simp only [gateActions, consumeApproval] at hadm
    cases hm : firstMatchAdmit turn.turnId x pool with
    | none => simp [hm] at hadm
    | some pool' =>
      simp only [hm] at hadm
      intro a ha
      simp only [List.mem_cons] at ha
      rcases ha with rfl | hrest
      · obtain ⟨ta, hmem, hta⟩ := firstMatchAdmit_mem_valid turn.turnId a pool pool' hm
        exact ⟨ta, hmem, checkTimedApproval_admit_imp_valid turn.turnId a ta hta⟩
      · obtain ⟨ta, hmem', hvalid⟩ := ih pool' hadm a hrest
        rcases firstMatchAdmit_mem_or_consumed turn.turnId x pool pool' hm ta hmem' with hmem | hcons
        · exact ⟨ta, hmem, hvalid⟩
        · exfalso
          have hfalse := hvalid.2.2.2.2.2.2.2
          rw [hcons] at hfalse
          contradiction

/-- Multi-action dispatch soundness: `applyGuardedActions` never appends
external actions to `PriorWork.dispatched` unless every action in the list
matched an unconsumed, ordered, fresh, non-separated user-utterance approval
in `pool`. -/
theorem applyGuardedActions_dispatch_requires_valid_pool (pw : PriorWork)
    (turn : Turn) (act : Action) (rest : List Action) (pool : List TimedApproval)
    (h : (applyGuardedActions pw turn (act :: rest) pool).2.dispatched ≠ pw.dispatched) :
    ∀ a ∈ (act :: rest), ∃ ta ∈ pool,
      ta.orderedBeforeAction = true ∧
      ta.separatedByAgentTurn = false ∧
      ta.ageSeconds ≤ maxApprovalAgeSeconds ∧
      ta.record.source = .userUtterance ∧
      ta.record.scope = .actionAndObject a.kind a.object ∧
      ta.record.payloadDigest = a.payloadDigest ∧
      ta.record.turnId = turn.turnId ∧
      ta.record.consumed = false := by
  have hadm : (gateActions turn (act :: rest) pool).1 = .admit := by
    unfold applyGuardedActions at h
    cases hg : (gateActions turn (act :: rest) pool).1 <;> simp [hg] at h ⊢
  exact gateActions_admit_imp_all_matched turn (act :: rest) pool hadm

end ApprovalGate

end BirkinSpec