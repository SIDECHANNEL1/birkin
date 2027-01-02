/-
  BirkinSpec.ApprovalGate — Formally verified structured intent and explicit
  approval gate specification (core Lean 4, zero Mathlib, complete proofs).
-/

namespace BirkinSpec.ApprovalGate

inductive ActionKind where | send | submit | post | delete | purchase | push | merge
  deriving DecidableEq, Repr
inductive DeleteTarget where | filePath (path : String) | remoteUrl (url : String) | account (account : String)
  deriving DecidableEq, Repr
inductive ActionTarget where
  | send (recipient : String) (subject : String) | submit (url : String) | post (url : String) (account : String)
  | delete (resource : DeleteTarget) | purchase (account : String) (amountMinor : Nat) (currency : String) (item : String)
  | push (remoteUrl : String) (branch : String) (commitOid : String) (force : Bool)
  | merge (remoteUrl : String) (sourceBranch : String) (targetBranch : String) (headOid : String)
  deriving DecidableEq, Repr
structure ActionIntent where
  schemaVersion : Nat
  kind : ActionKind
  target : ActionTarget
  payloadDigest : String
  intentDigest : String
  turnId : Nat
  createdAtMs : Nat
  nonce : String
  digestsVerified : Bool
  deriving DecidableEq, Repr
inductive IntentInput where | missing | malformed (detail : String) | parsed (intent : ActionIntent)
  deriving DecidableEq, Repr
inductive ApprovalProducer where | userConfirmAction | agent | toolOutput | document
  deriving DecidableEq, Repr
structure Approval where
  schemaVersion : Nat
  approvalId : String
  producer : ApprovalProducer
  intentDigest : String
  turnId : Nat
  grantedAtMs : Nat
  ttlMs : Nat
  consumed : Bool := false
  revoked : Bool := false
  deriving DecidableEq, Repr
structure GatePolicy where
  maxTtlMs : Nat := 300000
  maxIntentAgeMs : Nat := 300000
  deriving DecidableEq, Repr
def defaultPolicy : GatePolicy := {}
structure GateState where
  approvals : List Approval
  consumedApprovalIds : List String := []
  consumedNonces : List String := []
  revokedApprovalIds : List String := []
  revokedDigests : List String := []
  deriving DecidableEq, Repr
structure PriorWork where
  draftContent : String
  draftDigest : String
  dispatched : List ActionIntent
  deriving DecidableEq, Repr
inductive RejectReason where
  | missingIntent | malformedIntent | intentNonceReplayed | intentExpired
  | missingApproval | intentDigestMismatch | nonUserApprovalSource | malformedApproval
  | approvalRevoked | approvalAlreadyConsumed | approvalBeforeIntent
  | invalidApprovalTimestamp | approvalExpired
  deriving DecidableEq, Repr
inductive Decision where | admit | reject (reason : RejectReason)
  deriving DecidableEq, Repr

def nonblankStr (s : String) : Bool :=
  !s.isEmpty && !s.toList.all Char.isWhitespace

def targetMatchesKind (k : ActionKind) (t : ActionTarget) : Bool :=
  match k, t with
  | .send, .send _ _ | .submit, .submit _ | .post, .post _ _ | .delete, .delete _
  | .purchase, .purchase _ _ _ _ | .push, .push _ _ _ _ | .merge, .merge _ _ _ _ => true
  | _, _ => false

def deleteTargetWellFormed : DeleteTarget → Bool
  | .filePath path => nonblankStr path
  | .remoteUrl url => nonblankStr url
  | .account account => nonblankStr account

def targetWellFormed : ActionTarget → Bool
  | .send recipient _ => nonblankStr recipient
  | .submit url => nonblankStr url
  | .post url account => nonblankStr url && nonblankStr account
  | .delete resource => deleteTargetWellFormed resource
  | .purchase account amountMinor currency item =>
    nonblankStr account && Decidable.decide (0 < amountMinor) && nonblankStr currency && nonblankStr item
  | .push remoteUrl branch commitOid _ =>
    nonblankStr remoteUrl && nonblankStr branch && nonblankStr commitOid
  | .merge remoteUrl sourceBranch targetBranch headOid =>
    nonblankStr remoteUrl && nonblankStr sourceBranch && nonblankStr targetBranch && nonblankStr headOid

def intentWellFormed (i : ActionIntent) : Bool :=
  (i.schemaVersion == 1) && i.digestsVerified && Decidable.decide (0 < i.turnId) &&
  nonblankStr i.nonce && nonblankStr i.payloadDigest && nonblankStr i.intentDigest &&
  targetMatchesKind i.kind i.target && targetWellFormed i.target

def approvalValidFor (policy : GatePolicy) (state : GateState) (nowMs : Nat)
    (i : ActionIntent) (a : Approval) : Bool :=
  (a.schemaVersion == 1) && (a.intentDigest == i.intentDigest) &&
  (a.producer == .userConfirmAction) && nonblankStr a.approvalId &&
  Decidable.decide (i.turnId ≤ a.turnId) && Decidable.decide (0 < a.ttlMs) &&
  Decidable.decide (a.ttlMs ≤ policy.maxTtlMs) && !a.revoked &&
  !(state.revokedApprovalIds.contains a.approvalId) && !(state.revokedDigests.contains i.intentDigest) &&
  !a.consumed && !(state.consumedApprovalIds.contains a.approvalId) &&
  Decidable.decide (i.createdAtMs ≤ a.grantedAtMs) && Decidable.decide (a.grantedAtMs ≤ nowMs) &&
  Decidable.decide (nowMs - a.grantedAtMs ≤ a.ttlMs)

def candidateFailureReason (policy : GatePolicy) (state : GateState) (nowMs : Nat)
    (i : ActionIntent) (a : Approval) : RejectReason :=
  if a.producer != .userConfirmAction then .nonUserApprovalSource
  else if !((a.schemaVersion == 1) && nonblankStr a.approvalId &&
            Decidable.decide (i.turnId ≤ a.turnId) && Decidable.decide (0 < a.ttlMs) &&
            Decidable.decide (a.ttlMs ≤ policy.maxTtlMs)) then .malformedApproval
  else if a.revoked || state.revokedApprovalIds.contains a.approvalId ||
          state.revokedDigests.contains i.intentDigest then .approvalRevoked
  else if a.consumed || state.consumedApprovalIds.contains a.approvalId then .approvalAlreadyConsumed
  else if !(Decidable.decide (i.createdAtMs ≤ a.grantedAtMs)) then .approvalBeforeIntent
  else if !(Decidable.decide (a.grantedAtMs ≤ nowMs)) then .invalidApprovalTimestamp
  else .approvalExpired

def reasonPrecedence : RejectReason → Nat
  | .approvalRevoked => 7 | .nonUserApprovalSource => 6 | .malformedApproval => 5
  | .approvalBeforeIntent => 4 | .invalidApprovalTimestamp => 3
  | .approvalExpired => 2 | .approvalAlreadyConsumed => 1 | _ => 0

def bestFailureReason (policy : GatePolicy) (state : GateState) (nowMs : Nat)
    (i : ActionIntent) : List Approval → RejectReason → RejectReason
  | [], best => best
  | a :: rest, best =>
    let r := candidateFailureReason policy state nowMs i a
    let nextBest := if reasonPrecedence r > reasonPrecedence best then r else best
    bestFailureReason policy state nowMs i rest nextBest

def rejectionForMatches (policy : GatePolicy) (state : GateState) (nowMs : Nat)
    (i : ActionIntent) : List Approval → RejectReason
  | [] => .intentDigestMismatch
  | a :: rest => bestFailureReason policy state nowMs i rest (candidateFailureReason policy state nowMs i a)

def consumeFirstValid (policy : GatePolicy) (state : GateState) (nowMs : Nat)
    (i : ActionIntent) : List Approval → Option (Approval × List Approval)
  | [] => none
  | a :: rest =>
    if approvalValidFor policy state nowMs i a then
      some (a, { a with consumed := true } :: rest)
    else
      match consumeFirstValid policy state nowMs i rest with
      | none => none
      | some (hit, rest') => some (hit, a :: rest')

def unconsumedCount (xs : List Approval) (spentIds : List String) : Nat :=
  match xs with
  | [] => 0
  | a :: rest =>
    (if !a.consumed && !(spentIds.contains a.approvalId) then 1 else 0) + unconsumedCount rest spentIds

def decide (policy : GatePolicy) (nowMs : Nat) (input : IntentInput)
    (state : GateState) : Decision × GateState :=
  match input with
  | .missing => (.reject .missingIntent, state)
  | .malformed _ => (.reject .malformedIntent, state)
  | .parsed i =>
    if !intentWellFormed i then (.reject .malformedIntent, state)
    else if state.consumedNonces.contains i.nonce then (.reject .intentNonceReplayed, state)
    else if !(Decidable.decide (i.createdAtMs ≤ nowMs) && Decidable.decide (nowMs - i.createdAtMs ≤ policy.maxIntentAgeMs)) then
      (.reject .intentExpired, state)
    else if state.approvals.isEmpty then (.reject .missingApproval, state)
    else
      let matching := state.approvals.filter (fun a => a.intentDigest == i.intentDigest)
      if matching.isEmpty then (.reject .intentDigestMismatch, state)
      else
        match consumeFirstValid policy state nowMs i state.approvals with
        | some (hit, nextApprovals) =>
          (.admit, GateState.mk nextApprovals (hit.approvalId :: state.consumedApprovalIds)
            (i.nonce :: state.consumedNonces) state.revokedApprovalIds state.revokedDigests)
        | none => (.reject (rejectionForMatches policy state nowMs i matching), state)

def applyGuarded (policy : GatePolicy) (nowMs : Nat) (input : IntentInput)
    (state : GateState) (pw : PriorWork) : Decision × GateState × PriorWork :=
  let (d, state') := decide policy nowMs input state
  match d, input with
  | .admit, .parsed i => (.admit, state', { pw with dispatched := pw.dispatched ++ [i] })
  | .reject r, _ => (.reject r, state, pw)
  | _, _ => (.reject .malformedIntent, state, pw)

def decideBatchGo (policy : GatePolicy) (nowMs : Nat) :
    List IntentInput → GateState → Option GateState × RejectReason
  | [], st => (some st, .missingIntent)
  | inp :: rest, st =>
    match decide policy nowMs inp st with
    | (.admit, st') => decideBatchGo policy nowMs rest st'
    | (.reject r, _) => (none, r)

def decideBatch (policy : GatePolicy) (nowMs : Nat) (inputs : List IntentInput)
    (state : GateState) : Decision × GateState :=
  match inputs with
  | [] => (.reject .missingIntent, state)
  | _ :: _ =>
    match decideBatchGo policy nowMs inputs state with
    | (some st', _) => (.admit, st')
    | (none, r) => (.reject r, state)

def applyGuardedBatchGo (policy : GatePolicy) (nowMs : Nat) :
    List IntentInput → GateState → PriorWork → Option (GateState × PriorWork) × RejectReason
  | [], st, pw => (some (st, pw), .missingIntent)
  | inp :: rest, st, pw =>
    match applyGuarded policy nowMs inp st pw with
    | (.admit, st', pw') => applyGuardedBatchGo policy nowMs rest st' pw'
    | (.reject r, _, _) => (none, r)

def applyGuardedBatch (policy : GatePolicy) (nowMs : Nat) (inputs : List IntentInput)
    (state : GateState) (pw : PriorWork) : Decision × GateState × PriorWork :=
  match inputs with
  | [] => (.reject .missingIntent, state, pw)
  | _ :: _ =>
    match applyGuardedBatchGo policy nowMs inputs state pw with
    | (some (st', pw'), _) => (.admit, st', pw')
    | (none, r) => (.reject r, state, pw)

/-! ## Core Safety, Linearity, and Prior-Work Preservation Theorems -/

private theorem consumeFirstValid_hit {policy : GatePolicy} {state : GateState}
    {nowMs : Nat} {i : ActionIntent} :
    ∀ {xs : List Approval} {hit : Approval} {xs' : List Approval},
      consumeFirstValid policy state nowMs i xs = some (hit, xs') →
      hit ∈ xs ∧ approvalValidFor policy state nowMs i hit = true
  | [], _, _, h => by simp [consumeFirstValid] at h
  | a :: rest, hit, xs', h => by
    simp only [consumeFirstValid] at h
    split at h
    · case isTrue hv => cases h; exact ⟨List.Mem.head _, hv⟩
    · case isFalse =>
      match hrec : consumeFirstValid policy state nowMs i rest with
      | none => simp [hrec] at h
      | some (hit0, rest') =>
        simp [hrec] at h; rcases h with ⟨rfl, rfl⟩
        have ih := consumeFirstValid_hit hrec
        exact ⟨List.Mem.tail _ ih.1, ih.2⟩

private theorem consumeFirstValid_none_of_all_invalid {policy : GatePolicy} {state : GateState}
    {nowMs : Nat} {i : ActionIntent} :
    ∀ {xs : List Approval},
      (∀ a ∈ xs, approvalValidFor policy state nowMs i a = false) →
      consumeFirstValid policy state nowMs i xs = none
  | [], _ => rfl
  | a :: rest, hall => by
    have ha := hall a (List.Mem.head _)
    have hrest : ∀ b ∈ rest, approvalValidFor policy state nowMs i b = false :=
      fun b hb => hall b (List.Mem.tail _ hb)
    simp [consumeFirstValid, ha, consumeFirstValid_none_of_all_invalid hrest]

private theorem decide_parsed_admit_elim
    {policy : GatePolicy} {nowMs : Nat} {i : ActionIntent} {state state' : GateState}
    (h : decide policy nowMs (.parsed i) state = (.admit, state')) :
    intentWellFormed i = true ∧ state.consumedNonces.contains i.nonce = false ∧
    i.createdAtMs ≤ nowMs ∧ nowMs - i.createdAtMs ≤ policy.maxIntentAgeMs ∧
    ∃ hit nextApprovals,
      consumeFirstValid policy state nowMs i state.approvals = some (hit, nextApprovals) ∧
      state' = GateState.mk nextApprovals (hit.approvalId :: state.consumedApprovalIds)
        (i.nonce :: state.consumedNonces) state.revokedApprovalIds state.revokedDigests := by
  dsimp [decide] at h
  by_cases hwf : intentWellFormed i = true
  · by_cases hnonce : state.consumedNonces.contains i.nonce = true
    · simp only [hwf, hnonce, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h; cases h
    · have hnonce_f : state.consumedNonces.contains i.nonce = false := Bool.eq_false_iff.mpr hnonce
      by_cases hfresh : (Decidable.decide (i.createdAtMs ≤ nowMs) && Decidable.decide (nowMs - i.createdAtMs ≤ policy.maxIntentAgeMs)) = true
      · simp only [hwf, hnonce_f, hfresh, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hfresh
        split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · rename_i hit nextApprovals hcfv; cases h
              exact ⟨hwf, hnonce_f, hfresh.1, hfresh.2, hit, nextApprovals, hcfv, rfl⟩
            · cases h
      · simp only [hwf, hnonce_f, hfresh, Bool.not_true, Bool.not_false, Bool.false_eq_true, ↓reduceIte] at h; cases h
  · simp only [hwf, Bool.not_false, ↓reduceIte] at h; cases h

theorem admit_implies_matching_unconsumed_approval
    (policy : GatePolicy) (nowMs : Nat) (i : ActionIntent) (state state' : GateState)
    (h : decide policy nowMs (.parsed i) state = (.admit, state')) :
    ∃ a ∈ state.approvals,
      a.intentDigest = i.intentDigest ∧ a.consumed = false ∧
      !(state.consumedApprovalIds.contains a.approvalId) = true ∧ a.revoked = false ∧
      a.producer = .userConfirmAction ∧ i.createdAtMs ≤ a.grantedAtMs ∧
      a.grantedAtMs ≤ nowMs ∧ nowMs - a.grantedAtMs ≤ a.ttlMs ∧ a.ttlMs ≤ policy.maxTtlMs := by
  rcases decide_parsed_admit_elim h with ⟨_, _, _, _, hit, nextApprovals, hcfv, _⟩
  rcases consumeFirstValid_hit hcfv with ⟨hmem, hval⟩
  simp only [approvalValidFor, Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq, decide_eq_true_eq] at hval
  rcases hval with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨_, hdig⟩, hprod⟩, _⟩, _⟩, _⟩, httl⟩, hrev⟩, _⟩, _⟩, hcons⟩, hspent⟩, hord⟩, hnotfut⟩, httlwin⟩
  refine ⟨hit, hmem, hdig, hcons, ?_, hrev, hprod, hord, hnotfut, httlwin, httl⟩
  simp only [hspent]; rfl

theorem no_admit_without_valid_intent
    (policy : GatePolicy) (nowMs : Nat) (input : IntentInput) (state : GateState)
    (h : (decide policy nowMs input state).1 = .admit) :
    ∃ i : ActionIntent,
      input = .parsed i ∧ intentWellFormed i = true ∧
      !(state.consumedNonces.contains i.nonce) = true ∧
      i.createdAtMs ≤ nowMs ∧ nowMs - i.createdAtMs ≤ policy.maxIntentAgeMs := by
  cases input with
  | missing | malformed _ => simp [decide] at h
  | parsed i =>
    cases hdec : decide policy nowMs (.parsed i) state with
    | mk d st' =>
      rw [hdec] at h; dsimp at h; subst h
      rcases decide_parsed_admit_elim hdec with ⟨hwf, hnonce, h1, h2, _⟩
      refine ⟨i, rfl, hwf, ?_, h1, h2⟩
      simp only [hnonce]; rfl

theorem consumption_is_linear_single_approval
    (policy : GatePolicy) (t1 t2 : Nat) (in1 in2 : IntentInput) (a : Approval)
    (state state1 : GateState) (hsingle : state.approvals = [a])
    (h1 : decide policy t1 in1 state = (.admit, state1)) :
    (decide policy t2 in2 state1).1 ≠ .admit := by
  cases in1 with
  | missing | malformed _ => simp [decide] at h1
  | parsed i1 =>
    rcases decide_parsed_admit_elim h1 with ⟨_, _, _, _, hit, nextApprovals, hcfv, hst⟩
    rw [hsingle] at hcfv; simp only [consumeFirstValid] at hcfv
    split at hcfv
    · cases hcfv; intro h2
      cases in2 with
      | missing | malformed _ => simp [decide] at h2
      | parsed i2 =>
        cases hdec2 : decide policy t2 (.parsed i2) state1 with
        | mk d st2 =>
          rw [hdec2] at h2; dsimp at h2; subst h2
          rw [hst] at hdec2
          rcases decide_parsed_admit_elim hdec2 with ⟨_, _, _, _, _, _, hcfv2, _⟩
          have hall : ∀ b ∈ [{ a with consumed := true }],
              approvalValidFor policy (GateState.mk [{ a with consumed := true }]
                (a.approvalId :: state.consumedApprovalIds) (i1.nonce :: state.consumedNonces)
                state.revokedApprovalIds state.revokedDigests) t2 i2 b = false := by
            intro b hb; simp at hb; subst hb; simp [approvalValidFor]
          have hnone := consumeFirstValid_none_of_all_invalid hall
          rw [hnone] at hcfv2; contradiction
    · contradiction

private theorem contains_cons_of_true (x : String) {y : String} {xs : List String}
    (h : xs.contains y = true) : (x :: xs).contains y = true := by
  simp only [List.contains_cons, h, Bool.or_true]

private theorem unconsumedCount_mono_spent (spentId : String) (spentIds : List String) :
    ∀ (xs : List Approval), unconsumedCount xs (spentId :: spentIds) ≤ unconsumedCount xs spentIds
  | [] => Nat.le_refl 0
  | a :: rest => by
    have ih := unconsumedCount_mono_spent spentId spentIds rest
    simp only [unconsumedCount]
    by_cases hc : a.consumed
    · simp only [hc, Bool.not_true, Bool.false_and, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]; exact ih
    · have hc_f : a.consumed = false := Bool.eq_false_iff.mpr hc
      by_cases hs : spentIds.contains a.approvalId = true
      · have hs' := contains_cons_of_true spentId hs
        simp only [hc_f, hs, hs', Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]; exact ih
      · have hs_f : spentIds.contains a.approvalId = false := Bool.eq_false_iff.mpr hs
        simp only [hc_f, hs_f, Bool.not_false, Bool.true_and, Bool.and_self, ↓reduceIte]
        by_cases hhit : (spentId :: spentIds).contains a.approvalId = true
        · simp only [hhit, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]; omega
        · have hhit_f : (spentId :: spentIds).contains a.approvalId = false := Bool.eq_false_iff.mpr hhit
          simp only [hhit_f, Bool.not_false, ↓reduceIte]; omega

private theorem consumeFirstValid_decrements_unconsumed
    {policy : GatePolicy} {state : GateState} {nowMs : Nat} {i : ActionIntent} :
    ∀ {xs : List Approval} {hit : Approval} {xs' : List Approval},
      consumeFirstValid policy state nowMs i xs = some (hit, xs') →
      unconsumedCount xs' (hit.approvalId :: state.consumedApprovalIds) + 1 ≤
        unconsumedCount xs state.consumedApprovalIds
  | [], _, _, h => by simp [consumeFirstValid] at h
  | a :: rest, hit, xs', h => by
    simp only [consumeFirstValid] at h
    split at h
    · case isTrue hv =>
      cases h
      simp only [approvalValidFor, Bool.and_eq_true, Bool.not_eq_true'] at hv
      have ha_cons : a.consumed = false := hv.1.1.1.1.2
      have ha_spent : state.consumedApprovalIds.contains a.approvalId = false := hv.1.1.1.2
      have hrest := unconsumedCount_mono_spent a.approvalId state.consumedApprovalIds rest
      simp only [unconsumedCount, ha_cons, ha_spent, Bool.not_false, Bool.true_and, Bool.not_true, Bool.false_and, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
      omega
    · case isFalse =>
      match hrec : consumeFirstValid policy state nowMs i rest with
      | none => simp [hrec] at h
      | some (hit0, rest') =>
        simp [hrec] at h; rcases h with ⟨rfl, rfl⟩
        have ih := consumeFirstValid_decrements_unconsumed hrec
        simp only [unconsumedCount]
        by_cases hc : a.consumed = true
        · simp only [hc, Bool.not_true, Bool.false_and, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]; omega
        · have hc_f : a.consumed = false := Bool.eq_false_iff.mpr hc
          by_cases hs : state.consumedApprovalIds.contains a.approvalId = true
          · have hs' := contains_cons_of_true hit0.approvalId hs
            simp only [hc_f, hs, hs', Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]; omega
          · have hs_f : state.consumedApprovalIds.contains a.approvalId = false := Bool.eq_false_iff.mpr hs
            simp only [hc_f, hs_f, Bool.not_false, Bool.true_and, Bool.and_self, ↓reduceIte]
            by_cases hhit : (hit0.approvalId :: state.consumedApprovalIds).contains a.approvalId = true
            · simp only [hhit, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]; omega
            · have hhit_f : (hit0.approvalId :: state.consumedApprovalIds).contains a.approvalId = false := Bool.eq_false_iff.mpr hhit
              simp only [hhit_f, Bool.not_false, ↓reduceIte]; omega

theorem decide_admit_decrements_unconsumed
    (policy : GatePolicy) (nowMs : Nat) (input : IntentInput) (state state' : GateState)
    (h : decide policy nowMs input state = (.admit, state')) :
    unconsumedCount state'.approvals state'.consumedApprovalIds + 1 ≤
      unconsumedCount state.approvals state.consumedApprovalIds := by
  cases input with
  | missing | malformed _ => simp [decide] at h
  | parsed i =>
    rcases decide_parsed_admit_elim h with ⟨_, _, _, _, hit, nextApprovals, hcfv, hst⟩
    rw [hst]; exact consumeFirstValid_decrements_unconsumed hcfv

private theorem decideBatchGo_bounds :
    ∀ (inputs : List IntentInput) (policy : GatePolicy) (nowMs : Nat) (st st' : GateState) (r : RejectReason),
      decideBatchGo policy nowMs inputs st = (some st', r) →
      inputs.length ≤ unconsumedCount st.approvals st.consumedApprovalIds
  | [], _, _, _, _, _, _ => Nat.zero_le _
  | inp :: rest, policy, nowMs, st, st', r, h => by
    simp only [decideBatchGo] at h
    cases hdec : decide policy nowMs inp st with
    | mk d st1 =>
      cases d
      · simp [hdec] at h
        have hstep := decide_admit_decrements_unconsumed policy nowMs inp st st1 hdec
        have hrest := decideBatchGo_bounds rest policy nowMs st1 st' r h
        simp only [List.length_cons]; omega
      · simp [hdec] at h

theorem consumption_decrements_supply_and_bounds_batch
    (policy : GatePolicy) (nowMs : Nat) (input : IntentInput)
    (inputs : List IntentInput) (state state' : GateState) :
    (decide policy nowMs input state = (.admit, state') →
      unconsumedCount state'.approvals state'.consumedApprovalIds + 1 ≤
        unconsumedCount state.approvals state.consumedApprovalIds) ∧
    ((decideBatch policy nowMs inputs state).1 = .admit →
      inputs ≠ [] ∧ inputs.length ≤ unconsumedCount state.approvals state.consumedApprovalIds) := by
  constructor
  · exact decide_admit_decrements_unconsumed policy nowMs input state state'
  · intro hb; cases inputs with
    | nil => simp [decideBatch] at hb
    | cons x xs =>
      simp only [decideBatch] at hb
      match hgo : decideBatchGo policy nowMs (x :: xs) state with
      | (none, _) => simp [hgo] at hb
      | (some st', r) => exact ⟨by simp, decideBatchGo_bounds (x :: xs) policy nowMs state st' r hgo⟩

theorem intent_nonce_single_use
    (policy : GatePolicy) (t1 t2 : Nat) (i1 : ActionIntent) (state state1 : GateState)
    (h1 : decide policy t1 (.parsed i1) state = (.admit, state1)) :
    ∀ (i2 : ActionIntent), i2.nonce = i1.nonce → intentWellFormed i2 = true →
      (decide policy t2 (.parsed i2) state1).1 = .reject .intentNonceReplayed := by
  intro i2 hnonce hwf2
  rcases decide_parsed_admit_elim h1 with ⟨_, _, _, _, hit, nextApprovals, _, hst⟩
  rw [hst]
  have hcont : (i1.nonce :: state.consumedNonces).contains i2.nonce = true := by
    simp [hnonce]
  simp only [decide, hwf2, hcont, Bool.not_true, Bool.false_eq_true, ↓reduceIte]

theorem rejected_intent_preserves_prior_work
    (policy : GatePolicy) (nowMs : Nat) (input : IntentInput)
    (state : GateState) (pw : PriorWork) (r : RejectReason)
    (h : (decide policy nowMs input state).1 = .reject r) :
    applyGuarded policy nowMs input state pw = (.reject r, state, pw) := by
  cases hdec : decide policy nowMs input state with
  | mk d st' =>
    rw [hdec] at h; cases d
    · contradiction
    · cases h; simp [applyGuarded, hdec]

theorem rejected_batch_preserves_prior_work
    (policy : GatePolicy) (nowMs : Nat) (inputs : List IntentInput)
    (state : GateState) (pw : PriorWork) (r : RejectReason)
    (h : (decideBatch policy nowMs inputs state).1 = .reject r) :
    applyGuardedBatch policy nowMs inputs state pw = (.reject r, state, pw) := by
  have hgo : ∀ (xs : List IntentInput) (st : GateState) (p : PriorWork) (rr : RejectReason),
      (decideBatchGo policy nowMs xs st).1 = none → (decideBatchGo policy nowMs xs st).2 = rr →
      (applyGuardedBatchGo policy nowMs xs st p).1 = none ∧ (applyGuardedBatchGo policy nowMs xs st p).2 = rr := by
    intro xs; induction xs with
    | nil => intro st p rr h1 _; simp [decideBatchGo] at h1
    | cons x xs ih =>
      intro st p rr h1 h2; simp only [decideBatchGo] at h1 h2; simp only [applyGuardedBatchGo]
      cases hdec : decide policy nowMs x st with
      | mk d st1 =>
        cases d
        · cases x with
          | missing | malformed _ => simp [decide] at hdec
          | parsed xi =>
            simp only [applyGuarded, hdec]; simp only [hdec] at h1 h2
            exact ih st1 { p with dispatched := p.dispatched ++ [xi] } rr h1 h2
        · simp [hdec] at h1 h2; simp [applyGuarded, hdec, h2]
  cases inputs with
  | nil => simp [decideBatch] at h; cases h; rfl
  | cons x xs =>
    simp only [decideBatch] at h; simp only [applyGuardedBatch]
    match hg : decideBatchGo policy nowMs (x :: xs) state with
    | (some _, _) => simp [hg] at h
    | (none, rr) =>
      simp [hg] at h; subst h
      have hpair := hgo (x :: xs) state pw rr (by simp [hg]) (by simp [hg])
      match hag : applyGuardedBatchGo policy nowMs (x :: xs) state pw with
      | (some _, _) => simp [hag] at hpair
      | (none, r2) => simp [hag] at hpair; subst hpair; rfl

private theorem decide_all_invalid_not_admit
    (policy : GatePolicy) (nowMs : Nat) (i : ActionIntent) (state : GateState)
    (hall : ∀ a ∈ state.approvals, approvalValidFor policy state nowMs i a = false) :
    (decide policy nowMs (.parsed i) state).1 ≠ .admit := by
  intro hadm
  cases hdec : decide policy nowMs (.parsed i) state with
  | mk d st' =>
    rw [hdec] at hadm; dsimp at hadm; subst hadm
    rcases decide_parsed_admit_elim hdec with ⟨_, _, _, _, hit, nextApprovals, hcfv, _⟩
    have hnone := consumeFirstValid_none_of_all_invalid hall
    simp [hnone] at hcfv

theorem digest_mismatch_never_admits
    (policy : GatePolicy) (nowMs : Nat) (i : ActionIntent) (state : GateState)
    (h : ∀ a ∈ state.approvals, a.intentDigest ≠ i.intentDigest) :
    (decide policy nowMs (.parsed i) state).1 ≠ .admit := by
  apply decide_all_invalid_not_admit; intro a ha; have hne := h a ha; simp [approvalValidFor, hne]

theorem non_user_source_never_admits
    (policy : GatePolicy) (nowMs : Nat) (i : ActionIntent) (state : GateState)
    (h : ∀ a ∈ state.approvals, a.producer ≠ .userConfirmAction) :
    (decide policy nowMs (.parsed i) state).1 ≠ .admit := by
  apply decide_all_invalid_not_admit; intro a ha; have hne := h a ha; simp [approvalValidFor, hne]

theorem expired_or_unordered_never_admits
    (policy : GatePolicy) (nowMs : Nat) (i : ActionIntent) (state : GateState)
    (h : ∀ a ∈ state.approvals, a.grantedAtMs < i.createdAtMs ∨ nowMs < a.grantedAtMs ∨ a.ttlMs < nowMs - a.grantedAtMs) :
    (decide policy nowMs (.parsed i) state).1 ≠ .admit := by
  apply decide_all_invalid_not_admit; intro a ha
  rcases h a ha with h1 | h2 | h3
  · have hn : ¬ (i.createdAtMs ≤ a.grantedAtMs) := Nat.not_le.mpr h1; simp [approvalValidFor, hn]
  · have hn : ¬ (a.grantedAtMs ≤ nowMs) := Nat.not_le.mpr h2; simp [approvalValidFor, hn]
  · have hn : ¬ (nowMs - a.grantedAtMs ≤ a.ttlMs) := Nat.not_le.mpr h3; simp [approvalValidFor, hn]

theorem revoked_approval_never_admits
    (policy : GatePolicy) (nowMs : Nat) (i : ActionIntent) (state : GateState)
    (h : ∀ a ∈ state.approvals,
      a.revoked = true ∨ state.revokedApprovalIds.contains a.approvalId = true ∨
      state.revokedDigests.contains i.intentDigest = true) :
    (decide policy nowMs (.parsed i) state).1 ≠ .admit := by
  apply decide_all_invalid_not_admit; intro a ha
  rcases h a ha with h1 | h2 | h3
  · simp only [approvalValidFor, h1, Bool.not_true, Bool.false_and, Bool.and_false]
  · simp only [approvalValidFor, h2, Bool.not_true, Bool.false_and, Bool.and_false]
  · simp only [approvalValidFor, h3, Bool.not_true, Bool.false_and, Bool.and_false]

/-! ## Non-Vacuity Witnesses (Kernel-Reduced via `decide`) -/

def sampleSendIntent : ActionIntent :=
  ⟨1, .send, .send "alice@example.com" "Release update",
   "sha256:1111111111111111111111111111111111111111111111111111111111111111",
   "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
   1, 100000, "nonce_send_0123456789abcdef", true⟩
def sampleSubmitIntent : ActionIntent :=
  ⟨1, .submit, .submit "https://lu.ma/apply/evt-2027",
   "sha256:2222222222222222222222222222222222222222222222222222222222222222",
   "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
   2, 102000, "nonce_subm_0123456789abcdef", true⟩
def sampleUserApproval : Approval :=
  ⟨1, "appr_01JGP8W3K9M2R4T6V8X0Z2B4", .userConfirmAction,
   sampleSendIntent.intentDigest, 1, 101000, 120000, false, false⟩
def sampleValidState : GateState := { approvals := [sampleUserApproval] }
def samplePriorWork : PriorWork := ⟨"", "", []⟩
def sampleNonEmptyPriorWork : PriorWork :=
  ⟨"draft body", "sha256:3333333333333333333333333333333333333333333333333333333333333333", [sampleSendIntent]⟩
theorem witness_valid_intent_and_approval_admits :
    let res := applyGuarded defaultPolicy 105000 (.parsed sampleSendIntent) sampleValidState samplePriorWork
    res.1 = .admit ∧ res.2.2.dispatched = [sampleSendIntent] := by decide
theorem witness_missing_and_malformed_reject :
    (decide defaultPolicy 105000 .missing sampleValidState).1 = .reject .missingIntent ∧
    (decide defaultPolicy 105000 (.malformed "dup-key") sampleValidState).1 = .reject .malformedIntent ∧
    (decide defaultPolicy 105000 (.parsed { sampleSendIntent with target := .submit "https://lu.ma" }) sampleValidState).1 = .reject .malformedIntent := by decide
theorem witness_linear_second_use_rejects :
    let step1 := decide defaultPolicy 105000 (.parsed sampleSendIntent) sampleValidState
    step1.1 = .admit ∧
    unconsumedCount sampleValidState.approvals sampleValidState.consumedApprovalIds = 1 ∧
    unconsumedCount step1.2.approvals step1.2.consumedApprovalIds = 0 ∧
    (decide defaultPolicy 106000 (.parsed sampleSendIntent) step1.2).1 = .reject .intentNonceReplayed ∧
    (decideBatch defaultPolicy 105000 [.parsed sampleSendIntent, .parsed sampleSendIntent] sampleValidState).1 = .reject .intentNonceReplayed := by decide
theorem witness_rejection_keeps_nonempty_prior_work :
    applyGuarded defaultPolicy 105000 (.parsed sampleSubmitIntent) sampleValidState sampleNonEmptyPriorWork =
      (.reject .intentDigestMismatch, sampleValidState, sampleNonEmptyPriorWork) := by decide
theorem witness_ttl_revocation_and_source_reject :
    (decide defaultPolicy 300000 (.parsed sampleSendIntent) sampleValidState).1 = .reject .approvalExpired ∧
    (decide defaultPolicy 105000 (.parsed sampleSendIntent) { sampleValidState with revokedDigests := [sampleSendIntent.intentDigest] }).1 = .reject .approvalRevoked ∧
    (decide defaultPolicy 105000 (.parsed sampleSendIntent) { approvals := [{ sampleUserApproval with producer := .agent }] }).1 = .reject .nonUserApprovalSource ∧
    (decide defaultPolicy 105000 (.parsed sampleSendIntent) { approvals := [{ sampleUserApproval with intentDigest := sampleSubmitIntent.intentDigest }] }).1 = .reject .intentDigestMismatch := by decide

end BirkinSpec.ApprovalGate
