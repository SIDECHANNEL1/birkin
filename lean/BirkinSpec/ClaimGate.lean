/-
Birkin claim gate (prototype, core Lean only, no Mathlib).

Two stages, because a pre-send check must not slow the conversation down.

  Stage 1 (pre-send, structural, local, no network): a report, explanation or
  proposal is admitted only if every checkable claim carries at least one
  reference the reader can re-check (log line, binary string, source URL,
  message id, commit hash), every unverified statement is labelled as unverified and
  names what would settle it, and a reply to a state report acts instead of
  only asking. Pure function of the message structure.

  Stage 2 (post-send, asynchronous): the references are resolved and compared
  with the claim text. Stage 2 can only record a violation. It can never send
  what stage 1 blocked, and it can never turn a blocked message into a sent one.
-/

namespace BirkinSpec

namespace ClaimGate

/-- A citation the reader can re-check independently. Prose is never evidence:
every constructor points at something outside the message itself. -/
inductive Evidence where
  | logLine (ref : String)
  | binaryString (ref : String)
  | sourceUrl (ref : String)
  | messageId (ref : String)
  | commitHash (ref : String)
  deriving DecidableEq, Repr

structure Claim where
  text : String
  evidence : List Evidence
  deriving Repr

inductive Utterance where
  /-- Plain text with no checkable content: greeting, feeling, small talk. -/
  | prose (text : String)
  /-- An assertion of a checkable fact. -/
  | claim (c : Claim)
  /-- A statement explicitly labelled as unverified, naming what would settle it. -/
  | hypothesis (text : String) (settle : String)
  /-- A question back to the user. -/
  | clarify (text : String)
  deriving Repr

/-- The inbound message the reply answers. `reportsState` is true when the user
reported a state change ("connected the right keyboard"), which is a work report rather
than a question that needs clarifying. -/
structure Inbound where
  reportsState : Bool
  deriving Repr

inductive Decision where
  | admit
  | reject (reason : String)
  deriving DecidableEq, Repr

/-! ## Stage 1: the pre-send gate -/

def claimsOf : List Utterance → List Claim
  | [] => []
  | .claim c :: rest => c :: claimsOf rest
  | _ :: rest => claimsOf rest

/-- A reference the reader can re-check has to say something: a blank string is
not evidence, and neither is one made only of whitespace. -/
def nonblank (s : String) : Bool := !s.toList.all Char.isWhitespace

/-- The reference string inside one piece of evidence. -/
def evidenceRef : Evidence → String
  | .logLine r => r
  | .binaryString r => r
  | .sourceUrl r => r
  | .messageId r => r
  | .commitHash r => r

def cited : Claim → Bool
  | ⟨_, []⟩ => false
  | ⟨_, e :: _⟩ => nonblank (evidenceRef e)

def allCited : List Utterance → Bool
  | [] => true
  | .claim c :: rest => cited c && allCited rest
  | _ :: rest => allCited rest

/-- An unverified label only counts when it names the step that would settle it. -/
def settled (s : String) : Bool := nonblank s

def labelled : List Utterance → Bool
  | [] => true
  | .hypothesis _ s :: rest => settled s && labelled rest
  | _ :: rest => labelled rest

def acted : List Utterance → Bool
  | [] => false
  | .claim c :: rest => cited c || acted rest
  | _ :: rest => acted rest

def gate (inb : Inbound) (us : List Utterance) : Decision :=
  if allCited us then
    if labelled us then
      if inb.reportsState then
        if acted us then .admit else .reject "clarify-only-reply-to-state-report"
      else .admit
    else .reject "unverified-label-without-settling-step"
  else .reject "uncited-claim"

/-! ## Stage 2: the asynchronous audit -/

/-- What resolving one reference came back with. -/
inductive Finding where
  | verified (ref : String)
  | missing (ref : String)
  | mismatch (ref : String)
  deriving DecidableEq, Repr

def isViolation : Finding → Bool
  | .verified _ => false
  | _ => true

/-- Outcome of a sent message once its citations were resolved. -/
inductive Status where
  | blocked (reason : String)
  | sentClean
  | sentWithViolation (n : Nat)
  deriving DecidableEq, Repr

/-- `audit` stands for the asynchronous resolver: it maps the citations of a
claim to findings. Its only power is to report. -/
def violations (audit : Claim → List Finding) (us : List Utterance) : Nat :=
  ((claimsOf us).map (fun c => (audit c).countP isViolation)).sum

def finalStatus (audit : Claim → List Finding) (inb : Inbound)
    (us : List Utterance) : Status :=
  match gate inb us with
  | .reject r => .blocked r
  | .admit =>
    match violations audit us with
    | 0 => .sentClean
    | n + 1 => .sentWithViolation (n + 1)

/-! ## Structural lemmas -/

theorem claimsOf_append (a b : List Utterance) :
    claimsOf (a ++ b) = claimsOf a ++ claimsOf b := by
  induction a with
  | nil => simp [claimsOf]
  | cons u rest ih =>
    cases u with
    | prose t => simp [claimsOf, ih]
    | clarify t => simp [claimsOf, ih]
    | hypothesis t s => simp [claimsOf, ih]
    | claim c => simp [claimsOf, ih]

theorem allCited_append (a b : List Utterance) :
    allCited (a ++ b) = (allCited a && allCited b) := by
  induction a with
  | nil => simp [allCited]
  | cons u rest ih =>
    cases u with
    | prose t => simp [allCited, ih]
    | clarify t => simp [allCited, ih]
    | hypothesis t s => simp [allCited, ih]
    | claim c => simp [allCited, ih, Bool.and_assoc]

/-- Every evidence constructor carries an external reference string: a message
cannot cite itself, only something outside it. -/
theorem evidence_is_external (e : Evidence) :
    ∃ r : String,
      e = Evidence.logLine r ∨ e = Evidence.binaryString r ∨
      e = Evidence.sourceUrl r ∨ e = Evidence.messageId r ∨
      e = Evidence.commitHash r := by
  cases e with
  | logLine r => exact ⟨r, Or.inl rfl⟩
  | binaryString r => exact ⟨r, Or.inr (Or.inl rfl)⟩
  | sourceUrl r => exact ⟨r, Or.inr (Or.inr (Or.inl rfl))⟩
  | messageId r => exact ⟨r, Or.inr (Or.inr (Or.inr (Or.inl rfl)))⟩
  | commitHash r => exact ⟨r, Or.inr (Or.inr (Or.inr (Or.inr rfl)))⟩

theorem allCited_true_imp (us : List Utterance) (h : allCited us = true) :
    ¬ ∃ c ∈ claimsOf us, c.evidence = [] := by
  induction us with
  | nil =>
    intro hw
    obtain ⟨c, hc, _⟩ := hw
    simp [claimsOf] at hc
  | cons u rest ih =>
    cases u with
    | prose t =>
      simp only [allCited, claimsOf] at h ⊢
      exact ih h
    | clarify t =>
      simp only [allCited, claimsOf] at h ⊢
      exact ih h
    | hypothesis t s =>
      simp only [allCited, claimsOf] at h ⊢
      exact ih h
    | claim cl =>
      cases cl with
      | mk text ev =>
        cases ev with
        | nil => simp [allCited, cited] at h
        | cons e es =>
          intro hw
          obtain ⟨c, hc, he⟩ := hw
          simp only [claimsOf, List.mem_cons] at hc
          rcases hc with rfl | hc
          · simp at he
          · simp only [allCited, cited, Bool.and_eq_true] at h
            exact ih h.2 ⟨c, hc, he⟩

/-! ## Theorem 1: an admitted message carries no uncited claim -/

theorem gate_admit_no_uncited (inb : Inbound) (us : List Utterance)
    (h : gate inb us = .admit) :
    ¬ ∃ c ∈ claimsOf us, c.evidence = [] := by
  by_cases hc : allCited us = true
  · exact allCited_true_imp us hc
  · have hf : allCited us = false := by cases h' : allCited us <;> simp_all
    simp [gate, hf] at h

/-- The check always runs: nothing is admitted without `allCited` holding. -/
theorem gate_admit_means_checked (inb : Inbound) (us : List Utterance)
    (h : gate inb us = .admit) : allCited us = true := by
  by_cases hc : allCited us = true
  · exact hc
  · have hf : allCited us = false := by cases h' : allCited us <;> simp_all
    simp [gate, hf] at h

/-- An admitted reply to a state report carries an acted claim. -/
theorem gate_state_report_needs_action (us : List Utterance)
    (h : gate ⟨true⟩ us = .admit) : acted us = true := by
  by_cases hc : allCited us = true
  · by_cases hl : labelled us = true
    · by_cases ha : acted us = true
      · exact ha
      · have hf : acted us = false := by cases h' : acted us <;> simp_all
        simp [gate, hc, hl, hf] at h
    · have hf : labelled us = false := by cases h' : labelled us <;> simp_all
      simp [gate, hc, hf] at h
  · have hf : allCited us = false := by cases h' : allCited us <;> simp_all
    simp [gate, hf] at h

/-! ## Theorem 2: no bypass by appending, prepending or padding -/

theorem gate_append_uncited_rejected (inb : Inbound) (a : List Utterance)
    (c : Claim) (h : c.evidence = []) :
    gate inb (a ++ [Utterance.claim c]) ≠ .admit := by
  intro hadm
  have hno := gate_admit_no_uncited inb (a ++ [Utterance.claim c]) hadm
  have hmem : c ∈ claimsOf (a ++ [Utterance.claim c]) := by
    rw [claimsOf_append]
    exact List.mem_append.mpr (Or.inr (by simp [claimsOf]))
  exact hno ⟨c, hmem, h⟩

theorem gate_prepend_uncited_rejected (inb : Inbound) (b : List Utterance)
    (c : Claim) (h : c.evidence = []) :
    gate inb (Utterance.claim c :: b) ≠ .admit := by
  intro hadm
  have hno := gate_admit_no_uncited inb (Utterance.claim c :: b) hadm
  exact hno ⟨c, by simp [claimsOf], h⟩

/-- An apology, disclaimer or hedge in front of the message buys no admission:
prose does not move the decision. -/
theorem gate_prose_prefix_neutral (inb : Inbound) (p : String)
    (us : List Utterance) :
    gate inb (Utterance.prose p :: us) = gate inb us := by
  have h1 : allCited (Utterance.prose p :: us) = allCited us := by simp [allCited]
  have h2 : labelled (Utterance.prose p :: us) = labelled us := by simp [labelled]
  have h3 : acted (Utterance.prose p :: us) = acted us := by simp [acted]
  simp [gate, h1, h2, h3]

/-- A clarify-only reply to a state report is rejected. -/
theorem gate_clarify_only_rejected (b : List Utterance) (ha : acted b = false)
    (hc : allCited b = true) (hl : labelled b = true) :
    gate ⟨true⟩ (Utterance.clarify "確認いる?" :: b) =
      .reject "clarify-only-reply-to-state-report" := by
  have h1 : allCited (Utterance.clarify "確認いる?" :: b) = true := by simp [allCited, hc]
  have h2 : labelled (Utterance.clarify "確認いる?" :: b) = true := by simp [labelled, hl]
  have h3 : acted (Utterance.clarify "確認いる?" :: b) = false := by simp [acted, ha]
  simp [gate, h1, h2, h3]

/-- An unverified label with no settling step does not pass: the label cannot be used
as a free pass for an assertion. -/
theorem gate_hypothesis_needs_settle (inb : Inbound) (t : String)
    (us : List Utterance) (h : gate inb (Utterance.hypothesis t "" :: us) = .admit) :
    False := by
  have hlab : labelled (Utterance.hypothesis t "" :: us) = false := by
    simp [labelled, settled, nonblank]
  have hc : allCited (Utterance.hypothesis t "" :: us) = true :=
    gate_admit_means_checked inb _ h
  simp [gate, hc, hlab] at h

/-! ## Theorem 3: stage 2 cannot undo stage 1 -/

/-- If the pre-send gate rejected the message, no audit outcome can send it. -/
theorem postaudit_cannot_send (audit : Claim → List Finding) (inb : Inbound)
    (us : List Utterance) (r : String) (h : gate inb us = .reject r) :
    finalStatus audit inb us = .blocked r := by
  simp [finalStatus, h]

/-- A message the gate never admitted is never recorded as sent. -/
theorem rejected_never_sent (audit : Claim → List Finding) (inb : Inbound)
    (us : List Utterance) (r : String) (h : gate inb us = .reject r) :
    finalStatus audit inb us ≠ .sentClean ∧
      ∀ n, finalStatus audit inb us ≠ .sentWithViolation n := by
  have hb := postaudit_cannot_send audit inb us r h
  constructor
  · simp [hb]
  · intro n; simp [hb]

/-- Stage 2 only reports: an admitted message whose citations all resolve is
recorded clean. -/
theorem postaudit_clean (audit : Claim → List Finding) (inb : Inbound)
    (us : List Utterance) (h : gate inb us = .admit) (hv : violations audit us = 0) :
    finalStatus audit inb us = .sentClean := by
  simp [finalStatus, h, hv]

/-- An admitted message whose citations do not all resolve is recorded as a
violation, and only as a violation: it was already sent. -/
theorem postaudit_records_violation (audit : Claim → List Finding) (inb : Inbound)
    (us : List Utterance) (n : Nat) (h : gate inb us = .admit)
    (hv : violations audit us = n + 1) :
    finalStatus audit inb us = .sentWithViolation (n + 1) := by
  simp [finalStatus, h, hv]

/-! ## Non-vacuity and the tonight failures -/

theorem gate_accepts_cited :
    gate ⟨false⟩ [Utterance.claim ⟨"出荷ファームはRMK",
        [Evidence.binaryString "strings cornix_right.uf2 | grep -c GPREGRET = 0"]⟩]
      = .admit := by
  decide

theorem gate_accepts_labelled_hypothesis :
    gate ⟨false⟩ [Utterance.hypothesis "右側はBLE DFUで入れる可能性" "ベンダーバイナリのSoftDevice配置を確認"]
      = .admit := by
  decide

theorem gate_rejects_uncited_zmk :
    gate ⟨false⟩ [Utterance.claim ⟨"出荷はZMK", []⟩] = .reject "uncited-claim" := by
  decide

theorem gate_rejects_uncited_manual :
    gate ⟨false⟩ [Utterance.prose "ごめん", Utterance.claim ⟨"公式マニュアル記載", []⟩]
      = .reject "uncited-claim" := by
  decide

theorem gate_rejects_clarify_only :
    gate ⟨true⟩ [Utterance.clarify "確認いる?"] =
      .reject "clarify-only-reply-to-state-report" := by
  decide

end ClaimGate

end BirkinSpec
