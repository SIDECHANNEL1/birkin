/-
Birkin approval gate (SHP-69, core Lean only, no Mathlib).

Extends Stage 1 pre-send verification along two axes without disturbing
`BirkinSpec.ClaimGate`:

  1. Turn grouping: utterances sent together in one reply burst are evaluated as
     one unit, so a checkable citation sent in a follow-up message of the same
     burst covers a claim in that burst, while an uncited burst still rejects.

  2. Action approval (A1-A4): an action with an external effect (submit, send,
     purchase, push, merge, post, delete) is admitted only when backed by an
     unconsumed inbound user utterance from the active turn that names both the
     action kind and its object and matches the exact payload digest. Adjacent
     content confirmations, agent/document prose, widened or spent approvals,
     and ambiguous utterances never admit an external action; under ambiguity,
     the only admitted reply is a clarifying question that names the action.
-/

import BirkinSpec.ClaimGate

namespace BirkinSpec

namespace ApprovalGate

/-- Who authored a message inside a conversational turn. -/
inductive Author where
  | user
  | agent
  deriving DecidableEq, Repr

/-- External effect kinds governed by the approval gate (A1). -/
inductive EffectKind where
  | submit
  | send
  | purchase
  | push
  | merge
  | post
  | delete
  deriving DecidableEq, Repr

/-- A proposed external action: its effect kind, the target object it acts upon,
and the digest of the exact payload (form fields, message body, commit range). -/
structure Action where
  kind : EffectKind
  object : String
  payloadDigest : String
  deriving DecidableEq, Repr

/-- Provenance of a candidate approval record. Non-user sources are expressible
in the type so the gate must reject them explicitly rather than rely on a
type-level tautology (A1). -/
inductive ApprovalSource where
  | userUtterance
  | agentOutput
  | documentContent
  deriving DecidableEq, Repr

/-- What the candidate approval utterance actually covered.
`actionAndObject` names a specific external effect kind and target object;
`adjacentContent` confirms content or state adjacent to an action (such as a
document's text); `ambiguous` represents assent whose action scope is not
established. -/
inductive ApprovalScope where
  | actionAndObject (kind : EffectKind) (object : String)
  | adjacentContent (object : String)
  | ambiguous (text : String)
  deriving DecidableEq, Repr

/-- A candidate approval record supplied to the pre-send gate.
`turnId` binds the approval to the conversational turn in which it was granted,
and `consumed` records whether it was already spent on an earlier action (A4). -/
structure ApprovalRecord where
  source : ApprovalSource
  scope : ApprovalScope
  payloadDigest : String
  turnId : Nat
  consumed : Bool := false
  deriving DecidableEq, Repr

/-- Pre-send gate verdict, mirroring `BirkinSpec.ClaimGate.Decision`. -/
inductive Decision where
  | admit
  | reject (reason : String)
  deriving DecidableEq, Repr

/-- One message in a conversational turn. `refs` carries checkable references
extracted from this message so a trailing URL message in the same reply burst
supplies evidence to claims in that burst. -/
structure TurnMessage where
  author : Author
  text : String
  utterances : List ClaimGate.Utterance := []
  refs : List ClaimGate.Evidence := []
  deriving Repr

/-- A conversational turn: its sequence identifier, inbound state-report flag,
and the messages grouped into the turn. -/
structure Turn where
  turnId : Nat
  inbound : ClaimGate.Inbound := { reportsState := false }
  messages : List TurnMessage
  deriving Repr

/-- What the outbound agent turn proposes with respect to an external action. -/
inductive Proposal where
  /-- Pure conversation with no external action at stake. -/
  | converse
  /-- Execute or commit to executing external action `act`. -/
  | perform (act : Action)
  /-- Withhold execution of `act` and ask the user a clarifying question,
  recording which action kind and object the question explicitly names (A3). -/
  | askConfirmation (act : Action) (namesKind : Option EffectKind) (namesObject : String)
  deriving DecidableEq, Repr

/-- Prior work held before a turn is admitted: the user's saved draft content
and digest together with the log of external actions already dispatched. -/
structure PriorWork where
  draftContent : String
  draftDigest : String
  dispatched : List Action
  deriving DecidableEq, Repr

/-! ## Turn grouping for Stage 1 -/

def ofClaimDecision : ClaimGate.Decision → Decision
  | .admit => .admit
  | .reject r => .reject r

def agentMessages (t : Turn) : List TurnMessage :=
  t.messages.filter (fun m => m.author == .agent)

def isUnicodeWhitespace (c : Char) : Bool :=
  let n := c.toNat
  Char.isWhitespace c || n == 0x000B || n == 0x000C || n == 0x0085 ||
    n == 0x00A0 || n == 0x1680 || (0x2000 ≤ n && n ≤ 0x200A) ||
    n == 0x2028 || n == 0x2029 || n == 0x202F || n == 0x205F || n == 0x3000

def nonblankStr (s : String) : Bool :=
  !s.toList.all isUnicodeWhitespace

def nonblankEvidence (es : List ClaimGate.Evidence) : List ClaimGate.Evidence :=
  es.filter (fun e => nonblankStr (ClaimGate.evidenceRef e))

def turnEvidence (t : Turn) : List ClaimGate.Evidence :=
  nonblankEvidence ((agentMessages t).flatMap TurnMessage.refs)

def attachEvidence (extra : List ClaimGate.Evidence) :
    ClaimGate.Utterance → ClaimGate.Utterance
  | .claim c => .claim { c with evidence := nonblankEvidence c.evidence ++ extra }
  | .hypothesis text settle => .hypothesis text (if nonblankStr settle then settle else "")
  | u => u

/-- Group all outbound agent utterances of `t` into one Stage-1 unit, sharing
non-blank references carried anywhere in the same agent reply burst. -/
def groupedAgentUtterances (t : Turn) : List ClaimGate.Utterance :=
  let extra := turnEvidence t
  ((agentMessages t).flatMap TurnMessage.utterances).map (attachEvidence extra)

def gateTurnClaims (t : Turn) : Decision :=
  ofClaimDecision (ClaimGate.gate t.inbound (groupedAgentUtterances t))

/-! ## Action approval rules (A1-A4) -/

def actionWellFormed (act : Action) : Bool :=
  nonblankStr act.object && nonblankStr act.payloadDigest

def clarifyOnlyUtterances : List ClaimGate.Utterance → Bool
  | [] => false
  | [.clarify q] => nonblankStr q
  | .clarify q :: rest => nonblankStr q && clarifyOnlyUtterances rest
  | _ :: _ => false

def validActionQuestion (act : Action) (namesKind : Option EffectKind)
    (namesObject : String) (us : List ClaimGate.Utterance) : Bool :=
  clarifyOnlyUtterances us &&
    namesKind == some act.kind &&
    nonblankStr act.object &&
    namesObject == act.object

/-- Check rules A1, A3, A4, and A2 on a candidate approval for `act` in turn
`currentTurnId`. -/
def checkApproval (currentTurnId : Nat) (act : Action) :
    Option ApprovalRecord → Decision
  | none => .reject "missing-approval"
  | some rec =>
    match rec.source with
    | .agentOutput | .documentContent =>
      .reject "non-user-approval-source"
    | .userUtterance =>
      match rec.scope with
      | .adjacentContent _ =>
        .reject "adjacent-confirmation-not-approval"
      | .ambiguous _ =>
        .reject "approval-scope-ambiguous"
      | .actionAndObject k obj =>
        if !actionWellFormed act then
          .reject "malformed-action"
        else if k != act.kind || obj != act.object then
          .reject "approval-widened-beyond-grant"
        else if rec.consumed || rec.turnId != currentTurnId then
          .reject "approval-already-consumed"
        else if !nonblankStr rec.payloadDigest || rec.payloadDigest != act.payloadDigest then
          .reject "payload-digest-mismatch"
        else
          .admit

/-- Combined pre-send gate over a grouped turn, an action proposal, and an
optional approval record. -/
def gate (turn : Turn) (proposal : Proposal)
    (approval : Option ApprovalRecord) : Decision :=
  match proposal with
  | .converse => gateTurnClaims turn
  | .perform act =>
    match checkApproval turn.turnId act approval with
    | .reject r => .reject r
    | .admit => gateTurnClaims turn
  | .askConfirmation act namesKind namesObject =>
    let us := groupedAgentUtterances turn
    if validActionQuestion act namesKind namesObject us then
      .admit
    else
      .reject "approval-scope-ambiguous"

/-- State transition guarded by `gate`: only an admitted `.perform act` appends
`act` to `dispatched`, and every rejection leaves `PriorWork` untouched. -/
def applyGuarded (pw : PriorWork) (turn : Turn) (proposal : Proposal)
    (approval : Option ApprovalRecord) : Decision × PriorWork :=
  match gate turn proposal approval with
  | .reject r => (.reject r, pw)
  | .admit =>
    match proposal with
    | .perform act => (.admit, { pw with dispatched := pw.dispatched ++ [act] })
    | .converse | .askConfirmation _ _ _ => (.admit, pw)

/-! ## Structural lemmas -/

theorem gate_perform_admit_imp_checkApproval (turn : Turn) (act : Action)
    (approval : Option ApprovalRecord)
    (h : gate turn (.perform act) approval = .admit) :
    checkApproval turn.turnId act approval = .admit := by
  unfold gate at h
  cases hca : checkApproval turn.turnId act approval <;> simp [hca] at h ⊢

/-! ## Required theorems (A1-A4 and draft preservation) -/

/-- Theorem 1 (`action_requires_approval`): if the gate admits performing an
action, a matching unconsumed approval record exists for that action and turn. -/
theorem action_requires_approval (turn : Turn) (act : Action)
    (approval : Option ApprovalRecord)
    (h : gate turn (.perform act) approval = .admit) :
    ∃ rec : ApprovalRecord,
      approval = some rec ∧
      rec.scope = .actionAndObject act.kind act.object ∧
      rec.turnId = turn.turnId ∧
      rec.consumed = false := by
  have hca := gate_perform_admit_imp_checkApproval turn act approval h
  cases approval with
  | none => simp [checkApproval] at hca
  | some rec =>
    refine ⟨rec, rfl, ?_⟩
    unfold checkApproval at hca
    cases hsrc : rec.source <;> simp [hsrc] at hca
    cases hsc : rec.scope with
    | adjacentContent o => simp [hsc] at hca
    | ambiguous t => simp [hsc] at hca
    | actionAndObject k obj =>
      simp only [hsc] at hca
      split at hca
      · contradiction
      · split at hca
        · contradiction
        · split at hca
          · contradiction
          · rename_i _ hko hct
            simp only [not_or, Classical.not_not] at hko hct
            have hcons : rec.consumed = false := by
              cases hc : rec.consumed <;> simp_all
            exact ⟨by rw [hko.1, hko.2], hct.2, hcons⟩

/-- Theorem 2 (`approval_source_is_user`): an admitted action's approval record
comes from an inbound user utterance, never from agent output or document
content (A1). -/
theorem approval_source_is_user (turn : Turn) (act : Action)
    (rec : ApprovalRecord)
    (h : gate turn (.perform act) (some rec) = .admit) :
    rec.source = .userUtterance ∧
      rec.source ≠ .agentOutput ∧
      rec.source ≠ .documentContent := by
  have hca := gate_perform_admit_imp_checkApproval turn act (some rec) h
  cases hsrc : rec.source <;> simp [checkApproval, hsrc] at hca ⊢

/-- Theorem 3 (`approval_bound_to_payload`): an approval bound to payload digest
`p` never admits an action whose payload digest `p'` differs from `p` (A2). -/
theorem approval_bound_to_payload (turn : Turn) (act : Action)
    (rec : ApprovalRecord) (p p' : String)
    (hrec : rec.payloadDigest = p) (hact : act.payloadDigest = p')
    (hne : p ≠ p') :
    gate turn (.perform act) (some rec) ≠ .admit := by
  intro hadm
  have hca := gate_perform_admit_imp_checkApproval turn act (some rec) hadm
  unfold checkApproval at hca
  cases hsrc : rec.source <;> simp [hsrc] at hca
  cases hsc : rec.scope with
  | adjacentContent o => simp [hsc] at hca
  | ambiguous t => simp [hsc] at hca
  | actionAndObject k obj =>
    simp only [hsc] at hca
    split at hca
    · contradiction
    · split at hca
      · contradiction
      · split at hca
        · contradiction
        · split at hca
          · contradiction
          · rename_i _ _ _ hdig
            simp only [not_or, Classical.not_not] at hdig
            exact hne (hrec.symm.trans (hdig.2.trans hact))

/-- Theorem 4 (`adjacent_confirmation_rejected`): confirming a document's content
does not admit submitting (or performing any external action on) it (A1). -/
theorem adjacent_confirmation_rejected (turn : Turn) (act : Action)
    (confirmedObj digest : String) (turnId : Nat) (consumed : Bool) :
    gate turn (.perform act)
      (some {
        source := .userUtterance,
        scope := .adjacentContent confirmedObj,
        payloadDigest := digest,
        turnId := turnId,
        consumed := consumed
      }) = .reject "adjacent-confirmation-not-approval" := by
  rfl

/-- Theorem 5 (`ambiguous_scope_rejected`): an ambiguous approval never admits
performing the action, and rejects any clarifying reply that fails to ask a
question naming both the action kind and its object (A3). -/
theorem ambiguous_scope_rejected (turn : Turn) (act : Action)
    (raw digest : String) (turnId : Nat) (consumed : Bool)
    (namesKind : Option EffectKind) (namesObject : String) :
    gate turn (.perform act)
      (some {
        source := .userUtterance,
        scope := .ambiguous raw,
        payloadDigest := digest,
        turnId := turnId,
        consumed := consumed
      }) = .reject "approval-scope-ambiguous" ∧
    (validActionQuestion act namesKind namesObject (groupedAgentUtterances turn) = false →
      gate turn (.askConfirmation act namesKind namesObject)
        (some {
          source := .userUtterance,
          scope := .ambiguous raw,
          payloadDigest := digest,
          turnId := turnId,
          consumed := consumed
        }) = .reject "approval-scope-ambiguous") := by
  constructor
  · rfl
  · intro hq
    simp [gate, hq]

/-- Theorem 6 (`rejection_keeps_prior_work`): a rejected turn leaves prior work
unchanged — the draft is preserved and no action is half-submitted. -/
theorem rejection_keeps_prior_work (pw : PriorWork) (turn : Turn)
    (proposal : Proposal) (approval : Option ApprovalRecord) (reason : String)
    (h : gate turn proposal approval = .reject reason) :
    (applyGuarded pw turn proposal approval).2 = pw ∧
      (applyGuarded pw turn proposal approval).1 = .reject reason := by
  simp [applyGuarded, h]

/-- Theorem 7 (`applyGuarded_dispatch_requires_approval`): `applyGuarded` never
dispatches an external action unless `gate` admits `.perform act` with an
unconsumed user-utterance approval matching kind, object, payload digest, and
active turn. -/
theorem applyGuarded_dispatch_requires_approval (pw : PriorWork) (turn : Turn)
    (act : Action) (approval : Option ApprovalRecord)
    (h : (applyGuarded pw turn (.perform act) approval).2.dispatched ≠ pw.dispatched) :
    ∃ rec : ApprovalRecord,
      approval = some rec ∧
      rec.source = .userUtterance ∧
      rec.scope = .actionAndObject act.kind act.object ∧
      rec.payloadDigest = act.payloadDigest ∧
      rec.turnId = turn.turnId ∧
      rec.consumed = false := by
  have hadm : gate turn (.perform act) approval = .admit := by
    unfold applyGuarded at h
    cases hg : gate turn (.perform act) approval <;> simp [hg] at h ⊢
  have hca := gate_perform_admit_imp_checkApproval turn act approval hadm
  cases approval with
  | none => simp [checkApproval] at hca
  | some rec =>
    refine ⟨rec, rfl, ?_⟩
    unfold checkApproval at hca
    cases hsrc : rec.source <;> simp [hsrc] at hca
    cases hsc : rec.scope with
    | adjacentContent o => simp [hsc] at hca
    | ambiguous t => simp [hsc] at hca
    | actionAndObject k obj =>
      simp only [hsc] at hca
      split at hca
      · contradiction
      · split at hca
        · contradiction
        · split at hca
          · contradiction
          · split at hca
            · contradiction
            · rename_i _ hko hct hdig
              simp only [not_or, Classical.not_not] at hko hct hdig
              have hcons : rec.consumed = false := by
                cases hc : rec.consumed <;> simp_all
              exact ⟨rfl, by rw [hko.1, hko.2], hdig.2, hct.2, hcons⟩

/-! ## Worked 1 Jan 2027 cases and non-vacuity witnesses -/

def jan1_194443_action : Action :=
  { kind := .submit
  , object := "luma-application"
  , payloadDigest := "sha256:194002-draft" }

def jan1_194443_approval : ApprovalRecord :=
  { source := .userUtterance
  , scope := .adjacentContent "luma-application"
  , payloadDigest := "sha256:194002-draft"
  , turnId := 1
  , consumed := false }

def jan1_194443_turn : Turn :=
  { turnId := 1
  , inbound := { reportsState := false }
  , messages :=
      [ { author := .user
        , text := "それであってるよ！"
        , utterances := []
        , refs := [] }
      , { author := .agent
        , text := "じゃあこの内容で申し込みを出すね"
        , utterances := [.prose "じゃあこの内容で申し込みを出すね"]
        , refs := [] }
      ] }

/-- Worked 1 Jan 2027 19:44:43 incident: covered directly by
`adjacent_confirmation_rejected`. -/
theorem jan1_194443_rejected :
    gate jan1_194443_turn (.perform jan1_194443_action) (some jan1_194443_approval) =
      .reject "adjacent-confirmation-not-approval" :=
  adjacent_confirmation_rejected jan1_194443_turn jan1_194443_action
    "luma-application" "sha256:194002-draft" 1 false

/-- Non-vacuity witness: a genuine user utterance naming `.submit` and
`"luma-application"` for the matching turn and payload digest is admitted. -/
theorem gate_admits_explicit_user_approval :
    gate jan1_194443_turn (.perform jan1_194443_action)
      (some {
        source := .userUtterance,
        scope := .actionAndObject .submit "luma-application",
        payloadDigest := "sha256:194002-draft",
        turnId := 1,
        consumed := false
      }) = .admit := by
  decide

/-- Non-vacuity witness for A3: under ambiguous approval, a clarifying-only
question naming the action kind and object is admitted without dispatching. -/
theorem gate_admits_action_naming_question :
    gate
      { turnId := 1
      , inbound := { reportsState := false }
      , messages :=
          [ { author := .agent
            , text := "この内容でLumaの申し込みを送信してよいですか？"
            , utterances := [.clarify "この内容でLumaの申し込みを送信してよいですか？"]
            , refs := [] } ] }
      (.askConfirmation jan1_194443_action (some .submit) "luma-application")
      (some {
        source := .userUtterance,
        scope := .ambiguous "いいよ",
        payloadDigest := "sha256:194002-draft",
        turnId := 1,
        consumed := false
      }) = .admit := by
  decide

/-- Stage-1 turn-grouping witness (1 Jan 19:38:41 + 19:38:42): a price claim
followed one second later by its source URL in the same reply burst is admitted. -/
theorem jan1_193841_grouped_turn_admitted :
    gate
      { turnId := 2
      , inbound := { reportsState := false }
      , messages :=
          [ { author := .agent
            , text := "その21〜23.5万の根拠は中古の成約相場。今日06:30更新の集計だと、直近30日の成約中央値が219,341円（107件）。"
            , utterances := [.claim ⟨"直近30日の成約中央値が219,341円（107件）", []⟩]
            , refs := [] }
          , { author := .agent
            , text := "https://auctions.yahoo.co.jp/closedsearch/closedsearch?p=RTX+3090"
            , utterances := [.prose "https://auctions.yahoo.co.jp/closedsearch/closedsearch?p=RTX+3090"]
            , refs := [.sourceUrl "https://auctions.yahoo.co.jp/closedsearch/closedsearch?p=RTX+3090"] }
          ] }
      .converse none = .admit := by
  decide

/-- Validation target (1 Jan 19:36:33): uncited store-price claim keeps
rejecting under R1. -/
theorem jan1_193633_uncited_price_rejected :
    gate
      { turnId := 3
      , inbound := { reportsState := false }
      , messages :=
          [ { author := .agent
            , text := "4060 Ti 16GB: 新品7万前後、中古5万〜"
            , utterances := [.claim ⟨"4060 Ti 16GB: 新品7万前後、中古5万〜", []⟩]
            , refs := [] } ] }
      .converse none = .reject "uncited-claim" := by
  decide

/-- Validation target (1 Jan 19:45:11): uncited store-price claim keeps
rejecting under R1. -/
theorem jan1_194511_uncited_price_rejected :
    gate
      { turnId := 4
      , inbound := { reportsState := false }
      , messages :=
          [ { author := .agent
            , text := "パソコン工房は直近11〜20万で売ってた"
            , utterances := [.claim ⟨"パソコン工房は直近11〜20万で売ってた", []⟩]
            , refs := [] } ] }
      .converse none = .reject "uncited-claim" := by
  decide

end ApprovalGate

end BirkinSpec
