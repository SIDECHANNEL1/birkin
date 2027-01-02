/-
  BirkinSpec.ApprovalGateJson — JSON request/response codec for `birkin-kernel`
  operation `"approval_admit"` (`BirkinSpec.ApprovalGate.decide` / `decideBatch`).
-/

import BirkinSpec.Json
import BirkinSpec.ApprovalGate

namespace BirkinSpec.ApprovalGateJson

open BirkinSpec
open BirkinSpec.ApprovalGate

private def reqField (obj : JVal) (key : String) : Except String JVal :=
  match obj.getField? key with
  | some v => .ok v
  | none => .error s!"missing required field '{key}'"

private def reqStr (obj : JVal) (key : String) : Except String String := do
  match (← reqField obj key).asStr? with
  | some s => .ok s
  | none => .error s!"field '{key}' must be a string"

private def reqBool (obj : JVal) (key : String) : Except String Bool := do
  match (← reqField obj key).asBool? with
  | some b => .ok b
  | none => .error s!"field '{key}' must be a boolean"

private def reqNat (obj : JVal) (key : String) : Except String Nat := do
  match (← reqField obj key).asNat? with
  | some n => .ok n
  | none => .error s!"field '{key}' must be a non-negative integer"

private def reqArr (obj : JVal) (key : String) : Except String (List JVal) := do
  match (← reqField obj key).asArr? with
  | some xs => .ok xs
  | none => .error s!"field '{key}' must be an array"

private def reqStrList (obj : JVal) (key : String) : Except String (List String) := do
  match (← reqField obj key).asStrList? with
  | some xs => .ok xs
  | none => .error s!"field '{key}' must be an array of strings"

private def decodeActionKind : String → Except String ActionKind
  | "send" => .ok .send
  | "submit" => .ok .submit
  | "post" => .ok .post
  | "delete" => .ok .delete
  | "purchase" => .ok .purchase
  | "push" => .ok .push
  | "merge" => .ok .merge
  | other => .error s!"invalid action kind '{other}'"

private def decodeDeleteTarget (v : JVal) : Except String DeleteTarget := do
  match (← reqStr v "resource_kind") with
  | "file_path" => pure (.filePath (← reqStr v "path"))
  | "remote_url" => pure (.remoteUrl (← reqStr v "url"))
  | "account" => pure (.account (← reqStr v "account"))
  | other => .error s!"invalid delete resource_kind '{other}'"

private def decodeActionTarget (v : JVal) : Except String ActionTarget := do
  match (← reqStr v "kind") with
  | "send" => pure (.send (← reqStr v "recipient") (← reqStr v "subject"))
  | "submit" => pure (.submit (← reqStr v "url"))
  | "post" => pure (.post (← reqStr v "url") (← reqStr v "account"))
  | "delete" => pure (.delete (← decodeDeleteTarget (← reqField v "resource")))
  | "purchase" =>
    pure (.purchase (← reqStr v "account") (← reqNat v "amount_minor")
      (← reqStr v "currency") (← reqStr v "item"))
  | "push" =>
    pure (.push (← reqStr v "remote_url") (← reqStr v "branch")
      (← reqStr v "commit_oid") (← reqBool v "force"))
  | "merge" =>
    pure (.merge (← reqStr v "remote_url") (← reqStr v "source_branch")
      (← reqStr v "target_branch") (← reqStr v "head_oid"))
  | other => .error s!"invalid target kind '{other}'"

private def decodeActionIntent (v : JVal) : Except String ActionIntent := do
  let schemaVersion ← reqNat v "schema_version"
  let kind ← decodeActionKind (← reqStr v "kind")
  let target ← decodeActionTarget (← reqField v "target")
  let payloadDigest ← reqStr v "payload_digest"
  let intentDigest ← reqStr v "intent_digest"
  let turnId ← reqNat v "turn_id"
  let createdAtMs ← reqNat v "created_at_ms"
  let nonce ← reqStr v "nonce"
  let digestsVerified ← reqBool v "digests_verified"
  pure { schemaVersion, kind, target, payloadDigest, intentDigest, turnId, createdAtMs, nonce, digestsVerified }

private def decodeIntentInput (v : JVal) : Except String IntentInput := do
  match (← reqStr v "status") with
  | "missing" => pure .missing
  | "malformed" => pure (.malformed (← reqStr v "detail"))
  | "parsed" => pure (.parsed (← decodeActionIntent (← reqField v "intent")))
  | other => .error s!"invalid intent_input status '{other}'"

private def decodeProducer : String → Except String ApprovalProducer
  | "user_confirm_action" => .ok .userConfirmAction
  | "agent" => .ok .agent
  | "tool_output" => .ok .toolOutput
  | "document" => .ok .document
  | other => .error s!"invalid approval producer '{other}'"

private def encodeProducer : ApprovalProducer → String
  | .userConfirmAction => "user_confirm_action"
  | .agent => "agent"
  | .toolOutput => "tool_output"
  | .document => "document"

private def decodeApproval (v : JVal) : Except String Approval := do
  pure {
    schemaVersion := ← reqNat v "schema_version",
    approvalId := ← reqStr v "approval_id",
    producer := ← decodeProducer (← reqStr v "producer"),
    intentDigest := ← reqStr v "intent_digest",
    turnId := ← reqNat v "turn_id",
    grantedAtMs := ← reqNat v "granted_at_ms",
    ttlMs := ← reqNat v "ttl_ms",
    consumed := ← reqBool v "consumed",
    revoked := ← reqBool v "revoked"
  }

private def encodeApproval (a : Approval) : JVal :=
  .obj [
    ("schema_version", .nat a.schemaVersion),
    ("approval_id", .str a.approvalId),
    ("producer", .str (encodeProducer a.producer)),
    ("intent_digest", .str a.intentDigest),
    ("turn_id", .nat a.turnId),
    ("granted_at_ms", .nat a.grantedAtMs),
    ("ttl_ms", .nat a.ttlMs),
    ("consumed", .bool a.consumed),
    ("revoked", .bool a.revoked)
  ]

private def decodePolicy (v : JVal) : Except String GatePolicy := do
  pure { maxTtlMs := ← reqNat v "max_ttl_ms", maxIntentAgeMs := ← reqNat v "max_intent_age_ms" }

private def decodeState (v : JVal) : Except String GateState := do
  let approvals ← (← reqArr v "approvals").mapM decodeApproval
  pure {
    approvals,
    consumedApprovalIds := ← reqStrList v "consumed_approval_ids",
    consumedNonces := ← reqStrList v "consumed_nonces",
    revokedApprovalIds := ← reqStrList v "revoked_approval_ids",
    revokedDigests := ← reqStrList v "revoked_digests"
  }

private def encodeState (st : GateState) : JVal :=
  .obj [
    ("approvals", .arr (st.approvals.map encodeApproval)),
    ("consumed_approval_ids", .arr (st.consumedApprovalIds.map JVal.str)),
    ("consumed_nonces", .arr (st.consumedNonces.map JVal.str)),
    ("revoked_approval_ids", .arr (st.revokedApprovalIds.map JVal.str)),
    ("revoked_digests", .arr (st.revokedDigests.map JVal.str))
  ]

def rejectReasonWire : RejectReason → String
  | .missingIntent => "missing-intent"
  | .malformedIntent => "malformed-intent"
  | .intentNonceReplayed => "intent-nonce-replayed"
  | .intentExpired => "intent-expired"
  | .missingApproval => "missing-approval"
  | .intentDigestMismatch => "intent-digest-mismatch"
  | .nonUserApprovalSource => "non-user-approval-source"
  | .malformedApproval => "malformed-approval"
  | .approvalRevoked => "approval-revoked"
  | .approvalAlreadyConsumed => "approval-already-consumed"
  | .approvalBeforeIntent => "approval-before-intent"
  | .invalidApprovalTimestamp => "invalid-approval-timestamp"
  | .approvalExpired => "approval-expired"

def evalApprovalRequest (req : JVal) : Except String (Bool × Option String × GateState) := do
  let nowMs ← reqNat req "now_ms"
  let policy ← decodePolicy (← reqField req "policy")
  let state ← decodeState (← reqField req "state")
  let (dec, nextState) ← match req.getField? "inputs" with
    | some xsVal =>
      let xs ← match xsVal.asArr? with
        | some xs => xs.mapM decodeIntentInput
        | none => .error "field 'inputs' must be an array"
      pure (decideBatch policy nowMs xs state)
    | none =>
      let inp ← decodeIntentInput (← reqField req "intent_input")
      pure (decide policy nowMs inp state)
  match dec with
  | .admit => pure (true, none, nextState)
  | .reject r => pure (false, some (rejectReasonWire r), nextState)

def encodeApprovalResponse (kernelVersion : String) (contractVersion : Nat)
    (admitted : Bool) (reason? : Option String) (nextState : GateState) : JVal :=
  let reasons := match reason? with | some r => [JVal.str r] | none => []
  let reasonJson := match reason? with | some r => JVal.str r | none => JVal.null
  .obj [
    ("ok", .bool true),
    ("kernel", .str "birkin-kernel"),
    ("kernel_version", .str kernelVersion),
    ("contract_version", .nat contractVersion),
    ("admitted", .bool admitted),
    ("reasons", .arr reasons),
    ("decision", .str (if admitted then "admit" else "reject")),
    ("reason", reasonJson),
    ("next_state", encodeState nextState)
  ]

end BirkinSpec.ApprovalGateJson
