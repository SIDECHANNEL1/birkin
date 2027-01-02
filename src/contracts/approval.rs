//! Total fail-closed boundary decoder and structural decision engine for
//! `ActionIntent` and explicit `Approval` admission (Layer 4 `engines`).
//!
//! Safety-boundary invariant: `ActionIntent` is the sole input evaluated to
//! authorize external side effects. Natural-language prose is never parsed,
//! tokenized, or regex-classified to infer, widen, or suppress actions.

use crate::approval_models::{
    ActionIntent, Approval, ApprovalProducer, ApprovalRevocation, CanonicalJsonValue, Decision,
    GatePolicy, GateState, IntentInput, PriorWork, RejectReason, APPROVAL_SCHEMA_VERSION,
};
pub use crate::contracts::approval_codec::{
    build_signed_intent, canonicalize_target, compute_intent_digest, compute_payload_digest,
    decode_approval_value, decode_revocation_value, digest_bytes_hex, has_control_or_nul,
    intent_well_formed, is_valid_approval_id, is_valid_git_branch, is_valid_hex_oid,
    is_valid_http_url, is_valid_nonce, is_valid_send_address, is_valid_sha256_digest,
    nonblank_safe, parse_rfc3339_ms, validate_target,
};
use crate::contracts::approval_codec::RawActionIntent;
use crate::fanout_io::parse_json_no_duplicate_keys;
use crate::project_models::ProjectSpec;
use serde_json::Value;

pub fn decode_intent_value(val: &Value) -> IntentInput {
    let raw: RawActionIntent = match serde_json::from_value(val.clone()) {
        Ok(r) => r,
        Err(e) => return IntentInput::Malformed(format!("invalid ActionIntent schema: {e}")),
    };
    if raw.schema_version != APPROVAL_SCHEMA_VERSION {
        return IntentInput::Malformed(format!(
            "unsupported ActionIntent schema_version {}",
            raw.schema_version
        ));
    }
    if raw.target.kind() != raw.kind {
        return IntentInput::Malformed(format!(
            "kind '{}' mismatches target kind '{}'",
            raw.kind.as_str(),
            raw.target.kind().as_str()
        ));
    }
    let canonical_target = canonicalize_target(&raw.target);
    if let Err(err) = validate_target(&canonical_target) {
        return IntentInput::Malformed(err);
    }
    if raw.turn_id == 0 {
        return IntentInput::Malformed("ActionIntent.turn_id must be >= 1".into());
    }
    if !is_valid_nonce(&raw.nonce) {
        return IntentInput::Malformed("ActionIntent.nonce must match ^[A-Za-z0-9_-]{22,64}$".into());
    }
    let created_at_ms = match parse_rfc3339_ms(&raw.created_at) {
        Ok(ms) => ms,
        Err(err) => return IntentInput::Malformed(err),
    };
    let payload = match CanonicalJsonValue::from_serde_value(&raw.payload) {
        Ok(p) => p,
        Err(err) => return IntentInput::Malformed(err),
    };
    let expected_payload_digest = compute_payload_digest(&payload);
    if raw.payload_digest != expected_payload_digest {
        return IntentInput::Malformed("ActionIntent.payload_digest mismatch".into());
    }
    let expected_intent_digest = match compute_intent_digest(
        raw.schema_version,
        raw.kind,
        &canonical_target,
        &expected_payload_digest,
        raw.turn_id,
        created_at_ms,
        &raw.nonce,
    ) {
        Ok(d) => d,
        Err(err) => return IntentInput::Malformed(err),
    };
    if raw.intent_digest != expected_intent_digest {
        return IntentInput::Malformed("ActionIntent.intent_digest mismatch".into());
    }
    IntentInput::Parsed(ActionIntent {
        schema_version: raw.schema_version,
        kind: raw.kind,
        target: canonical_target,
        payload,
        payload_digest: raw.payload_digest,
        intent_digest: raw.intent_digest,
        turn_id: raw.turn_id,
        created_at: raw.created_at,
        created_at_ms,
        nonce: raw.nonce,
        digests_verified: true,
    })
}

pub fn decode_intent_bytes(raw: &[u8]) -> IntentInput {
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => return IntentInput::Malformed(format!("invalid UTF-8: {e}")),
    };
    let val = match parse_json_no_duplicate_keys(text) {
        Ok(v) => v,
        Err(e) => return IntentInput::Malformed(format!("invalid JSON: {e}")),
    };
    decode_intent_value(&val)
}

#[derive(Debug, Clone)]
pub struct DecodedGateRequest {
    pub now_ms: u64,
    pub intent_input: IntentInput,
    pub state: GateState,
    pub approval_decode_error: Option<String>,
    pub revocation_decode_error: Option<String>,
}

pub fn decode_gate_request_bytes(
    raw: &[u8],
    now_override_ms: Option<u64>,
    base_state: Option<&GateState>,
) -> DecodedGateRequest {
    let state = base_state.cloned().unwrap_or_default();
    let fail = |msg: String| DecodedGateRequest {
        now_ms: now_override_ms.unwrap_or(0),
        intent_input: IntentInput::Malformed(msg),
        state: state.clone(),
        approval_decode_error: None,
        revocation_decode_error: None,
    };
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => return fail(format!("invalid UTF-8: {e}")),
    };
    let val = match parse_json_no_duplicate_keys(text) {
        Ok(v) => v,
        Err(e) => return fail(format!("invalid JSON: {e}")),
    };
    let Some(obj) = val.as_object() else {
        return fail("GateEvalRequest must be a JSON object".into());
    };
    if obj.contains_key("utterances") {
        return fail("legacy 'utterances' prose payload is forbidden".into());
    }
    // The design separates a caller that omits the action block entirely (Missing ->
    // "missing-intent") from one that sends a broken one (Malformed -> "malformed-intent").
    // Both reject, so this changes only the reason code, but that code is part of the contract:
    // a host that forgets to emit an intent must be told exactly that, not that it sent junk.
    if matches!(obj.get("intent"), None | Some(Value::Null)) {
        return DecodedGateRequest {
            now_ms: now_override_ms.unwrap_or(0),
            intent_input: IntentInput::Missing,
            state: state.clone(),
            approval_decode_error: None,
            revocation_decode_error: None,
        };
    }
    const ALLOWED_KEYS: [&str; 5] = ["schema_version", "now", "intent", "approvals", "revocations"];
    for key in obj.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return fail(format!("unknown field '{key}' in GateEvalRequest"));
        }
    }
    match obj.get("schema_version").and_then(Value::as_u64) {
        Some(v) if v == u64::from(APPROVAL_SCHEMA_VERSION) => {}
        Some(v) => return fail(format!("unsupported GateEvalRequest schema_version {v}")),
        None => return fail("GateEvalRequest.schema_version integer 1 is required".into()),
    }
    let json_now_ms = match obj.get("now") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match parse_rfc3339_ms(s) {
            Ok(ms) => Some(ms),
            Err(err) => return fail(err),
        },
        Some(_) => return fail("GateEvalRequest.now must be an RFC 3339 string".into()),
    };
    let intent_input = match obj.get("intent") {
        None | Some(Value::Null) => IntentInput::Missing,
        Some(iv) => decode_intent_value(iv),
    };
    let now_ms = match now_override_ms.or(json_now_ms) {
        Some(ms) => ms,
        None => {
            if matches!(intent_input, IntentInput::Missing) {
                0
            } else {
                return fail("evaluation timestamp 'now' is required".into());
            }
        }
    };

    let mut next_state = state;
    let mut approval_decode_error = None;
    if let Some(av) = obj.get("approvals") {
        match av.as_array() {
            Some(arr) => {
                for item in arr {
                    match decode_approval_value(item) {
                        Ok(appr) => next_state.approvals.push(appr),
                        Err(err) if approval_decode_error.is_none() => approval_decode_error = Some(err),
                        Err(_) => {}
                    }
                }
            }
            None => approval_decode_error = Some("GateEvalRequest.approvals must be an array".into()),
        }
    }
    let mut revocation_decode_error = None;
    if let Some(rv) = obj.get("revocations") {
        match rv.as_array() {
            Some(arr) => {
                for item in arr {
                    match decode_revocation_value(item) {
                        Ok(rev) => apply_revocation(&mut next_state, &rev),
                        Err(err) if revocation_decode_error.is_none() => revocation_decode_error = Some(err),
                        Err(_) => {}
                    }
                }
            }
            None => revocation_decode_error = Some("GateEvalRequest.revocations must be an array".into()),
        }
    }
    DecodedGateRequest {
        now_ms,
        intent_input,
        state: next_state,
        approval_decode_error,
        revocation_decode_error,
    }
}

pub fn apply_revocation(state: &mut GateState, rev: &ApprovalRevocation) {
    if rev.producer != ApprovalProducer::UserConfirmAction {
        return;
    }
    if let Some(ref aid) = rev.approval_id {
        if !state.revoked_approval_ids.contains(aid) {
            state.revoked_approval_ids.push(aid.clone());
        }
    }
    if let Some(ref dig) = rev.intent_digest {
        if !state.revoked_digests.contains(dig) {
            state.revoked_digests.push(dig.clone());
        }
    }
    if rev.revoke_all_pending {
        for appr in &mut state.approvals {
            if !appr.consumed && !state.consumed_approval_ids.contains(&appr.approval_id) {
                appr.revoked = true;
                if !state.revoked_approval_ids.contains(&appr.approval_id) {
                    state.revoked_approval_ids.push(appr.approval_id.clone());
                }
            }
        }
    }
}

pub fn approval_valid_for(
    policy: &GatePolicy,
    state: &GateState,
    now_ms: u64,
    i: &ActionIntent,
    a: &Approval,
) -> bool {
    a.schema_version == APPROVAL_SCHEMA_VERSION
        && a.intent_digest == i.intent_digest
        && a.producer == ApprovalProducer::UserConfirmAction
        && nonblank_safe(&a.approval_id)
        && a.turn_id >= i.turn_id
        && a.ttl_ms > 0
        && a.ttl_ms <= policy.max_ttl_ms
        && !a.revoked
        && !state.revoked_approval_ids.contains(&a.approval_id)
        && !state.revoked_digests.contains(&i.intent_digest)
        && !a.consumed
        && !state.consumed_approval_ids.contains(&a.approval_id)
        && i.created_at_ms <= a.granted_at_ms
        && a.granted_at_ms <= now_ms
        && (now_ms - a.granted_at_ms) <= a.ttl_ms
}

pub fn candidate_failure_reason(
    policy: &GatePolicy,
    state: &GateState,
    now_ms: u64,
    i: &ActionIntent,
    a: &Approval,
) -> RejectReason {
    if a.producer != ApprovalProducer::UserConfirmAction {
        RejectReason::NonUserApprovalSource
    } else if a.schema_version != APPROVAL_SCHEMA_VERSION
        || !nonblank_safe(&a.approval_id)
        || a.turn_id < i.turn_id
        || a.ttl_ms == 0
        || a.ttl_ms > policy.max_ttl_ms
    {
        RejectReason::MalformedApproval
    } else if a.revoked
        || state.revoked_approval_ids.contains(&a.approval_id)
        || state.revoked_digests.contains(&i.intent_digest)
    {
        RejectReason::ApprovalRevoked
    } else if a.consumed || state.consumed_approval_ids.contains(&a.approval_id) {
        RejectReason::ApprovalAlreadyConsumed
    } else if i.created_at_ms > a.granted_at_ms {
        RejectReason::ApprovalBeforeIntent
    } else if a.granted_at_ms > now_ms {
        RejectReason::InvalidApprovalTimestamp
    } else {
        RejectReason::ApprovalExpired
    }
}

pub fn decide(
    policy: &GatePolicy,
    now_ms: u64,
    input: &IntentInput,
    state: &GateState,
) -> (Decision, GateState) {
    let i = match input {
        IntentInput::Missing => return (Decision::Reject(RejectReason::MissingIntent), state.clone()),
        IntentInput::Malformed(_) => return (Decision::Reject(RejectReason::MalformedIntent), state.clone()),
        IntentInput::Parsed(intent) => intent,
    };
    if !intent_well_formed(i) {
        return (Decision::Reject(RejectReason::MalformedIntent), state.clone());
    }
    if state.consumed_nonces.contains(&i.nonce) {
        return (Decision::Reject(RejectReason::IntentNonceReplayed), state.clone());
    }
    if i.created_at_ms > now_ms || (now_ms - i.created_at_ms) > policy.max_intent_age_ms {
        return (Decision::Reject(RejectReason::IntentExpired), state.clone());
    }
    if state.approvals.is_empty() {
        return (Decision::Reject(RejectReason::MissingApproval), state.clone());
    }
    let mut matching_indices: Vec<usize> = Vec::new();
    for (idx, appr) in state.approvals.iter().enumerate() {
        if appr.intent_digest == i.intent_digest {
            matching_indices.push(idx);
        }
    }
    if matching_indices.is_empty() {
        return (Decision::Reject(RejectReason::IntentDigestMismatch), state.clone());
    }
    for idx in &matching_indices {
        let appr = &state.approvals[*idx];
        if approval_valid_for(policy, state, now_ms, i, appr) {
            let mut next = state.clone();
            next.approvals[*idx].consumed = true;
            next.consumed_approval_ids.insert(0, appr.approval_id.clone());
            next.consumed_nonces.insert(0, i.nonce.clone());
            return (Decision::Admit, next);
        }
    }
    let mut best = candidate_failure_reason(policy, state, now_ms, i, &state.approvals[matching_indices[0]]);
    for idx in matching_indices.into_iter().skip(1) {
        let cand = candidate_failure_reason(policy, state, now_ms, i, &state.approvals[idx]);
        if cand.precedence() > best.precedence() {
            best = cand;
        }
    }
    (Decision::Reject(best), state.clone())
}

pub fn apply_guarded(
    policy: &GatePolicy,
    now_ms: u64,
    input: &IntentInput,
    state: &GateState,
    pw: &PriorWork,
) -> (Decision, GateState, PriorWork) {
    let (dec, next_state) = decide(policy, now_ms, input, state);
    match (dec, input) {
        (Decision::Admit, IntentInput::Parsed(intent)) => {
            let mut next_pw = pw.clone();
            next_pw.dispatched.push(intent.clone());
            (Decision::Admit, next_state, next_pw)
        }
        (Decision::Reject(r), _) => (Decision::Reject(r), state.clone(), pw.clone()),
        _ => (Decision::Reject(RejectReason::MalformedIntent), state.clone(), pw.clone()),
    }
}

pub fn decide_batch(
    policy: &GatePolicy,
    now_ms: u64,
    inputs: &[IntentInput],
    state: &GateState,
) -> (Decision, GateState) {
    if inputs.is_empty() {
        return (Decision::Reject(RejectReason::MissingIntent), state.clone());
    }
    let mut working = state.clone();
    for item in inputs {
        let (dec, next) = decide(policy, now_ms, item, &working);
        match dec {
            Decision::Admit => working = next,
            Decision::Reject(r) => return (Decision::Reject(r), state.clone()),
        }
    }
    (Decision::Admit, working)
}

pub fn apply_guarded_batch(
    policy: &GatePolicy,
    now_ms: u64,
    inputs: &[IntentInput],
    state: &GateState,
    pw: &PriorWork,
) -> (Decision, GateState, PriorWork) {
    if inputs.is_empty() {
        return (Decision::Reject(RejectReason::MissingIntent), state.clone(), pw.clone());
    }
    let mut working_state = state.clone();
    let mut working_pw = pw.clone();
    for item in inputs {
        let (dec, next_s, next_pw) = apply_guarded(policy, now_ms, item, &working_state, &working_pw);
        match dec {
            Decision::Admit => {
                working_state = next_s;
                working_pw = next_pw;
            }
            Decision::Reject(r) => return (Decision::Reject(r), state.clone(), pw.clone()),
        }
    }
    (Decision::Admit, working_state, working_pw)
}

#[derive(Debug, Clone)]
pub struct GateEvalOutcome {
    pub decision: Decision,
    pub reason: Option<RejectReason>,
    pub intent_digest: Option<String>,
    pub stale_digest: bool,
    pub next_state: GateState,
    pub detail: Option<String>,
}

/// Evaluate a decoded request while enforcing fail-closed decode errors on approvals/revocations.
pub fn evaluate_decoded_request(policy: &GatePolicy, req: &DecodedGateRequest) -> GateEvalOutcome {
    let intent_digest = match &req.intent_input {
        IntentInput::Parsed(i) => Some(i.intent_digest.clone()),
        _ => None,
    };
    let stale_digest = req
        .state
        .approvals
        .iter()
        .any(|a| req.state.superseded_intent_digests.contains(&a.intent_digest));
    let (dec, next_state) = decide(policy, req.now_ms, &req.intent_input, &req.state);
    if let Decision::Reject(r) = dec {
        if matches!(
            r,
            RejectReason::MissingIntent
                | RejectReason::MalformedIntent
                | RejectReason::IntentNonceReplayed
                | RejectReason::IntentExpired
        ) {
            let detail = match &req.intent_input {
                IntentInput::Malformed(msg) => Some(msg.clone()),
                _ => None,
            };
            return GateEvalOutcome {
                decision: Decision::Reject(r),
                reason: Some(r),
                intent_digest,
                stale_digest: false,
                next_state: req.state.clone(),
                detail,
            };
        }
    }
    if let Some(ref err) = req.revocation_decode_error {
        return GateEvalOutcome {
            decision: Decision::Reject(RejectReason::MalformedApproval),
            reason: Some(RejectReason::MalformedApproval),
            intent_digest,
            stale_digest: false,
            next_state: req.state.clone(),
            detail: Some(err.clone()),
        };
    }
    if dec == Decision::Admit && req.approval_decode_error.is_some() {
        return GateEvalOutcome {
            decision: Decision::Reject(RejectReason::MalformedApproval),
            reason: Some(RejectReason::MalformedApproval),
            intent_digest,
            stale_digest: false,
            next_state: req.state.clone(),
            detail: req.approval_decode_error.clone(),
        };
    }
    if let (Decision::Reject(r), Some(ref err)) = (dec, &req.approval_decode_error) {
        if matches!(r, RejectReason::MissingApproval | RejectReason::IntentDigestMismatch) {
            return GateEvalOutcome {
                decision: Decision::Reject(RejectReason::MalformedApproval),
                reason: Some(RejectReason::MalformedApproval),
                intent_digest,
                stale_digest: false,
                next_state: req.state.clone(),
                detail: Some(err.clone()),
            };
        }
    }
    let reason = match dec {
        Decision::Admit => None,
        Decision::Reject(r) => Some(r),
    };
    GateEvalOutcome {
        decision: dec,
        reason,
        intent_digest,
        stale_digest: reason == Some(RejectReason::IntentDigestMismatch) && stale_digest,
        next_state,
        detail: None,
    }
}

/// Automatic pre-dispatch gate entry point: returns `None` (no-op) when `approval_gate.enabled` is false.
pub fn evaluate_pre_dispatch_if_enabled(
    spec: &ProjectSpec,
    raw_request: &[u8],
    now_override_ms: Option<u64>,
    base_state: Option<&GateState>,
) -> Option<GateEvalOutcome> {
    if !spec.approval_gate.enabled {
        return None;
    }
    let policy = spec.approval_gate.to_policy();
    let decoded = decode_gate_request_bytes(raw_request, now_override_ms, base_state);
    Some(evaluate_decoded_request(&policy, &decoded))
}
