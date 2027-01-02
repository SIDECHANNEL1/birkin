//! Locked durable state persistence and structured session audit-log replay
//! for the approval gate (Layer 4 `engines`).

use crate::approval_models::{
    ActionIntent, Approval, Decision, DurableApprovalState, GatePolicy, GateState, IntentInput,
    RejectReason, APPROVAL_SCHEMA_VERSION,
};
use crate::contracts::approval::{
    apply_revocation, decode_approval_value, decode_intent_value, decode_revocation_value,
    evaluate_decoded_request, parse_rfc3339_ms, DecodedGateRequest, GateEvalOutcome,
};
use crate::fanout_io::{create_exclusive_temp_file, parse_json_no_duplicate_keys, sync_parent_dir};
use crate::fanout_journal::resolve_git_birkin_dir;
use crate::project_models::ProjectSpec;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub fn resolve_approval_state_path(
    repo_root: &Path,
    spec: &ProjectSpec,
    explicit_state: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(p) = explicit_state {
        return Ok(p.to_path_buf());
    }
    if let Some(ref cfg_path) = spec.approval_gate.state_path {
        let p = PathBuf::from(cfg_path);
        return Ok(if p.is_absolute() { p } else { repo_root.join(p) });
    }
    Ok(resolve_git_birkin_dir(repo_root)?.join("approval-state.json"))
}

pub fn gate_state_from_durable(durable: &DurableApprovalState) -> GateState {
    GateState {
        approvals: durable.approvals.clone(),
        consumed_approval_ids: durable.consumed_approval_ids.clone(),
        consumed_nonces: durable.consumed_nonces.clone(),
        revoked_approval_ids: durable.revoked_approval_ids.clone(),
        revoked_digests: durable.revoked_digests.clone(),
        superseded_intent_digests: durable.superseded_intent_digests.clone(),
    }
}

pub fn sync_durable_from_gate_state(durable: &mut DurableApprovalState, gate: &GateState) {
    durable.approvals = gate.approvals.clone();
    durable.consumed_approval_ids = gate.consumed_approval_ids.clone();
    durable.consumed_nonces = gate.consumed_nonces.clone();
    durable.revoked_approval_ids = gate.revoked_approval_ids.clone();
    durable.revoked_digests = gate.revoked_digests.clone();
    durable.superseded_intent_digests = gate.superseded_intent_digests.clone();
}

pub fn load_durable_state_from_path(state_path: &Path) -> Result<DurableApprovalState, String> {
    if !state_path.exists() {
        return Ok(DurableApprovalState::default());
    }
    let mut fh = fs::File::open(state_path)
        .map_err(|e| format!("Failed opening approval state {}: {e}", state_path.display()))?;
    let mut raw = String::new();
    fh.read_to_string(&mut raw)
        .map_err(|e| format!("Failed reading approval state {}: {e}", state_path.display()))?;
    if raw.trim().is_empty() {
        return Ok(DurableApprovalState::default());
    }
    let val = parse_json_no_duplicate_keys(&raw)
        .map_err(|e| format!("Corrupt JSON in approval state {}: {e}", state_path.display()))?;
    let state: DurableApprovalState = serde_json::from_value(val)
        .map_err(|e| format!("Invalid schema in approval state {}: {e}", state_path.display()))?;
    if state.schema_version != APPROVAL_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported approval state schema_version {} in {}",
            state.schema_version,
            state_path.display()
        ));
    }
    Ok(state)
}

fn write_durable_state_atomic(state_path: &Path, state: &DurableApprovalState) -> Result<(), String> {
    let parent = state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed creating approval state dir {}: {e}", parent.display()))?;
    let encoded = serde_json::to_string_pretty(state)
        .map_err(|e| format!("Failed serializing approval state: {e}"))?;
    let (mut tmp, mut fh) = create_exclusive_temp_file(parent, ".approval-state")?;
    fh.write_all(encoded.as_bytes())
        .and_then(|_| fh.write_all(b"\n"))
        .and_then(|_| fh.sync_all())
        .map_err(|e| format!("Failed writing temp approval state {}: {e}", tmp.path().display()))?;
    drop(fh);
    fs::rename(tmp.path(), state_path).map_err(|e| {
        format!(
            "Failed replacing approval state {} with {}: {e}",
            state_path.display(),
            tmp.path().display()
        )
    })?;
    tmp.disarm();
    sync_parent_dir(parent)?;
    Ok(())
}

/// Execute `op` under an exclusive advisory lock on `<state_path>.lock`, persisting updated
/// durable state atomically if `op` returns `commit == true`.
pub fn with_locked_approval_state<T, F>(state_path: &Path, op: F) -> Result<T, String>
where
    F: FnOnce(&mut DurableApprovalState) -> Result<(T, bool), String>,
{
    let parent = state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed creating approval state dir {}: {e}", parent.display()))?;
    let file_name = state_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("approval-state.json");
    let lock_path = parent.join(format!("{file_name}.lock"));
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("Failed opening approval lock {}: {e}", lock_path.display()))?;
    lock_file
        .lock()
        .map_err(|e| format!("Failed acquiring approval lock {}: {e}", lock_path.display()))?;
    let mut state = load_durable_state_from_path(state_path)?;
    let (result, should_commit) = op(&mut state)?;
    if should_commit {
        write_durable_state_atomic(state_path, &state)?;
    }
    Ok(result)
}

/// Evaluate a single `GateEvalRequest` payload against optional locked durable `--state`.
pub fn evaluate_gate_request_with_state(
    raw_request: &[u8],
    policy: &GatePolicy,
    now_override_ms: Option<u64>,
    state_path: Option<&Path>,
) -> Result<GateEvalOutcome, String> {
    if let Some(path) = state_path {
        return with_locked_approval_state(path, |durable| {
            let base = gate_state_from_durable(durable);
            let decoded = crate::contracts::approval::decode_gate_request_bytes(
                raw_request,
                now_override_ms,
                Some(&base),
            );
            let outcome = evaluate_decoded_request(policy, &decoded);
            if outcome.decision == Decision::Admit {
                sync_durable_from_gate_state(durable, &outcome.next_state);
                return Ok((outcome, true));
            }
            Ok((outcome, false))
        });
    }
    let decoded = crate::contracts::approval::decode_gate_request_bytes(
        raw_request,
        now_override_ms,
        None,
    );
    Ok(evaluate_decoded_request(policy, &decoded))
}

#[derive(Debug, Clone)]
pub struct AuditLogEventResult {
    pub index: usize,
    pub event: String,
    pub decision: String,
    pub admitted: bool,
    pub reason: Option<String>,
    pub diagnostic: Option<String>,
    pub intent_digest: Option<String>,
    pub stale_digest: bool,
    pub matched_expected: bool,
}

#[derive(Debug, Clone)]
pub struct AuditLogOutcome {
    pub events_evaluated: usize,
    pub admitted: usize,
    pub rejected: usize,
    pub mismatches: usize,
    pub orphan_rejections: usize,
    pub results: Vec<AuditLogEventResult>,
}

fn merge_unique(dst: &mut Vec<String>, src: &[String]) {
    for s in src {
        if !dst.contains(s) {
            dst.push(s.clone());
        }
    }
}

fn merge_approvals(dst: &mut Vec<Approval>, src: &[Approval]) {
    for a in src {
        if let Some(existing) = dst.iter_mut().find(|e| e.approval_id == a.approval_id) {
            existing.consumed |= a.consumed;
            existing.revoked |= a.revoked;
        } else {
            dst.push(a.clone());
        }
    }
}

/// Replay a structured chronological session `--audit-log` JSON trace.
pub fn evaluate_audit_log_bytes(
    raw: &[u8],
    policy: &GatePolicy,
    now_override_ms: Option<u64>,
) -> Result<AuditLogOutcome, String> {
    let text = std::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8 in audit log: {e}"))?;
    let val = parse_json_no_duplicate_keys(text)
        .map_err(|e| format!("invalid JSON in audit log: {e}"))?;
    let events: Vec<Value> = if let Some(arr) = val.as_array() {
        arr.clone()
    } else if let Some(arr) = val.get("events").and_then(Value::as_array) {
        if val.get("utterances").is_some() {
            return Err("legacy prose 'utterances' audit logs are rejected".into());
        }
        arr.clone()
    } else {
        return Err("audit log must be a JSON array or {\"events\": [...]} object".into());
    };

    let mut state = GateState::default();
    let mut registered_digests: Vec<String> = Vec::new();
    let mut registered_intents: Vec<ActionIntent> = Vec::new();
    let mut results = Vec::new();
    let (mut admitted, mut rejected, mut mismatches, mut orphan_rejections) = (0, 0, 0, 0);

    for (idx, ev) in events.iter().enumerate() {
        let Some(obj) = ev.as_object() else {
            return Err(format!("audit log entry {idx} must be a JSON object"));
        };
        if obj.contains_key("utterances") {
            return Err(format!("audit log entry {idx} contains forbidden legacy 'utterances'"));
        }
        let kind = obj
            .get("event")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("audit log entry {idx} missing string 'event'"))?;
        match kind {
            "intent_registered" => {
                let iv = obj
                    .get("intent")
                    .ok_or_else(|| format!("intent_registered[{idx}] missing 'intent'"))?;
                if let Some(sup) = obj.get("supersedes_digest").and_then(Value::as_str) {
                    if !state.superseded_intent_digests.contains(&sup.to_string()) {
                        state.superseded_intent_digests.push(sup.to_string());
                    }
                }
                match decode_intent_value(iv) {
                    IntentInput::Parsed(intent) => {
                        for prev in &registered_intents {
                            if prev.turn_id == intent.turn_id
                                && prev.kind == intent.kind
                                && prev.intent_digest != intent.intent_digest
                                && !state.superseded_intent_digests.contains(&prev.intent_digest)
                            {
                                state.superseded_intent_digests.push(prev.intent_digest.clone());
                            }
                        }
                        if !registered_digests.contains(&intent.intent_digest) {
                            registered_digests.push(intent.intent_digest.clone());
                        }
                        registered_intents.push(intent);
                    }
                    IntentInput::Missing => {
                        return Err(format!("intent_registered[{idx}] cannot have null intent"));
                    }
                    IntentInput::Malformed(msg) => {
                        rejected += 1;
                        let expected_reason = obj.get("expected_reason").and_then(Value::as_str);
                        let matched = expected_reason.is_none_or(|r| r == "malformed-intent")
                            && obj.get("expected_decision").and_then(Value::as_str).is_none_or(|d| d == "reject");
                        if !matched {
                            mismatches += 1;
                        }
                        results.push(AuditLogEventResult {
                            index: idx,
                            event: kind.to_string(),
                            decision: "reject".into(),
                            admitted: false,
                            reason: Some(RejectReason::MalformedIntent.as_str().into()),
                            diagnostic: Some(msg),
                            intent_digest: None,
                            stale_digest: false,
                            matched_expected: matched,
                        });
                    }
                }
            }
            "approval_granted" => {
                let av = obj
                    .get("approval")
                    .ok_or_else(|| format!("approval_granted[{idx}] missing 'approval'"))?;
                let appr = decode_approval_value(av)?;
                if !registered_digests.contains(&appr.intent_digest) {
                    orphan_rejections += 1;
                    rejected += 1;
                    let matched = obj
                        .get("expected_diagnostic")
                        .and_then(Value::as_str)
                        .is_none_or(|d| d == "orphan-approval-no-matching-intent");
                    if !matched {
                        mismatches += 1;
                    }
                    results.push(AuditLogEventResult {
                        index: idx,
                        event: kind.to_string(),
                        decision: "reject".into(),
                        admitted: false,
                        reason: Some("orphan-approval-no-matching-intent".into()),
                        diagnostic: Some("orphan-approval-no-matching-intent".into()),
                        intent_digest: Some(appr.intent_digest),
                        stale_digest: false,
                        matched_expected: matched,
                    });
                } else {
                    state.approvals.push(appr);
                }
            }
            "approval_revoked" => {
                let rv = obj
                    .get("revocation")
                    .ok_or_else(|| format!("approval_revoked[{idx}] missing 'revocation'"))?;
                let rev = decode_revocation_value(rv)?;
                apply_revocation(&mut state, &rev);
            }
            "dispatch_evaluated" => {
                let now_ms = match now_override_ms {
                    Some(ms) => ms,
                    None => match obj.get("now").and_then(Value::as_str) {
                        Some(s) => parse_rfc3339_ms(s)?,
                        None => 0,
                    },
                };
                let intent_input = match obj.get("intent") {
                    None | Some(Value::Null) => IntentInput::Missing,
                    Some(iv) => decode_intent_value(iv),
                };
                let mut eval_state = state.clone();
                let mut approval_err = None;
                if let Some(arr) = obj.get("approvals").and_then(Value::as_array) {
                    for item in arr {
                        match decode_approval_value(item) {
                            Ok(a) => eval_state.approvals.push(a),
                            Err(e) if approval_err.is_none() => approval_err = Some(e),
                            Err(_) => {}
                        }
                    }
                }
                let decoded = DecodedGateRequest {
                    now_ms,
                    intent_input,
                    state: eval_state,
                    approval_decode_error: approval_err,
                    revocation_decode_error: None,
                };
                let out = evaluate_decoded_request(policy, &decoded);
                let is_admit = out.decision == Decision::Admit;
                if is_admit {
                    admitted += 1;
                    merge_approvals(&mut state.approvals, &out.next_state.approvals);
                    merge_unique(&mut state.consumed_approval_ids, &out.next_state.consumed_approval_ids);
                    merge_unique(&mut state.consumed_nonces, &out.next_state.consumed_nonces);
                } else {
                    rejected += 1;
                }
                let dec_str = if is_admit { "admit" } else { "reject" };
                let reason_str = out.reason.map(|r| r.as_str().to_string());
                let exp_dec = obj.get("expected_decision").and_then(Value::as_str);
                let exp_reason = obj.get("expected_reason").and_then(Value::as_str);
                let matched = exp_dec.is_none_or(|d| d == dec_str)
                    && exp_reason.is_none_or(|r| reason_str.as_deref() == Some(r));
                if !matched {
                    mismatches += 1;
                }
                results.push(AuditLogEventResult {
                    index: idx,
                    event: kind.to_string(),
                    decision: dec_str.into(),
                    admitted: is_admit,
                    reason: reason_str,
                    diagnostic: out.detail,
                    intent_digest: out.intent_digest,
                    stale_digest: out.stale_digest,
                    matched_expected: matched,
                });
            }
            other => return Err(format!("unknown audit log event '{other}' at index {idx}")),
        }
    }

    Ok(AuditLogOutcome {
        events_evaluated: results.len(),
        admitted,
        rejected,
        mismatches,
        orphan_rejections,
        results,
    })
}

pub fn audit_outcome_to_json(out: &AuditLogOutcome) -> Value {
    let items: Vec<Value> = out
        .results
        .iter()
        .map(|r| {
            json!({
                "index": r.index,
                "event": r.event,
                "decision": r.decision,
                "admitted": r.admitted,
                "reason": r.reason,
                "diagnostic": r.diagnostic,
                "intent_digest": r.intent_digest,
                "stale_digest": r.stale_digest,
                "matched_expected": r.matched_expected,
            })
        })
        .collect();
    json!({
        "command": "approval-gate",
        "mode": "audit-log",
        "events_evaluated": out.events_evaluated,
        "admitted": out.admitted,
        "rejected": out.rejected,
        "orphan_rejections": out.orphan_rejections,
        "mismatches": out.mismatches,
        "results": items,
    })
}
