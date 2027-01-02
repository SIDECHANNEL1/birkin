//! Fail-closed client for the compiled Lean 4 decision kernel (`birkin-kernel`).
//!
//! All five workflow contracts (`plan`, `scope`, `authority`, `stage`, `review_closure`)
//! delegate their admission verdicts to the native executable compiled directly from
//! `lean/BirkinSpec/`. Missing or malformed kernel responses fail closed with an error;
//! there is no unproved Rust decision fallback.

use crate::approval_models::{
    ActionIntent, ActionTarget, Approval, ApprovalProducer, DeleteTarget, GatePolicy, GateState,
    IntentInput,
};
pub use crate::lean_kernel_probe::{
    collect_trusted_kernel_candidates, diagnose_kernel_compatibility, resolve_kernel_bin,
    select_compatible_kernel_from, select_compatible_kernel_from_with_timeout,
    select_compatible_kernel_observed, KernelCompatibilityReport, KernelProbeAttempt,
    KernelProbeOutcome, DEFAULT_KERNEL_PROBE_TIMEOUT,
};
use crate::lean_kernel_probe::{collect_kernel_candidates, is_executable_file};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};

pub const KERNEL_CONTRACT_VERSION: u64 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelPlanTask {
    pub id: String,
    pub status: String,
    pub depends_on: Vec<String>,
    pub has_completion_evidence: bool,
    pub allowed_paths_nonempty: bool,
    pub verification_nonempty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelBlockingQuestion {
    pub id: String,
    pub blocks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelPlanRequest {
    pub tasks: Vec<KernelPlanTask>,
    pub questions: Vec<KernelBlockingQuestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelPlanDispatchRequest {
    pub intent: String,
    pub task_id: String,
    pub tasks: Vec<KernelPlanTask>,
    pub questions: Vec<KernelBlockingQuestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelPathDecision {
    pub inside_root: bool,
    pub matched_allowed: bool,
    pub matched_forbidden: bool,
    pub matched_verify_output: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelScopeRequest {
    pub authority: String,
    pub decisions: Vec<KernelPathDecision>,
    pub my_writes: Vec<String>,
    pub other_active_writes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelAuthorityRequest {
    pub role: String,
    pub requested_tier: String,
    pub explicit_f_auth: bool,
    pub is_refusal_retry: bool,
    pub prev_tier: String,
    pub retries_after_first: u32,
    pub forbidden_model: bool,
    pub same_impl_runtime: bool,
    pub same_impl_model: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelStageRequest {
    pub stage: String,
    pub discovered_tests: usize,
    pub executed_tests: usize,
    pub toolchain_matched: bool,
    pub receipt_chain_ok: bool,
    pub tree_bound_ok: bool,
    pub review_passed: bool,
    pub sawyer_staged_exact: bool,
    pub sawyer_excluded_clean: bool,
    pub gpg_sign_required: bool,
    pub gpg_sig_valid: bool,
    pub remote_head_matches: bool,
    pub ci_passed: bool,
    pub release_authorized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelReviewItem {
    pub item_key: String,
    pub classification: String,
    pub replied: bool,
    pub resolved: bool,
    pub fix_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelReviewClosureRequest {
    pub request_re_review: bool,
    pub items: Vec<KernelReviewItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelBlockerRequest {
    pub kind: String,
    pub observed_premises: usize,
    pub unverified_assumptions: usize,
    pub remaining_authorized_paths: usize,
    pub unit_inspected: bool,
    pub process_owner_inspected: bool,
    pub process_owned_by_caller: bool,
    pub auto_restart_enabled: bool,
    pub sudo_noninteractive_allowed: bool,
    pub user_unit_manageable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelCutoverRequest {
    pub config_valid: bool,
    pub service_active: bool,
    pub config_reloaded: bool,
    pub origin_healthy: bool,
    pub edge_probe_ok: bool,
    pub edge_auth_redirect_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockerKernelVerdict {
    pub verdict: KernelVerdict,
    pub self_reload_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVerdict {
    pub admitted: bool,
    pub reasons: Vec<String>,
    pub kernel_bin: String,
    pub kernel_version: String,
    pub contract_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanKernelVerdict {
    pub verdict: KernelVerdict,
    pub ready_tasks: Vec<String>,
    pub blocked_tasks: Vec<String>,
    pub done_tasks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeKernelVerdict {
    pub verdict: KernelVerdict,
    pub path_admitted: Vec<bool>,
    pub overlapping_writes: Vec<String>,
}

struct KernelSession {
    bin: PathBuf,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Drop for KernelSession {
    fn drop(&mut self) {
        drop(self.stdin.take());
        for _ in 0..10 {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn kernel_session_slot() -> &'static Mutex<Option<KernelSession>> {
    static SLOT: OnceLock<Mutex<Option<KernelSession>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn spawn_kernel_session(bin: &Path) -> Result<KernelSession, String> {
    // A kernel copied into place moments ago can be transiently busy on Linux
    // (`ETXTBSY`); reuse the probe's bounded retry so a live session is not
    // refused for a condition that clears on its own.
    let mut cmd = Command::new(bin);
    cmd.arg("--serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = crate::lean_kernel_probe::spawn_probe_with_busy_retry(&mut cmd)
        .map_err(|e| format!("Failed spawning Lean kernel {}: {e}", bin.display()))?;
    let stdin = child.stdin.take().ok_or_else(|| format!("Failed opening stdin for Lean kernel {}", bin.display()))?;
    let stdout = child.stdout.take().ok_or_else(|| format!("Failed opening stdout for Lean kernel {}", bin.display()))?;
    Ok(KernelSession { bin: bin.to_path_buf(), child, stdin: Some(stdin), stdout: BufReader::new(stdout) })
}

fn exchange_line(session: &mut KernelSession, encoded: &str) -> Result<String, String> {
    let stdin = session.stdin.as_mut()
        .ok_or_else(|| format!("Lean kernel {} stdin is closed", session.bin.display()))?;
    stdin.write_all(encoded.as_bytes())
        .and_then(|_| stdin.write_all(b"\n"))
        .and_then(|_| stdin.flush())
        .map_err(|e| format!("Failed writing to Lean kernel {} stdin: {e}", session.bin.display()))?;
    let mut line = String::new();
    let n = session.stdout.read_line(&mut line)
        .map_err(|e| format!("Failed reading from Lean kernel {} stdout: {e}", session.bin.display()))?;
    if n == 0 {
        return Err(format!("Lean kernel {} closed stdout unexpectedly", session.bin.display()));
    }
    Ok(line.trim().to_string())
}

pub(crate) fn invoke_kernel_raw(payload: &Value) -> Result<(PathBuf, Value), String> {
    let req_op = payload.get("op").and_then(Value::as_str);
    let (explicit, trusted, fallbacks) = collect_kernel_candidates();
    let bin = select_compatible_kernel_from(explicit.as_deref(), &trusted, &fallbacks, req_op)?.selected_bin;
    let encoded = serde_json::to_string(payload).map_err(|e| format!("Failed encoding kernel request JSON: {e}"))?;

    let mut guard = kernel_session_slot().lock().unwrap_or_else(|e| e.into_inner());
    if guard
        .as_ref()
        .is_none_or(|sess| sess.bin != bin || !is_executable_file(&sess.bin))
    {
        *guard = Some(spawn_kernel_session(&bin)?);
    }

    let stdout = match exchange_line(guard.as_mut().unwrap(), &encoded) {
        Ok(line) => line,
        Err(_) => {
            *guard = Some(spawn_kernel_session(&bin)?);
            exchange_line(guard.as_mut().unwrap(), &encoded)?
        }
    };
    drop(guard);

    let parsed: Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Invalid JSON from Lean kernel {}: {e} (raw: {stdout})", bin.display()))?;
    if parsed.get("ok").and_then(Value::as_bool) != Some(true) {
        let err_msg = parsed.get("error").and_then(Value::as_str).unwrap_or("unknown kernel error");
        return Err(format!("Lean kernel {} rejected request (op={}): {err_msg}", bin.display(), req_op.unwrap_or("unknown")));
    }
    let version = parsed.get("contract_version").and_then(Value::as_u64)
        .ok_or_else(|| format!("Lean kernel {} response missing contract_version", bin.display()))?;
    if version != KERNEL_CONTRACT_VERSION {
        return Err(format!("Lean kernel {} contract_version mismatch: expected {KERNEL_CONTRACT_VERSION}, got {version}", bin.display()));
    }
    Ok((bin, parsed))
}

fn parse_str_array(val: &Value, key: &str) -> Result<Vec<String>, String> {
    let arr = val.get(key).and_then(Value::as_array)
        .ok_or_else(|| format!("Lean kernel response missing array field '{key}'"))?;
    arr.iter()
        .map(|v| v.as_str().map(ToOwned::to_owned).ok_or_else(|| format!("Lean kernel field '{key}' contains non-string element")))
        .collect()
}

fn parse_bool_array(val: &Value, key: &str) -> Result<Vec<bool>, String> {
    let arr = val.get(key).and_then(Value::as_array)
        .ok_or_else(|| format!("Lean kernel response missing array field '{key}'"))?;
    arr.iter()
        .map(|v| v.as_bool().ok_or_else(|| format!("Lean kernel field '{key}' contains non-boolean element")))
        .collect()
}

pub(crate) fn parse_verdict(bin: &Path, resp: &Value) -> Result<KernelVerdict, String> {
    let admitted = resp.get("admitted").and_then(Value::as_bool)
        .ok_or_else(|| "Lean kernel response missing boolean 'admitted'".to_string())?;
    let reasons = parse_str_array(resp, "reasons")?;
    let kernel_version = resp.get("kernel_version").and_then(Value::as_str).unwrap_or("unknown").to_string();
    let contract_version = resp.get("contract_version").and_then(Value::as_u64).unwrap_or(0);
    Ok(KernelVerdict {
        admitted, reasons, kernel_bin: bin.to_string_lossy().into_owned(), kernel_version, contract_version,
    })
}

pub fn eval_plan(req: &KernelPlanRequest) -> Result<PlanKernelVerdict, String> {
    let payload = json!({"op": "plan_valid", "tasks": req.tasks, "questions": req.questions});
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    Ok(PlanKernelVerdict {
        verdict: parse_verdict(&bin, &resp)?,
        ready_tasks: parse_str_array(&resp, "ready_tasks")?,
        blocked_tasks: parse_str_array(&resp, "blocked_tasks")?,
        done_tasks: parse_str_array(&resp, "done_tasks")?,
    })
}

pub fn eval_plan_dispatch(req: &KernelPlanDispatchRequest) -> Result<KernelVerdict, String> {
    let payload = json!({"op": "plan_dispatch", "intent": req.intent, "task_id": req.task_id, "tasks": req.tasks, "questions": req.questions});
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn eval_scope(req: &KernelScopeRequest) -> Result<ScopeKernelVerdict, String> {
    let payload = json!({"op": "scope_admit", "authority": req.authority, "decisions": req.decisions, "my_writes": req.my_writes, "other_active_writes": req.other_active_writes});
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    Ok(ScopeKernelVerdict {
        verdict: parse_verdict(&bin, &resp)?,
        path_admitted: parse_bool_array(&resp, "path_admitted")?,
        overlapping_writes: parse_str_array(&resp, "overlapping_writes")?,
    })
}

pub fn eval_authority(req: &KernelAuthorityRequest) -> Result<KernelVerdict, String> {
    let payload = json!({
        "op": "authority_admit", "role": req.role, "requested_tier": req.requested_tier,
        "explicit_f_auth": req.explicit_f_auth, "is_refusal_retry": req.is_refusal_retry,
        "prev_tier": req.prev_tier, "retries_after_first": req.retries_after_first,
        "forbidden_model": req.forbidden_model, "same_impl_runtime": req.same_impl_runtime,
        "same_impl_model": req.same_impl_model,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn eval_stage(req: &KernelStageRequest) -> Result<KernelVerdict, String> {
    let payload = json!({
        "op": "stage_admit", "stage": req.stage, "discovered_tests": req.discovered_tests,
        "executed_tests": req.executed_tests, "toolchain_matched": req.toolchain_matched,
        "receipt_chain_ok": req.receipt_chain_ok, "tree_bound_ok": req.tree_bound_ok,
        "review_passed": req.review_passed, "sawyer_staged_exact": req.sawyer_staged_exact,
        "sawyer_excluded_clean": req.sawyer_excluded_clean, "gpg_sign_required": req.gpg_sign_required,
        "gpg_sig_valid": req.gpg_sig_valid, "remote_head_matches": req.remote_head_matches,
        "ci_passed": req.ci_passed, "release_authorized": req.release_authorized,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn eval_review_closure(req: &KernelReviewClosureRequest) -> Result<KernelVerdict, String> {
    let payload = json!({"op": "review_closure", "request_re_review": req.request_re_review, "items": req.items});
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn eval_blocker(req: &KernelBlockerRequest) -> Result<BlockerKernelVerdict, String> {
    let payload = json!({
        "op": "blocker_admit", "kind": req.kind, "observed_premises": req.observed_premises,
        "unverified_assumptions": req.unverified_assumptions, "remaining_authorized_paths": req.remaining_authorized_paths,
        "unit_inspected": req.unit_inspected, "process_owner_inspected": req.process_owner_inspected,
        "process_owned_by_caller": req.process_owned_by_caller, "auto_restart_enabled": req.auto_restart_enabled,
        "sudo_noninteractive_allowed": req.sudo_noninteractive_allowed, "user_unit_manageable": req.user_unit_manageable,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    let verdict = parse_verdict(&bin, &resp)?;
    let self_reload_available = resp
        .get("self_reload_available")
        .and_then(Value::as_bool)
        .ok_or_else(|| "birkin-kernel blocker_admit missing boolean 'self_reload_available'".to_string())?;
    Ok(BlockerKernelVerdict { verdict, self_reload_available })
}

pub fn eval_cutover(req: &KernelCutoverRequest) -> Result<KernelVerdict, String> {
    let payload = json!({
        "op": "cutover_admit", "config_valid": req.config_valid, "service_active": req.service_active,
        "config_reloaded": req.config_reloaded, "origin_healthy": req.origin_healthy,
        "edge_probe_ok": req.edge_probe_ok, "edge_auth_redirect_only": req.edge_auth_redirect_only,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKernelVerdict {
    pub verdict: KernelVerdict,
    pub decision: String,
    pub reason: Option<String>,
    pub next_state: GateState,
}

fn encode_kernel_target(target: &ActionTarget) -> Value {
    match target {
        ActionTarget::Send { recipient, subject, .. } => json!({
            "kind": "send", "recipient": recipient, "subject": subject,
        }),
        ActionTarget::Submit { url, .. } => json!({ "kind": "submit", "url": url }),
        ActionTarget::Post { url, account } => json!({
            "kind": "post", "url": url, "account": account,
        }),
        ActionTarget::Delete { resource } => {
            let res = match resource {
                DeleteTarget::FilePath { path } => json!({ "resource_kind": "file_path", "path": path }),
                DeleteTarget::RemoteUrl { url } => json!({ "resource_kind": "remote_url", "url": url }),
                DeleteTarget::Account { account, .. } => json!({ "resource_kind": "account", "account": account }),
            };
            json!({ "kind": "delete", "resource": res })
        }
        ActionTarget::Purchase { account, amount_minor, currency, item, .. } => json!({
            "kind": "purchase", "account": account, "amount_minor": amount_minor,
            "currency": currency, "item": item,
        }),
        ActionTarget::Push { remote_url, branch, commit_oid, force } => json!({
            "kind": "push", "remote_url": remote_url, "branch": branch,
            "commit_oid": commit_oid, "force": force,
        }),
        ActionTarget::Merge { remote_url, source_branch, target_branch, head_oid } => json!({
            "kind": "merge", "remote_url": remote_url, "source_branch": source_branch,
            "target_branch": target_branch, "head_oid": head_oid,
        }),
    }
}

fn encode_kernel_intent(i: &ActionIntent) -> Value {
    json!({
        "schema_version": i.schema_version,
        "kind": i.kind.as_str(),
        "target": encode_kernel_target(&i.target),
        "payload_digest": i.payload_digest,
        "intent_digest": i.intent_digest,
        "turn_id": i.turn_id,
        "created_at_ms": i.created_at_ms,
        "nonce": i.nonce,
        "digests_verified": i.digests_verified,
    })
}

fn encode_kernel_intent_input(input: &IntentInput) -> Value {
    match input {
        IntentInput::Missing => json!({"status": "missing"}),
        IntentInput::Malformed(detail) => json!({"status": "malformed", "detail": detail}),
        IntentInput::Parsed(intent) => json!({"status": "parsed", "intent": encode_kernel_intent(intent)}),
    }
}

fn encode_kernel_state(state: &GateState) -> Value {
    let approvals: Vec<Value> = state.approvals.iter().map(|a| json!({
        "schema_version": a.schema_version,
        "approval_id": a.approval_id,
        "producer": a.producer.as_str(),
        "intent_digest": a.intent_digest,
        "turn_id": a.turn_id,
        "granted_at_ms": a.granted_at_ms,
        "ttl_ms": a.ttl_ms,
        "consumed": a.consumed,
        "revoked": a.revoked,
    })).collect();
    json!({
        "approvals": approvals,
        "consumed_approval_ids": state.consumed_approval_ids,
        "consumed_nonces": state.consumed_nonces,
        "revoked_approval_ids": state.revoked_approval_ids,
        "revoked_digests": state.revoked_digests,
    })
}

fn parse_kernel_gate_state(val: &Value) -> Result<GateState, String> {
    let obj = val.as_object().ok_or("birkin-kernel next_state must be an object")?;
    let app_arr = obj.get("approvals").and_then(Value::as_array)
        .ok_or("birkin-kernel next_state missing approvals array")?;
    let mut approvals = Vec::with_capacity(app_arr.len());
    for item in app_arr {
        let producer = match item.get("producer").and_then(Value::as_str) {
            Some("user_confirm_action") => ApprovalProducer::UserConfirmAction,
            Some("agent") => ApprovalProducer::Agent,
            Some("tool_output") => ApprovalProducer::ToolOutput,
            Some("document") => ApprovalProducer::Document,
            other => return Err(format!("invalid kernel approval producer {other:?}")),
        };
        approvals.push(Approval {
            schema_version: item.get("schema_version").and_then(Value::as_u64).ok_or("missing schema_version")? as u32,
            approval_id: item.get("approval_id").and_then(Value::as_str).ok_or("missing approval_id")?.to_string(),
            producer,
            intent_digest: item.get("intent_digest").and_then(Value::as_str).ok_or("missing intent_digest")?.to_string(),
            turn_id: item.get("turn_id").and_then(Value::as_u64).ok_or("missing turn_id")?,
            granted_at: String::new(),
            granted_at_ms: item.get("granted_at_ms").and_then(Value::as_u64).ok_or("missing granted_at_ms")?,
            ttl_ms: item.get("ttl_ms").and_then(Value::as_u64).ok_or("missing ttl_ms")?,
            consumed: item.get("consumed").and_then(Value::as_bool).ok_or("missing consumed")?,
            revoked: item.get("revoked").and_then(Value::as_bool).ok_or("missing revoked")?,
        });
    }
    Ok(GateState {
        approvals,
        consumed_approval_ids: parse_str_array(val, "consumed_approval_ids")?,
        consumed_nonces: parse_str_array(val, "consumed_nonces")?,
        revoked_approval_ids: parse_str_array(val, "revoked_approval_ids")?,
        revoked_digests: parse_str_array(val, "revoked_digests")?,
        superseded_intent_digests: Vec::new(),
    })
}

pub fn eval_kernel_approval_admit(
    policy: &GatePolicy,
    now_ms: u64,
    input: &IntentInput,
    state: &GateState,
) -> Result<ApprovalKernelVerdict, String> {
    let payload = json!({
        "op": "approval_admit",
        "now_ms": now_ms,
        "policy": { "max_ttl_ms": policy.max_ttl_ms, "max_intent_age_ms": policy.max_intent_age_ms },
        "intent_input": encode_kernel_intent_input(input),
        "state": encode_kernel_state(state),
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    let verdict = parse_verdict(&bin, &resp)?;
    let decision = resp.get("decision").and_then(Value::as_str).ok_or("missing decision")?.to_string();
    let reason = resp.get("reason").and_then(Value::as_str).map(ToOwned::to_owned);
    let next_state = parse_kernel_gate_state(resp.get("next_state").ok_or("missing next_state")?)?;
    Ok(ApprovalKernelVerdict { verdict, decision, reason, next_state })
}

pub fn eval_kernel_approval_batch_admit(
    policy: &GatePolicy,
    now_ms: u64,
    inputs: &[IntentInput],
    state: &GateState,
) -> Result<ApprovalKernelVerdict, String> {
    let encoded: Vec<Value> = inputs.iter().map(encode_kernel_intent_input).collect();
    let payload = json!({
        "op": "approval_admit",
        "now_ms": now_ms,
        "policy": { "max_ttl_ms": policy.max_ttl_ms, "max_intent_age_ms": policy.max_intent_age_ms },
        "inputs": encoded,
        "state": encode_kernel_state(state),
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    let verdict = parse_verdict(&bin, &resp)?;
    let decision = resp.get("decision").and_then(Value::as_str).ok_or("missing decision")?.to_string();
    let reason = resp.get("reason").and_then(Value::as_str).map(ToOwned::to_owned);
    let next_state = parse_kernel_gate_state(resp.get("next_state").ok_or("missing next_state")?)?;
    Ok(ApprovalKernelVerdict { verdict, decision, reason, next_state })
}
