//! Capability-adapter boundary and fail-closed bypass detector (Layer 4 `engines`).
//!
//! # Capability-Adapter Contract
//! The ONLY supported way to execute an external side effect (`send`, `submit`,
//! `post`, `delete`, `purchase`, `push`, `merge`) is through this boundary:
//! 1. Construct `ActionIntent` deterministically from the actual execution arguments
//!    (`recipient`, `url`, `branch`, `commit_oid`, `amount_minor`, `payload`, etc.).
//! 2. Call `decide` (via `evaluate_decoded_request` / locked `DurableApprovalState`)
//!    BEFORE executing the side effect.
//! 3. On `Decision::Admit`, persist an `AdapterReceipt` bound to `(intent_digest,
//!    approval_id, nonce, payload_digest)` and invoke the executor closure.
//! 4. On `Decision::Reject(reason)`, refuse execution without invoking the closure.
//!
//! # Bypass Observability Boundaries (SHP-69)
//! What Birkin CAN observe locally / via repository hooks:
//! - Tracked file deletions in the Git index / working tree (`DeleteTarget::FilePath`)
//!   during `birkin check` and `birkin hook pre-commit` when `approval_gate.enabled` is true.
//! - Outbound `git push` updates (`ActionKind::Push`) in `birkin hook pre-push`.
//! - Merged PR head commits (`ActionKind::Merge`) when reported by `loop_github` / delivery.
//! - Structured `ObservedExternalEffect` streams supplied to `detect_bypassed_effects`
//!   or `birkin approval-gate --detect-bypasses <file>`.
//!
//! What Birkin CANNOT observe directly without host runtime telemetry:
//! - Out-of-band network requests or side effects performed directly by external tools,
//!   shell commands (`curl`, `sendmail`, `gh`), or MCP servers (`send`, `submit`, `post`,
//!   `purchase`, remote/account `delete`, and unhooked `push`/`merge`) outside Birkin's
//!   hook/adapter process boundary unless the host runtime emits `ObservedExternalEffect`s.

use crate::approval_models::{
    ActionIntent, ActionKind, ActionTarget, AdapterReceipt, Approval, ApprovalRevocation,
    CanonicalJsonValue, Decision, DeleteTarget, DurableApprovalState, GatePolicy, GateState,
    IntentInput, ObservedExternalEffect, RejectReason, APPROVAL_SCHEMA_VERSION,
};
use crate::config_utils::sha256_hex;
use crate::contracts::approval::{
    apply_revocation, build_signed_intent, decide, digest_bytes_hex,
};
use crate::contracts::approval_state::{
    gate_state_from_durable, load_durable_state_from_path, resolve_approval_state_path,
    sync_durable_from_gate_state, with_locked_approval_state,
};
use crate::fanout_io::parse_json_no_duplicate_keys;
use crate::project_models::{ProjectFinding, ProjectSpec};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct AdapterExecutionArgs {
    pub target: ActionTarget,
    pub payload: CanonicalJsonValue,
    pub turn_id: u64,
    pub created_at: String,
    pub nonce: String,
    pub actor: String,
}

#[derive(Debug, Clone)]
pub struct AdapterOutcome<T> {
    pub intent: ActionIntent,
    pub receipt: Option<AdapterReceipt>,
    pub output: T,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    InvalidIntent(String),
    Rejected {
        reason: RejectReason,
        intent_digest: String,
    },
    ExecutorFailed(String),
    StateError(String),
}

impl AdapterError {
    pub fn reason(&self) -> Option<RejectReason> {
        match self {
            Self::Rejected { reason, .. } => Some(*reason),
            _ => None,
        }
    }
}

/// Execute an external side effect strictly through the approval gate boundary.
/// Constructs `ActionIntent` from `args`, evaluates `decide` (updating locked durable
/// state when `state_path` is provided), writes an `AdapterReceipt` on `Admit`, and
/// only then runs `executor`. Never executes on `Reject`.
#[allow(clippy::too_many_arguments)]
pub fn execute_guarded_effect<F, T>(
    policy: &GatePolicy,
    args: &AdapterExecutionArgs,
    approvals: &[Approval],
    revocations: &[ApprovalRevocation],
    now_ms: u64,
    state_path: Option<&Path>,
    executor: F,
) -> Result<AdapterOutcome<T>, AdapterError>
where
    F: FnOnce(&ActionIntent) -> Result<T, String>,
{
    let intent = build_signed_intent(
        args.target.clone(),
        args.payload.clone(),
        args.turn_id,
        &args.created_at,
        &args.nonce,
    )
    .map_err(AdapterError::InvalidIntent)?;

    let receipt = if let Some(sp) = state_path {
        with_locked_approval_state(sp, |durable| {
            let mut st = gate_state_from_durable(durable);
            for a in approvals {
                if !st.approvals.iter().any(|e| e.approval_id == a.approval_id) {
                    st.approvals.push(a.clone());
                }
            }
            for rev in revocations {
                apply_revocation(&mut st, rev);
            }
            match decide(policy, now_ms, &IntentInput::Parsed(intent.clone()), &st) {
                (Decision::Admit, next_st) => {
                    let receipt = build_adapter_receipt(&intent, &next_st, now_ms, &args.actor);
                    sync_durable_from_gate_state(durable, &next_st);
                    durable.adapter_receipts.push(receipt.clone());
                    Ok((Ok(receipt), true))
                }
                (Decision::Reject(reason), _) => Ok((
                    Err(AdapterError::Rejected {
                        reason,
                        intent_digest: intent.intent_digest.clone(),
                    }),
                    false,
                )),
            }
        })
        .map_err(AdapterError::StateError)??
    } else {
        let mut st = GateState {
            approvals: approvals.to_vec(),
            ..GateState::default()
        };
        for rev in revocations {
            apply_revocation(&mut st, rev);
        }
        match decide(policy, now_ms, &IntentInput::Parsed(intent.clone()), &st) {
            (Decision::Admit, next_st) => build_adapter_receipt(&intent, &next_st, now_ms, &args.actor),
            (Decision::Reject(reason), _) => {
                return Err(AdapterError::Rejected {
                    reason,
                    intent_digest: intent.intent_digest.clone(),
                });
            }
        }
    };

    let output = executor(&intent).map_err(AdapterError::ExecutorFailed)?;
    Ok(AdapterOutcome {
        intent,
        receipt: Some(receipt),
        output,
    })
}

/// Conditional adapter entrypoint respecting `spec.approval_gate.enabled`.
/// When `enabled: false`, executes without gate rejection or receipt persistence
/// (identical to `main`). When `enabled: true`, enforces `execute_guarded_effect`.
#[allow(clippy::too_many_arguments)]
pub fn execute_guarded_if_enabled<F, T>(
    spec: &ProjectSpec,
    args: &AdapterExecutionArgs,
    approvals: &[Approval],
    revocations: &[ApprovalRevocation],
    now_ms: u64,
    state_path: Option<&Path>,
    executor: F,
) -> Result<AdapterOutcome<T>, AdapterError>
where
    F: FnOnce(&ActionIntent) -> Result<T, String>,
{
    if !spec.approval_gate.enabled {
        let intent = build_signed_intent(
            args.target.clone(),
            args.payload.clone(),
            args.turn_id,
            &args.created_at,
            &args.nonce,
        )
        .map_err(AdapterError::InvalidIntent)?;
        let output = executor(&intent).map_err(AdapterError::ExecutorFailed)?;
        return Ok(AdapterOutcome {
            intent,
            receipt: None,
            output,
        });
    }
    let policy = spec.approval_gate.to_policy();
    execute_guarded_effect(&policy, args, approvals, revocations, now_ms, state_path, executor)
}

fn build_adapter_receipt(
    intent: &ActionIntent,
    admitted_state: &GateState,
    now_ms: u64,
    actor: &str,
) -> AdapterReceipt {
    let approval_id = admitted_state
        .consumed_approval_ids
        .first()
        .cloned()
        .unwrap_or_default();
    let target_key = intent.target.target_key();
    let receipt_id = format!(
        "rcpt_{}",
        &sha256_hex(
            format!(
                "{}:{}:{}:{now_ms}",
                intent.intent_digest, approval_id, intent.nonce
            )
            .as_bytes()
        )[..24]
    );
    AdapterReceipt {
        schema_version: APPROVAL_SCHEMA_VERSION,
        receipt_id,
        kind: intent.kind,
        target_key,
        intent_digest: intent.intent_digest.clone(),
        payload_digest: intent.payload_digest.clone(),
        approval_id,
        nonce: intent.nonce.clone(),
        recorded_at_ms: now_ms,
        actor: actor.to_string(),
    }
}

/// Construct canonical `CanonicalJsonValue` from raw UTF-8 JSON payload bytes.
pub fn payload_from_json_bytes(raw: &[u8]) -> Result<CanonicalJsonValue, String> {
    let text = std::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8 payload: {e}"))?;
    let val = parse_json_no_duplicate_keys(text)?;
    CanonicalJsonValue::from_serde_value(&val)
}

/// Construct canonical `CanonicalJsonValue` from raw binary payload bytes (`digest` + `byte_len`).
pub fn payload_from_raw_bytes(bytes: &[u8]) -> CanonicalJsonValue {
    let mut map = BTreeMap::new();
    map.insert("byte_len".to_string(), CanonicalJsonValue::Int(bytes.len() as i128));
    map.insert("bytes_sha256".to_string(), CanonicalJsonValue::String(digest_bytes_hex(bytes)));
    CanonicalJsonValue::Object(map)
}

fn receipt_matches_effect(receipt: &AdapterReceipt, eff: &ObservedExternalEffect) -> bool {
    if receipt.schema_version != APPROVAL_SCHEMA_VERSION
        || receipt.receipt_id.trim().is_empty()
        || receipt.approval_id.trim().is_empty()
        || receipt.nonce.trim().is_empty()
    {
        return false;
    }
    if receipt.kind != eff.kind {
        return false;
    }
    if let Some(ref dig) = eff.intent_digest {
        if &receipt.intent_digest != dig {
            return false;
        }
    }
    if receipt.target_key == eff.target_key {
        return true;
    }
    // For Git pushes, pre-push may not observe the `force` flag directly, so allow
    // matching on the canonical prefix `push:<remote>:<branch>:<oid>:force=`.
    if eff.kind == ActionKind::Push && eff.target_key.ends_with(":force=*") {
        let prefix = eff.target_key.trim_end_matches('*');
        return receipt.target_key.starts_with(prefix);
    }
    false
}

/// Fail-closed bypass detector: every observed external effect MUST match an
/// `AdapterReceipt`; an effect without a matching receipt emits an error finding.
pub fn detect_bypassed_effects(
    observed: &[ObservedExternalEffect],
    receipts: &[AdapterReceipt],
) -> Vec<ProjectFinding> {
    let mut findings = Vec::new();
    for eff in observed {
        let matched = receipts.iter().any(|r| receipt_matches_effect(r, eff));
        if !matched {
            let mut details = BTreeMap::new();
            details.insert("kind".into(), json!(eff.kind.as_str()));
            details.insert("target_key".into(), json!(eff.target_key));
            details.insert("source".into(), json!(eff.source));
            if let Some(ref dig) = eff.intent_digest {
                details.insert("intent_digest".into(), json!(dig));
            }
            findings.push(ProjectFinding {
                rule: "APPROVAL_BYPASS_DETECTED".into(),
                category: "approval_gate".into(),
                severity: "error".into(),
                file: extract_deleted_file_from_target(&eff.target_key),
                line: None,
                message: format!(
                    "External effect '{}' ({}) observed via {} without a matching capability-adapter receipt: {}",
                    eff.kind.as_str(),
                    eff.target_key,
                    eff.source,
                    eff.detail
                ),
                remediation: "Perform external side effects exclusively through the capability adapter (contracts::approval_adapter) with an admitted user Approval.".into(),
                details,
            });
        }
    }
    findings
}

fn extract_deleted_file_from_target(target_key: &str) -> Option<String> {
    target_key.strip_prefix("delete:file:").map(ToOwned::to_owned)
}

/// Observe tracked file deletions (`DeleteTarget::FilePath`) in the Git index or working tree.
pub fn observe_git_file_deletions(repo_root: &Path, staged_only: bool) -> Result<Vec<ObservedExternalEffect>, String> {
    let args: &[&str] = if staged_only {
        &["diff", "--cached", "--name-only", "-z", "--diff-filter=D"]
    } else {
        &["status", "--porcelain=v1", "-z", "--no-renames"]
    };
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(args)
        .output()
        .map_err(|e| format!("failed invoking git to observe deletions: {e}"))?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let mut effects = Vec::new();
    for entry in out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(entry);
        let rel_path = if staged_only {
            s.trim().to_string()
        } else {
            let bytes = entry;
            if bytes.len() < 4 {
                continue;
            }
            let x = bytes[0] as char;
            let y = bytes[1] as char;
            if x != 'D' && y != 'D' {
                continue;
            }
            String::from_utf8_lossy(&bytes[3..]).trim().to_string()
        };
        if rel_path.is_empty() {
            continue;
        }
        let target = ActionTarget::Delete {
            resource: DeleteTarget::FilePath { path: rel_path.clone() },
        };
        effects.push(ObservedExternalEffect {
            kind: ActionKind::Delete,
            target_key: target.target_key(),
            intent_digest: None,
            detail: format!("tracked file deleted: {rel_path}"),
            source: if staged_only { "git-staged-diff" } else { "git-working-tree" }.into(),
        });
    }
    Ok(effects)
}

/// Observe outbound `git push` updates for bypass checking in `birkin hook pre-push`.
pub fn observe_git_push_updates(
    remote_url: &str,
    updates: &[(String, String)],
) -> Vec<ObservedExternalEffect> {
    updates
        .iter()
        .filter(|(sha, branch)| !sha.is_empty() && !sha.chars().all(|c| c == '0') && !branch.is_empty())
        .map(|(sha, branch)| ObservedExternalEffect {
            kind: ActionKind::Push,
            target_key: format!("push:{remote_url}:{branch}:{sha}:force=*"),
            intent_digest: None,
            detail: format!("git push {remote_url} {branch} ({sha})"),
            source: "git-pre-push".into(),
        })
        .collect()
}

/// Audit a repository's observable local effects (`delete` in Git) when `approval_gate.enabled == true`.
/// Returns empty immediately when `approval_gate.enabled == false`.
pub fn audit_repo_observable_bypasses(
    repo_root: &Path,
    spec: &ProjectSpec,
    staged_only: bool,
) -> Vec<ProjectFinding> {
    if !spec.approval_gate.enabled {
        return Vec::new();
    }
    let observed = match observe_git_file_deletions(repo_root, staged_only) {
        Ok(v) => v,
        Err(err) => {
            return vec![ProjectFinding {
                rule: "APPROVAL_BYPASS_STATE_ERROR".into(),
                category: "approval_gate".into(),
                severity: "error".into(),
                file: None,
                line: None,
                message: format!("Failed observing Git file deletions for approval bypass audit: {err}"),
                remediation: "Ensure Git is available and repository metadata is intact.".into(),
                details: BTreeMap::new(),
            }];
        }
    };
    if observed.is_empty() {
        return Vec::new();
    }
    let state_path = match resolve_approval_state_path(repo_root, spec, None) {
        Ok(p) => p,
        Err(err) => {
            return vec![ProjectFinding {
                rule: "APPROVAL_BYPASS_STATE_ERROR".into(),
                category: "approval_gate".into(),
                severity: "error".into(),
                file: None,
                line: None,
                message: format!("Failed resolving approval state path for bypass audit: {err}"),
                remediation: "Configure a valid approval_gate.state_path or Git admin directory.".into(),
                details: BTreeMap::new(),
            }];
        }
    };
    let durable = match load_durable_state_from_path(&state_path) {
        Ok(d) => d,
        Err(err) => {
            return vec![ProjectFinding {
                rule: "APPROVAL_BYPASS_STATE_ERROR".into(),
                category: "approval_gate".into(),
                severity: "error".into(),
                file: None,
                line: None,
                message: format!("Corrupt or unreadable approval state {}: {err}", state_path.display()),
                remediation: "Repair or restore the approval state JSON ledger.".into(),
                details: BTreeMap::new(),
            }];
        }
    };
    detect_bypassed_effects(&observed, &durable.adapter_receipts)
}

/// Decode an observed-effects JSON array or `{"observed_effects": [...]}` document and
/// run `detect_bypassed_effects` against `DurableApprovalState.adapter_receipts`.
pub fn detect_bypasses_from_bytes(
    raw_observed: &[u8],
    durable: &DurableApprovalState,
) -> Result<(Vec<ObservedExternalEffect>, Vec<ProjectFinding>), String> {
    let text = std::str::from_utf8(raw_observed)
        .map_err(|e| format!("invalid UTF-8 in observed effects: {e}"))?;
    let val = parse_json_no_duplicate_keys(text)
        .map_err(|e| format!("invalid JSON in observed effects: {e}"))?;
    let arr: Vec<Value> = if let Some(a) = val.as_array() {
        a.clone()
    } else if let Some(a) = val.get("observed_effects").and_then(Value::as_array) {
        a.clone()
    } else {
        return Err("observed effects input must be a JSON array or {\"observed_effects\": [...]}".into());
    };
    let mut observed = Vec::with_capacity(arr.len());
    for item in arr {
        let eff: ObservedExternalEffect = serde_json::from_value(item)
            .map_err(|e| format!("invalid ObservedExternalEffect entry: {e}"))?;
        observed.push(eff);
    }
    let findings = detect_bypassed_effects(&observed, &durable.adapter_receipts);
    Ok((observed, findings))
}

fn resolve_push_remote_candidates(repo_root: &Path, branch: Option<&str>) -> Vec<String> {
    let run = |args: &[&str]| -> Option<String> {
        let out = Command::new("git").current_dir(repo_root).args(args).output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|s| !s.is_empty())
    };
    let remote = branch
        .and_then(|b| run(&["config", "--get", &format!("branch.{b}.pushRemote")]))
        .or_else(|| run(&["config", "--get", "remote.pushDefault"]))
        .or_else(|| branch.and_then(|b| run(&["config", "--get", &format!("branch.{b}.remote")])))
        .unwrap_or_else(|| "origin".to_string());
    let mut cands = vec![remote.clone()];
    if let Some(url) = run(&["remote", "get-url", &remote]) {
        if !cands.contains(&url) {
            cands.push(url);
        }
    }
    cands
}

/// Audit outbound `git push` updates against `AdapterReceipt`s when `approval_gate.enabled == true`.
/// Returns empty immediately when `approval_gate.enabled == false`.
pub fn audit_pre_push_bypasses(
    repo_root: &Path,
    spec: &ProjectSpec,
    updates: &[(String, String)],
) -> Vec<ProjectFinding> {
    if !spec.approval_gate.enabled || updates.is_empty() {
        return Vec::new();
    }
    let state_path = match resolve_approval_state_path(repo_root, spec, None) {
        Ok(p) => p,
        Err(err) => {
            return vec![ProjectFinding {
                rule: "APPROVAL_BYPASS_STATE_ERROR".into(),
                category: "approval_gate".into(),
                severity: "error".into(),
                file: None,
                line: None,
                message: format!("Failed resolving approval state path for pre-push bypass audit: {err}"),
                remediation: "Configure a valid approval_gate.state_path or Git admin directory.".into(),
                details: BTreeMap::new(),
            }];
        }
    };
    let durable = match load_durable_state_from_path(&state_path) {
        Ok(d) => d,
        Err(err) => {
            return vec![ProjectFinding {
                rule: "APPROVAL_BYPASS_STATE_ERROR".into(),
                category: "approval_gate".into(),
                severity: "error".into(),
                file: None,
                line: None,
                message: format!("Corrupt or unreadable approval state {}: {err}", state_path.display()),
                remediation: "Repair or restore the approval state JSON ledger.".into(),
                details: BTreeMap::new(),
            }];
        }
    };
    let mut findings = Vec::new();
    for (sha, branch) in updates {
        if sha.is_empty() || sha.chars().all(|c| c == '0') || branch.is_empty() {
            continue;
        }
        let cands = resolve_push_remote_candidates(repo_root, Some(branch.as_str()));
        let matched = cands.iter().any(|remote| {
            let obs = observe_git_push_updates(remote, &[(sha.clone(), branch.clone())]);
            detect_bypassed_effects(&obs, &durable.adapter_receipts).is_empty()
        });
        if !matched {
            let primary = cands.into_iter().next().unwrap_or_else(|| "origin".into());
            let obs = observe_git_push_updates(&primary, &[(sha.clone(), branch.clone())]);
            findings.extend(detect_bypassed_effects(&obs, &durable.adapter_receipts));
        }
    }
    findings
}
