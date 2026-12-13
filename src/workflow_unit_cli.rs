//! CLI handlers for `birkin unit admit` and `birkin unit evaluate` — pre-spawn
//! fan-out/authority admission and zero-trust worker convergence gates.

use crate::authority_contract::verify_dispatch_checked;
use crate::config_utils::load_policy;
use crate::constants::{EXIT_PASS, EXIT_STATIC};
use crate::fanout_contract::{
    canonicalize_model_slug, certify_unit_admit_triple, evaluate_plan_fanout_admission,
};
use crate::lean_certify::{attach_attestation, CertificationOutcome};
use crate::plan_contract::{
    load_plan_document, load_plan_document_with_cards, verify_plan_dispatch_checked,
};
use crate::unit_convergence::{
    certify_unit_convergence, evaluate_unit_convergence, resolve_certified_verdict,
    ChecksManifest, UnitEvaluateOptions, WorkerHandoffDocument,
};
use crate::workflow_cli::{
    emit_output, emit_tool_error, format_findings, load_workflow_repo, record_workflow_receipt,
    workflow_finding, WorkflowRepoArgs,
};
use crate::workflow_models::{
    ActiveUnitRecord, AgentRole, ApprovalTier, DispatchManifest, REVIEW_CLOSURE_RECEIPT_COMMAND,
};
use clap::Args;
use serde_json::{json, Map};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

const ADMISSION_REVIEW_BOUNDARY: &str = "Initial admission verifies pre-spawn plan, authority, concurrency, and Kanban verifier preconditions only; a passed initial admission never proves completed review.";

#[derive(Args, Debug, Clone)]
pub struct UnitAdmitArgs {
    #[arg(long)] pub plan: PathBuf,
    #[arg(long)] pub task: String,
    #[arg(long)] pub role: String,
    #[arg(long)] pub tier: String,
    #[arg(long)] pub explicit_f: bool,
    #[arg(long)] pub model: Option<String>,
    #[arg(long)] pub runtime: Option<String>,
    #[arg(long)] pub implementer_model: Option<String>,
    #[arg(long)] pub implementer_runtime: Option<String>,
    #[arg(long = "forbidden-model")] pub forbidden_models: Vec<String>,
    #[arg(long)] pub policy: Option<PathBuf>,
    #[arg(long, default_value_t = 0)] pub retries: u32,
    #[arg(long)] pub refusal: bool,
    #[arg(long)] pub prev_tier: Option<String>,
    #[command(flatten)] pub common: WorkflowRepoArgs,
}

pub fn handle_unit_admit(args: UnitAdmitArgs) -> i32 {
    let t0 = Instant::now();
    let role = match AgentRole::parse_str(&args.role) {
        Ok(r) => r,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let tier = match ApprovalTier::parse_str(&args.tier) {
        Ok(t) => t,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let prev_tier = match args.prev_tier.as_deref() {
        Some(raw) => match ApprovalTier::parse_str(raw) {
            Ok(t) => t,
            Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
        },
        None => ApprovalTier::R,
    };
    let (repo_root, spec, _) = match load_workflow_repo(&args.common.repo, args.common.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let (doc, card_ids) = match load_plan_document_with_cards(&args.plan) {
        Ok(d) => d,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let policy_denylist = match args.policy.as_deref() {
        Some(p) => match load_policy(p) {
            Ok(pol) => pol.fallback_providers.forbidden_patterns,
            Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
        },
        None => Vec::new(),
    };
    let manifest = DispatchManifest {
        role, requested_tier: tier, explicit_f_auth: args.explicit_f, is_refusal_retry: args.refusal,
        prev_tier, retries_after_first: args.retries, model: args.model, runtime: args.runtime,
        implementer_model: args.implementer_model, implementer_runtime: args.implementer_runtime,
        forbidden_model_patterns: args.forbidden_models,
    };
    let (plan_kreq, plan_admitted, plan_reasons) = match verify_plan_dispatch_checked(&doc, &args.task) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let (auth_kreq, auth_verdict) = match verify_dispatch_checked(&manifest, &policy_denylist) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let fanout_outcome = match evaluate_plan_fanout_admission(
        &repo_root, &spec, &args.plan, &doc, &card_ids, &args.task, role,
        manifest.model.as_deref(), manifest.runtime.as_deref(),
        args.common.no_receipt,
    ) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let authority_admitted = auth_verdict.admitted;
    let fanout_admitted = fanout_outcome.kernel_verdict.verdict.admitted;
    let require_review = fanout_outcome.kernel_verdict.require_review_on_evaluate
        || fanout_outcome.latched_from_prior_wave;
    let cert = if args.common.certify || args.common.emit_proof.is_some() {
        match certify_unit_admit_triple(
            &plan_kreq, &auth_kreq, &fanout_outcome.kernel_request, args.common.emit_proof.as_deref(),
        ) {
            Ok(c) => Some(c),
            Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
        }
    } else {
        None
    };
    let mut admitted = plan_admitted && authority_admitted && fanout_admitted
        && cert.as_ref().is_none_or(|c| c.certified);
    let plan_str = args.plan.to_string_lossy().into_owned();
    let (mut errors, mut findings) = (Vec::new(), Vec::new());
    for r in plan_reasons {
        findings.push(workflow_finding("UNIT_PLAN_DISPATCH_DENIED", Some(plan_str.clone()), r.clone(), "Resolve plan blockers, prerequisites, or plan-only intent before dispatch."));
        errors.push(r);
    }
    if !authority_admitted {
        let reason = auth_verdict.reasons.join("; ");
        findings.push(workflow_finding("UNIT_AUTHORITY_DENIED", Some(plan_str.clone()), reason.clone(), "Adjust role, tier, retry count, model policy, or reviewer independence."));
        errors.push(reason);
    }
    if !fanout_admitted {
        for reason in &fanout_outcome.kernel_verdict.verdict.reasons {
            findings.push(workflow_finding("UNIT_FANOUT_DENIED", Some(plan_str.clone()), reason.clone(), "Configure verified Kanban card links and 2..=4 worker verifier groups with an independently pinned model, and keep receipt recording enabled."));
            errors.push(reason.clone());
        }
    }
    let mut exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };
    let dur_ms = t0.elapsed().as_millis();
    let mut meta = Map::new();
    meta.insert("plan".into(), json!(plan_str));
    meta.insert("repo_key".into(), json!(fanout_outcome.repo_key));
    meta.insert("plan_key".into(), json!(fanout_outcome.plan_key));
    meta.insert("task".into(), json!(args.task));
    meta.insert("role".into(), json!(role.as_str()));
    meta.insert("tier".into(), json!(tier.as_str()));
    let cli_wid = match (
        crate::fanout_contract::canonicalize_runtime_slug(manifest.runtime.as_deref()),
        canonicalize_model_slug(manifest.model.as_deref()),
    ) {
        (Some(r), Some(m)) => Some(format!("{r}:{m}")),
        (Some(r), None) => Some(r),
        (None, Some(m)) => Some(m),
        (None, None) => None,
    };
    let eff_wid = fanout_outcome
        .wave_worker_identities
        .get(&args.task)
        .cloned()
        .or(cli_wid);
    if let Some(wid) = eff_wid { meta.insert("worker_identity".into(), json!(wid)); }
    if let Some(wmod) = fanout_outcome
        .wave_worker_models
        .get(&args.task)
        .cloned()
        .or_else(|| canonicalize_model_slug(manifest.model.as_deref()))
    {
        meta.insert("worker_model".into(), json!(wmod));
    }
    if let Some(vid) = fanout_outcome.wave_verifier_ids.get(&args.task) {
        meta.insert("assigned_verifier_id".into(), json!(vid));
    }
    if let Some(vmod) = fanout_outcome.wave_verifier_models.get(&args.task) {
        meta.insert("assigned_verifier_model".into(), json!(vmod));
    }
    meta.insert("admitted".into(), json!(admitted));
    meta.insert("plan_admitted".into(), json!(plan_admitted));
    meta.insert("authority_admitted".into(), json!(authority_admitted));
    meta.insert("fanout_admitted".into(), json!(fanout_admitted));
    meta.insert("require_review_on_evaluate".into(), json!(require_review));
    meta.insert("initial_admission_proves_review".into(), json!(false));
    meta.insert("wave_worker_ids".into(), json!(fanout_outcome.kernel_request.wave_worker_ids));
    if !fanout_outcome.wave_worker_identities.is_empty() {
        meta.insert("wave_worker_identities".into(), json!(fanout_outcome.wave_worker_identities));
    }
    if !fanout_outcome.wave_worker_models.is_empty() {
        meta.insert("wave_worker_models".into(), json!(fanout_outcome.wave_worker_models));
    }
    if !fanout_outcome.wave_verifier_ids.is_empty() {
        meta.insert("wave_verifier_ids".into(), json!(fanout_outcome.wave_verifier_ids));
    }
    if !fanout_outcome.wave_verifier_models.is_empty() {
        meta.insert("wave_verifier_models".into(), json!(fanout_outcome.wave_verifier_models));
    }
    let mut report = json!({
        "command": "unit-admit", "project": spec.project.name, "repo": repo_root.to_string_lossy(),
        "plan": plan_str, "task": args.task, "role": role.as_str(), "tier": tier.as_str(),
        "status": if admitted { "PASS" } else { "FAIL" }, "exit_code": exit_code,
        "duration_ms": dur_ms as u64, "admitted": admitted, "plan_admitted": plan_admitted,
        "authority_admitted": authority_admitted, "fanout_admitted": fanout_admitted,
        "require_review_on_evaluate": require_review,
        "initial_admission_proves_review": false,
        "admission_boundary": ADMISSION_REVIEW_BOUNDARY,
        "wave_worker_ids": fanout_outcome.kernel_request.wave_worker_ids,
        "errors": errors, "findings": findings,
        "contract_enabled": spec.workflow.contract_enabled("authority"),
    });
    attach_attestation(&mut meta, &mut report, cert.as_ref());
    let (receipt_sha, receipt_error) = record_workflow_receipt(
        &repo_root, &spec, "unit-admit", &args.common.surface, args.common.no_receipt,
        exit_code, dur_ms, &findings, std::slice::from_ref(&plan_str), meta,
    );
    if admitted && require_review && (receipt_sha.is_none() || receipt_error.is_some()) {
        admitted = false;
        exit_code = EXIT_STATIC;
        let msg = format!(
            "[FANOUT_OBLIGATION_UNPERSISTED] Durable receipt ledger write failed for 3+ worker wave ({}); refusing silent review-obligation bypass.",
            receipt_error.as_deref().unwrap_or("no receipt recorded")
        );
        findings.push(workflow_finding("UNIT_FANOUT_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure repository is a readable Git tree and receipt ledger path is writable."));
        errors.push(msg);
        report["status"] = json!("FAIL");
        report["admitted"] = json!(false);
        report["exit_code"] = json!(exit_code);
        report["errors"] = json!(errors);
        report["findings"] = json!(findings);
    }
    report["receipt_sha256"] = json!(receipt_sha);
    report["receipt_error"] = json!(receipt_error);
    let mut lines = vec![format!(
        "birkin unit admit ({}): task={} role={} tier={} wave={} require_review={} initial_admission_proves_review=false status={} errors={} ({dur_ms}ms)",
        spec.project.name, args.task, role.as_str(), tier.as_str(),
        fanout_outcome.kernel_request.wave_worker_ids.len(), require_review,
        if admitted { "PASS" } else { "FAIL" }, errors.len()
    )];
    lines.extend(format_findings(&findings));
    emit_output(&report, args.common.as_json, &lines.join("\n"));
    exit_code
}

#[derive(Args, Debug, Clone)]
pub struct UnitEvaluateArgs {
    /// Path to plan.json
    #[arg(long)]
    pub plan: PathBuf,
    /// Task ID in plan.json
    #[arg(long)]
    pub task: String,
    /// Path to worker handoff claims JSON (treated as untrusted input)
    #[arg(long)]
    pub handoff: PathBuf,
    /// Optional explicit check definitions manifest JSON (id, kind, command, pass_condition, boundary)
    #[arg(long)]
    pub checks: Option<PathBuf>,
    /// Optional orchestrator-owned attempt history JSONL path (defaults to ~/.birkin/ledger/unit-history/<repo-slug>.jsonl)
    #[arg(long)]
    pub history: Option<PathBuf>,
    /// Optional active units JSON file for concurrent write-disjointness checks
    #[arg(long)]
    pub active_units: Option<PathBuf>,
    /// Require staged changes to match full working tree (fails closed if unstaged/untracked changes exist)
    #[arg(long)]
    pub staged: bool,
    /// Optional additional diagnostic paths to verify alongside full Git working-tree discovery
    #[arg(long = "path")]
    pub paths: Vec<String>,
    /// Skip live command replay (requires per-check receipt_command backed by verified ledger receipts)
    #[arg(long = "no-replay")]
    pub no_replay: bool,
    /// Additional required receipt command(s) when using --no-replay
    #[arg(long = "required-receipt")]
    pub required_receipts: Vec<String>,
    /// Hard attempt budget before forcing stop_escalate (default: 3)
    #[arg(long = "max-attempts", default_value_t = 3)]
    pub max_attempts: usize,
    /// Require an independent review receipt bound to the live tree digest with distinct trusted identities
    #[arg(long = "require-review")]
    pub require_review: bool,
    /// Receipt command name required for independent review (defaults to review-closure-verify)
    #[arg(long = "review-receipt", default_value = REVIEW_CLOSURE_RECEIPT_COMMAND)]
    pub review_receipt: String,
    /// Orchestrator-supplied trusted worker identity for independent review checks (falls back to unit-admit receipt)
    #[arg(long = "worker-identity")]
    pub worker_identity: Option<String>,
    /// Explicitly authorize a changed verification check set across attempts (never resets attempt budget)
    #[arg(long = "allow-check-set-change")]
    pub allow_check_set_change: bool,
    /// Evaluate without appending to history
    #[arg(long = "no-record-history")]
    pub no_record_history: bool,
    #[command(flatten)]
    pub common: WorkflowRepoArgs,
}

pub fn handle_unit_evaluate(args: UnitEvaluateArgs) -> i32 {
    let t0 = Instant::now();
    let (repo_root, spec, _) = match load_workflow_repo(&args.common.repo, args.common.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };
    let plan_doc = match load_plan_document(&args.plan) {
        Ok(d) => d,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };
    let Some(task) = plan_doc.tasks.iter().find(|t| t.id == args.task) else {
        return emit_tool_error(
            "unit-evaluate",
            &format!("Task '{}' not found in {}", args.task, args.plan.display()),
            args.common.as_json,
        );
    };
    let handoff_raw = match fs::read_to_string(&args.handoff) {
        Ok(s) => s,
        Err(e) => {
            return emit_tool_error(
                "unit-evaluate",
                &format!("Failed reading worker handoff {}: {e}", args.handoff.display()),
                args.common.as_json,
            )
        }
    };
    let handoff: WorkerHandoffDocument = match serde_json::from_str(&handoff_raw) {
        Ok(d) => d,
        Err(e) => {
            return emit_tool_error(
                "unit-evaluate",
                &format!("Invalid worker handoff JSON in {}: {e}", args.handoff.display()),
                args.common.as_json,
            )
        }
    };
    let explicit_checks: Option<ChecksManifest> = match &args.checks {
        Some(p) => {
            let raw = match fs::read_to_string(p) {
                Ok(s) => s,
                Err(e) => {
                    return emit_tool_error(
                        "unit-evaluate",
                        &format!("Failed reading checks manifest {}: {e}", p.display()),
                        args.common.as_json,
                    )
                }
            };
            match serde_json::from_str(&raw) {
                Ok(m) => Some(m),
                Err(e) => {
                    return emit_tool_error(
                        "unit-evaluate",
                        &format!("Invalid checks manifest JSON in {}: {e}", p.display()),
                        args.common.as_json,
                    )
                }
            }
        }
        None => None,
    };
    let active_units: Vec<ActiveUnitRecord> = match &args.active_units {
        Some(p) => {
            let raw = match fs::read_to_string(p) {
                Ok(s) => s,
                Err(e) => {
                    return emit_tool_error(
                        "unit-evaluate",
                        &format!("Failed reading active units {}: {e}", p.display()),
                        args.common.as_json,
                    )
                }
            };
            match serde_json::from_str(&raw) {
                Ok(u) => u,
                Err(e) => {
                    return emit_tool_error(
                        "unit-evaluate",
                        &format!("Invalid active units JSON in {}: {e}", p.display()),
                        args.common.as_json,
                    )
                }
            }
        }
        None => Vec::new(),
    };

    let opts = UnitEvaluateOptions {
        staged: args.staged,
        explicit_paths: args.paths.clone(),
        replay: !args.no_replay,
        required_receipts: args.required_receipts.clone(),
        max_attempts: args.max_attempts,
        require_review: args.require_review,
        review_receipt_command: args.review_receipt.clone(),
        worker_identity: args.worker_identity.clone(),
        plan_path: Some(args.plan.clone()),
        allow_check_set_change: args.allow_check_set_change,
        record_history: !args.no_record_history,
    };

    let outcome = match evaluate_unit_convergence(
        &repo_root,
        &spec,
        task,
        &handoff,
        explicit_checks.as_ref(),
        &active_units,
        args.history.as_deref(),
        &opts,
    ) {
        Ok(o) => o,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };

    let cert: Option<CertificationOutcome> =
        if args.common.certify || args.common.emit_proof.is_some() {
            match certify_unit_convergence(
                &outcome.kernel_request,
                args.common.emit_proof.as_deref(),
            ) {
                Ok(c) => Some(c),
                Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
            }
        } else {
            None
        };

    let kernel_next_action = outcome.kernel_verdict.next_action.clone();
    let (admitted, final_next_action, cert_reason) = resolve_certified_verdict(
        outcome.kernel_verdict.verdict.admitted,
        &kernel_next_action,
        outcome.kernel_request.attempt,
        outcome.kernel_request.max_attempts,
        cert.as_ref(),
    );

    let history_path_str = outcome
        .history_commit
        .history_path()
        .to_string_lossy()
        .into_owned();
    if let Err(e) = outcome.history_commit.commit(admitted, &final_next_action) {
        return emit_tool_error("unit-evaluate", &e, args.common.as_json);
    }

    let handoff_str = args.handoff.to_string_lossy().into_owned();
    let mut reasons = outcome.kernel_verdict.verdict.reasons.clone();
    let mut findings = Vec::new();
    for reason in &outcome.kernel_verdict.verdict.reasons {
        findings.push(workflow_finding(
            "UNIT_CONVERGENCE_REJECTED",
            Some(handoff_str.clone()),
            reason.clone(),
            "Follow next_action (pivot_diagnose on stall/repeat/claim mismatch, backoff_infra on infra failure, or stop_escalate when budget is exhausted).",
        ));
    }
    if let Some(msg) = cert_reason {
        reasons.push(msg.clone());
        findings.push(workflow_finding(
            "UNIT_CERTIFICATION_FAILED",
            Some(handoff_str.clone()),
            msg,
            "Inspect Lean 4 certificate output and #print axioms audit before retrying admission.",
        ));
    }

    let exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };
    let dur_ms = t0.elapsed().as_millis();
    let mut meta = Map::new();
    meta.insert("task".into(), json!(args.task));
    meta.insert("attempt".into(), json!(outcome.kernel_request.attempt));
    meta.insert("max_attempts".into(), json!(outcome.kernel_request.max_attempts));
    meta.insert("next_action".into(), json!(final_next_action));
    meta.insert("kernel_next_action".into(), json!(kernel_next_action));
    meta.insert("stalled".into(), json!(outcome.kernel_verdict.stalled));
    meta.insert("admitted".into(), json!(admitted));
    meta.insert("check_set_sha256".into(), json!(outcome.check_set_sha256));
    meta.insert("failure_signature".into(), json!(outcome.failure_signature));

    let mut report = json!({
        "command": "unit-evaluate",
        "project": spec.project.name,
        "repo": repo_root.to_string_lossy(),
        "task": args.task,
        "status": if admitted { "PASS" } else { "FAIL" },
        "exit_code": exit_code,
        "duration_ms": dur_ms as u64,
        "admitted": admitted,
        "next_action": final_next_action,
        "kernel_next_action": kernel_next_action,
        "stalled": outcome.kernel_verdict.stalled,
        "attempt": outcome.kernel_request.attempt,
        "max_attempts": outcome.kernel_request.max_attempts,
        "history_path": history_path_str,
        "check_set_sha256": outcome.check_set_sha256,
        "reasons": reasons,
        "proof_definition": outcome.proof_definition,
        "independent_observations": {
            "live_tree_digest": outcome.live_tree_digest,
            "post_replay_tree_digest": outcome.post_replay_tree_digest,
            "worker_claimed_tree_digest": handoff.claimed_tree_digest,
            "observed_changed_files": outcome.observed_changed_files,
            "scope_findings": outcome.scope_findings,
            "replayed_checks": outcome.replayed_checks,
            "claim_mismatches": outcome.claim_mismatches,
            "failure_signature": outcome.failure_signature,
            "trusted_worker_identity": outcome.trusted_worker_identity,
            "trusted_reviewer_identity": outcome.trusted_reviewer_identity,
        },
        "kernel_request": outcome.kernel_request,
        "findings": findings,
    });
    attach_attestation(&mut meta, &mut report, cert.as_ref());
    let (receipt_sha, receipt_error) = record_workflow_receipt(
        &repo_root,
        &spec,
        "unit-evaluate",
        &args.common.surface,
        args.common.no_receipt,
        exit_code,
        dur_ms,
        &findings,
        std::slice::from_ref(&handoff_str),
        meta,
    );
    report["receipt_sha256"] = json!(receipt_sha);
    report["receipt_error"] = json!(receipt_error);

    let mut lines = vec![format!(
        "birkin unit evaluate ({}): task={} attempt={}/{} status={} next_action={} stalled={} mismatches={} ({dur_ms}ms)",
        spec.project.name,
        args.task,
        outcome.kernel_request.attempt,
        outcome.kernel_request.max_attempts,
        if admitted { "PASS" } else { "FAIL" },
        final_next_action,
        outcome.kernel_verdict.stalled,
        outcome.claim_mismatches.len(),
    )];
    lines.extend(format_findings(&findings));
    emit_output(&report, args.common.as_json, &lines.join("\n"));
    exit_code
}
