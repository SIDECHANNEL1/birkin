//! CLI handler for `birkin unit evaluate` — post-execution replay, tree-binding,
//! review-obligation enforcement, and convergence verification (Layer 5 `cli`).

use crate::constants::{EXIT_PASS, EXIT_STATIC};
use crate::fanout_io::AcquiredCanonicalPlan;
use crate::lean_certify::{attach_attestation, CertificationOutcome};
use crate::contracts::plan::parse_plan_document_str;
use crate::unit_convergence::{
    certify_unit_convergence, evaluate_unit_convergence, resolve_certified_verdict,
    ChecksManifest, UnitEvaluateOptions, WorkerHandoffDocument,
};
use crate::cli::workflow::{
    emit_output, emit_tool_error, format_findings, load_workflow_repo, record_workflow_receipt,
    workflow_finding, WorkflowRepoArgs,
};
use crate::workflow_models::{ActiveUnitRecord, REVIEW_CLOSURE_RECEIPT_COMMAND};
use clap::Args;
use serde_json::{json, Map};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Args, Debug, Clone)]
pub struct UnitEvaluateArgs {
    #[arg(long)]
    pub plan: PathBuf,
    #[arg(long)]
    pub task: String,
    #[arg(long)]
    pub handoff: PathBuf,
    #[arg(long)]
    pub checks: Option<PathBuf>,
    #[arg(long)]
    pub history: Option<PathBuf>,
    #[arg(long)]
    pub active_units: Option<PathBuf>,
    #[arg(long)]
    pub staged: bool,
    #[arg(long = "path")]
    pub paths: Vec<String>,
    #[arg(long = "no-replay")]
    pub no_replay: bool,
    #[arg(long = "required-receipt")]
    pub required_receipts: Vec<String>,
    #[arg(long = "max-attempts", default_value_t = 3)]
    pub max_attempts: usize,
    #[arg(long = "require-review")]
    pub require_review: bool,
    #[arg(long = "review-receipt", default_value = REVIEW_CLOSURE_RECEIPT_COMMAND)]
    pub review_receipt: String,
    #[arg(long = "worker-identity")]
    pub worker_identity: Option<String>,
    #[arg(long = "allow-check-set-change")]
    pub allow_check_set_change: bool,
    #[arg(long = "no-record-history")]
    pub no_record_history: bool,
    #[command(flatten)]
    pub common: WorkflowRepoArgs,
}

fn read_typed_json<T: serde::de::DeserializeOwned>(path: &Path, label: &str) -> Result<T, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading {label} {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("Invalid {label} JSON in {}: {e}", path.display()))
}

pub fn handle_unit_evaluate(args: UnitEvaluateArgs) -> i32 {
    let t0 = Instant::now();
    let (repo_root, spec, _) = match load_workflow_repo(&args.common.repo, args.common.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };
    let (acq_plan, raw_plan) = match AcquiredCanonicalPlan::capture_and_read(&repo_root, &args.plan) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };
    let plan_doc = match parse_plan_document_str(&raw_plan, &acq_plan.canonical_plan_path) {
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
    let handoff: WorkerHandoffDocument = match read_typed_json(&args.handoff, "worker handoff") {
        Ok(d) => d,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };
    let explicit_checks: Option<ChecksManifest> = match &args.checks {
        Some(p) => match read_typed_json(p, "checks manifest") {
            Ok(m) => Some(m),
            Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
        },
        None => None,
    };
    let active_units: Vec<ActiveUnitRecord> = match &args.active_units {
        Some(p) => match read_typed_json(p, "active units") {
            Ok(u) => u,
            Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
        },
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
            match certify_unit_convergence(&outcome.kernel_request, args.common.emit_proof.as_deref()) {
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
    let history_path_str = outcome.history_commit.history_path().to_string_lossy().into_owned();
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
    meta.insert("plan".into(), json!(acq_plan.canonical_plan_display));
    meta.insert("repo_key".into(), json!(acq_plan.repo_key));
    meta.insert("plan_key".into(), json!(acq_plan.plan_key));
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
        "command": "unit-evaluate", "project": spec.project.name, "repo": repo_root.to_string_lossy(),
        "task": args.task, "status": if admitted { "PASS" } else { "FAIL" },
        "exit_code": exit_code, "duration_ms": dur_ms as u64, "admitted": admitted,
        "next_action": final_next_action, "kernel_next_action": kernel_next_action,
        "stalled": outcome.kernel_verdict.stalled, "attempt": outcome.kernel_request.attempt,
        "max_attempts": outcome.kernel_request.max_attempts, "history_path": history_path_str,
        "check_set_sha256": outcome.check_set_sha256, "reasons": reasons,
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
        "kernel_request": outcome.kernel_request, "findings": findings,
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
        spec.project.name, args.task, outcome.kernel_request.attempt, outcome.kernel_request.max_attempts,
        if admitted { "PASS" } else { "FAIL" }, final_next_action, outcome.kernel_verdict.stalled,
        outcome.claim_mismatches.len(),
    )];
    lines.extend(format_findings(&findings));
    emit_output(&report, args.common.as_json, &lines.join("\n"));
    exit_code
}
