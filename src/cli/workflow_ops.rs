//! Operational blocker-escalation and live cutover CLI handlers.

use crate::constants::{EXIT_PASS, EXIT_STATIC};
use crate::contracts::delivery::{
    evaluate_delivery_commit, evaluate_delivery_complete_with_pr_lookup, evaluate_delivery_push,
};
use crate::contracts::loop_convergence::query_github_pr_status_hybrid;
use crate::lean_certify::{attach_attestation, CertificationOutcome};
use crate::contracts::ops::{
    certify_blocker, certify_cutover, verify_blocker_admission, verify_cutover_admission,
};
use crate::cli::workflow::{
    emit_output, emit_tool_error, format_findings, load_workflow_repo, record_workflow_receipt,
    workflow_finding, WorkflowRepoArgs,
};
use crate::workflow_models::{BlockerDocument, CutoverDocument};
use clap::Subcommand;
use serde_json::{json, Map};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Subcommand, Debug)]
pub enum BlockerAction {
    /// Verify operational blocker evidence before escalating to owner
    Verify {
        /// Path to blocker.json evidence document
        evidence: PathBuf,
        #[command(flatten)]
        common: WorkflowRepoArgs,
    },
}

#[derive(Subcommand, Debug)]
pub enum CutoverAction {
    /// Verify live service cutover and config reload freshness evidence
    Verify {
        /// Path to cutover.json evidence document
        evidence: PathBuf,
        #[command(flatten)]
        common: WorkflowRepoArgs,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeliveryAction {
    /// Verify Git branch, receipt, push, and Pull Request delivery admission via Lean 4 kernel
    Verify {
        /// Delivery action stage: commit, push, or complete
        #[arg(long, default_value = "complete")]
        action: String,
        /// Optional pushed target branch names (for action=push)
        #[arg(long = "target-branch")]
        target_branches: Vec<String>,
        /// Optional explicit birkin-policy.yaml path
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Skip live remote/GitHub PR lookups (offline check only)
        #[arg(long)]
        offline: bool,
        #[command(flatten)]
        common: WorkflowRepoArgs,
    },
}

pub fn handle_blocker_verify(evidence_path: &Path, common: &WorkflowRepoArgs) -> i32 {
    let t0 = Instant::now();
    let (repo_root, spec, _) = match load_workflow_repo(&common.repo, common.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("blocker-verify", &e, common.as_json),
    };
    let raw = match fs::read_to_string(evidence_path) {
        Ok(s) => s,
        Err(e) => {
            return emit_tool_error(
                "blocker-verify",
                &format!("Failed reading blocker evidence {}: {e}", evidence_path.display()),
                common.as_json,
            )
        }
    };
    let doc: BlockerDocument = match serde_json::from_str(&raw) {
        Ok(d) => d,
        Err(e) => {
            return emit_tool_error(
                "blocker-verify",
                &format!("Invalid blocker JSON in {}: {e}", evidence_path.display()),
                common.as_json,
            )
        }
    };
    let path_str = evidence_path.to_string_lossy().into_owned();
    let (kreq, verdict, notes) = match verify_blocker_admission(&doc) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("blocker-verify", &e, common.as_json),
    };
    let cert: Option<CertificationOutcome> = if common.certify || common.emit_proof.is_some() {
        match certify_blocker(&kreq, common.emit_proof.as_deref()) {
            Ok(c) => Some(c),
            Err(e) => return emit_tool_error("blocker-verify", &e, common.as_json),
        }
    } else {
        None
    };

    let admitted = verdict.verdict.admitted && cert.as_ref().is_none_or(|c| c.certified);
    let mut findings = Vec::new();
    for reason in &verdict.verdict.reasons {
        findings.push(workflow_finding(
            "OPS_BLOCKER_REJECTED",
            Some(path_str.clone()),
            reason.clone(),
            "Verify premises via command output, exhaust authorized self-service paths, and inspect unit/process ownership before escalating.",
        ));
    }
    let exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };
    let dur_ms = t0.elapsed().as_millis();
    let mut meta = Map::new();
    meta.insert("evidence_file".into(), json!(path_str));
    meta.insert("kind".into(), json!(kreq.kind));
    meta.insert("admitted".into(), json!(admitted));
    meta.insert("self_reload_available".into(), json!(verdict.self_reload_available));
    let mut report = json!({
        "command": "blocker-verify",
        "project": spec.project.name,
        "repo": repo_root.to_string_lossy(),
        "evidence_file": path_str,
        "kind": kreq.kind,
        "status": if admitted { "PASS" } else { "FAIL" },
        "exit_code": exit_code,
        "duration_ms": dur_ms as u64,
        "admitted": admitted,
        "self_reload_available": verdict.self_reload_available,
        "reasons": verdict.verdict.reasons,
        "notes": notes,
        "kernel_request": kreq,
        "findings": findings,
    });
    attach_attestation(&mut meta, &mut report, cert.as_ref());
    let (receipt_sha, receipt_error) = record_workflow_receipt(
        &repo_root,
        &spec,
        "blocker-verify",
        &common.surface,
        common.no_receipt,
        exit_code,
        dur_ms,
        &findings,
        std::slice::from_ref(&path_str),
        meta,
    );
    report["receipt_sha256"] = json!(receipt_sha);
    report["receipt_error"] = json!(receipt_error);
    let mut lines = vec![format!(
        "birkin blocker verify ({}): kind={} status={} self_reload={} reasons={} ({dur_ms}ms)",
        spec.project.name,
        kreq.kind,
        if admitted { "PASS" } else { "FAIL" },
        verdict.self_reload_available,
        verdict.verdict.reasons.len(),
    )];
    lines.extend(format_findings(&findings));
    emit_output(&report, common.as_json, &lines.join("\n"));
    exit_code
}

pub fn handle_cutover_verify(evidence_path: &Path, common: &WorkflowRepoArgs) -> i32 {
    let t0 = Instant::now();
    let (repo_root, spec, _) = match load_workflow_repo(&common.repo, common.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("cutover-verify", &e, common.as_json),
    };
    let raw = match fs::read_to_string(evidence_path) {
        Ok(s) => s,
        Err(e) => {
            return emit_tool_error(
                "cutover-verify",
                &format!("Failed reading cutover evidence {}: {e}", evidence_path.display()),
                common.as_json,
            )
        }
    };
    let doc: CutoverDocument = match serde_json::from_str(&raw) {
        Ok(d) => d,
        Err(e) => {
            return emit_tool_error(
                "cutover-verify",
                &format!("Invalid cutover JSON in {}: {e}", evidence_path.display()),
                common.as_json,
            )
        }
    };
    let path_str = evidence_path.to_string_lossy().into_owned();
    let (kreq, verdict, notes) = match verify_cutover_admission(&doc) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("cutover-verify", &e, common.as_json),
    };
    let cert: Option<CertificationOutcome> = if common.certify || common.emit_proof.is_some() {
        match certify_cutover(&kreq, common.emit_proof.as_deref()) {
            Ok(c) => Some(c),
            Err(e) => return emit_tool_error("cutover-verify", &e, common.as_json),
        }
    } else {
        None
    };

    let admitted = verdict.admitted && cert.as_ref().is_none_or(|c| c.certified);
    let mut findings = Vec::new();
    for reason in &verdict.reasons {
        findings.push(workflow_finding(
            "OPS_CUTOVER_REJECTED",
            Some(path_str.clone()),
            reason.clone(),
            "Validate config, reload the live service so start >= config mtime, and verify both direct origin health and public edge probes.",
        ));
    }
    let exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };
    let dur_ms = t0.elapsed().as_millis();
    let mut meta = Map::new();
    meta.insert("evidence_file".into(), json!(path_str));
    meta.insert("service_name".into(), json!(doc.service_name));
    meta.insert("admitted".into(), json!(admitted));
    let mut report = json!({
        "command": "cutover-verify",
        "project": spec.project.name,
        "repo": repo_root.to_string_lossy(),
        "evidence_file": path_str,
        "service_name": doc.service_name,
        "status": if admitted { "PASS" } else { "FAIL" },
        "exit_code": exit_code,
        "duration_ms": dur_ms as u64,
        "admitted": admitted,
        "reasons": verdict.reasons,
        "notes": notes,
        "kernel_request": kreq,
        "findings": findings,
    });
    attach_attestation(&mut meta, &mut report, cert.as_ref());
    let (receipt_sha, receipt_error) = record_workflow_receipt(
        &repo_root,
        &spec,
        "cutover-verify",
        &common.surface,
        common.no_receipt,
        exit_code,
        dur_ms,
        &findings,
        std::slice::from_ref(&path_str),
        meta,
    );
    report["receipt_sha256"] = json!(receipt_sha);
    report["receipt_error"] = json!(receipt_error);
    let mut lines = vec![format!(
        "birkin cutover verify ({}): service={} status={} reasons={} ({dur_ms}ms)",
        spec.project.name,
        doc.service_name,
        if admitted { "PASS" } else { "FAIL" },
        verdict.reasons.len(),
    )];
    lines.extend(format_findings(&findings));
    emit_output(&report, common.as_json, &lines.join("\n"));
    exit_code
}

pub fn handle_delivery_verify(
    action: &str,
    target_branches: &[String],
    policy: Option<&Path>,
    offline: bool,
    common: &WorkflowRepoArgs,
) -> i32 {
    let t0 = Instant::now();
    let (repo_root, spec, _) = match load_workflow_repo(&common.repo, common.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("delivery-verify", &e, common.as_json),
    };
    let eval = match action.trim() {
        "commit" => evaluate_delivery_commit(&repo_root, &spec, policy),
        "push" => evaluate_delivery_push(&repo_root, &spec, target_branches, policy),
        "complete" => evaluate_delivery_complete_with_pr_lookup(
            &repo_root, &spec, policy, !offline, query_github_pr_status_hybrid,
        ),
        other => {
            return emit_tool_error(
                "delivery-verify",
                &format!("Invalid delivery action '{other}' (expected commit, push, or complete)"),
                common.as_json,
            )
        }
    };
    let eval = match eval {
        Ok(e) => e,
        Err(e) => return emit_tool_error("delivery-verify", &e, common.as_json),
    };
    let admitted = eval.verdict.admitted;
    let mut findings = Vec::new();
    for reason in &eval.verdict.reasons {
        findings.push(workflow_finding(
            "WORKFLOW_DELIVERY_REJECTED",
            None,
            reason.clone(),
            "Work on a non-protected feature branch, record passing Birkin receipts for HEAD, push the branch, and open a Pull Request (`gh pr create`).",
        ));
    }
    let exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };
    let dur_ms = t0.elapsed().as_millis();
    let mut meta = Map::new();
    meta.insert("action".into(), json!(action));
    meta.insert("branch".into(), json!(eval.current_branch));
    meta.insert("target_branch".into(), json!(eval.target_branch));
    meta.insert("pr_url".into(), json!(eval.pr_url));
    meta.insert("admitted".into(), json!(admitted));
    let mut report = json!({
        "command": "delivery-verify",
        "project": spec.project.name,
        "repo": repo_root.to_string_lossy(),
        "action": action,
        "status": if admitted { "PASS" } else { "FAIL" },
        "exit_code": exit_code,
        "duration_ms": dur_ms as u64,
        "admitted": admitted,
        "branch": eval.current_branch,
        "target_branch": eval.target_branch,
        "head_sha": eval.head_sha,
        "pr_url": eval.pr_url,
        "missing_receipts": eval.missing_receipts,
        "reasons": eval.verdict.reasons,
        "kernel_request": eval.request,
        "findings": findings,
    });
    let (receipt_sha, receipt_error) = record_workflow_receipt(
        &repo_root,
        &spec,
        &format!("delivery:{action}"),
        &common.surface,
        common.no_receipt,
        exit_code,
        dur_ms,
        &findings,
        &[],
        meta,
    );
    report["receipt_sha256"] = json!(receipt_sha);
    report["receipt_error"] = json!(receipt_error);
    let mut lines = vec![format!(
        "birkin delivery verify ({}): action={} branch={} status={} reasons={} ({dur_ms}ms)",
        spec.project.name,
        action,
        eval.current_branch.as_deref().unwrap_or("<detached>"),
        if admitted { "PASS" } else { "FAIL" },
        eval.verdict.reasons.len(),
    )];
    if let Some(ref url) = eval.pr_url {
        lines.push(format!("  PR: {url}"));
    }
    lines.extend(format_findings(&findings));
    emit_output(&report, common.as_json, &lines.join("\n"));
    exit_code
}
