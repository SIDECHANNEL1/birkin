//! CLI handlers for `birkin unit admit`, `birkin unit cancel`, and `birkin unit evaluate` —
//! atomic pre-spawn fan-out/authority admission, reservation cancellation, and convergence gates.

use crate::authority_contract::verify_dispatch_checked;
use crate::config_utils::{load_policy, sha256_hex};
use crate::constants::{EXIT_PASS, EXIT_STATIC};
use crate::fanout_contract::{
    canonical_repo_plan_keys, canonicalize_model_slug, canonicalize_runtime_slug,
    certify_unit_admit_triple, evaluate_plan_fanout_admission,
};
use crate::fanout_kanban::{
    compose_worker_identity, lookup_fanout_review_obligation_from_entries,
    lookup_prior_admit_assignments, query_kanban_card, resolve_hermes_bin,
};
use crate::fanout_state::{is_mutating_role_str, terminal_plan_task_ids, FanoutPlanLock};
use crate::lean_certify::{attach_attestation, CertificationOutcome};
use crate::ledger::{preflight_ledger_writable, VerifiedLedgerSnapshot};
use crate::plan_contract::{load_plan_document, load_plan_for_admit, verify_plan_dispatch_checked};
use crate::unit_convergence::{
    certify_unit_convergence, evaluate_unit_convergence, resolve_certified_verdict,
    ChecksManifest, UnitEvaluateOptions, WorkerHandoffDocument,
};
use crate::workflow_cli::{
    emit_output, emit_tool_error, format_findings, load_workflow_repo, record_workflow_receipt,
    record_workflow_receipt_opts, workflow_finding, WorkflowRepoArgs,
};
use crate::workflow_models::{
    ActiveUnitRecord, AgentRole, ApprovalTier, DispatchManifest, REVIEW_CLOSURE_RECEIPT_COMMAND,
};
use chrono::{SecondsFormat, Utc};
use clap::Args;
use serde_json::{json, Map};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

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

#[derive(Args, Debug, Clone)]
pub struct UnitCancelArgs {
    #[arg(long)] pub plan: PathBuf,
    #[arg(long)] pub task: String,
    #[arg(long = "reservation-id")] pub reservation_id: String,
    #[command(flatten)] pub common: WorkflowRepoArgs,
}

pub fn handle_unit_admit(args: UnitAdmitArgs) -> i32 {
    let t0 = Instant::now();
    let role = match AgentRole::parse_str(&args.role) { Ok(r) => r, Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json) };
    let tier = match ApprovalTier::parse_str(&args.tier) { Ok(t) => t, Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json) };
    let prev_tier = match args.prev_tier.as_deref() {
        Some(raw) => match ApprovalTier::parse_str(raw) { Ok(t) => t, Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json) },
        None => ApprovalTier::R,
    };
    let (repo_root, spec, _) = match load_workflow_repo(&args.common.repo, args.common.spec.as_deref()) { Ok(v) => v, Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json) };
    let policy_denylist = match args.policy.as_deref() {
        Some(p) => match load_policy(p) { Ok(pol) => pol.fallback_providers.forbidden_patterns, Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json) },
        None => Vec::new(),
    };
    let (repo_key, plan_key) = canonical_repo_plan_keys(&repo_root, &args.plan);
    let plan_lock = match FanoutPlanLock::acquire(&repo_root, &repo_key, &plan_key) { Ok(lk) => lk, Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json) };
    let (doc, card_meta) = match load_plan_for_admit(&args.plan) { Ok(d) => d, Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json) };
    if canonical_repo_plan_keys(&repo_root, &args.plan) != (repo_key.clone(), plan_key.clone()) {
        return emit_tool_error("unit-admit", "Plan path target changed concurrently during lock acquisition", args.common.as_json);
    }
    let orig_existed = plan_lock.state_file_exists();
    let orig_durable = match plan_lock.load_state() { Ok(st) => st, Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json) };
    let snapshot = match VerifiedLedgerSnapshot::capture_strict(&repo_root, &spec) { Ok(s) => s, Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json) };
    let mut working_durable = orig_durable.clone();
    working_durable.reconcile_finished_tasks(&terminal_plan_task_ids(&doc.tasks));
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
        &repo_root, &spec, &args.plan, &doc, &card_meta, &working_durable, &snapshot, &args.task,
        role, manifest.model.as_deref(), manifest.runtime.as_deref(), args.common.no_receipt,
    ) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let authority_admitted = auth_verdict.admitted;
    let fanout_admitted = fanout_outcome.kernel_verdict.verdict.admitted;
    let is_mutating_role = matches!(role, AgentRole::Implement | AgentRole::Finalize);
    let require_review = is_mutating_role
        && (fanout_outcome.kernel_verdict.require_review_on_evaluate || fanout_outcome.latched_from_prior_wave);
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
            findings.push(workflow_finding("UNIT_FANOUT_DENIED", Some(plan_str.clone()), reason.clone(), "Configure verified Kanban card links and designated 2..=4 worker verifier_cards with an independently pinned model, and keep receipt recording enabled."));
            errors.push(reason.clone());
        }
    }

    let wants_receipt = spec.telemetry.enabled && !args.common.no_receipt;
    let eff_wrt = fanout_outcome.wave_worker_runtimes.get(&args.task).cloned()
        .or_else(|| canonicalize_runtime_slug(manifest.runtime.as_deref()));
    let eff_wmod = fanout_outcome.wave_worker_models.get(&args.task).cloned()
        .or_else(|| canonicalize_model_slug(manifest.model.as_deref()));
    let eff_wid = fanout_outcome.wave_worker_identities.get(&args.task).cloned()
        .or_else(|| compose_worker_identity(eff_wrt.as_deref(), eff_wmod.as_deref()));
    let admission_token = sha256_hex(
        format!(
            "{}:{}:{}:{}:{}:{}",
            fanout_outcome.repo_key, fanout_outcome.plan_key, args.task,
            working_durable.next_seq + 1, std::process::id(),
            Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true)
        ).as_bytes(),
    );

    let mut reservation_id: Option<String> = None;
    let mut state_committed = false;
    if admitted {
        let mut staged_tmp = match plan_lock.preflight_writable() {
            Ok(p) => Some(p),
            Err(e) => {
                admitted = false;
                let msg = format!("[FANOUT_STATE_UNPERSISTED] Durable fan-out state directory is not writable ({e}); refusing admission.");
                findings.push(workflow_finding("UNIT_FANOUT_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure the repository Git admin directory is writable."));
                errors.push(msg);
                None
            }
        };
        if admitted && wants_receipt {
            if let Err(e) = preflight_ledger_writable(&repo_root, &spec) {
                if let Some(ref tmp) = staged_tmp.take() { let _ = fs::remove_file(tmp); }
                admitted = false;
                let tag = if require_review { "FANOUT_OBLIGATION_UNPERSISTED" } else { "FANOUT_RECEIPT_UNPERSISTED" };
                let msg = format!("[{tag}] Receipt ledger preflight failed ({e}); refusing admission.");
                findings.push(workflow_finding("UNIT_FANOUT_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure repository is a readable Git tree and receipt ledger path is writable."));
                errors.push(msg);
            }
        }
        if let (true, Some(staged)) = (admitted, staged_tmp.as_ref()) {
            let leg_asgns = lookup_prior_admit_assignments(&snapshot.entries, &repo_root, &repo_key, &plan_key);
            let mut hydrate_ids: BTreeSet<&str> = fanout_outcome.kernel_request.wave_worker_ids.iter().map(String::as_str).collect();
            hydrate_ids.insert(args.task.as_str());
            for hid in hydrate_ids {
                let leg = lookup_fanout_review_obligation_from_entries(&snapshot.entries, &repo_root, &repo_key, &plan_key, hid);
                if leg.latched {
                    let csha = leg.admit_entry_index.and_then(|i| snapshot.entries.get(i))
                        .and_then(|e| e.get("receipt_sha256")).and_then(|v| v.as_str()).map(ToOwned::to_owned);
                    let lrt = leg_asgns.get(hid).and_then(|a| a.worker_runtime.clone());
                    working_durable.hydrate_legacy_obligation(hid, &leg, lrt, csha);
                }
            }
            let (rid, journal_drafts) = working_durable.record_admitted_unit(
                &args.task, is_mutating_role, role.as_str(), card_meta.task_card_ids.get(&args.task).cloned(),
                eff_wid.clone(), eff_wrt.clone(), eff_wmod.clone(), require_review,
                &fanout_outcome.kernel_request.wave_worker_ids, &fanout_outcome.wave_worker_identities,
                &fanout_outcome.wave_worker_runtimes, &fanout_outcome.wave_worker_models,
                &fanout_outcome.wave_verifier_ids, &fanout_outcome.wave_verifier_models, &admission_token,
            );
            match plan_lock.commit_state_and_journal(staged, orig_existed, &orig_durable, &working_durable, journal_drafts) {
                Ok(()) => {
                    reservation_id = rid;
                    state_committed = true;
                }
                Err(e) => {
                    admitted = false;
                    let msg = format!("[FANOUT_STATE_UNPERSISTED] Failed committing durable fan-out state ({e}); refusing admission.");
                    findings.push(workflow_finding("UNIT_FANOUT_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure the repository Git admin directory is writable."));
                    errors.push(msg);
                }
            }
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
    if admitted { meta.insert("admission_token".into(), json!(admission_token)); }
    if let Some(ref rid) = reservation_id { meta.insert("reservation_id".into(), json!(rid)); }
    if let Some(ref wid) = eff_wid { meta.insert("worker_identity".into(), json!(wid)); }
    if let Some(ref wrt) = eff_wrt { meta.insert("worker_runtime".into(), json!(wrt)); }
    if let Some(ref wmod) = eff_wmod { meta.insert("worker_model".into(), json!(wmod)); }
    if eff_wrt.is_some() && eff_wmod.is_none() { meta.insert("worker_runtime_only".into(), json!(true)); }
    if let Some(vid) = fanout_outcome.wave_verifier_ids.get(&args.task) { meta.insert("assigned_verifier_id".into(), json!(vid)); }
    if let Some(vmod) = fanout_outcome.wave_verifier_models.get(&args.task) { meta.insert("assigned_verifier_model".into(), json!(vmod)); }
    meta.insert("admitted".into(), json!(admitted));
    meta.insert("plan_admitted".into(), json!(plan_admitted));
    meta.insert("authority_admitted".into(), json!(authority_admitted));
    meta.insert("fanout_admitted".into(), json!(fanout_admitted));
    meta.insert("require_review_on_evaluate".into(), json!(require_review));
    meta.insert("initial_admission_proves_review".into(), json!(false));
    meta.insert("wave_worker_ids".into(), json!(fanout_outcome.kernel_request.wave_worker_ids));
    if !fanout_outcome.wave_worker_identities.is_empty() { meta.insert("wave_worker_identities".into(), json!(fanout_outcome.wave_worker_identities)); }
    if !fanout_outcome.wave_worker_runtimes.is_empty() { meta.insert("wave_worker_runtimes".into(), json!(fanout_outcome.wave_worker_runtimes)); }
    if !fanout_outcome.wave_worker_models.is_empty() { meta.insert("wave_worker_models".into(), json!(fanout_outcome.wave_worker_models)); }
    if !fanout_outcome.wave_verifier_ids.is_empty() { meta.insert("wave_verifier_ids".into(), json!(fanout_outcome.wave_verifier_ids)); }
    if !fanout_outcome.wave_verifier_models.is_empty() { meta.insert("wave_verifier_models".into(), json!(fanout_outcome.wave_verifier_models)); }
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
        "reservation_id": reservation_id,
        "errors": errors, "findings": findings,
        "contract_enabled": spec.workflow.contract_enabled("authority"),
    });
    attach_attestation(&mut meta, &mut report, cert.as_ref());

    let (receipt_sha, receipt_error) = record_workflow_receipt_opts(
        &repo_root, &spec, "unit-admit", &args.common.surface, args.common.no_receipt,
        exit_code, dur_ms, &findings, std::slice::from_ref(&plan_str), meta, admitted && require_review,
    );
    if admitted && wants_receipt && (receipt_sha.is_none() || receipt_error.is_some()) {
        if state_committed {
            plan_lock.rollback_state_only(orig_existed, &orig_durable);
        }
        admitted = false;
        exit_code = EXIT_STATIC;
        reservation_id = None;
        let tag = if require_review { "FANOUT_OBLIGATION_UNPERSISTED" } else { "FANOUT_RECEIPT_UNPERSISTED" };
        let msg = format!(
            "[{tag}] Receipt ledger write failed ({}); rolled back pending reservation and refusing admission.",
            receipt_error.as_deref().unwrap_or("no receipt recorded")
        );
        findings.push(workflow_finding("UNIT_FANOUT_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure repository is a readable Git tree and receipt ledger path is writable."));
        errors.push(msg);
    }

    report["status"] = json!(if admitted { "PASS" } else { "FAIL" });
    report["admitted"] = json!(admitted);
    report["exit_code"] = json!(exit_code);
    report["reservation_id"] = json!(reservation_id);
    report["errors"] = json!(errors);
    report["findings"] = json!(findings);
    report["receipt_sha256"] = json!(receipt_sha);
    report["receipt_error"] = json!(receipt_error);

    let mut lines = vec![format!(
        "birkin unit admit ({}): task={} role={} tier={} wave={} require_review={} initial_admission_proves_review=false reservation_id={} status={} errors={} ({dur_ms}ms)",
        spec.project.name, args.task, role.as_str(), tier.as_str(),
        fanout_outcome.kernel_request.wave_worker_ids.len(), require_review,
        reservation_id.as_deref().unwrap_or("none"),
        if admitted { "PASS" } else { "FAIL" }, errors.len()
    )];
    lines.extend(format_findings(&findings));
    emit_output(&report, args.common.as_json, &lines.join("\n"));
    drop(plan_lock);
    exit_code
}

pub fn handle_unit_cancel(args: UnitCancelArgs) -> i32 {
    let t0 = Instant::now();
    let (repo_root, spec, _) = match load_workflow_repo(&args.common.repo, args.common.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    let (repo_key, plan_key) = canonical_repo_plan_keys(&repo_root, &args.plan);
    let plan_lock = match FanoutPlanLock::acquire(&repo_root, &repo_key, &plan_key) {
        Ok(lk) => lk,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    let (doc, card_meta) = match load_plan_for_admit(&args.plan) {
        Ok(d) => d,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    if canonical_repo_plan_keys(&repo_root, &args.plan) != (repo_key.clone(), plan_key.clone()) {
        return emit_tool_error("unit-cancel", "Plan path target changed concurrently during lock acquisition", args.common.as_json);
    }
    let mut durable = match plan_lock.load_state() {
        Ok(st) => st,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    let plan_str = args.plan.to_string_lossy().into_owned();
    let req_rid = args.reservation_id.trim();
    let (mut errors, mut findings) = (Vec::new(), Vec::new());
    let plan_task = doc.tasks.iter().find(|t| t.id == args.task);
    let existing_res = durable.reservations.get(&args.task).cloned();

    match (plan_task, &existing_res) {
        (None, None) => {
            let msg = format!("Task '{}' not found in {} and has no pending reservation", args.task, plan_str);
            findings.push(workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Pass a valid task ID declared in plan.json or holding a pending reservation."));
            errors.push(msg);
        }
        (Some(task), _) if matches!(task.status.as_str(), "in_progress" | "done") => {
            let msg = format!("Cannot cancel reservation for task '{}' with active/completed plan status '{}'", args.task, task.status);
            findings.push(workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Only unstarted pending reservations can be cancelled."));
            errors.push(msg);
        }
        _ => {}
    }
    if errors.is_empty() {
        if let Ok(bin) = resolve_hermes_bin() {
            let cid = card_meta.task_card_ids.get(&args.task).cloned()
                .or_else(|| existing_res.as_ref().and_then(|r| r.kanban_card_id.clone()))
                .unwrap_or_else(|| args.task.clone());
            if let Ok(card) = query_kanban_card(&cid, &bin, &repo_root, Instant::now() + Duration::from_secs(3)) {
                if matches!(card.status.as_str(), "running" | "in_progress" | "done") {
                    let msg = format!("Cannot cancel reservation for task '{}' because Kanban card '{}' is '{}'", args.task, cid, card.status);
                    findings.push(workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Do not cancel reservations for running or completed Kanban workers."));
                    errors.push(msg);
                }
            }
        }
    }
    match &existing_res {
        Some(res) if !req_rid.is_empty() && res.reservation_id == req_rid => {}
        Some(res) => {
            let msg = format!("Stale or mismatched --reservation-id '{}' (current reservation is '{}')", req_rid, res.reservation_id);
            findings.push(workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Supply the exact current reservation_id returned by `birkin unit admit`."));
            errors.push(msg);
        }
        None if errors.is_empty() => {
            let msg = format!("No pending fan-out reservation exists for task '{}'", args.task);
            findings.push(workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Verify the task has an unstarted pending reservation before cancelling."));
            errors.push(msg);
        }
        None => {}
    }

    let mut cancelled = errors.is_empty();
    if cancelled {
        durable.reservations.remove(&args.task);
        if durable.admitted_roles.get(&args.task).is_some_and(|r| is_mutating_role_str(r)) {
            durable.admitted_roles.remove(&args.task);
        }
        if let Err(e) = plan_lock.save_state(&durable) {
            cancelled = false;
            let msg = format!("Failed persisting reservation cancellation ({e})");
            findings.push(workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure the repository Git admin directory is writable."));
            errors.push(msg);
        }
    }
    let obligation_preserved = durable.obligations.get(&args.task).is_some_and(|o| o.latched);
    let exit_code = if cancelled { EXIT_PASS } else { EXIT_STATIC };
    let dur_ms = t0.elapsed().as_millis();
    let mut meta = Map::new();
    meta.insert("plan".into(), json!(plan_str));
    meta.insert("repo_key".into(), json!(repo_key));
    meta.insert("plan_key".into(), json!(plan_key));
    meta.insert("task".into(), json!(args.task));
    meta.insert("reservation_id".into(), json!(req_rid));
    meta.insert("cancelled".into(), json!(cancelled));
    meta.insert("obligation_preserved".into(), json!(obligation_preserved));
    let (receipt_sha, receipt_error) = record_workflow_receipt_opts(
        &repo_root, &spec, "unit-cancel", &args.common.surface, args.common.no_receipt,
        exit_code, dur_ms, &findings, std::slice::from_ref(&plan_str), meta, cancelled && obligation_preserved,
    );
    let report = json!({
        "command": "unit-cancel", "project": spec.project.name, "repo": repo_root.to_string_lossy(),
        "plan": plan_str, "task": args.task, "reservation_id": req_rid,
        "cancelled": cancelled, "obligation_preserved": obligation_preserved,
        "status": if cancelled { "PASS" } else { "FAIL" }, "exit_code": exit_code,
        "duration_ms": dur_ms as u64, "errors": errors, "findings": findings,
        "receipt_sha256": receipt_sha, "receipt_error": receipt_error,
    });
    let mut lines = vec![format!(
        "birkin unit cancel ({}): task={} reservation_id={} obligation_preserved={} status={} ({dur_ms}ms)",
        spec.project.name, args.task, req_rid, obligation_preserved, if cancelled { "PASS" } else { "FAIL" }
    )];
    lines.extend(format_findings(&findings));
    emit_output(&report, args.common.as_json, &lines.join("\n"));
    drop(plan_lock);
    exit_code
}

#[derive(Args, Debug, Clone)]
pub struct UnitEvaluateArgs {
    #[arg(long)] pub plan: PathBuf,
    #[arg(long)] pub task: String,
    #[arg(long)] pub handoff: PathBuf,
    #[arg(long)] pub checks: Option<PathBuf>,
    #[arg(long)] pub history: Option<PathBuf>,
    #[arg(long)] pub active_units: Option<PathBuf>,
    #[arg(long)] pub staged: bool,
    #[arg(long = "path")] pub paths: Vec<String>,
    #[arg(long = "no-replay")] pub no_replay: bool,
    #[arg(long = "required-receipt")] pub required_receipts: Vec<String>,
    #[arg(long = "max-attempts", default_value_t = 3)] pub max_attempts: usize,
    #[arg(long = "require-review")] pub require_review: bool,
    #[arg(long = "review-receipt", default_value = REVIEW_CLOSURE_RECEIPT_COMMAND)] pub review_receipt: String,
    #[arg(long = "worker-identity")] pub worker_identity: Option<String>,
    #[arg(long = "allow-check-set-change")] pub allow_check_set_change: bool,
    #[arg(long = "no-record-history")] pub no_record_history: bool,
    #[command(flatten)] pub common: WorkflowRepoArgs,
}

fn read_typed_json<T: serde::de::DeserializeOwned>(path: &std::path::Path, label: &str) -> Result<T, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("Failed reading {label} {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("Invalid {label} JSON in {}: {e}", path.display()))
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
        return emit_tool_error("unit-evaluate", &format!("Task '{}' not found in {}", args.task, args.plan.display()), args.common.as_json);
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
        &repo_root, &spec, task, &handoff, explicit_checks.as_ref(), &active_units,
        args.history.as_deref(), &opts,
    ) {
        Ok(o) => o,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };
    let cert: Option<CertificationOutcome> = if args.common.certify || args.common.emit_proof.is_some() {
        match certify_unit_convergence(&outcome.kernel_request, args.common.emit_proof.as_deref()) {
            Ok(c) => Some(c),
            Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
        }
    } else {
        None
    };

    let kernel_next_action = outcome.kernel_verdict.next_action.clone();
    let (admitted, final_next_action, cert_reason) = resolve_certified_verdict(
        outcome.kernel_verdict.verdict.admitted, &kernel_next_action,
        outcome.kernel_request.attempt, outcome.kernel_request.max_attempts, cert.as_ref(),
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
            "UNIT_CONVERGENCE_REJECTED", Some(handoff_str.clone()), reason.clone(),
            "Follow next_action (pivot_diagnose on stall/repeat/claim mismatch, backoff_infra on infra failure, or stop_escalate when budget is exhausted).",
        ));
    }
    if let Some(msg) = cert_reason {
        reasons.push(msg.clone());
        findings.push(workflow_finding(
            "UNIT_CERTIFICATION_FAILED", Some(handoff_str.clone()), msg,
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
        &repo_root, &spec, "unit-evaluate", &args.common.surface, args.common.no_receipt,
        exit_code, dur_ms, &findings, std::slice::from_ref(&handoff_str), meta,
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
