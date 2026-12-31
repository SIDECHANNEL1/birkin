//! CLI handlers for `birkin unit admit` and `birkin unit cancel` — atomic pre-spawn
//! fan-out/authority admission and fail-closed reservation cancellation (Layer 5 `cli`).

pub use crate::cli::workflow_unit_eval::{handle_unit_evaluate, UnitEvaluateArgs};
use crate::contracts::authority::verify_dispatch_checked;
use crate::config_utils::{load_policy, sha256_hex};
use crate::constants::{EXIT_PASS, EXIT_STATIC};
use crate::fanout_cancel::{
    evaluate_unit_cancel, resolve_candidate_provenance_and_policy_model, CandidatePolicyInput,
    UnitCancelCheckInput,
};
use crate::contracts::fanout::{
    canonicalize_model_slug, canonicalize_runtime_slug, certify_unit_admit_triple,
    evaluate_plan_fanout_admission_for_keys, PlanFanoutEvalInput,
};
use crate::fanout_io::{AcquiredCanonicalPlan, PersistenceIo, RealPersistenceIo};
use crate::fanout_kanban::{
    compose_worker_identity, lookup_fanout_review_obligation_from_entries,
    lookup_prior_admit_assignments,
};
use crate::fanout_state::{terminal_plan_task_ids, FanoutPlanLock};
use crate::lean_certify::attach_attestation;
use crate::ledger::{preflight_ledger_writable, VerifiedLedgerSnapshot};
use crate::contracts::plan::{
    parse_plan_for_admit_str, verify_plan_dispatch_checked_with_protected_paths,
};
use crate::cli::workflow::{
    emit_output, emit_tool_error, format_findings, load_workflow_repo,
    record_workflow_receipt_with_io, workflow_finding, WorkflowRepoArgs,
};
use crate::workflow_models::{AgentRole, ApprovalTier, DispatchManifest};
use chrono::{SecondsFormat, Utc};
use clap::Args;
use serde_json::{json, Map};
use std::collections::BTreeSet;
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

#[derive(Args, Debug, Clone)]
pub struct UnitCancelArgs {
    #[arg(long)] pub plan: PathBuf,
    #[arg(long)] pub task: String,
    #[arg(long = "reservation-id")] pub reservation_id: String,
    #[command(flatten)] pub common: WorkflowRepoArgs,
}

pub fn handle_unit_admit(args: UnitAdmitArgs) -> i32 {
    handle_unit_admit_with_io(args, &RealPersistenceIo)
}

pub fn handle_unit_admit_with_io(args: UnitAdmitArgs, io: &dyn PersistenceIo) -> i32 {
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
    let policy_denylist = match args.policy.as_deref() {
        Some(p) => match load_policy(p) {
            Ok(pol) => pol.fallback_providers.forbidden_patterns,
            Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
        },
        None => Vec::new(),
    };
    let acq_plan = match AcquiredCanonicalPlan::capture_optional_existing(&repo_root, &args.plan) {
        Ok(a) => a,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let plan_lock = match FanoutPlanLock::acquire(&repo_root, &acq_plan.repo_key, &acq_plan.plan_key) {
        Ok(lk) => lk,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let raw_plan = match acq_plan.verify_unchanged_and_read(&repo_root, &args.plan, true) {
        Ok(Some(s)) => s,
        Ok(None) => return emit_tool_error("unit-admit", "Failed reading plan file", args.common.as_json),
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let (doc, card_meta) = match parse_plan_for_admit_str(&raw_plan, &acq_plan.canonical_plan_path) {
        Ok(d) => d,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let mut orig_durable = match plan_lock.load_state() {
        Ok(st) => st,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let snapshot = match VerifiedLedgerSnapshot::capture_strict(&repo_root, &spec) {
        Ok(s) => s,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    orig_durable.reconcile_legacy_recovered_reservations_from_ledger(&snapshot.entries, &repo_root);
    let mut working_durable = orig_durable.clone();
    let mut retire_drafts =
        working_durable.collect_and_retire_finished_tasks(&terminal_plan_task_ids(&doc.tasks));

    let (plan_kreq, plan_admitted, plan_reasons) = match verify_plan_dispatch_checked_with_protected_paths(
        &doc,
        &args.task,
        &spec.workflow.protected_paths,
    ) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let fanout_ctx = PlanFanoutEvalInput {
        repo_root: &repo_root, spec: &spec, repo_key: &acq_plan.repo_key, plan_key: &acq_plan.plan_key,
        plan: &doc, card_meta: &card_meta, durable_state: &working_durable, snapshot: &snapshot,
    };
    let fanout_outcome = match evaluate_plan_fanout_admission_for_keys(
        &fanout_ctx, &args.task, role, args.model.as_deref(), args.runtime.as_deref(), args.common.no_receipt, io,
    ) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    let has_denylist = !policy_denylist.is_empty() || !args.forbidden_models.is_empty();
    let cand_res = resolve_candidate_provenance_and_policy_model(
        &CandidatePolicyInput {
            repo_root: &repo_root,
            card_meta: &card_meta,
            durable: &orig_durable,
            fanout: &fanout_outcome,
        },
        &args.task,
        role,
        args.model.as_deref(),
        has_denylist,
        io,
    );
    let manifest = DispatchManifest {
        role, requested_tier: tier, explicit_f_auth: args.explicit_f, is_refusal_retry: args.refusal,
        prev_tier, retries_after_first: args.retries, model: cand_res.effective_policy_model.clone(),
        runtime: args.runtime.clone(), implementer_model: args.implementer_model,
        implementer_runtime: args.implementer_runtime, forbidden_model_patterns: args.forbidden_models,
    };
    let (auth_kreq, mut auth_verdict) = match verify_dispatch_checked(&manifest, &policy_denylist) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-admit", &e, args.common.as_json),
    };
    if !cand_res.conflict_errors.is_empty() {
        auth_verdict.admitted = false;
        auth_verdict.reasons.extend(cand_res.conflict_errors);
    }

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
    let plan_str = acq_plan.canonical_plan_display.clone();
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
        .or_else(|| (args.model.is_some() || has_denylist).then(|| canonicalize_model_slug(manifest.model.as_deref())).flatten());
    let eff_wid = fanout_outcome.wave_worker_identities.get(&args.task).cloned()
        .or_else(|| compose_worker_identity(eff_wrt.as_deref(), eff_wmod.as_deref()));
    let admission_token = sha256_hex(
        format!(
            "{}:{}:{}:{}:{}:{}",
            acq_plan.repo_key, acq_plan.plan_key, args.task,
            working_durable.next_seq + 1, std::process::id(),
            Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true)
        ).as_bytes(),
    );

    let mut reservation_id: Option<String> = None;
    let mut persistence_failed = false;
    let mut report = json!({
        "command": "unit-admit", "project": spec.project.name, "repo": repo_root.to_string_lossy(),
        "plan": plan_str, "task": args.task, "role": role.as_str(), "tier": tier.as_str(),
        "initial_admission_proves_review": false,
        "admission_boundary": ADMISSION_REVIEW_BOUNDARY,
        "plan_admitted": plan_admitted, "authority_admitted": authority_admitted,
        "fanout_admitted": fanout_admitted, "require_review_on_evaluate": require_review,
        "wave_worker_ids": fanout_outcome.kernel_request.wave_worker_ids,
        "contract_enabled": spec.workflow.contract_enabled("authority"),
    });

    let (receipt_sha, receipt_error, exit_code, dur_ms) = {
        let mut pending_plan_tx = None;
        if admitted {
            if let Err(e) = plan_lock.preflight_writable() {
                admitted = false;
                persistence_failed = true;
                let msg = format!("[FANOUT_STATE_UNPERSISTED] Durable fan-out state directory is not writable ({e}); refusing admission.");
                findings.push(workflow_finding("UNIT_FANOUT_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure the repository Git admin directory is writable."));
                errors.push(msg);
            }
            if admitted && wants_receipt {
                if let Err(e) = preflight_ledger_writable(&repo_root, &spec) {
                    admitted = false;
                    persistence_failed = true;
                    let tag = if require_review { "FANOUT_OBLIGATION_UNPERSISTED" } else { "FANOUT_RECEIPT_UNPERSISTED" };
                    let msg = format!("[{tag}] Receipt ledger preflight failed ({e}); refusing admission.");
                    findings.push(workflow_finding("UNIT_FANOUT_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure repository is a readable Git tree and receipt ledger path is writable."));
                    errors.push(msg);
                }
            }
            if admitted {
                let leg_asgns = lookup_prior_admit_assignments(&snapshot.entries, &repo_root, &acq_plan.repo_key, &acq_plan.plan_key);
                let mut hydrate_ids: BTreeSet<&str> = fanout_outcome.kernel_request.wave_worker_ids.iter().map(String::as_str).collect();
                hydrate_ids.insert(args.task.as_str());
                for hid in hydrate_ids {
                    let leg = lookup_fanout_review_obligation_from_entries(&snapshot.entries, &repo_root, &acq_plan.repo_key, &acq_plan.plan_key, hid);
                    if leg.latched {
                        let csha = leg.admit_entry_index.and_then(|i| snapshot.entries.get(i))
                            .and_then(|e| e.get("receipt_sha256")).and_then(|v| v.as_str()).map(ToOwned::to_owned);
                        let lrt = leg_asgns.get(hid).and_then(|a| a.worker_runtime.clone());
                        working_durable.hydrate_legacy_obligation(hid, &leg, lrt, csha);
                    }
                }
                let (rid, admit_drafts) = working_durable.record_admitted_unit(
                    &args.task, is_mutating_role, role.as_str(), cand_res.provenance,
                    eff_wid.clone(), eff_wrt.clone(), eff_wmod.clone(), require_review,
                    &fanout_outcome.kernel_request.wave_worker_ids, &fanout_outcome.wave_worker_identities,
                    &fanout_outcome.wave_worker_runtimes, &fanout_outcome.wave_worker_models,
                    &fanout_outcome.wave_verifier_ids, &fanout_outcome.wave_verifier_models, &admission_token,
                );
                retire_drafts.extend(admit_drafts);
                match plan_lock.commit_tx_with_io(&working_durable, retire_drafts, io) {
                    Ok(tx) => {
                        reservation_id = rid;
                        pending_plan_tx = Some(tx);
                    }
                    Err(e) => {
                        if e.contains("rollback uncertain") {
                            return emit_tool_error("unit-admit", &e, args.common.as_json);
                        }
                        admitted = false;
                        persistence_failed = true;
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
        meta.insert("repo_key".into(), json!(acq_plan.repo_key));
        meta.insert("plan_key".into(), json!(acq_plan.plan_key));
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
        attach_attestation(&mut meta, &mut report, cert.as_ref());

        let (receipt_sha, receipt_error) = if persistence_failed {
            (None, None)
        } else {
            record_workflow_receipt_with_io(
                &repo_root, &spec, "unit-admit", &args.common.surface, args.common.no_receipt,
                exit_code, dur_ms, &findings, std::slice::from_ref(&plan_str), meta, admitted, io,
            )
        };
        if admitted && wants_receipt && (receipt_sha.is_none() || receipt_error.is_some()) {
            let mut rb_uncertain = receipt_error
                .as_deref()
                .filter(|s| s.contains("rollback uncertain"))
                .map(ToOwned::to_owned);
            if let Some(tx) = pending_plan_tx.take() {
                if let Err(rb_err) = tx.rollback_with_io(io) {
                    rb_uncertain = Some(match rb_uncertain {
                        Some(prev) => format!("{prev}; {rb_err}"),
                        None => rb_err,
                    });
                }
            }
            if let Some(unc_msg) = rb_uncertain {
                plan_lock.mark_rollback_uncertain(&unc_msg);
                return emit_tool_error("unit-admit", &unc_msg, args.common.as_json);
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
        } else if let Some(tx) = pending_plan_tx.take() {
            tx.commit();
        }
        (receipt_sha, receipt_error, exit_code, dur_ms)
    };
    drop(plan_lock);

    report["status"] = json!(if admitted { "PASS" } else { "FAIL" });
    report["admitted"] = json!(admitted);
    report["exit_code"] = json!(exit_code);
    report["duration_ms"] = json!(dur_ms as u64);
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
    exit_code
}

pub fn handle_unit_cancel(args: UnitCancelArgs) -> i32 {
    handle_unit_cancel_with_io(args, &RealPersistenceIo)
}

pub fn handle_unit_cancel_with_io(args: UnitCancelArgs, io: &dyn PersistenceIo) -> i32 {
    let t0 = Instant::now();
    let (repo_root, spec, _) = match load_workflow_repo(&args.common.repo, args.common.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    let acq_plan = match AcquiredCanonicalPlan::capture_optional_existing(&repo_root, &args.plan) {
        Ok(a) => a,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    let plan_lock = match FanoutPlanLock::acquire(&repo_root, &acq_plan.repo_key, &acq_plan.plan_key) {
        Ok(lk) => lk,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    let raw_plan = match acq_plan.verify_unchanged_and_read(&repo_root, &args.plan, true) {
        Ok(Some(s)) => s,
        Ok(None) => return emit_tool_error("unit-cancel", "Failed reading plan file", args.common.as_json),
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    let (doc, card_meta) = match parse_plan_for_admit_str(&raw_plan, &acq_plan.canonical_plan_path) {
        Ok(d) => d,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    let mut orig_durable = match plan_lock.load_state() {
        Ok(st) => st,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    let snapshot = match VerifiedLedgerSnapshot::capture_strict(&repo_root, &spec) {
        Ok(s) => s,
        Err(e) => return emit_tool_error("unit-cancel", &e, args.common.as_json),
    };
    orig_durable.reconcile_legacy_recovered_reservations_from_ledger(&snapshot.entries, &repo_root);
    let plan_str = acq_plan.canonical_plan_display.clone();
    let req_rid = args.reservation_id.trim();
    let mut errors = evaluate_unit_cancel(
        &UnitCancelCheckInput {
            repo_root: &repo_root,
            plan_str: &plan_str,
            doc: &doc,
            card_meta: &card_meta,
            durable: &orig_durable,
        },
        &args.task,
        req_rid,
        io,
    );
    let mut findings: Vec<_> = errors
        .iter()
        .map(|msg| workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Confirm the task holds an unstarted pending reservation on its original Kanban card before cancelling."))
        .collect();

    let wants_receipt = spec.telemetry.enabled && !args.common.no_receipt;
    let mut cancelled = errors.is_empty();
    let mut working_durable = orig_durable.clone();
    let mut persistence_failed = false;

    let (receipt_sha, receipt_error, exit_code, obligation_preserved, dur_ms) = {
        let mut pending_plan_tx = None;
        if cancelled && wants_receipt {
            if let Err(e) = preflight_ledger_writable(&repo_root, &spec) {
                cancelled = false;
                persistence_failed = true;
                let msg = format!("Receipt ledger preflight failed ({e}); keeping pending reservation.");
                findings.push(workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure receipt ledger path is writable."));
                errors.push(msg);
            }
        }
        if cancelled {
            let mut cancel_drafts =
                working_durable.collect_and_retire_finished_tasks(&terminal_plan_task_ids(&doc.tasks));
            cancel_drafts.extend(working_durable.record_cancelled_reservation(&args.task));
            match plan_lock.commit_tx_with_io(&working_durable, cancel_drafts, io) {
                Ok(tx) => pending_plan_tx = Some(tx),
                Err(e) => {
                    if e.contains("rollback uncertain") {
                        return emit_tool_error("unit-cancel", &e, args.common.as_json);
                    }
                    cancelled = false;
                    persistence_failed = true;
                    let msg = format!("Failed persisting reservation cancellation ({e})");
                    findings.push(workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure the repository Git admin directory is writable."));
                    errors.push(msg);
                }
            }
        }
        let obligation_preserved = working_durable.obligations.get(&args.task).is_some_and(|o| o.latched);
        let mut exit_code = if cancelled { EXIT_PASS } else { EXIT_STATIC };
        let dur_ms = t0.elapsed().as_millis();
        let mut meta = Map::new();
        meta.insert("plan".into(), json!(plan_str));
        meta.insert("repo_key".into(), json!(acq_plan.repo_key));
        meta.insert("plan_key".into(), json!(acq_plan.plan_key));
        meta.insert("task".into(), json!(args.task));
        meta.insert("reservation_id".into(), json!(req_rid));
        meta.insert("cancelled".into(), json!(cancelled));
        meta.insert("obligation_preserved".into(), json!(obligation_preserved));
        let (receipt_sha, receipt_error) = if persistence_failed {
            (None, None)
        } else {
            record_workflow_receipt_with_io(
                &repo_root, &spec, "unit-cancel", &args.common.surface, args.common.no_receipt,
                exit_code, dur_ms, &findings, std::slice::from_ref(&plan_str), meta, cancelled, io,
            )
        };
        if cancelled && wants_receipt && (receipt_sha.is_none() || receipt_error.is_some()) {
            let mut rb_uncertain = receipt_error
                .as_deref()
                .filter(|s| s.contains("rollback uncertain"))
                .map(ToOwned::to_owned);
            if let Some(tx) = pending_plan_tx.take() {
                if let Err(rb_err) = tx.rollback_with_io(io) {
                    rb_uncertain = Some(match rb_uncertain {
                        Some(prev) => format!("{prev}; {rb_err}"),
                        None => rb_err,
                    });
                }
            }
            if let Some(unc_msg) = rb_uncertain {
                plan_lock.mark_rollback_uncertain(&unc_msg);
                return emit_tool_error("unit-cancel", &unc_msg, args.common.as_json);
            }
            cancelled = false;
            exit_code = EXIT_STATIC;
            let msg = format!(
                "Failed recording required cancellation receipt ({}); rolled back cancellation and preserved reservation.",
                receipt_error.as_deref().unwrap_or("no receipt recorded")
            );
            findings.push(workflow_finding("UNIT_CANCEL_DENIED", Some(plan_str.clone()), msg.clone(), "Ensure receipt ledger path is writable."));
            errors.push(msg);
        } else if let Some(tx) = pending_plan_tx.take() {
            tx.commit();
        }
        (receipt_sha, receipt_error, exit_code, obligation_preserved, dur_ms)
    };
    drop(plan_lock);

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
    exit_code
}
