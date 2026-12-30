//! Fan-out admission engine backed by `BirkinSpec.FanoutAdmission` (`birkin-kernel` op `fanout_admit`).
//!
//! Unifies pre-spawn delegation admission across direct Hermes `delegate_task` pre-tool calls
//! and plan-driven `birkin unit admit` waves. Initial admission never proves completed review.

pub use crate::fanout_certificate::{certify_fanout, certify_unit_admit_triple};
pub use crate::fanout_delegate_gate::{evaluate_delegate_task_pre_tool, DELEGATE_RUNTIME_ENV};
pub use crate::fanout_kanban::{
    canonical_repo_key, canonical_repo_plan_keys, canonicalize_model_slug,
    canonicalize_runtime_slug, check_review_no_substitution, check_review_no_substitution_with_gen,
    identities_match_canonical, is_safe_kanban_card_id, lookup_fanout_review_obligation,
    lookup_scoped_review_receipt, merge_obligation_with_durable, ScopedReviewReceipt,
};
use crate::fanout_io::{ParsedKanbanCard, PersistenceIo, RealPersistenceIo};
use crate::fanout_kanban::{
    compose_worker_identity, lookup_prior_admit_assignments, lookup_prior_admit_roles,
    observe_kanban_card_with_io, resolve_hermes_bin, resolve_identity_against_known_model,
    PriorWorkerAssignment, KANBAN_TOTAL_BUDGET_SECS, MAX_KANBAN_LOOKUPS,
};
use crate::fanout_state::{is_readonly_role_str, terminal_plan_task_ids, DurableFanoutPlanState};
use crate::lean_kernel::{invoke_kernel_raw, parse_verdict, KernelVerdict};
use crate::ledger::VerifiedLedgerSnapshot;
use crate::contracts::plan::CardPlanMetadata;
use crate::project_models::ProjectSpec;
pub use crate::workflow_models::{
    DelegateRuntimeEnvelope, FanoutReviewObligation, KernelFanoutRequest, KernelFanoutWorkerLink,
    KernelVerifierGroup,
};
use crate::workflow_models::{AgentRole, PlanDocument};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanoutKernelVerdict {
    pub verdict: KernelVerdict, pub require_review_on_evaluate: bool, pub initial_admission_proves_review: bool,
}

#[derive(Debug, Clone)]
pub struct PlanFanoutOutcome {
    pub kernel_request: KernelFanoutRequest, pub kernel_verdict: FanoutKernelVerdict,
    pub repo_key: String, pub plan_key: String, pub latched_from_prior_wave: bool,
    pub candidate_card: Option<ParsedKanbanCard>,
    pub wave_worker_identities: BTreeMap<String, String>, pub wave_worker_runtimes: BTreeMap<String, String>,
    pub wave_worker_models: BTreeMap<String, String>, pub wave_verifier_ids: BTreeMap<String, String>,
    pub wave_verifier_models: BTreeMap<String, String>, pub observation_errors: Vec<String>,
}

pub fn eval_fanout(req: &KernelFanoutRequest) -> Result<FanoutKernelVerdict, String> {
    let mut payload = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if let Some(obj) = payload.as_object_mut() { obj.insert("op".into(), json!("fanout_admit")); }
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    let verdict = parse_verdict(&bin, &resp)?;
    let require_review_on_evaluate = resp.get("require_review_on_evaluate").and_then(Value::as_bool)
        .ok_or_else(|| "Lean kernel response missing boolean 'require_review_on_evaluate'".to_string())?;
    let initial_admission_proves_review = resp.get("initial_admission_proves_review").and_then(Value::as_bool)
        .ok_or_else(|| "Lean kernel response missing boolean 'initial_admission_proves_review'".to_string())?;
    if initial_admission_proves_review {
        return Err("Lean kernel invariant violated: initial_admission_proves_review must be false".into());
    }
    Ok(FanoutKernelVerdict { verdict, require_review_on_evaluate, initial_admission_proves_review })
}

pub fn is_live_kanban_worker_status(status: &str) -> bool {
    let s = status.trim();
    s.eq_ignore_ascii_case("ready") || s.eq_ignore_ascii_case("running") || s.eq_ignore_ascii_case("in_progress")
}

pub struct PlanFanoutEvalInput<'a> {
    pub repo_root: &'a Path, pub spec: &'a ProjectSpec, pub repo_key: &'a str, pub plan_key: &'a str,
    pub plan: &'a PlanDocument, pub card_meta: &'a CardPlanMetadata,
    pub durable_state: &'a DurableFanoutPlanState, pub snapshot: &'a VerifiedLedgerSnapshot,
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_plan_fanout_admission(
    repo_root: &Path, spec: &ProjectSpec, plan_path: &Path, plan: &PlanDocument,
    card_meta: &CardPlanMetadata, durable_state: &DurableFanoutPlanState,
    snapshot: &VerifiedLedgerSnapshot, candidate_task_id: &str, role: AgentRole,
    candidate_model: Option<&str>, candidate_runtime: Option<&str>, no_receipt: bool,
) -> Result<PlanFanoutOutcome, String> {
    let (rk, pk) = canonical_repo_plan_keys(repo_root, plan_path);
    let ctx = PlanFanoutEvalInput { repo_root, spec, repo_key: &rk, plan_key: &pk, plan, card_meta, durable_state, snapshot };
    evaluate_plan_fanout_admission_for_keys(&ctx, candidate_task_id, role, candidate_model, candidate_runtime, no_receipt, &RealPersistenceIo)
}

pub fn evaluate_plan_fanout_admission_for_keys(
    ctx: &PlanFanoutEvalInput<'_>, candidate_task_id: &str, role: AgentRole,
    candidate_model: Option<&str>, candidate_runtime: Option<&str>, no_receipt: bool, io: &dyn PersistenceIo,
) -> Result<PlanFanoutOutcome, String> {
    let PlanFanoutEvalInput { repo_root, spec, repo_key: repo_key_str, plan_key: plan_key_str, plan, card_meta, durable_state, snapshot } = *ctx;
    if !snapshot.chain_ok {
        return Err(format!("Receipt ledger hash chain is corrupt ({}); refusing unverifiable fan-out admission", snapshot.chain_errors.join("; ")));
    }
    let (repo_key, plan_key) = (repo_key_str.to_string(), plan_key_str.to_string());
    let prior_ledger_asgn = lookup_prior_admit_assignments(&snapshot.entries, repo_root, &repo_key, &plan_key);
    let prior_ledger_roles = lookup_prior_admit_roles(&snapshot.entries, repo_root, &repo_key, &plan_key);
    let prior_for_task = |tid: &str| -> (FanoutReviewObligation, PriorWorkerAssignment) {
        let (ob, _) = merge_obligation_with_durable(snapshot, durable_state, repo_root, &repo_key, &plan_key, tid);
        let dob = durable_state.obligations.get(tid);
        let res = durable_state.reservations.get(tid);
        let dur_pair = durable_state.prior_assignments.get(tid);
        let dur_rt_opt = durable_state.prior_runtimes.get(tid);
        let has_dur_unlatched = !ob.latched && (res.is_some() || dur_pair.is_some() || dur_rt_opt.is_some());
        let led = if has_dur_unlatched { None } else { prior_ledger_asgn.get(tid) };
        let has_structured = dob.is_some() || res.is_some() || dur_pair.is_some() || dur_rt_opt.is_some() || led.is_some();
        let model_explicit = dob.is_some() || res.is_some() || dur_pair.is_some() || dur_rt_opt.is_some() || led.is_none_or(|l| l.model_explicit);
        let wmod = ob.worker_model.clone()
            .or_else(|| dob.and_then(|d| d.worker_model.clone()))
            .or_else(|| res.and_then(|r| r.worker_model.clone()))
            .or_else(|| dur_pair.and_then(|(_, m)| m.clone()))
            .or_else(|| led.and_then(|l| l.worker_model.clone()))
            .or_else(|| (!has_structured).then(|| ob.worker_identity.as_deref().and_then(|w| resolve_identity_against_known_model(w, None).1)).flatten());
        let wrt = dob.and_then(|d| d.worker_runtime.clone())
            .or_else(|| res.and_then(|r| r.worker_runtime.clone()))
            .or_else(|| dur_rt_opt.cloned().flatten())
            .or_else(|| led.and_then(|l| l.worker_runtime.clone()))
            .or_else(|| {
                let raw_id = ob.worker_identity.as_deref()
                    .or_else(|| res.and_then(|r| r.worker_identity.as_deref()))
                    .or_else(|| dur_pair.and_then(|(w, _)| w.as_deref()))
                    .or_else(|| led.and_then(|l| l.worker_identity.as_deref()));
                match (raw_id, wmod.as_deref()) {
                    (Some(w), Some(km)) => resolve_identity_against_known_model(w, Some(km)).0,
                    (Some(w), None) if has_structured && dur_rt_opt.is_none() => canonicalize_runtime_slug(Some(w)),
                    (Some(w), None) => resolve_identity_against_known_model(w, None).0,
                    (None, _) => None,
                }
            });
        let raw_fb = ob.worker_identity.clone().or_else(|| res.and_then(|r| r.worker_identity.clone()))
            .or_else(|| dur_pair.and_then(|(w, _)| w.clone())).or_else(|| led.and_then(|l| l.worker_identity.clone()));
        let wid = if model_explicit { compose_worker_identity(wrt.as_deref(), wmod.as_deref()).or(raw_fb) } else { raw_fb };
        (ob, PriorWorkerAssignment { worker_identity: wid, worker_runtime: wrt, worker_model: wmod, model_explicit })
    };

    let (existing_ob, cand_prior) = prior_for_task(candidate_task_id);

    let (mut wave_task_ids, mut seen_ids) = (Vec::new(), BTreeSet::new());
    let (mut active_non_cand, mut pending_non_cand) = (0usize, 0usize);
    let is_mutating_role = matches!(role, AgentRole::Implement | AgentRole::Finalize);
    let terminal_ids = terminal_plan_task_ids(&plan.tasks);
    let status_by_id: BTreeMap<&str, &str> = plan.tasks.iter().map(|t| (t.id.as_str(), t.status.as_str())).collect();
    if is_mutating_role {
        for t in &plan.tasks {
            if t.status != "in_progress" { continue; }
            let known_role = durable_state.admitted_roles.get(&t.id).or_else(|| prior_ledger_roles.get(&t.id));
            if t.id != candidate_task_id && !durable_state.reservations.contains_key(&t.id) && known_role.is_some_and(|r| is_readonly_role_str(r)) { continue; }
            if seen_ids.insert(t.id.clone()) {
                if t.id != candidate_task_id { active_non_cand += 1; }
                wave_task_ids.push(t.id.clone());
            }
        }
        for res_tid in durable_state.reservations.keys() {
            if !terminal_ids.contains(res_tid) && seen_ids.insert(res_tid.clone()) {
                if res_tid != candidate_task_id { pending_non_cand += 1; }
                wave_task_ids.push(res_tid.clone());
            }
        }
        if status_by_id.contains_key(candidate_task_id) && seen_ids.insert(candidate_task_id.to_string()) {
            wave_task_ids.push(candidate_task_id.to_string());
        }
    }

    let no_receipt_bypass = no_receipt || !spec.telemetry.enabled;
    let cli_model_supplied = candidate_model.is_some_and(|s| !s.trim().is_empty());
    let cli_runtime_supplied = candidate_runtime.is_some_and(|s| !s.trim().is_empty());
    let cli_cand_model = canonicalize_model_slug(candidate_model);
    let cli_cand_runtime = canonicalize_runtime_slug(candidate_runtime);
    let (mut payload_well_formed, mut observation_errors) = (true, Vec::new());
    let (mut wave_worker_identities, mut wave_worker_runtimes, mut wave_worker_models) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let (mut wave_verifier_ids, mut wave_verifier_models) = (BTreeMap::new(), BTreeMap::new());

    let immutability_enforced = existing_ob.latched || wave_task_ids.len() >= 3;
    if is_mutating_role && existing_ob.latched && no_receipt_bypass {
        payload_well_formed = false;
        observation_errors.push("Cannot re-admit latched 3+ worker fan-out task with --no-receipt or disabled telemetry".into());
    }
    if let Some(conflict) = &existing_ob.conflict_error { payload_well_formed = false; observation_errors.push(conflict.clone()); }
    if is_mutating_role && immutability_enforced && cli_model_supplied && cli_cand_model.is_none() {
        payload_well_formed = false;
        observation_errors.push("Candidate --model must be a pinned model slug".into());
    }
    if is_mutating_role && immutability_enforced && cli_runtime_supplied && cli_cand_runtime.is_none() {
        payload_well_formed = false;
        observation_errors.push("Candidate --runtime must be a valid runtime slug".into());
    }
    let (cand_prior_rt, cand_prior_wmod) = cand_prior.resolve_against_model(cli_cand_model.as_deref());
    if is_mutating_role && immutability_enforced && matches!((&cand_prior_wmod, &cli_cand_model), (Some(pm), Some(cm)) if pm != cm) {
        payload_well_formed = false;
        observation_errors.push("Re-admission --model contradicts prior worker model".into());
    }
    if let (true, true, Some(cr)) = (is_mutating_role, immutability_enforced, &cli_cand_runtime) {
        if cand_prior_rt.as_ref().is_some_and(|pr| pr != cr)
            || ((existing_ob.latched || cand_prior_wmod.is_some()) && cand_prior_rt.is_none() && cand_prior.worker_identity.is_some())
        {
            payload_well_formed = false;
            observation_errors.push(format!("Re-admission --runtime '{cr}' contradicts prior worker runtime"));
        }
    }

    if wave_task_ids.len() < 3 {
        let mut candidate_card: Option<ParsedKanbanCard> = None;
        if existing_ob.latched && is_mutating_role {
            let cand_cid = card_meta.task_card_ids.get(candidate_task_id).cloned().unwrap_or_else(|| candidate_task_id.to_string());
            let deadline = Instant::now() + Duration::from_secs(KANBAN_TOTAL_BUDGET_SECS);
            let has_sim = io.simulated_kanban_card(&cand_cid).is_some();
            let hermes_opt = if has_sim { None } else { resolve_hermes_bin().map(Some).unwrap_or_else(|e| { payload_well_formed = false; observation_errors.push(e); None }) };
            if has_sim || hermes_opt.is_some() {
                match observe_kanban_card_with_io(&cand_cid, hermes_opt.as_deref(), repo_root, deadline, io) {
                    Ok(wcard) => {
                        if !wcard.has_assignee || !is_live_kanban_worker_status(&wcard.status) {
                            payload_well_formed = false;
                            observation_errors.push(format!("Latched worker card '{cand_cid}' is not assigned in a live Kanban state"));
                        }
                        if existing_ob.worker_model.as_ref().is_some_and(|lm| wcard.canonical_model.as_ref() != Some(lm)) {
                            payload_well_formed = false;
                            observation_errors.push(format!("Latched worker card '{cand_cid}' model_override changed from prior assignment"));
                        }
                        candidate_card = Some(wcard);
                    }
                    Err(e) => { payload_well_formed = false; observation_errors.push(e); }
                }
                if let (Some(vid), Some(lvm)) = (&existing_ob.assigned_verifier_id, &existing_ob.assigned_verifier_model) {
                    match observe_kanban_card_with_io(vid, hermes_opt.as_deref(), repo_root, deadline, io) {
                        Ok(vcard) if vcard.canonical_model.as_ref() != Some(lvm) => {
                            payload_well_formed = false;
                            observation_errors.push(format!("Latched verifier card '{vid}' model_override changed from '{lvm}'"));
                        }
                        Ok(_) => {}
                        Err(e) => { payload_well_formed = false; observation_errors.push(e); }
                    }
                }
            }
            let eff_rt = cli_cand_runtime.clone().or(cand_prior_rt);
            if let Some(ref rt) = eff_rt { wave_worker_runtimes.insert(candidate_task_id.to_string(), rt.clone()); }
            if let Some(wmod) = &existing_ob.worker_model { wave_worker_models.insert(candidate_task_id.to_string(), wmod.clone()); }
            if let Some(wid) = compose_worker_identity(eff_rt.as_deref(), existing_ob.worker_model.as_deref()).or_else(|| existing_ob.worker_identity.clone()) {
                wave_worker_identities.insert(candidate_task_id.to_string(), wid);
            }
            if let Some(vid) = &existing_ob.assigned_verifier_id { wave_verifier_ids.insert(candidate_task_id.to_string(), vid.clone()); }
            if let Some(vmod) = &existing_ob.assigned_verifier_model { wave_verifier_models.insert(candidate_task_id.to_string(), vmod.clone()); }
        } else if is_mutating_role {
            let (eff_rt, eff_m) = if cli_model_supplied || cli_runtime_supplied {
                (cli_cand_runtime.clone(), cli_cand_model.clone())
            } else { (cand_prior_rt, cand_prior_wmod) };
            if let Some(ref rt) = eff_rt { wave_worker_runtimes.insert(candidate_task_id.to_string(), rt.clone()); }
            if let Some(ref m) = eff_m { wave_worker_models.insert(candidate_task_id.to_string(), m.clone()); }
            if let Some(wid) = compose_worker_identity(eff_rt.as_deref(), eff_m.as_deref()) {
                wave_worker_identities.insert(candidate_task_id.to_string(), wid);
            }
        }
        let kreq = KernelFanoutRequest {
            surface: "structured_plan".into(), payload_well_formed, is_control_action: false,
            has_spawn_payload: is_mutating_role, has_peer_dependency: false, runtime_state_observed: true,
            is_child_or_worker: false, active_count: active_non_cand, pending_count: pending_non_cand,
            candidate_count: usize::from(is_mutating_role), no_receipt_bypass,
            kanban_observed: false, wave_worker_ids: wave_task_ids, verifier_groups: Vec::new(),
            direct_delegation_limit: spec.fanout.direct_delegation_limit,
            plan_verifier_threshold: spec.fanout.plan_verifier_threshold,
        };
        let mut kernel_verdict = eval_fanout(&kreq)?;
        if !kernel_verdict.verdict.admitted {
            for err in &observation_errors {
                if !kernel_verdict.verdict.reasons.iter().any(|r| r.contains(err)) {
                    kernel_verdict.verdict.reasons.push(format!("[FANOUT_OBLIGATION_CONFLICT] {err}"));
                }
            }
        }
        return Ok(PlanFanoutOutcome {
            kernel_request: kreq, kernel_verdict, repo_key, plan_key, latched_from_prior_wave: existing_ob.latched,
            candidate_card, wave_worker_identities, wave_worker_runtimes, wave_worker_models, wave_verifier_ids, wave_verifier_models, observation_errors,
        });
    }

    let mut kanban_observed = true;
    let has_sim_board = io.simulated_kanban_card(candidate_task_id).is_some();
    let hermes_bin = if has_sim_board { None } else { resolve_hermes_bin().map(Some).unwrap_or_else(|e| { kanban_observed = false; observation_errors.push(e); None }) };
    let (mut task_to_card_id, mut card_to_wave_task) = (BTreeMap::new(), BTreeMap::new());
    for t in &plan.tasks {
        task_to_card_id.insert(t.id.clone(), card_meta.task_card_ids.get(&t.id).cloned().unwrap_or_else(|| t.id.clone()));
    }
    for wid in &wave_task_ids {
        if !status_by_id.contains_key(wid.as_str()) {
            payload_well_formed = false;
            observation_errors.push(format!("Reserved task '{wid}' was omitted from plan.json without terminal status or authorized `birkin unit cancel`"));
            let fallback_cid = durable_state.reservations.get(wid).and_then(|r| r.kanban_card_id.clone()).unwrap_or_else(|| wid.clone());
            task_to_card_id.insert(wid.clone(), fallback_cid);
        }
        if let Some(cid) = task_to_card_id.get(wid) {
            if !is_safe_kanban_card_id(cid) || card_to_wave_task.insert(cid.clone(), wid.clone()).is_some() {
                payload_well_formed = false;
                observation_errors.push(format!("Wave task '{wid}' maps to invalid or duplicate Kanban card ID '{cid}'"));
            }
        }
    }
    if card_meta.verifier_cards.is_empty() {
        observation_errors.push("3+ worker plan wave requires explicit top-level 'verifier_cards' designation in plan.json".into());
    }

    let deadline = Instant::now() + Duration::from_secs(KANBAN_TOTAL_BUDGET_SECS);
    let (mut lookups, mut worker_cards) = (0usize, BTreeMap::<String, ParsedKanbanCard>::new());
    if kanban_observed && payload_well_formed && (has_sim_board || hermes_bin.is_some()) {
        for wid in &wave_task_ids {
            lookups += 1;
            if lookups > MAX_KANBAN_LOOKUPS { kanban_observed = false; observation_errors.push("Kanban card lookup cap exceeded".into()); break; }
            match observe_kanban_card_with_io(&task_to_card_id[wid], hermes_bin.as_deref(), repo_root, deadline, io) {
                Ok(card) => { worker_cards.insert(wid.clone(), card); }
                Err(e) => { kanban_observed = false; observation_errors.push(e); }
            }
        }
    }

    let mut resolved_worker_info: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for wid in &wave_task_ids {
        let (sib_ob, sib_prior) = prior_for_task(wid);
        if let Some(conflict) = &sib_ob.conflict_error { payload_well_formed = false; observation_errors.push(conflict.clone()); }
        let Some(card) = worker_cards.get(wid) else { continue };
        let is_cand = wid == candidate_task_id;
        let (sib_prior_rt, sib_prior_mod) = sib_prior.resolve_against_model(card.canonical_model.as_deref());
        if let (true, Some(cr)) = (is_cand, &cli_cand_runtime) {
            if sib_prior_rt.as_ref().is_some_and(|pr| pr != cr)
                || (sib_prior_mod.is_some() && sib_prior_rt.is_none() && sib_prior.worker_identity.is_some())
            {
                payload_well_formed = false;
                observation_errors.push(format!("Re-admission --runtime '{cr}' contradicts prior worker runtime"));
            }
        }
        if !card.has_assignee { observation_errors.push(format!("Worker card '{}' is unassigned", card.id)); }
        if card.canonical_model.is_none() { observation_errors.push(format!("Worker card '{}' lacks a pinned model_override", card.id)); }
        let status_ok = is_live_kanban_worker_status(&card.status);
        if !status_ok { observation_errors.push(format!("Worker card '{}' has non-live status '{}'", card.id, card.status)); }
        if matches!((&sib_prior_mod, &card.canonical_model), (Some(pm), Some(km)) if pm != km) {
            payload_well_formed = false;
            observation_errors.push(format!("Task '{wid}' prior worker model contradicts Kanban card '{}' model_override", card.id));
        }
        if is_cand && matches!((&cli_cand_model, &card.canonical_model), (Some(cm), Some(km)) if cm != km) {
            payload_well_formed = false;
            observation_errors.push(format!("Candidate task '{wid}' CLI --model contradicts Kanban card model_override"));
        }
        let pinned_model = card.canonical_model.clone().unwrap_or_default();
        if !pinned_model.is_empty() {
            wave_worker_models.insert(wid.clone(), pinned_model.clone());
            let eff_rt = if is_cand { cli_cand_runtime.clone().or(sib_prior_rt) } else { sib_prior_rt };
            if let Some(ref rt) = eff_rt { wave_worker_runtimes.insert(wid.clone(), rt.clone()); }
            let wid_identity = compose_worker_identity(eff_rt.as_deref(), Some(&pinned_model))
                .or(sib_prior.worker_identity)
                .unwrap_or_else(|| pinned_model.clone());
            wave_worker_identities.insert(wid.clone(), wid_identity);
        }
        resolved_worker_info.insert(wid.clone(), (pinned_model, card.has_assignee && status_ok));
    }

    let (mut verifier_groups, mut verifier_models_by_vid) = (Vec::new(), BTreeMap::new());
    if kanban_observed && payload_well_formed && (has_sim_board || hermes_bin.is_some()) {
        for vid in &card_meta.verifier_cards {
            lookups += 1;
            if lookups > MAX_KANBAN_LOOKUPS { kanban_observed = false; observation_errors.push("Kanban verifier lookup cap exceeded".into()); break; }
            match observe_kanban_card_with_io(vid, hermes_bin.as_deref(), repo_root, deadline, io) {
                Ok(vcard) => {
                    if !vcard.has_assignee { observation_errors.push(format!("Verifier card '{vid}' is unassigned")); }
                    if vcard.canonical_model.is_none() { observation_errors.push(format!("Verifier card '{vid}' lacks a pinned model_override")); }
                    let status_pending = vcard.has_assignee && matches!(vcard.status.as_str(), "todo" | "ready");
                    let mut group_workers = Vec::new();
                    for wid in &wave_task_ids {
                        let w_cid = &task_to_card_id[wid];
                        let wcard = worker_cards.get(wid);
                        let (forward, reverse) = (wcard.is_some_and(|c| c.children.contains(vid)), vcard.parents.contains(w_cid));
                        if forward || reverse {
                            let (wmod, wlive) = resolved_worker_info.get(wid).cloned().unwrap_or_default();
                            group_workers.push(KernelFanoutWorkerLink {
                                worker_id: wid.clone(), worker_card_id: w_cid.clone(), card_observed: wcard.is_some(),
                                status_live: wlive, linked_parent: forward && reverse, worker_model: wmod, worker_runtime: String::new(),
                            });
                        }
                    }
                    for p_cid in &vcard.parents {
                        if !card_to_wave_task.contains_key(p_cid) {
                            observation_errors.push(format!("Verifier card '{vid}' parent '{p_cid}' is outside the assigned wave workers"));
                            group_workers.push(KernelFanoutWorkerLink {
                                worker_id: format!("unassigned_parent:{p_cid}"), worker_card_id: p_cid.clone(), card_observed: false,
                                status_live: false, linked_parent: false, worker_model: String::new(), worker_runtime: String::new(),
                            });
                        }
                    }
                    let vmod = vcard.canonical_model.unwrap_or_default();
                    if !vmod.is_empty() {
                        verifier_models_by_vid.insert(vid.clone(), vmod.clone());
                        for gw in &group_workers {
                            if gw.linked_parent && card_to_wave_task.values().any(|w| w == &gw.worker_id) {
                                wave_verifier_ids.insert(gw.worker_id.clone(), vid.clone());
                                wave_verifier_models.insert(gw.worker_id.clone(), vmod.clone());
                            }
                        }
                    }
                    verifier_groups.push(KernelVerifierGroup {
                        verifier_id: vid.clone(), card_observed: true, status_pending,
                        verifier_model: vmod, verifier_runtime: String::new(), workers: group_workers,
                    });
                }
                Err(e) => { kanban_observed = false; observation_errors.push(e); }
            }
        }
    }

    let mut all_member_ids: BTreeSet<String> = plan.tasks.iter().map(|t| t.id.clone()).collect();
    all_member_ids.extend(durable_state.obligations.keys().cloned());
    all_member_ids.extend(wave_task_ids.iter().cloned());
    for mid in &all_member_ids {
        let (member_ob, _) = prior_for_task(mid);
        if !member_ob.latched { continue; }
        if let Some(conflict) = &member_ob.conflict_error { payload_well_formed = false; observation_errors.push(conflict.clone()); }
        if matches!((&member_ob.assigned_verifier_model, wave_verifier_models.get(mid)), (Some(ovm), Some(cvm)) if ovm != cvm) {
            payload_well_formed = false;
            observation_errors.push(format!("Verifier model for task '{mid}' contradicts latched verifier model"));
        }
        if let (Some(orig_vid), Some(orig_vm)) = (&member_ob.assigned_verifier_id, &member_ob.assigned_verifier_model) {
            if verifier_models_by_vid.get(orig_vid).is_some_and(|cvm| cvm != orig_vm) {
                payload_well_formed = false;
                observation_errors.push(format!("Verifier card '{orig_vid}' model contradicts latched verifier model '{orig_vm}'"));
            }
        }
    }

    let kreq = KernelFanoutRequest {
        surface: "structured_plan".into(), payload_well_formed, is_control_action: false,
        has_spawn_payload: is_mutating_role, has_peer_dependency: false, runtime_state_observed: true,
        is_child_or_worker: false, active_count: active_non_cand, pending_count: pending_non_cand,
        candidate_count: usize::from(is_mutating_role), no_receipt_bypass,
        kanban_observed, wave_worker_ids: wave_task_ids, verifier_groups,
        direct_delegation_limit: spec.fanout.direct_delegation_limit,
        plan_verifier_threshold: spec.fanout.plan_verifier_threshold,
    };
    let mut kernel_verdict = eval_fanout(&kreq)?;
    if !kernel_verdict.verdict.admitted {
        for err in &observation_errors {
            if !kernel_verdict.verdict.reasons.iter().any(|r| r.contains(err)) {
                kernel_verdict.verdict.reasons.push(format!("[FANOUT_KANBAN_OBSERVATION] {err}"));
            }
        }
    }
    let candidate_card = worker_cards.get(candidate_task_id).cloned();
    Ok(PlanFanoutOutcome {
        kernel_request: kreq, kernel_verdict, repo_key, plan_key, latched_from_prior_wave: existing_ob.latched,
        candidate_card, wave_worker_identities, wave_worker_runtimes, wave_worker_models, wave_verifier_ids, wave_verifier_models, observation_errors,
    })
}
