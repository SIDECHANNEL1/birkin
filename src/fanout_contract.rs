//! Fan-out admission engine backed by `BirkinSpec.FanoutAdmission` (`birkin-kernel` op `fanout_admit`).
//!
//! Unifies pre-spawn delegation admission across direct Hermes `delegate_task` pre-tool calls
//! and plan-driven `birkin unit admit` waves. Initial admission proves pre-spawn structural,
//! concurrency, and Kanban-assignment preconditions only; it never proves completed review.

use crate::fanout_certificate::render_fanout_certificate;
pub use crate::fanout_kanban::{
    canonical_repo_plan_keys, canonicalize_model_slug, canonicalize_runtime_slug,
    check_review_no_substitution, identities_match_canonical, is_safe_kanban_card_id,
    lookup_fanout_review_obligation, lookup_scoped_review_receipt, ScopedReviewReceipt,
};
use crate::fanout_kanban::{
    lookup_fanout_review_obligation_from_entries, lookup_prior_admit_models, query_kanban_card,
    resolve_hermes_bin, ParsedKanbanCard, KANBAN_TOTAL_BUDGET_SECS, MAX_KANBAN_LOOKUPS,
};
use crate::lean_certify::{
    certify_bundle, render_certificate, run_and_audit_certificate, CertObligation,
    CertificationOutcome,
};
use crate::lean_kernel::{
    invoke_kernel_raw, parse_verdict, KernelAuthorityRequest, KernelPlanDispatchRequest,
    KernelVerdict,
};
use crate::ledger::{read_receipts, resolve_ledger_path, verify_chain};
use crate::pre_tool_guard::PreToolDecision;
use crate::project_models::ProjectSpec;
pub use crate::workflow_models::{
    DelegateRuntimeEnvelope, FanoutReviewObligation, KernelFanoutRequest, KernelFanoutWorkerLink,
    KernelVerifierGroup,
};
use crate::workflow_models::{AgentRole, PlanDocument};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::Path;
use std::time::{Duration, Instant};

pub const DELEGATE_RUNTIME_ENV: &str = "BIRKIN_DELEGATE_RUNTIME_JSON";

const PEER_DEP_KEYS: &[&str] = &[
    "depends_on", "dependsOn", "after", "blocked_by", "blockedBy", "requires",
];
const SPOOFED_ARG_KEYS: &[&str] = &[
    "active_count", "pending_count", "candidate_count", "runtime_state",
    "runtime_state_observed", "is_child_or_worker", "is_control_action",
    "payload_well_formed", "has_spawn_payload", "has_peer_dependency",
    "structural_input", "owner_agent_session_id", "parent_session_id",
    "trusted_runtime", "fanout_override", "bypass_fanout",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanoutKernelVerdict {
    pub verdict: KernelVerdict,
    pub require_review_on_evaluate: bool,
    pub initial_admission_proves_review: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegateStructuralInput {
    action: String,
    is_control_action: bool,
    payload_well_formed: bool,
    has_spawn_payload: bool,
    has_peer_dependency: bool,
    candidate_count: usize,
}

#[derive(Debug, Clone)]
pub struct PlanFanoutOutcome {
    pub kernel_request: KernelFanoutRequest,
    pub kernel_verdict: FanoutKernelVerdict,
    pub repo_key: String,
    pub plan_key: String,
    pub latched_from_prior_wave: bool,
    pub wave_worker_identities: BTreeMap<String, String>,
    pub wave_worker_models: BTreeMap<String, String>,
    pub wave_verifier_ids: BTreeMap<String, String>,
    pub wave_verifier_models: BTreeMap<String, String>,
    pub observation_errors: Vec<String>,
}

pub fn eval_fanout(req: &KernelFanoutRequest) -> Result<FanoutKernelVerdict, String> {
    let mut payload = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("op".into(), json!("fanout_admit"));
    }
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

pub fn certify_fanout(req: &KernelFanoutRequest, emit_proof: Option<&Path>) -> Result<CertificationOutcome, String> {
    let (contract, source) = render_fanout_certificate(req)?;
    run_and_audit_certificate(contract.to_string(), "certified".into(), &["certified".into()], &source, emit_proof)
}

pub fn certify_unit_admit_triple(
    plan_req: &KernelPlanDispatchRequest,
    auth_req: &KernelAuthorityRequest,
    fanout_req: &KernelFanoutRequest,
    emit_proof: Option<&Path>,
) -> Result<CertificationOutcome, String> {
    certify_bundle(
        &[
            render_certificate(&CertObligation::PlanDispatch(plan_req.clone()))?,
            render_certificate(&CertObligation::Authority(auth_req.clone()))?,
            render_fanout_certificate(fanout_req)?,
        ],
        emit_proof,
    )
}

fn has_spoofed_metadata_key(obj: &Map<String, Value>) -> bool {
    obj.keys().any(|k| {
        let low = k.to_ascii_lowercase();
        low.starts_with("_birkin") || low.starts_with("birkin_")
            || SPOOFED_ARG_KEYS.iter().any(|s| s.eq_ignore_ascii_case(k))
    })
}

fn has_peer_dep_in_map(obj: &Map<String, Value>) -> bool {
    PEER_DEP_KEYS.iter().any(|k| obj.get(*k).is_some_and(|v| !v.is_null()))
}

fn parse_raw_delegate_args(args: &Value) -> (bool, bool, bool, bool, usize) {
    let Some(obj) = args.as_object() else { return (false, false, false, false, 0) };
    if has_spoofed_metadata_key(obj) {
        return (false, false, false, false, 0);
    }
    let mut well_formed = true;
    let mut has_peer_dep = has_peer_dep_in_map(obj);
    let act = match obj.get("action") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
        Some(_) => { well_formed = false; String::new() }
    };
    let is_control = matches!(act.as_str(), "list" | "steer" | "stop");
    if !is_control && !matches!(act.as_str(), "" | "spawn") {
        well_formed = false;
    }
    for str_key in ["context", "message", "subagent_id", "task_id", "model"] {
        if obj.get(str_key).is_some_and(|v| !v.is_null() && !v.is_string()) {
            well_formed = false;
        }
    }
    if obj.get("background").is_some_and(|v| !v.is_null() && !v.is_boolean()) {
        well_formed = false;
    }
    if obj.get("toolsets").is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(|a| a.iter().all(Value::is_string))) {
        well_formed = false;
    }
    let has_goal = match obj.get("goal") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(_) => { well_formed = false; false }
    };
    let tasks_arr: Option<Vec<Value>> = match obj.get("tasks") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => Some(arr.clone()),
        Some(Value::String(raw)) => match serde_json::from_str::<Value>(raw) {
            Ok(Value::Array(arr)) => Some(arr),
            _ => { well_formed = false; None }
        },
        Some(_) => { well_formed = false; None }
    };
    let (has_spawn, candidate_count) = match tasks_arr {
        Some(arr) if !arr.is_empty() => {
            for item in &arr {
                let Some(item_obj) = item.as_object() else {
                    well_formed = false;
                    continue;
                };
                if has_spoofed_metadata_key(item_obj) || item_obj.contains_key("tasks") || item_obj.contains_key("action") {
                    well_formed = false;
                }
                if has_peer_dep_in_map(item_obj) {
                    has_peer_dep = true;
                }
                let item_goal = item_obj.get("goal").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty());
                if !item_goal
                    || item_obj.get("context").is_some_and(|c| !c.is_null() && !c.is_string())
                    || item_obj.get("toolsets").is_some_and(|ts| !ts.is_null() && !ts.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
                {
                    well_formed = false;
                }
            }
            (true, arr.len())
        }
        _ => (has_goal, usize::from(has_goal)),
    };
    (well_formed, is_control, has_spawn, has_peer_dep, candidate_count)
}

pub fn evaluate_delegate_task_pre_tool(args: &Value, session_id: Option<&str>) -> PreToolDecision {
    let raw_env = env::var(DELEGATE_RUNTIME_ENV).ok().filter(|s| !s.trim().is_empty());
    let mut env_malformed = false;
    let runtime_env: Option<DelegateRuntimeEnvelope> = match raw_env {
        Some(raw) => match serde_json::from_str::<DelegateRuntimeEnvelope>(&raw) {
            Ok(parsed) => {
                if session_id.map(str::trim).filter(|s| !s.is_empty()).is_some_and(|sid| parsed.session_id.trim() != sid) {
                    env_malformed = true;
                }
                Some(parsed)
            }
            Err(_) => { env_malformed = true; None }
        },
        None => None,
    };
    let structural_mode = runtime_env.as_ref().is_some_and(|e| e.structural_input) && !env_malformed;
    let (mut well_formed, is_control, has_spawn, has_peer_dep, candidate_count) = if structural_mode {
        match serde_json::from_value::<DelegateStructuralInput>(args.clone()) {
            Ok(si) => {
                let act = si.action.trim().to_ascii_lowercase();
                let valid_act = matches!(act.as_str(), "spawn" | "list" | "steer" | "stop");
                let ctrl_matches = matches!(act.as_str(), "list" | "steer" | "stop") == si.is_control_action;
                (si.payload_well_formed && valid_act && ctrl_matches, si.is_control_action, si.has_spawn_payload, si.has_peer_dependency, si.candidate_count)
            }
            Err(_) => (false, false, false, false, 0),
        }
    } else {
        parse_raw_delegate_args(args)
    };
    if env_malformed {
        well_formed = false;
    }
    let (runtime_observed, is_child, active_count, pending_count, req_id) = match &runtime_env {
        Some(es) if !env_malformed => {
            let sid_ok = !es.session_id.trim().is_empty();
            (es.runtime_state_observed == Some(true) && sid_ok, es.is_child_or_worker, es.active_count, es.pending_count, es.request_id.clone())
        }
        _ => (false, false, 0, 0, None),
    };
    let kreq = KernelFanoutRequest {
        surface: "direct_delegate".into(), payload_well_formed: well_formed, is_control_action: is_control,
        has_spawn_payload: has_spawn, has_peer_dependency: has_peer_dep, runtime_state_observed: runtime_observed,
        is_child_or_worker: is_child, active_count, pending_count, candidate_count,
        no_receipt_bypass: false, kanban_observed: false, wave_worker_ids: Vec::new(), verifier_groups: Vec::new(),
    };
    let pure_safe_control = well_formed && is_control && !has_spawn && !has_peer_dep && candidate_count == 0;
    match eval_fanout(&kreq) {
        Ok(fv) if fv.verdict.admitted => {
            let mut auth = Map::new();
            auth.insert("tool".into(), json!("delegate_task"));
            auth.insert("contract".into(), json!("fanout_admit"));
            auth.insert("kernel".into(), json!("birkin-kernel"));
            auth.insert("kernel_version".into(), json!(fv.verdict.kernel_version));
            auth.insert("contract_version".into(), json!(fv.verdict.contract_version));
            auth.insert("candidate_count".into(), json!(candidate_count));
            auth.insert("is_control_action".into(), json!(is_control));
            auth.insert("initial_admission_proves_review".into(), json!(false));
            if let Some(rid) = req_id { auth.insert("request_id".into(), json!(rid)); }
            PreToolDecision::allow_with_auth(auth)
        }
        Ok(fv) => PreToolDecision::block("PRETOOL_FANOUT_DENIED", format!("[birkin fanout] {}", fv.verdict.reasons.join("; "))),
        Err(kerr) => {
            if pure_safe_control {
                let mut auth = Map::new();
                auth.insert("tool".into(), json!("delegate_task"));
                auth.insert("contract".into(), json!("fanout_admit"));
                auth.insert("is_control_action".into(), json!(true));
                auth.insert("initial_admission_proves_review".into(), json!(false));
                if let Some(rid) = req_id { auth.insert("request_id".into(), json!(rid)); }
                PreToolDecision::allow_with_auth(auth)
            } else {
                PreToolDecision::block("PRETOOL_FANOUT_KERNEL_UNAVAILABLE", format!("[birkin fanout] Fail-closed: {kerr}"))
            }
        }
    }
}

pub fn is_live_kanban_worker_status(status: &str) -> bool {
    let s = status.trim();
    s.eq_ignore_ascii_case("ready") || s.eq_ignore_ascii_case("running") || s.eq_ignore_ascii_case("in_progress")
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_plan_fanout_admission(
    repo_root: &Path,
    spec: &ProjectSpec,
    plan_path: &Path,
    plan: &PlanDocument,
    task_card_ids: &BTreeMap<String, String>,
    candidate_task_id: &str,
    role: AgentRole,
    candidate_model: Option<&str>,
    candidate_runtime: Option<&str>,
    no_receipt: bool,
) -> Result<PlanFanoutOutcome, String> {
    let (repo_key, plan_key) = canonical_repo_plan_keys(repo_root, plan_path);
    let entries = read_receipts(&resolve_ledger_path(repo_root, spec));
    let (chain_ok, chain_errs) = verify_chain(&entries);
    if !chain_ok {
        return Err(format!("Receipt ledger hash chain is corrupt ({}); refusing unverifiable fan-out admission", chain_errs.join("; ")));
    }
    let existing_ob = lookup_fanout_review_obligation_from_entries(&entries, repo_root, &repo_key, &plan_key, candidate_task_id);
    let mut wave_task_ids: Vec<String> = Vec::new();
    let mut seen_ids = BTreeSet::new();
    for t in &plan.tasks {
        if t.status == "in_progress" && seen_ids.insert(t.id.clone()) {
            wave_task_ids.push(t.id.clone());
        }
    }
    let is_mutating_role = matches!(role, AgentRole::Implement | AgentRole::Finalize);
    if is_mutating_role && plan.tasks.iter().any(|t| t.id == candidate_task_id) && seen_ids.insert(candidate_task_id.to_string()) {
        wave_task_ids.push(candidate_task_id.to_string());
    }
    let no_receipt_bypass = no_receipt || !spec.telemetry.enabled;
    let cli_model_supplied = candidate_model.is_some_and(|s| !s.trim().is_empty());
    let cli_cand_model = canonicalize_model_slug(candidate_model);
    let cli_cand_runtime = canonicalize_runtime_slug(candidate_runtime);
    let cli_wid = match (&cli_cand_runtime, &cli_cand_model) {
        (Some(r), Some(m)) => Some(format!("{r}:{m}")),
        (None, Some(m)) => Some(m.clone()),
        (Some(r), None) => Some(r.clone()),
        (None, None) => None,
    };
    let mut payload_well_formed = true;
    let mut observation_errors = Vec::new();
    let (mut wave_worker_identities, mut wave_worker_models) = (BTreeMap::new(), BTreeMap::new());
    let (mut wave_verifier_ids, mut wave_verifier_models) = (BTreeMap::new(), BTreeMap::new());

    if existing_ob.latched {
        if let Some(conflict) = &existing_ob.conflict_error {
            payload_well_formed = false;
            observation_errors.push(conflict.clone());
        }
        if no_receipt_bypass {
            payload_well_formed = false;
            observation_errors.push("Cannot re-admit latched 3+ worker fan-out task with --no-receipt or disabled telemetry".into());
        }
        if cli_model_supplied && cli_cand_model.is_none() {
            payload_well_formed = false;
            observation_errors.push("Candidate --model must be a pinned model slug for latched fan-out task".into());
        }
        if let (Some(lm), Some(cm)) = (&existing_ob.worker_model, &cli_cand_model) {
            if lm != cm {
                payload_well_formed = false;
                observation_errors.push(format!("Re-admission model '{cm}' contradicts latched fan-out worker model '{lm}'"));
            }
        }
        if let (Some(lw), Some(cw)) = (&existing_ob.worker_identity, &cli_wid) {
            if !identities_match_canonical(lw, cw) {
                payload_well_formed = false;
                observation_errors.push(format!("Re-admission worker identity '{cw}' contradicts latched fan-out worker identity '{lw}'"));
            }
        }
    }

    if wave_task_ids.len() < 3 {
        if existing_ob.latched {
            if let Some(wid) = &existing_ob.worker_identity { wave_worker_identities.insert(candidate_task_id.to_string(), wid.clone()); }
            if let Some(wmod) = &existing_ob.worker_model { wave_worker_models.insert(candidate_task_id.to_string(), wmod.clone()); }
            if let Some(vid) = &existing_ob.assigned_verifier_id { wave_verifier_ids.insert(candidate_task_id.to_string(), vid.clone()); }
            if let Some(vmod) = &existing_ob.assigned_verifier_model { wave_verifier_models.insert(candidate_task_id.to_string(), vmod.clone()); }
        }
        let kreq = KernelFanoutRequest {
            surface: "structured_plan".into(), payload_well_formed, is_control_action: false,
            has_spawn_payload: is_mutating_role, has_peer_dependency: false, runtime_state_observed: true,
            is_child_or_worker: false, active_count: wave_task_ids.len().saturating_sub(usize::from(is_mutating_role)),
            pending_count: 0, candidate_count: usize::from(is_mutating_role), no_receipt_bypass,
            kanban_observed: false, wave_worker_ids: wave_task_ids, verifier_groups: Vec::new(),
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
            wave_worker_identities, wave_worker_models, wave_verifier_ids, wave_verifier_models, observation_errors,
        });
    }

    let prior_models = lookup_prior_admit_models(&entries, repo_root, &repo_key, &plan_key);
    let mut kanban_observed = true;
    let hermes_bin = resolve_hermes_bin().map(Some).unwrap_or_else(|e| {
        kanban_observed = false;
        observation_errors.push(e);
        None
    });
    let (mut all_plan_card_ids, mut task_to_card_id, mut card_to_wave_task) =
        (BTreeSet::new(), BTreeMap::new(), BTreeMap::new());
    for t in &plan.tasks {
        let cid = task_card_ids.get(&t.id).cloned().unwrap_or_else(|| t.id.clone());
        all_plan_card_ids.insert(cid.clone());
        task_to_card_id.insert(t.id.clone(), cid);
    }
    for wid in &wave_task_ids {
        if let Some(cid) = task_to_card_id.get(wid) {
            if !is_safe_kanban_card_id(cid) || card_to_wave_task.insert(cid.clone(), wid.clone()).is_some() {
                payload_well_formed = false;
                observation_errors.push(format!("Wave task '{wid}' maps to invalid or duplicate Kanban card ID '{cid}'"));
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(KANBAN_TOTAL_BUDGET_SECS);
    let mut lookups = 0usize;
    let mut worker_cards: BTreeMap<String, ParsedKanbanCard> = BTreeMap::new();
    let mut candidate_verifier_ids: BTreeSet<String> = BTreeSet::new();
    if let (true, true, Some(bin)) = (kanban_observed, payload_well_formed, &hermes_bin) {
        for wid in &wave_task_ids {
            lookups += 1;
            if lookups > MAX_KANBAN_LOOKUPS {
                kanban_observed = false;
                observation_errors.push("Kanban card lookup cap exceeded".into());
                break;
            }
            match query_kanban_card(&task_to_card_id[wid], bin, repo_root, deadline) {
                Ok(card) => {
                    for child_id in &card.children {
                        if !all_plan_card_ids.contains(child_id) && !card_to_wave_task.contains_key(child_id) {
                            candidate_verifier_ids.insert(child_id.clone());
                        }
                    }
                    worker_cards.insert(wid.clone(), card);
                }
                Err(e) => { kanban_observed = false; observation_errors.push(e); }
            }
        }
    }
    let mut resolved_worker_info: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for wid in &wave_task_ids {
        let Some(card) = worker_cards.get(wid) else { continue };
        let is_cand = wid == candidate_task_id;
        if !card.has_assignee {
            observation_errors.push(format!("Worker card '{}' is unassigned", card.id));
        }
        if card.canonical_model.is_none() {
            observation_errors.push(format!("Worker card '{}' lacks a pinned model_override", card.id));
        }
        let status_ok = is_live_kanban_worker_status(&card.status);
        let status_live = card.has_assignee && status_ok;
        if !status_ok {
            observation_errors.push(format!("Worker card '{}' has non-live status '{}'", card.id, card.status));
        }
        let sib_ob = lookup_fanout_review_obligation_from_entries(&entries, repo_root, &repo_key, &plan_key, wid);
        let prior_entry = prior_models.get(wid);
        let prior_mod = sib_ob.worker_model.clone().or_else(|| prior_entry.and_then(|(_, m)| m.clone()));
        if is_cand {
            if cli_model_supplied && cli_cand_model.is_none() {
                payload_well_formed = false;
                observation_errors.push(format!("Candidate task '{wid}' CLI --model must be pinned"));
            }
            if matches!((&cli_cand_model, &card.canonical_model), (Some(cm), Some(km)) if cm != km) {
                payload_well_formed = false;
                observation_errors.push(format!("Candidate task '{wid}' CLI --model contradicts Kanban card model_override"));
            }
        } else if matches!((&prior_mod, &card.canonical_model), (Some(pm), Some(km)) if pm != km) {
            payload_well_formed = false;
            observation_errors.push(format!("Sibling task '{wid}' admitted model contradicts Kanban card model_override"));
        }
        let pinned_model = card.canonical_model.clone().unwrap_or_default();
        if !pinned_model.is_empty() {
            wave_worker_models.insert(wid.clone(), pinned_model.clone());
            let wid_identity = if is_cand {
                cli_cand_runtime.as_ref().map_or_else(|| pinned_model.clone(), |rt| format!("{rt}:{pinned_model}"))
            } else {
                sib_ob.worker_identity.or_else(|| prior_entry.and_then(|(id, _)| id.clone())).unwrap_or_else(|| pinned_model.clone())
            };
            wave_worker_identities.insert(wid.clone(), wid_identity);
        }
        resolved_worker_info.insert(wid.clone(), (pinned_model, status_live));
    }
    let mut verifier_groups = Vec::new();
    if let (true, true, Some(bin)) = (kanban_observed, payload_well_formed, &hermes_bin) {
        for vid in &candidate_verifier_ids {
            lookups += 1;
            if lookups > MAX_KANBAN_LOOKUPS {
                kanban_observed = false;
                observation_errors.push("Kanban verifier lookup cap exceeded".into());
                break;
            }
            match query_kanban_card(vid, bin, repo_root, deadline) {
                Ok(vcard) => {
                    if !vcard.has_assignee {
                        observation_errors.push(format!("Verifier card '{vid}' is unassigned"));
                    }
                    if vcard.canonical_model.is_none() {
                        observation_errors.push(format!("Verifier card '{vid}' lacks a pinned model_override"));
                    }
                    let status_pending = vcard.has_assignee && matches!(vcard.status.as_str(), "todo" | "ready");
                    let mut group_workers = Vec::new();
                    for wid in &wave_task_ids {
                        let w_cid = &task_to_card_id[wid];
                        let wcard = worker_cards.get(wid);
                        let forward = wcard.is_some_and(|c| c.children.contains(vid));
                        let reverse = vcard.parents.contains(w_cid);
                        if forward || reverse {
                            let (wmod, wlive) = resolved_worker_info.get(wid).cloned().unwrap_or_default();
                            group_workers.push(KernelFanoutWorkerLink {
                                worker_id: wid.clone(), card_observed: wcard.is_some(), status_live: wlive,
                                linked_parent: forward && reverse, worker_model: wmod, worker_runtime: String::new(),
                            });
                        }
                    }
                    for p_cid in &vcard.parents {
                        if !card_to_wave_task.contains_key(p_cid) {
                            observation_errors.push(format!("Verifier card '{vid}' parent '{p_cid}' is outside the assigned wave workers"));
                            group_workers.push(KernelFanoutWorkerLink {
                                worker_id: format!("unassigned_parent:{p_cid}"), card_observed: false, status_live: false,
                                linked_parent: false, worker_model: String::new(), worker_runtime: String::new(),
                            });
                        }
                    }
                    let vmod = vcard.canonical_model.unwrap_or_default();
                    if !vmod.is_empty() {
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
    if let (true, Some(orig_vm), Some(cur_vm)) = (existing_ob.latched, &existing_ob.assigned_verifier_model, wave_verifier_models.get(candidate_task_id)) {
        if orig_vm != cur_vm {
            payload_well_formed = false;
            observation_errors.push(format!("Verifier model '{cur_vm}' contradicts latched verifier model '{orig_vm}'"));
        }
    }
    let kreq = KernelFanoutRequest {
        surface: "structured_plan".into(), payload_well_formed, is_control_action: false,
        has_spawn_payload: is_mutating_role, has_peer_dependency: false, runtime_state_observed: true,
        is_child_or_worker: false, active_count: wave_task_ids.len().saturating_sub(usize::from(is_mutating_role)),
        pending_count: 0, candidate_count: usize::from(is_mutating_role), no_receipt_bypass,
        kanban_observed, wave_worker_ids: wave_task_ids, verifier_groups,
    };
    let mut kernel_verdict = eval_fanout(&kreq)?;
    if !kernel_verdict.verdict.admitted {
        for err in &observation_errors {
            if !kernel_verdict.verdict.reasons.iter().any(|r| r.contains(err)) {
                kernel_verdict.verdict.reasons.push(format!("[FANOUT_KANBAN_OBSERVATION] {err}"));
            }
        }
    }
    Ok(PlanFanoutOutcome {
        kernel_request: kreq, kernel_verdict, repo_key, plan_key, latched_from_prior_wave: existing_ob.latched,
        wave_worker_identities, wave_worker_models, wave_verifier_ids, wave_verifier_models, observation_errors,
    })
}
