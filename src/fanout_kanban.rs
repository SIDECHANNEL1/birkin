//! Live Hermes Kanban card observation (`hermes kanban show <ID> --json`) and durable
//! `(repo, plan, task)` review-obligation verification for 3+ worker fan-out (Layer 2 `utils`).

pub use crate::fanout_io::ParsedKanbanCard;
pub use crate::fanout_state::{
    canonical_repo_key, canonical_repo_plan_keys, normalize_host_path_key,
};
use crate::fanout_io::PersistenceIo;
use crate::fanout_state::{
    is_mutating_role_str, is_readonly_role_str, DurableFanoutPlanState, FanoutPlanLock,
};
use crate::ledger::{canonical_spec_sha256, VerifiedLedgerSnapshot};
use crate::project_models::ProjectSpec;
use crate::prove::cache::{run_timed_process_duration, ProcResult};
use crate::workflow_models::{FanoutReviewObligation, REVIEW_CLOSURE_RECEIPT_COMMAND};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
#[cfg(unix)]
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MAX_KANBAN_LOOKUPS: usize = 32;
pub const KANBAN_CALL_TIMEOUT_SECS: u64 = 5;
pub const KANBAN_TOTAL_BUDGET_SECS: u64 = 15;

const NON_REVIEW_RECEIPT_COMMANDS: &[&str] = &[
    "check", "verify", "prove", "eval-rules", "plan-verify", "unit-admit", "unit-cancel",
    "unit-verify-scope", "unit-evaluate", "stage-verify", "sawyer-verify",
    "blocker-verify", "cutover-verify", "delivery-verify",
];
const UNPINNED_SLUGS: &[&str] = &[
    "default", "inherit", "none", "null", "unknown", "auto", "unassigned",
];

pub fn is_safe_kanban_card_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty() && trimmed.len() <= 128 && trimmed == raw
        && Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$").unwrap().is_match(trimmed)
}

pub fn canonicalize_model_slug(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim().to_ascii_lowercase();
    if trimmed.is_empty() || UNPINNED_SLUGS.contains(&trimmed.as_str()) { return None; }
    let slug = trimmed.rsplit('/').next().unwrap_or(trimmed.as_str()).trim();
    if slug.is_empty() || UNPINNED_SLUGS.contains(&slug) || slug.starts_with(':') || slug.ends_with(':') {
        return None;
    }
    if let Some((base, tag)) = slug.split_once(':') {
        if base.trim().is_empty() || tag.trim().is_empty() || UNPINNED_SLUGS.contains(&base.trim()) {
            return None;
        }
    }
    Some(slug.to_string())
}

pub fn canonicalize_runtime_slug(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim().to_ascii_lowercase();
    (!trimmed.is_empty() && !trimmed.contains('/') && !trimmed.contains(':') && !UNPINNED_SLUGS.contains(&trimmed.as_str()))
        .then_some(trimmed)
}

fn is_unambiguous_bare_model_str(ident: &str) -> bool {
    let t = ident.trim();
    !t.contains(':') || t.split_once(':').is_some_and(|(lhs, _)| lhs.contains('/'))
}

fn split_runtime_prefixed_candidate(ident: &str) -> Option<(String, String)> {
    let (lhs, rhs) = ident.trim().split_once(':')?;
    if lhs.contains('/') {
        return None;
    }
    Some((canonicalize_runtime_slug(Some(lhs))?, canonicalize_model_slug(Some(rhs))?))
}

/// Match bare tagged models (such as `provider/verifier:v2` with `verifier:v2`) before
/// interpreting `:` as a `runtime:model` separator (`A15`).
pub fn resolve_identity_against_known_model(ident: &str, known_model: Option<&str>) -> (Option<String>, Option<String>) {
    let trimmed = ident.trim();
    let bare_mod = canonicalize_model_slug(Some(trimmed));
    if is_unambiguous_bare_model_str(trimmed) { return (None, bare_mod); }
    if let Some(km) = known_model.and_then(|m| canonicalize_model_slug(Some(m))) {
        if bare_mod.as_deref() == Some(km.as_str()) { return (None, bare_mod); }
        if let Some((rt, rm)) = split_runtime_prefixed_candidate(trimmed) {
            if rm == km || !km.contains(':') { return (Some(rt), Some(rm)); }
        }
        if km.contains(':') && trimmed.matches(':').count() == 1 { return (None, bare_mod); }
    }
    split_runtime_prefixed_candidate(trimmed).map_or((None, bare_mod), |(rt, rm)| (Some(rt), Some(rm)))
}

pub fn split_identity_canonical(ident: &str) -> (Option<String>, Option<String>) {
    resolve_identity_against_known_model(ident, None)
}

pub fn identities_match_canonical(a: &str, b: &str) -> bool {
    let (ta, tb) = (a.trim(), b.trim());
    if ta.is_empty() || tb.is_empty() { return false; }
    if ta.eq_ignore_ascii_case(tb) { return true; }
    if is_unambiguous_bare_model_str(ta) || is_unambiguous_bare_model_str(tb) {
        let (ma, mb) = (canonicalize_model_slug(Some(ta)), canonicalize_model_slug(Some(tb)));
        return ma.is_some() && ma == mb;
    }
    let (ma_bare, mb_bare) = (canonicalize_model_slug(Some(ta)), canonicalize_model_slug(Some(tb)));
    if ma_bare.is_some() && ma_bare == mb_bare { return true; }
    matches!((split_runtime_prefixed_candidate(ta), split_runtime_prefixed_candidate(tb)), (Some(pa), Some(pb)) if pa == pb)
}

fn is_executable_candidate(cand: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(cand).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(unix))]
    { cand.is_file() }
}

pub fn resolve_hermes_bin() -> Result<PathBuf, String> {
    let bin_name = if cfg!(windows) { "hermes.exe" } else { "hermes" };
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(bin_name);
            if is_executable_candidate(&cand) { return Ok(cand); }
        }
    }
    Err("Executable Hermes CLI binary `hermes` not found in PATH".into())
}

/// Parse `hermes kanban show <ID> --json`. `task.assignee` is a profile, never a runtime.
pub fn parse_kanban_show_value(expected_id: &str, val: &Value) -> Result<ParsedKanbanCard, String> {
    let obj = val.as_object().ok_or_else(|| format!("Kanban card '{expected_id}' payload is not a JSON object"))?;
    let task_obj = obj.get("task").and_then(Value::as_object).ok_or_else(|| format!("Kanban card '{expected_id}' missing 'task' object"))?;
    let got_id = task_obj.get("id").and_then(Value::as_str).ok_or_else(|| format!("Kanban card '{expected_id}' missing string 'task.id'"))?;
    if got_id.trim() != expected_id {
        return Err(format!("Kanban card ID mismatch: requested '{expected_id}', got '{}'", got_id.trim()));
    }
    let status = task_obj.get("status").and_then(Value::as_str)
        .ok_or_else(|| format!("Kanban card '{expected_id}' missing string 'task.status'"))?.trim().to_ascii_lowercase();
    let model_raw = match task_obj.get("model_override") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(format!("Kanban card '{expected_id}' has non-string model_override")),
    };
    let has_assignee = match task_obj.get("assignee") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !matches!(s.trim().to_ascii_lowercase().as_str(), "" | "none" | "null" | "unassigned"),
        Some(_) => return Err(format!("Kanban card '{expected_id}' has non-string assignee")),
    };
    let parse_links = |key: &str| -> Result<BTreeSet<String>, String> {
        let arr = obj.get(key).and_then(Value::as_array).ok_or_else(|| format!("Kanban card '{expected_id}' missing array '{key}'"))?;
        let mut set = BTreeSet::new();
        for item in arr {
            let s = item.as_str().ok_or_else(|| format!("Kanban card '{expected_id}' field '{key}' contains non-string ID"))?;
            if !is_safe_kanban_card_id(s) { return Err(format!("Kanban card '{expected_id}' field '{key}' contains unsafe card ID")); }
            if !set.insert(s.to_string()) { return Err(format!("Kanban card '{expected_id}' field '{key}' contains duplicate card ID '{s}'")); }
        }
        Ok(set)
    };
    let canonical_model = canonicalize_model_slug(model_raw);
    let raw_pinned_model = canonical_model.as_ref().and_then(|_| model_raw.map(|s| s.trim().to_string()));
    Ok(ParsedKanbanCard {
        id: expected_id.to_string(), status, has_assignee, raw_pinned_model, canonical_model,
        parents: parse_links("parents")?, children: parse_links("children")?,
    })
}

pub fn observe_kanban_card_with_io(
    card_id: &str, hermes_bin: Option<&Path>, cwd: &Path, deadline: Instant, io: &dyn PersistenceIo,
) -> Result<ParsedKanbanCard, String> {
    if let Some(sim) = io.simulated_kanban_card(card_id) { return sim; }
    let bin = hermes_bin.ok_or_else(|| "Executable Hermes CLI binary `hermes` not found in PATH".to_string())?;
    query_kanban_card(card_id, bin, cwd, deadline)
}

pub fn query_kanban_card(card_id: &str, hermes_bin: &Path, cwd: &Path, deadline: Instant) -> Result<ParsedKanbanCard, String> {
    if !is_safe_kanban_card_id(card_id) {
        return Err(format!("Unsafe Kanban card identifier '{card_id}'"));
    }
    let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
        return Err("Kanban lookup budget exhausted".into());
    };
    let call_limit = rem.min(Duration::from_secs(KANBAN_CALL_TIMEOUT_SECS));
    let bin_str = hermes_bin.to_string_lossy();
    match run_timed_process_duration(&bin_str, &["kanban", "show", card_id, "--json"], cwd, None, call_limit, &[]) {
        ProcResult::Finished { ok: true, stdout, .. } => {
            if Instant::now() > deadline { return Err("Kanban lookup budget exhausted".into()); }
            let parsed: Value = serde_json::from_str(stdout.trim())
                .map_err(|e| format!("Invalid JSON from `hermes kanban show {card_id} --json`: {e}"))?;
            if Instant::now() > deadline { return Err("Kanban lookup budget exhausted".into()); }
            parse_kanban_show_value(card_id, &parsed)
        }
        ProcResult::Finished { code, .. } => Err(format!("`hermes kanban show {card_id} --json` exited with status {code}")),
        ProcResult::TimedOut { .. } => Err(format!("`hermes kanban show {card_id} --json` timed out after {}ms", call_limit.as_millis())),
        ProcResult::NotFound(msg) | ProcResult::SpawnError(msg) => Err(msg),
    }
}

pub fn entry_repo_key(entry: &Map<String, Value>, meta: Option<&Map<String, Value>>) -> Option<String> {
    meta.and_then(|m| m.get("repo_key").and_then(Value::as_str).map(ToOwned::to_owned))
        .or_else(|| entry.get("repo").and_then(Value::as_str).map(|r| canonical_repo_key(Path::new(r))))
}

pub fn meta_plan_key(meta: &Map<String, Value>, repo_root: &Path) -> Option<String> {
    meta.get("plan_key").and_then(Value::as_str).map(ToOwned::to_owned)
        .or_else(|| meta.get("plan").and_then(Value::as_str).map(|p| canonical_repo_plan_keys(repo_root, Path::new(p)).1))
}

fn entry_matches_repo_plan(entry: &Map<String, Value>, meta: &Map<String, Value>, repo_root: &Path, repo_key: &str, plan_key: &str) -> bool {
    entry_repo_key(entry, Some(meta)).as_deref() == Some(repo_key) && meta_plan_key(meta, repo_root).as_deref() == Some(plan_key)
}

pub fn compose_worker_identity(rt: Option<&str>, model: Option<&str>) -> Option<String> {
    match (rt.filter(|s| !s.is_empty()), model.filter(|s| !s.is_empty())) {
        (Some(r), Some(m)) => Some(format!("{r}:{m}")),
        (Some(r), None) => Some(r.to_string()),
        (None, Some(m)) => Some(m.to_string()),
        (None, None) => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriorWorkerAssignment {
    pub worker_identity: Option<String>, pub worker_runtime: Option<String>,
    pub worker_model: Option<String>, pub model_explicit: bool,
}

impl PriorWorkerAssignment {
    pub fn resolve_against_model(&self, known_model: Option<&str>) -> (Option<String>, Option<String>) {
        match (self.model_explicit, self.worker_identity.as_deref(), known_model) {
            (false, Some(raw_w), Some(km)) => resolve_identity_against_known_model(raw_w, Some(km)),
            _ => (self.worker_runtime.clone(), self.worker_model.clone()),
        }
    }
}

fn meta_task_str(meta: &Map<String, Value>, tid: &str, direct: bool, map_k: &str, dir_k: &str) -> Option<String> {
    meta.get(map_k).and_then(Value::as_object).and_then(|m| m.get(tid)).and_then(Value::as_str)
        .or_else(|| direct.then(|| meta.get(dir_k).and_then(Value::as_str)).flatten())
        .map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned)
}

fn extract_entry_worker_assignment(meta: &Map<String, Value>, task_id: &str, direct_match: bool) -> PriorWorkerAssignment {
    let wid_raw = meta_task_str(meta, task_id, direct_match, "wave_worker_identities", "worker_identity");
    let wrt_exp = meta_task_str(meta, task_id, direct_match, "wave_worker_runtimes", "worker_runtime")
        .and_then(|s| canonicalize_runtime_slug(Some(&s)));
    let wmod_exp = meta_task_str(meta, task_id, direct_match, "wave_worker_models", "worker_model")
        .and_then(|s| canonicalize_model_slug(Some(&s)));
    let req_rev = meta.get("require_review_on_evaluate").and_then(Value::as_bool) == Some(true);
    let has_fanout = meta.contains_key("fanout_admitted") || meta.contains_key("require_review_on_evaluate") || meta.contains_key("wave_worker_ids");
    let rt_only = (direct_match && meta.get("worker_runtime_only").and_then(Value::as_bool) == Some(true))
        || (wrt_exp.is_some() && wmod_exp.is_none() && wid_raw.as_deref().is_none_or(|w| canonicalize_runtime_slug(Some(w)) == wrt_exp))
        || (has_fanout && !req_rev && wmod_exp.is_none() && wrt_exp.is_none() && wid_raw.as_deref().is_some_and(|w| canonicalize_runtime_slug(Some(w)).is_some()));
    if rt_only {
        let worker_runtime = wrt_exp.or_else(|| canonicalize_runtime_slug(wid_raw.as_deref()));
        let worker_identity = compose_worker_identity(worker_runtime.as_deref(), None).or(wid_raw);
        PriorWorkerAssignment { worker_identity, worker_runtime, worker_model: None, model_explicit: true }
    } else if let Some(km) = wmod_exp {
        let worker_runtime = wrt_exp.or_else(|| wid_raw.as_deref().and_then(|w| resolve_identity_against_known_model(w, Some(&km)).0));
        let worker_identity = compose_worker_identity(worker_runtime.as_deref(), Some(&km)).or(wid_raw);
        PriorWorkerAssignment { worker_identity, worker_runtime, worker_model: Some(km), model_explicit: true }
    } else {
        let model_explicit = wid_raw.as_deref().is_none_or(is_unambiguous_bare_model_str);
        let (rt, worker_model) = wid_raw.as_deref().map_or((None, None), |w| resolve_identity_against_known_model(w, None));
        let worker_runtime = wrt_exp.or(rt);
        let worker_identity = if model_explicit { compose_worker_identity(worker_runtime.as_deref(), worker_model.as_deref()).or(wid_raw) } else { wid_raw };
        PriorWorkerAssignment { worker_identity, worker_runtime, worker_model, model_explicit }
    }
}

fn is_passing_unit_admit(entry: &Map<String, Value>) -> bool {
    !entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false)
        && entry.get("command").and_then(Value::as_str) == Some("unit-admit")
        && entry.get("exit_code").and_then(Value::as_i64) == Some(0)
        && entry.get("outcome").and_then(Value::as_str) == Some("PASS")
}

pub fn lookup_prior_admit_roles(
    entries: &[Map<String, Value>], repo_root: &Path, repo_key: &str, plan_key: &str,
) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for entry in entries {
        if !is_passing_unit_admit(entry) { continue; }
        let Some(meta) = entry.get("meta").and_then(Value::as_object) else { continue };
        if !entry_matches_repo_plan(entry, meta, repo_root, repo_key, plan_key) { continue; }
        let (Some(tid), Some(role)) = (
            meta.get("task").and_then(Value::as_str),
            meta.get("role").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()),
        ) else { continue };
        if is_mutating_role_str(role) || !map.get(tid).is_some_and(|prev| is_mutating_role_str(prev)) {
            map.insert(tid.to_string(), role.to_string());
        }
    }
    map
}

pub fn lookup_prior_admit_assignments(
    entries: &[Map<String, Value>], repo_root: &Path, repo_key: &str, plan_key: &str,
) -> BTreeMap<String, PriorWorkerAssignment> {
    let mut map: BTreeMap<String, PriorWorkerAssignment> = BTreeMap::new();
    let mut latched: BTreeSet<String> = BTreeSet::new();
    for entry in entries {
        if !is_passing_unit_admit(entry) { continue; }
        let Some(meta) = entry.get("meta").and_then(Value::as_object) else { continue };
        if meta.get("role").and_then(Value::as_str).is_some_and(is_readonly_role_str) { continue; }
        if !entry_matches_repo_plan(entry, meta, repo_root, repo_key, plan_key) { continue; }
        let req_rev = meta.get("require_review_on_evaluate").and_then(Value::as_bool) == Some(true);
        let direct_tid = meta.get("task").and_then(Value::as_str);
        let mut tids: BTreeSet<&str> = direct_tid.into_iter().collect();
        if let Some(arr) = meta.get("wave_worker_ids").and_then(Value::as_array) {
            tids.extend(arr.iter().filter_map(Value::as_str));
        }
        for tid in tids {
            let is_direct = direct_tid == Some(tid);
            if req_rev { latched.insert(tid.to_string()); }
            let cur = extract_entry_worker_assignment(meta, tid, is_direct);
            if cur.worker_identity.is_none() && cur.worker_runtime.is_none() && cur.worker_model.is_none() { continue; }
            if !latched.contains(tid) && is_direct {
                map.insert(tid.to_string(), cur);
                continue;
            }
            let prev = map.remove(tid).unwrap_or_default();
            let (prev_rt, prev_m) = if cur.model_explicit && cur.worker_model.is_some() { prev.resolve_against_model(cur.worker_model.as_deref()) } else { (prev.worker_runtime, prev.worker_model) };
            let (cur_rt, cur_m) = if !cur.model_explicit && prev_m.is_some() { cur.resolve_against_model(prev_m.as_deref()) } else { (cur.worker_runtime, cur.worker_model) };
            let model_explicit = cur.model_explicit || (prev_m.is_some() && prev.model_explicit);
            let (rt, m) = (cur_rt.or(prev_rt), cur_m.or(prev_m));
            let wid = if model_explicit { compose_worker_identity(rt.as_deref(), m.as_deref()).or(cur.worker_identity).or(prev.worker_identity) } else { cur.worker_identity.or(prev.worker_identity) };
            map.insert(tid.to_string(), PriorWorkerAssignment { worker_identity: wid, worker_runtime: rt, worker_model: m, model_explicit });
        }
    }
    map
}

pub fn lookup_prior_admit_models(
    entries: &[Map<String, Value>], repo_root: &Path, repo_key: &str, plan_key: &str,
) -> BTreeMap<String, (Option<String>, Option<String>)> {
    lookup_prior_admit_assignments(entries, repo_root, repo_key, plan_key)
        .into_iter().map(|(k, v)| (k, (v.worker_identity, v.worker_model))).collect()
}

pub fn lookup_fanout_review_obligation_from_entries(
    entries: &[Map<String, Value>], repo_root: &Path, repo_key: &str, plan_key: &str, task_id: &str,
) -> FanoutReviewObligation {
    let mut ob = FanoutReviewObligation::default();
    for (idx, entry) in entries.iter().enumerate() {
        if !is_passing_unit_admit(entry) { continue; }
        let Some(meta) = entry.get("meta").and_then(Value::as_object) else { continue };
        if meta.get("role").and_then(Value::as_str).is_some_and(is_readonly_role_str) { continue; }
        if !entry_matches_repo_plan(entry, meta, repo_root, repo_key, plan_key) { continue; }
        let direct_match = meta.get("task").and_then(Value::as_str) == Some(task_id);
        let wave_match = meta.get("wave_worker_ids").and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(task_id)));
        if !direct_match && !wave_match { continue; }
        let req_review = meta.get("require_review_on_evaluate").and_then(Value::as_bool) == Some(true);
        let entry_asgn = extract_entry_worker_assignment(meta, task_id, direct_match);
        let (entry_wid, entry_wmod) = (entry_asgn.worker_identity, entry_asgn.worker_model);
        let entry_vid = meta_task_str(meta, task_id, direct_match, "wave_verifier_ids", "assigned_verifier_id");
        let entry_vmod = meta_task_str(meta, task_id, direct_match, "wave_verifier_models", "assigned_verifier_model")
            .and_then(|s| canonicalize_model_slug(Some(&s)));

        if !ob.latched {
            if direct_match || req_review { ob.admit_entry_index = Some(idx); }
            if req_review {
                ob.latched = true;
                ob.worker_identity = entry_wid;
                ob.worker_model = entry_wmod;
                ob.assigned_verifier_id = entry_vid;
                ob.assigned_verifier_model = entry_vmod;
            }
        } else {
            if direct_match { ob.admit_entry_index = Some(idx); }
            if let (true, Some(om), Some(nm)) = (ob.conflict_error.is_none(), &ob.worker_model, &entry_wmod) {
                if om != nm { ob.conflict_error = Some(format!("later admission worker model '{nm}' contradicts latched fan-out worker model '{om}'")); }
            }
            if let (true, Some(ow), Some(nw)) = (ob.conflict_error.is_none(), &ob.worker_identity, &entry_wid) {
                if !identities_match_canonical(ow, nw) { ob.conflict_error = Some(format!("later admission worker identity '{nw}' contradicts latched fan-out worker identity '{ow}'")); }
            }
            if let (true, true, Some(ovm), Some(nvm)) = (req_review, ob.conflict_error.is_none(), &ob.assigned_verifier_model, &entry_vmod) {
                if ovm != nvm { ob.conflict_error = Some(format!("later admission verifier model '{nvm}' contradicts latched verifier model '{ovm}'")); }
            }
        }
    }
    ob
}

pub fn merge_obligation_with_durable(
    snapshot: &VerifiedLedgerSnapshot, durable: &DurableFanoutPlanState,
    repo_root: &Path, repo_key: &str, plan_key: &str, task_id: &str,
) -> (FanoutReviewObligation, Option<u64>) {
    let mut ob = lookup_fanout_review_obligation_from_entries(&snapshot.entries, repo_root, repo_key, plan_key, task_id);
    let mut req_gen = None;
    if let Some(dob) = durable.obligations.get(task_id).filter(|d| d.latched) {
        req_gen = (dob.admission_gen > 0).then_some(dob.admission_gen);
        if ob.latched {
            if let (true, Some(dw), Some(lw)) = (ob.conflict_error.is_none(), &dob.worker_identity, &ob.worker_identity) {
                if !identities_match_canonical(dw, lw) { ob.conflict_error = Some(format!("ledger worker identity '{lw}' contradicts durable obligation '{dw}'")); }
            }
            if let (true, Some(dm), Some(lm)) = (ob.conflict_error.is_none(), &dob.worker_model, &ob.worker_model) {
                if dm != lm { ob.conflict_error = Some(format!("ledger worker model '{lm}' contradicts durable obligation '{dm}'")); }
            }
            if let (true, Some(dvm), Some(lvm)) = (ob.conflict_error.is_none(), &dob.assigned_verifier_model, &ob.assigned_verifier_model) {
                if dvm != lvm { ob.conflict_error = Some(format!("ledger verifier model '{lvm}' contradicts durable obligation '{dvm}'")); }
            }
        }
        ob.latched = true;
        if dob.worker_identity.is_some() { ob.worker_identity = dob.worker_identity.clone(); }
        if dob.worker_model.is_some() { ob.worker_model = dob.worker_model.clone(); }
        if dob.assigned_verifier_id.is_some() { ob.assigned_verifier_id = dob.assigned_verifier_id.clone(); }
        if dob.assigned_verifier_model.is_some() { ob.assigned_verifier_model = dob.assigned_verifier_model.clone(); }
        let matched_cutoff = snapshot.entries.iter().rposition(|e| {
            dob.cutoff_admission_token.as_deref().is_some_and(|tok| e.get("meta").and_then(Value::as_object).and_then(|m| m.get("admission_token")).and_then(Value::as_str) == Some(tok))
                || dob.cutoff_receipt_sha256.as_deref().is_some_and(|sha| e.get("receipt_sha256").and_then(Value::as_str) == Some(sha))
        });
        if let Some(pos) = matched_cutoff { ob.admit_entry_index = Some(ob.admit_entry_index.map_or(pos, |cur| cur.max(pos))); }
    }
    (ob, req_gen)
}

pub fn lookup_fanout_review_obligation(
    repo_root: &Path, spec: &ProjectSpec, plan_path: Option<&Path>, task_id: &str,
) -> Result<FanoutReviewObligation, String> {
    let Some(plan_p) = plan_path else {
        VerifiedLedgerSnapshot::capture_strict(repo_root, spec)?;
        return Ok(FanoutReviewObligation::default());
    };
    let (repo_key, plan_key) = canonical_repo_plan_keys(repo_root, plan_p);
    let lock = FanoutPlanLock::acquire(repo_root, &repo_key, &plan_key)?;
    let durable = lock.load_state()?;
    let snapshot = VerifiedLedgerSnapshot::capture_strict(repo_root, spec)?;
    Ok(merge_obligation_with_durable(&snapshot, &durable, repo_root, &repo_key, &plan_key, task_id).0)
}

#[derive(Debug, Clone)]
pub struct ScopedReviewReceipt { pub entry_index: usize, pub meta: Map<String, Value> }

#[allow(clippy::too_many_arguments)]
pub fn lookup_scoped_review_receipt_in_snapshot(
    snapshot: &VerifiedLedgerSnapshot, repo_root: &Path, spec: &ProjectSpec, command: &str,
    expected_tree_digest: Option<&str>, expected_git_head: Option<&str>,
    repo_key: &str, opt_plan_key: Option<&str>, task_id: &str, require_explicit_scope: bool,
) -> (bool, Option<ScopedReviewReceipt>) {
    if !snapshot.chain_ok { return (false, None); }
    let Some(td) = expected_tree_digest else { return (true, None); };
    let spec_sha = canonical_spec_sha256(spec);
    let mut fallback_unmatched: Option<ScopedReviewReceipt> = None;
    for (idx, entry) in snapshot.entries.iter().enumerate().rev() {
        if entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false)
            || entry.get("command").and_then(Value::as_str) != Some(command)
            || entry.get("spec_sha256").and_then(Value::as_str) != Some(spec_sha.as_str())
            || entry.get("tree_digest").and_then(Value::as_str) != Some(td)
            || expected_git_head.is_some_and(|gh| entry.get("git_head").and_then(Value::as_str) != Some(gh))
        { continue; }
        let meta = entry.get("meta").and_then(Value::as_object).cloned().unwrap_or_default();
        if entry_repo_key(entry, Some(&meta)).as_deref() != Some(repo_key) { continue; }
        let (rec_plan, rec_task) = (meta_plan_key(&meta, repo_root), meta.get("task").and_then(Value::as_str));
        let mismatch = rec_task.is_some_and(|rt| rt != task_id)
            || matches!((opt_plan_key, rec_plan.as_deref()), (Some(ep), Some(rp)) if ep != rp)
            || (require_explicit_scope && (rec_task.is_none() || (opt_plan_key.is_some() && rec_plan.is_none())));
        let passed = entry.get("exit_code").and_then(Value::as_i64) == Some(0)
            && entry.get("outcome").and_then(Value::as_str) == Some("PASS");
        if mismatch {
            if passed && fallback_unmatched.is_none() { fallback_unmatched = Some(ScopedReviewReceipt { entry_index: idx, meta }); }
            continue;
        }
        return (true, passed.then_some(ScopedReviewReceipt { entry_index: idx, meta }));
    }
    (true, fallback_unmatched)
}

#[allow(clippy::too_many_arguments)]
pub fn lookup_scoped_review_receipt(
    repo_root: &Path, spec: &ProjectSpec, command: &str, expected_tree_digest: Option<&str>,
    expected_git_head: Option<&str>, plan_path: Option<&Path>, task_id: &str, require_explicit_scope: bool,
) -> (bool, Option<ScopedReviewReceipt>) {
    let snapshot = VerifiedLedgerSnapshot::capture(repo_root, spec);
    let (repo_key, opt_plan_key) = plan_path.map_or_else(
        || (canonical_repo_key(repo_root), None),
        |p| { let (rk, pk) = canonical_repo_plan_keys(repo_root, p); (rk, Some(pk)) },
    );
    lookup_scoped_review_receipt_in_snapshot(&snapshot, repo_root, spec, command, expected_tree_digest, expected_git_head, &repo_key, opt_plan_key.as_deref(), task_id, require_explicit_scope)
}

#[allow(clippy::too_many_arguments)]
pub fn check_review_no_substitution(
    repo_root: &Path, expected_repo_key: &str, expected_plan_key: Option<&str>, expected_task_id: &str,
    obligation: &FanoutReviewObligation, review_receipt_cmd: &str, review_entry: Option<&ScopedReviewReceipt>,
    admitted_worker_id: Option<&str>, cli_worker_id: Option<&str>, reviewer_id: Option<&str>,
) -> Vec<String> {
    check_review_no_substitution_with_gen(repo_root, expected_repo_key, expected_plan_key, expected_task_id, obligation, None, review_receipt_cmd, review_entry, admitted_worker_id, cli_worker_id, reviewer_id)
}

#[allow(clippy::too_many_arguments)]
pub fn check_review_no_substitution_with_gen(
    repo_root: &Path, expected_repo_key: &str, expected_plan_key: Option<&str>, expected_task_id: &str,
    obligation: &FanoutReviewObligation, required_admission_gen: Option<u64>, review_receipt_cmd: &str,
    review_entry: Option<&ScopedReviewReceipt>, admitted_worker_id: Option<&str>,
    cli_worker_id: Option<&str>, reviewer_id: Option<&str>,
) -> Vec<String> {
    let mut issues = Vec::new();
    if let Some(conflict) = &obligation.conflict_error { issues.push(conflict.clone()); }
    let cmd = review_receipt_cmd.trim();
    if NON_REVIEW_RECEIPT_COMMANDS.contains(&cmd) || (obligation.latched && cmd != REVIEW_CLOSURE_RECEIPT_COMMAND) {
        issues.push(format!("review substitution rejected: receipt command '{cmd}' cannot substitute for '{REVIEW_CLOSURE_RECEIPT_COMMAND}'"));
    }
    if let Some(rev_rec) = review_entry {
        let (rev_idx, meta) = (rev_rec.entry_index, &rev_rec.meta);
        if let Some(admit_idx) = obligation.admit_entry_index.filter(|&admit_idx| rev_idx <= admit_idx) {
            issues.push(format!("review receipt at ledger index {rev_idx} predates unit admission at index {admit_idx}; previous same-tree reviews are rejected"));
        }
        if let Some(req_gen) = required_admission_gen {
            match meta.get("fanout_admission_gen").and_then(Value::as_u64) {
                Some(got_gen) if got_gen != req_gen => issues.push(format!("review receipt generation {got_gen} predates unit admission generation {req_gen}; previous same-tree reviews are rejected")),
                None if obligation.admit_entry_index.is_none() => issues.push("review receipt predates unit admission in moved receipt ledger".into()),
                _ => {}
            }
        } else if obligation.latched && obligation.admit_entry_index.is_none() {
            issues.push("latched fan-out obligation missing admission cutoff evidence".into());
        }
        if cmd == REVIEW_CLOSURE_RECEIPT_COMMAND {
            if meta.get("closed").and_then(Value::as_bool) != Some(true) { issues.push("review receipt does not record closed=true".into()); }
            if meta.get("request_re_review").and_then(Value::as_bool) == Some(true) { issues.push("review receipt still requests re-review".into()); }
        }
        if meta.get("repo_key").and_then(Value::as_str).is_some_and(|rk| rk != expected_repo_key) {
            issues.push("review receipt repo_key does not match evaluated repository".into());
        }
        if let Some(ep) = expected_plan_key {
            match meta_plan_key(meta, repo_root).as_deref() {
                Some(rp) if rp != ep => issues.push(format!("review receipt plan '{rp}' does not match evaluated plan '{ep}'")),
                None if obligation.latched => issues.push("review receipt missing plan binding required for 3+ worker fan-out review".into()),
                _ => {}
            }
        }
        match meta.get("task").and_then(Value::as_str) {
            Some(rt) if rt != expected_task_id => issues.push(format!("review receipt task '{rt}' does not match evaluated task '{expected_task_id}'")),
            None if obligation.latched => issues.push("review receipt missing task binding required for 3+ worker fan-out review".into()),
            _ => {}
        }
    } else if obligation.latched && obligation.admit_entry_index.is_none() && required_admission_gen.is_none() {
        issues.push("latched fan-out obligation missing admission ledger index".into());
    }

    let authoritative_wid = if obligation.latched {
        if let (Some(lw), Some(aw)) = (obligation.worker_identity.as_deref(), admitted_worker_id) {
            if !identities_match_canonical(lw, aw) {
                issues.push(format!("latest admitted worker identity '{aw}' contradicts latched fan-out worker identity '{lw}'"));
            }
        }
        obligation.worker_identity.as_deref().or(admitted_worker_id)
    } else {
        admitted_worker_id.or(obligation.worker_identity.as_deref())
    };
    if let (Some(auth_w), Some(cli_w)) = (authoritative_wid, cli_worker_id.map(str::trim).filter(|s| !s.is_empty())) {
        if !identities_match_canonical(auth_w, cli_w) {
            issues.push(format!("worker_identity override '{cli_w}' contradicts admitted worker identity '{auth_w}'"));
        }
    }
    if let Some(rev) = reviewer_id.map(str::trim).filter(|s| !s.is_empty()) {
        let auth_w_opt = authoritative_wid.or(cli_worker_id.map(str::trim).filter(|s| !s.is_empty()));
        if obligation.latched {
            let (_, rev_mod) = resolve_identity_against_known_model(rev, obligation.assigned_verifier_model.as_deref());
            match (&obligation.assigned_verifier_model, &rev_mod) {
                (Some(expected_vm), Some(rm)) if expected_vm != rm => issues.push(format!("reviewer canonical model '{rm}' does not match assigned Kanban verifier model '{expected_vm}'")),
                (Some(_), None) => issues.push(format!("reviewer identity '{rev}' does not specify a pinned canonical model slug")),
                (None, _) => issues.push("latched fan-out obligation is missing assigned Kanban verifier model".into()),
                _ => {}
            }
            if let Some(auth_w) = auth_w_opt {
                let w_mod = obligation.worker_model.clone().or_else(|| resolve_identity_against_known_model(auth_w, None).1);
                let w_bare = canonicalize_model_slug(Some(auth_w));
                if identities_match_canonical(auth_w, rev) {
                    issues.push(format!("reviewer identity '{rev}' is identical to worker identity '{auth_w}'"));
                } else if rev_mod.as_ref().is_some_and(|rm| w_mod.as_ref() == Some(rm) || (obligation.worker_model.is_none() && w_bare.as_ref() == Some(rm))) {
                    issues.push(format!("reviewer identity '{rev}' shares canonical model with worker '{auth_w}'"));
                }
            }
        } else if let Some(auth_w) = auth_w_opt {
            if identities_match_canonical(auth_w, rev) {
                issues.push(format!("reviewer identity '{rev}' is identical to worker identity '{auth_w}'"));
            } else {
                let (w_bare, rev_bare) = (canonicalize_model_slug(Some(auth_w)), canonicalize_model_slug(Some(rev)));
                let masked_self = matches!((&w_bare, split_runtime_prefixed_candidate(rev)), (Some(wb), Some((_, rm))) if *wb == rm)
                    || matches!((&rev_bare, split_runtime_prefixed_candidate(auth_w)), (Some(rb), Some((_, wm))) if *rb == wm);
                let (w_rt, w_mod_p) = resolve_identity_against_known_model(auth_w, obligation.worker_model.as_deref());
                let w_mod = obligation.worker_model.clone().or(w_mod_p);
                let (rev_rt, rev_mod) = resolve_identity_against_known_model(rev, w_mod.as_deref());
                if masked_self || (w_mod.as_ref().is_some_and(|wm| rev_mod.as_ref() == Some(wm)) && !matches!((&w_rt, &rev_rt), (Some(a), Some(b)) if a != b)) {
                    issues.push(format!("reviewer identity '{rev}' shares canonical model with worker '{auth_w}'"));
                }
            }
        }
    }
    issues
}
