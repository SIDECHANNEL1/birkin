//! Live Hermes Kanban card observation (`hermes kanban show <ID> --json`) and durable
//! `(repo, plan, task)` review-obligation ledger verification for 3+ worker fan-out (Layer 2 `utils`).

use crate::ledger::{canonical_spec_sha256, read_receipts, resolve_ledger_path, verify_chain};
use crate::project_models::ProjectSpec;
use crate::prove_cache::{run_timed_process, ProcResult};
use crate::workflow_models::{FanoutReviewObligation, REVIEW_CLOSURE_RECEIPT_COMMAND};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const MAX_KANBAN_LOOKUPS: usize = 32;
pub const KANBAN_CALL_TIMEOUT_SECS: u64 = 5;
pub const KANBAN_TOTAL_BUDGET_SECS: u64 = 15;

const NON_REVIEW_RECEIPT_COMMANDS: &[&str] = &[
    "check", "verify", "prove", "eval-rules", "plan-verify", "unit-admit",
    "unit-verify-scope", "unit-evaluate", "stage-verify", "sawyer-verify",
    "blocker-verify", "cutover-verify", "delivery-verify",
];
const UNPINNED_SLUGS: &[&str] = &[
    "default", "inherit", "none", "null", "unknown", "auto", "unassigned",
];

#[derive(Debug, Clone)]
pub struct ParsedKanbanCard {
    pub id: String,
    pub status: String,
    pub has_assignee: bool,
    pub canonical_model: Option<String>,
    pub parents: BTreeSet<String>,
    pub children: BTreeSet<String>,
}

pub fn is_safe_kanban_card_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed == raw
        && Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$").unwrap().is_match(trimmed)
}

pub fn canonicalize_model_slug(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim().to_ascii_lowercase();
    if trimmed.is_empty() || UNPINNED_SLUGS.contains(&trimmed.as_str()) {
        return None;
    }
    let slug = trimmed.rsplit('/').next().unwrap_or(trimmed.as_str()).trim();
    if slug.is_empty() || UNPINNED_SLUGS.contains(&slug) {
        return None;
    }
    Some(slug.to_string())
}

pub fn canonicalize_runtime_slug(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim().to_ascii_lowercase();
    (!trimmed.is_empty() && !UNPINNED_SLUGS.contains(&trimmed.as_str())).then_some(trimmed)
}

/// Parse `hermes kanban show <ID> --json`. Note that `task.assignee` is a Hermes profile
/// name, never a runtime; independence on Kanban cards requires pinned `model_override` slugs.
pub fn parse_kanban_show_value(expected_id: &str, val: &Value) -> Result<ParsedKanbanCard, String> {
    let obj = val.as_object().ok_or_else(|| format!("Kanban card '{expected_id}' payload is not a JSON object"))?;
    let task_obj = obj.get("task").and_then(Value::as_object).ok_or_else(|| format!("Kanban card '{expected_id}' missing 'task' object"))?;
    let got_id = task_obj.get("id").and_then(Value::as_str).ok_or_else(|| format!("Kanban card '{expected_id}' missing string 'task.id'"))?;
    if got_id.trim() != expected_id {
        return Err(format!("Kanban card ID mismatch: requested '{expected_id}', got '{}'", got_id.trim()));
    }
    let status = task_obj
        .get("status")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Kanban card '{expected_id}' missing string 'task.status'"))?
        .trim()
        .to_ascii_lowercase();
    let model_raw = match task_obj.get("model_override") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(format!("Kanban card '{expected_id}' has non-string model_override")),
    };
    let has_assignee = match task_obj.get("assignee") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => {
            let low = s.trim().to_ascii_lowercase();
            !low.is_empty() && !matches!(low.as_str(), "none" | "null" | "unassigned")
        }
        Some(_) => return Err(format!("Kanban card '{expected_id}' has non-string assignee")),
    };
    let parse_links = |key: &str| -> Result<BTreeSet<String>, String> {
        let arr = obj.get(key).and_then(Value::as_array).ok_or_else(|| format!("Kanban card '{expected_id}' missing array '{key}'"))?;
        let mut set = BTreeSet::new();
        for item in arr {
            let s = item.as_str().ok_or_else(|| format!("Kanban card '{expected_id}' field '{key}' contains non-string ID"))?;
            if !is_safe_kanban_card_id(s) {
                return Err(format!("Kanban card '{expected_id}' field '{key}' contains unsafe card ID"));
            }
            if !set.insert(s.to_string()) {
                return Err(format!("Kanban card '{expected_id}' field '{key}' contains duplicate card ID '{s}'"));
            }
        }
        Ok(set)
    };
    Ok(ParsedKanbanCard {
        id: expected_id.to_string(),
        status,
        has_assignee,
        canonical_model: canonicalize_model_slug(model_raw),
        parents: parse_links("parents")?,
        children: parse_links("children")?,
    })
}

pub fn resolve_hermes_bin() -> Result<PathBuf, String> {
    let bin_name = if cfg!(windows) { "hermes.exe" } else { "hermes" };
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(bin_name);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err("Hermes CLI binary `hermes` not found in PATH".into())
}

pub fn query_kanban_card(
    card_id: &str,
    hermes_bin: &Path,
    cwd: &Path,
    deadline: Instant,
) -> Result<ParsedKanbanCard, String> {
    if !is_safe_kanban_card_id(card_id) {
        return Err(format!("Unsafe Kanban card identifier '{card_id}'"));
    }
    let now = Instant::now();
    if now >= deadline {
        return Err("Kanban lookup budget exhausted".into());
    }
    let timeout = deadline.saturating_duration_since(now).as_secs().clamp(1, KANBAN_CALL_TIMEOUT_SECS);
    let bin_str = hermes_bin.to_string_lossy();
    match run_timed_process(&bin_str, &["kanban", "show", card_id, "--json"], cwd, None, timeout, &[]) {
        ProcResult::Finished { ok: true, stdout, .. } => {
            let parsed: Value = serde_json::from_str(stdout.trim())
                .map_err(|e| format!("Invalid JSON from `hermes kanban show {card_id} --json`: {e}"))?;
            parse_kanban_show_value(card_id, &parsed)
        }
        ProcResult::Finished { code, .. } => Err(format!("`hermes kanban show {card_id} --json` exited with status {code}")),
        ProcResult::TimedOut { .. } => Err(format!("`hermes kanban show {card_id} --json` timed out after {timeout}s")),
        ProcResult::NotFound(msg) | ProcResult::SpawnError(msg) => Err(msg),
    }
}

pub fn canonical_repo_plan_keys(repo_root: &Path, plan_path: &Path) -> (String, String) {
    let canon_repo = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let repo_key = canon_repo.to_string_lossy().replace('\\', "/");
    let abs_plan = if plan_path.is_absolute() {
        plan_path.to_path_buf()
    } else if plan_path.exists() {
        fs::canonicalize(plan_path).unwrap_or_else(|_| plan_path.to_path_buf())
    } else {
        repo_root.join(plan_path)
    };
    let canon_plan = fs::canonicalize(&abs_plan).unwrap_or(abs_plan);
    let plan_key = match canon_plan.strip_prefix(&canon_repo) {
        Ok(rel) => rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/"),
        Err(_) => canon_plan.to_string_lossy().replace('\\', "/"),
    };
    (repo_key, plan_key)
}

pub fn entry_repo_key(entry: &Map<String, Value>, meta: Option<&Map<String, Value>>) -> Option<String> {
    meta.and_then(|m| m.get("repo_key").and_then(Value::as_str).map(ToOwned::to_owned))
        .or_else(|| {
            entry.get("repo").and_then(Value::as_str).map(|r| {
                fs::canonicalize(r).unwrap_or_else(|_| PathBuf::from(r)).to_string_lossy().replace('\\', "/")
            })
        })
}

pub fn meta_plan_key(meta: &Map<String, Value>, repo_root: &Path) -> Option<String> {
    meta.get("plan_key")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| meta.get("plan").and_then(Value::as_str).map(|p| canonical_repo_plan_keys(repo_root, Path::new(p)).1))
}

fn entry_matches_repo_plan(
    entry: &Map<String, Value>,
    meta: &Map<String, Value>,
    repo_root: &Path,
    repo_key: &str,
    plan_key: &str,
) -> bool {
    entry_repo_key(entry, Some(meta)).as_deref() == Some(repo_key)
        && meta_plan_key(meta, repo_root).as_deref() == Some(plan_key)
}

fn model_from_identity_str(ident: &str) -> Option<String> {
    canonicalize_model_slug(Some(ident.split_once(':').map_or(ident, |(_, m)| m)))
}

pub fn split_identity_canonical(ident: &str) -> (Option<String>, Option<String>) {
    match ident.trim().split_once(':') {
        Some((r, m)) => (canonicalize_runtime_slug(Some(r)), canonicalize_model_slug(Some(m))),
        None => (None, canonicalize_model_slug(Some(ident))),
    }
}

pub fn identities_match_canonical(a: &str, b: &str) -> bool {
    if a.trim().eq_ignore_ascii_case(b.trim()) {
        return true;
    }
    let (ra, ma) = split_identity_canonical(a);
    let (rb, mb) = split_identity_canonical(b);
    ra == rb && ma.is_some() && ma == mb
}

fn is_passing_unit_admit(entry: &Map<String, Value>) -> bool {
    !entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false)
        && entry.get("command").and_then(Value::as_str) == Some("unit-admit")
        && entry.get("exit_code").and_then(Value::as_i64) == Some(0)
        && entry.get("outcome").and_then(Value::as_str) == Some("PASS")
}

pub fn lookup_prior_admit_models(
    entries: &[Map<String, Value>],
    repo_root: &Path,
    repo_key: &str,
    plan_key: &str,
) -> BTreeMap<String, (Option<String>, Option<String>)> {
    let mut map = BTreeMap::new();
    for entry in entries {
        if !is_passing_unit_admit(entry) {
            continue;
        }
        let Some(meta) = entry.get("meta").and_then(Value::as_object) else { continue };
        if !entry_matches_repo_plan(entry, meta, repo_root, repo_key, plan_key) {
            continue;
        }
        if let Some(tid) = meta.get("task").and_then(Value::as_str) {
            let wid = meta.get("worker_identity").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
            let wmod = meta.get("worker_model").and_then(Value::as_str).and_then(|s| canonicalize_model_slug(Some(s)))
                .or_else(|| wid.as_deref().and_then(model_from_identity_str));
            map.insert(tid.to_string(), (wid, wmod));
        }
    }
    map
}

pub fn lookup_fanout_review_obligation_from_entries(
    entries: &[Map<String, Value>],
    repo_root: &Path,
    repo_key: &str,
    plan_key: &str,
    task_id: &str,
) -> FanoutReviewObligation {
    let mut ob = FanoutReviewObligation::default();
    for (idx, entry) in entries.iter().enumerate() {
        if !is_passing_unit_admit(entry) {
            continue;
        }
        let Some(meta) = entry.get("meta").and_then(Value::as_object) else { continue };
        if !entry_matches_repo_plan(entry, meta, repo_root, repo_key, plan_key) {
            continue;
        }
        let direct_match = meta.get("task").and_then(Value::as_str) == Some(task_id);
        let wave_match = meta.get("wave_worker_ids").and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(task_id)));
        if !direct_match && !wave_match {
            continue;
        }
        ob.admit_entry_index = Some(idx);
        let req_review = meta.get("require_review_on_evaluate").and_then(Value::as_bool) == Some(true);
        let map_or_direct = |map_key: &str, direct_key: &str| -> Option<String> {
            meta.get(map_key).and_then(Value::as_object).and_then(|m| m.get(task_id)).and_then(Value::as_str)
                .or_else(|| direct_match.then(|| meta.get(direct_key).and_then(Value::as_str)).flatten())
                .map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned)
        };
        let entry_wid = map_or_direct("wave_worker_identities", "worker_identity");
        let entry_wmod = map_or_direct("wave_worker_models", "worker_model")
            .and_then(|s| canonicalize_model_slug(Some(&s)))
            .or_else(|| entry_wid.as_deref().and_then(model_from_identity_str));
        let entry_vid = map_or_direct("wave_verifier_ids", "assigned_verifier_id");
        let entry_vmod = map_or_direct("wave_verifier_models", "assigned_verifier_model")
            .and_then(|s| canonicalize_model_slug(Some(&s)));

        if !ob.latched {
            if req_review {
                ob.latched = true;
                ob.worker_identity = entry_wid;
                ob.worker_model = entry_wmod;
                ob.assigned_verifier_id = entry_vid;
                ob.assigned_verifier_model = entry_vmod;
            }
        } else {
            if let (Some(om), Some(nm)) = (&ob.worker_model, &entry_wmod) {
                if om != nm && ob.conflict_error.is_none() {
                    ob.conflict_error = Some(format!("later admission worker model '{nm}' contradicts latched fan-out worker model '{om}'"));
                }
            }
            if let (Some(ow), Some(nw)) = (&ob.worker_identity, &entry_wid) {
                if !identities_match_canonical(ow, nw) && ob.conflict_error.is_none() {
                    ob.conflict_error = Some(format!("later admission worker identity '{nw}' contradicts latched fan-out worker identity '{ow}'"));
                }
            }
            if let (true, Some(ovm), Some(nvm)) = (req_review, &ob.assigned_verifier_model, &entry_vmod) {
                if ovm != nvm && ob.conflict_error.is_none() {
                    ob.conflict_error = Some(format!("later admission verifier model '{nvm}' contradicts latched verifier model '{ovm}'"));
                }
            }
        }
    }
    ob
}

pub fn lookup_fanout_review_obligation(
    repo_root: &Path,
    spec: &ProjectSpec,
    plan_path: Option<&Path>,
    task_id: &str,
) -> Result<FanoutReviewObligation, String> {
    let entries = read_receipts(&resolve_ledger_path(repo_root, spec));
    let (chain_ok, chain_errs) = verify_chain(&entries);
    if !chain_ok {
        return Err(format!("Receipt ledger hash chain is corrupt ({}); refusing unverifiable review obligation state", chain_errs.join("; ")));
    }
    let Some(plan_p) = plan_path else {
        return Ok(FanoutReviewObligation::default());
    };
    let (repo_key, plan_key) = canonical_repo_plan_keys(repo_root, plan_p);
    Ok(lookup_fanout_review_obligation_from_entries(&entries, repo_root, &repo_key, &plan_key, task_id))
}

#[derive(Debug, Clone)]
pub struct ScopedReviewReceipt {
    pub entry_index: usize,
    pub meta: Map<String, Value>,
}

#[allow(clippy::too_many_arguments)]
pub fn lookup_scoped_review_receipt(
    repo_root: &Path,
    spec: &ProjectSpec,
    command: &str,
    expected_tree_digest: Option<&str>,
    expected_git_head: Option<&str>,
    plan_path: Option<&Path>,
    task_id: &str,
    require_explicit_scope: bool,
) -> (bool, Option<ScopedReviewReceipt>) {
    let entries = read_receipts(&resolve_ledger_path(repo_root, spec));
    let (chain_ok, _) = verify_chain(&entries);
    if !chain_ok {
        return (false, None);
    }
    let Some(td) = expected_tree_digest else {
        return (true, None);
    };
    let spec_sha = canonical_spec_sha256(spec);
    let (repo_key, opt_plan_key) = match plan_path {
        Some(p) => {
            let (rk, pk) = canonical_repo_plan_keys(repo_root, p);
            (rk, Some(pk))
        }
        None => (
            fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf()).to_string_lossy().replace('\\', "/"),
            None,
        ),
    };
    let mut fallback_unmatched: Option<ScopedReviewReceipt> = None;
    for (idx, entry) in entries.iter().enumerate().rev() {
        if entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false)
            || entry.get("command").and_then(Value::as_str) != Some(command)
            || entry.get("spec_sha256").and_then(Value::as_str) != Some(spec_sha.as_str())
            || entry.get("tree_digest").and_then(Value::as_str) != Some(td)
            || expected_git_head.is_some_and(|gh| entry.get("git_head").and_then(Value::as_str) != Some(gh))
        {
            continue;
        }
        let meta = entry.get("meta").and_then(Value::as_object).cloned().unwrap_or_default();
        if entry_repo_key(entry, Some(&meta)).as_deref() != Some(repo_key.as_str()) {
            continue;
        }
        let rec_plan = meta_plan_key(&meta, repo_root);
        let rec_task = meta.get("task").and_then(Value::as_str);
        let task_mismatch = rec_task.is_some_and(|rt| rt != task_id);
        let plan_mismatch = matches!((&opt_plan_key, &rec_plan), (Some(ep), Some(rp)) if ep != rp);
        let missing_scope = require_explicit_scope && (rec_task.is_none() || (opt_plan_key.is_some() && rec_plan.is_none()));
        let passed = entry.get("exit_code").and_then(Value::as_i64) == Some(0)
            && entry.get("outcome").and_then(Value::as_str) == Some("PASS");
        if task_mismatch || plan_mismatch || missing_scope {
            if passed && fallback_unmatched.is_none() {
                fallback_unmatched = Some(ScopedReviewReceipt { entry_index: idx, meta });
            }
            continue;
        }
        return (true, passed.then_some(ScopedReviewReceipt { entry_index: idx, meta }));
    }
    (true, fallback_unmatched)
}

#[allow(clippy::too_many_arguments)]
pub fn check_review_no_substitution(
    repo_root: &Path,
    expected_repo_key: &str,
    expected_plan_key: Option<&str>,
    expected_task_id: &str,
    obligation: &FanoutReviewObligation,
    review_receipt_cmd: &str,
    review_entry: Option<&ScopedReviewReceipt>,
    admitted_worker_id: Option<&str>,
    cli_worker_id: Option<&str>,
    reviewer_id: Option<&str>,
) -> Vec<String> {
    let mut issues = Vec::new();
    if let Some(conflict) = &obligation.conflict_error {
        issues.push(conflict.clone());
    }
    let cmd = review_receipt_cmd.trim();
    if NON_REVIEW_RECEIPT_COMMANDS.contains(&cmd) || (obligation.latched && cmd != REVIEW_CLOSURE_RECEIPT_COMMAND) {
        issues.push(format!("review substitution rejected: receipt command '{cmd}' cannot substitute for '{REVIEW_CLOSURE_RECEIPT_COMMAND}'"));
    }
    if let Some(rev_rec) = review_entry {
        let (rev_idx, meta) = (rev_rec.entry_index, &rev_rec.meta);
        if let Some(admit_idx) = obligation.admit_entry_index.filter(|&admit_idx| rev_idx <= admit_idx) {
            issues.push(format!("review receipt at ledger index {rev_idx} predates unit admission at index {admit_idx}; previous same-tree reviews are rejected"));
        }
        if cmd == REVIEW_CLOSURE_RECEIPT_COMMAND {
            if meta.get("closed").and_then(Value::as_bool) != Some(true) {
                issues.push("review receipt does not record closed=true".into());
            }
            if meta.get("request_re_review").and_then(Value::as_bool) == Some(true) {
                issues.push("review receipt still requests re-review".into());
            }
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
    } else if obligation.latched && obligation.admit_entry_index.is_none() {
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
        let (rev_rt, rev_mod) = split_identity_canonical(rev);
        if obligation.latched {
            match (&obligation.assigned_verifier_model, &rev_mod) {
                (Some(expected_vm), Some(rm)) if expected_vm != rm => issues.push(format!("reviewer canonical model '{rm}' does not match assigned Kanban verifier model '{expected_vm}'")),
                (Some(_), None) => issues.push(format!("reviewer identity '{rev}' does not specify a pinned canonical model slug")),
                (None, _) => issues.push("latched fan-out obligation is missing assigned Kanban verifier model".into()),
                _ => {}
            }
        }
        if let Some(auth_w) = authoritative_wid.or(cli_worker_id.map(str::trim).filter(|s| !s.is_empty())) {
            if identities_match_canonical(auth_w, rev) {
                issues.push(format!("reviewer identity '{rev}' is identical to worker identity '{auth_w}'"));
            } else {
                let (w_rt, w_mod_parsed) = split_identity_canonical(auth_w);
                let w_mod = w_mod_parsed.or_else(|| obligation.worker_model.clone());
                let distinct_rt = !obligation.latched && matches!((&w_rt, &rev_rt), (Some(a), Some(b)) if a != b);
                if !distinct_rt && matches!((&w_mod, &rev_mod), (Some(wm), Some(rm)) if wm == rm) {
                    issues.push(format!("reviewer identity '{rev}' shares canonical model with worker '{auth_w}'"));
                }
            }
        }
    }
    issues
}
