//! Cross-process locked `(repo, plan)` reservation state and durable review obligations
//! backed by `src/fanout_journal.rs` (Layer 2 `utils`).

pub use crate::fanout_journal::{
    canonical_repo_key, canonical_repo_plan_keys, normalize_host_path_key,
    obligation_journal_path, parse_json_no_duplicate_keys, resolve_fanout_state_dir,
    resolve_git_birkin_dir, sync_parent_dir,
};
use crate::config_utils::sha256_hex;
use crate::fanout_journal::{
    append_journal_entries, read_journal_entries_for_plan, JournalObligationEntry,
    JOURNAL_SCHEMA_VERSION,
};
use crate::workflow_models::{FanoutReviewObligation, PlanTaskSpec};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const FANOUT_STATE_SCHEMA_VERSION: u32 = 1;

pub fn is_readonly_role_str(role_str: &str) -> bool {
    matches!(
        role_str.trim(),
        "scope" | "review" | "research" | "docs" | "investigate"
    )
}

pub fn is_mutating_role_str(role_str: &str) -> bool {
    matches!(role_str.trim(), "implement" | "finalize")
}

pub fn terminal_plan_task_ids(tasks: &[PlanTaskSpec]) -> BTreeSet<String> {
    tasks
        .iter()
        .filter(|t| {
            (t.status == "done" && !t.completion_evidence.is_empty()) || t.status == "superseded"
        })
        .map(|t| t.id.clone())
        .collect()
}

fn plan_state_stem(repo_key: &str, plan_key: &str) -> String {
    sha256_hex(format!("{repo_key}\0{plan_key}").as_bytes())
}

pub fn plan_state_file_path(
    repo_root: &Path,
    repo_key: &str,
    plan_key: &str,
) -> Result<PathBuf, String> {
    let dir = resolve_fanout_state_dir(repo_root)?;
    Ok(dir.join(format!("{}.json", plan_state_stem(repo_key, plan_key))))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DurableTaskReservation {
    pub reservation_id: String,
    pub task_id: String,
    pub role: String,
    #[serde(default)]
    pub kanban_card_id: Option<String>,
    pub worker_identity: Option<String>,
    #[serde(default)]
    pub worker_runtime: Option<String>,
    pub worker_model: Option<String>,
    pub admitted_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DurableTaskObligation {
    pub task_id: String,
    pub latched: bool,
    pub admission_gen: u64,
    #[serde(default)]
    pub cutoff_admission_token: Option<String>,
    #[serde(default)]
    pub cutoff_receipt_sha256: Option<String>,
    pub worker_identity: Option<String>,
    #[serde(default)]
    pub worker_runtime: Option<String>,
    pub worker_model: Option<String>,
    pub assigned_verifier_id: Option<String>,
    pub assigned_verifier_model: Option<String>,
}

impl DurableTaskObligation {
    fn from_journal(ent: &JournalObligationEntry) -> Self {
        Self {
            task_id: ent.task_id.clone(),
            latched: true,
            admission_gen: ent.admission_gen,
            cutoff_admission_token: ent.cutoff_admission_token.clone(),
            cutoff_receipt_sha256: ent.cutoff_receipt_sha256.clone(),
            worker_identity: ent.worker_identity.clone(),
            worker_runtime: ent.worker_runtime.clone(),
            worker_model: ent.worker_model.clone(),
            assigned_verifier_id: ent.assigned_verifier_id.clone(),
            assigned_verifier_model: ent.assigned_verifier_model.clone(),
        }
    }

    fn to_journal_draft(&self, repo_key: &str, plan_key: &str) -> JournalObligationEntry {
        JournalObligationEntry {
            schema_version: JOURNAL_SCHEMA_VERSION,
            repo_key: repo_key.to_string(),
            plan_key: plan_key.to_string(),
            task_id: self.task_id.clone(),
            admission_gen: self.admission_gen,
            cutoff_admission_token: self.cutoff_admission_token.clone(),
            cutoff_receipt_sha256: self.cutoff_receipt_sha256.clone(),
            worker_identity: self.worker_identity.clone(),
            worker_runtime: self.worker_runtime.clone(),
            worker_model: self.worker_model.clone(),
            assigned_verifier_id: self.assigned_verifier_id.clone(),
            assigned_verifier_model: self.assigned_verifier_model.clone(),
            prev_entry_sha256: String::new(),
            entry_sha256: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DurableFanoutPlanState {
    pub schema_version: u32,
    pub repo_key: String,
    pub plan_key: String,
    pub next_seq: u64,
    #[serde(default)]
    pub reservations: BTreeMap<String, DurableTaskReservation>,
    #[serde(default)]
    pub obligations: BTreeMap<String, DurableTaskObligation>,
    #[serde(default)]
    pub prior_assignments: BTreeMap<String, (Option<String>, Option<String>)>,
    #[serde(default)]
    pub prior_runtimes: BTreeMap<String, Option<String>>,
    #[serde(default)]
    pub admitted_roles: BTreeMap<String, String>,
}

impl DurableFanoutPlanState {
    pub fn empty(repo_key: &str, plan_key: &str) -> Self {
        Self {
            schema_version: FANOUT_STATE_SCHEMA_VERSION,
            repo_key: repo_key.to_string(),
            plan_key: plan_key.to_string(),
            next_seq: 0,
            reservations: BTreeMap::new(),
            obligations: BTreeMap::new(),
            prior_assignments: BTreeMap::new(),
            prior_runtimes: BTreeMap::new(),
            admitted_roles: BTreeMap::new(),
        }
    }

    /// Retire reservations and transient role tags ONLY for tasks explicitly present in
    /// `plan.tasks` with a verified terminal status (`done` + completion_evidence, or `superseded`).
    /// Omitting a task from `plan.json` never retires its pending reservation.
    pub fn reconcile_finished_tasks(&mut self, terminal_ids: &BTreeSet<String>) -> bool {
        let before_res = self.reservations.len();
        let before_roles = self.admitted_roles.len();
        self.reservations.retain(|tid, _| !terminal_ids.contains(tid));
        self.admitted_roles.retain(|tid, _| !terminal_ids.contains(tid));
        self.reservations.len() != before_res || self.admitted_roles.len() != before_roles
    }

    /// Preserve legacy ledger-latched obligations (pre-generation `admission_gen = 0`)
    /// so later sibling admissions never advance an earlier sibling's legacy cutoff (`A13`).
    pub fn hydrate_legacy_obligation(
        &mut self,
        task_id: &str,
        legacy_ob: &FanoutReviewObligation,
        legacy_rt: Option<String>,
        cutoff_sha: Option<String>,
    ) {
        if !legacy_ob.latched || self.obligations.contains_key(task_id) {
            return;
        }
        self.obligations.insert(
            task_id.to_string(),
            DurableTaskObligation {
                task_id: task_id.to_string(),
                latched: true,
                admission_gen: 0,
                cutoff_admission_token: None,
                cutoff_receipt_sha256: cutoff_sha,
                worker_identity: legacy_ob.worker_identity.clone(),
                worker_runtime: legacy_rt,
                worker_model: legacy_ob.worker_model.clone(),
                assigned_verifier_id: legacy_ob.assigned_verifier_id.clone(),
                assigned_verifier_model: legacy_ob.assigned_verifier_model.clone(),
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_admitted_unit(
        &mut self,
        task_id: &str,
        is_mutating_role: bool,
        role_str: &str,
        kanban_card_id: Option<String>,
        eff_wid: Option<String>,
        eff_wrt: Option<String>,
        eff_wmod: Option<String>,
        require_review: bool,
        wave_worker_ids: &[String],
        wave_worker_identities: &BTreeMap<String, String>,
        wave_worker_runtimes: &BTreeMap<String, String>,
        wave_worker_models: &BTreeMap<String, String>,
        wave_verifier_ids: &BTreeMap<String, String>,
        wave_verifier_models: &BTreeMap<String, String>,
        admission_token: &str,
    ) -> (Option<String>, Vec<JournalObligationEntry>) {
        if is_mutating_role
            || (!self.reservations.contains_key(task_id)
                && !self.admitted_roles.get(task_id).is_some_and(|r| is_mutating_role_str(r)))
        {
            self.admitted_roles.insert(task_id.to_string(), role_str.to_string());
        }

        let mut reservation_id = None;
        if is_mutating_role {
            self.next_seq += 1;
            let seq = self.next_seq;
            let rid = format!("res-{}-{seq:06}", &sha256_hex(self.plan_key.as_bytes())[..8]);
            self.reservations.insert(
                task_id.to_string(),
                DurableTaskReservation {
                    reservation_id: rid.clone(),
                    task_id: task_id.to_string(),
                    role: role_str.to_string(),
                    kanban_card_id,
                    worker_identity: eff_wid.clone(),
                    worker_runtime: eff_wrt.clone(),
                    worker_model: eff_wmod.clone(),
                    admitted_seq: seq,
                },
            );
            self.prior_assignments.insert(task_id.to_string(), (eff_wid, eff_wmod));
            self.prior_runtimes.insert(task_id.to_string(), eff_wrt);
            reservation_id = Some(rid);
        }

        let mut journal_drafts = Vec::new();
        if is_mutating_role && require_review {
            let latch_ids: Vec<String> = if wave_worker_ids.len() >= 3 {
                wave_worker_ids.to_vec()
            } else {
                vec![task_id.to_string()]
            };
            for wid in latch_ids {
                let prev = self.obligations.get(&wid).cloned();
                let w_rt = wave_worker_runtimes.get(&wid).cloned()
                    .or_else(|| prev.as_ref().and_then(|p| p.worker_runtime.clone()))
                    .or_else(|| self.prior_runtimes.get(&wid).cloned().flatten())
                    .or_else(|| self.reservations.get(&wid).and_then(|r| r.worker_runtime.clone()));
                let w_mod = wave_worker_models.get(&wid).cloned()
                    .or_else(|| prev.as_ref().and_then(|p| p.worker_model.clone()));
                let w_ident = wave_worker_identities.get(&wid).cloned()
                    .or_else(|| prev.as_ref().and_then(|p| p.worker_identity.clone()));
                let v_id = wave_verifier_ids.get(&wid).cloned()
                    .or_else(|| prev.as_ref().and_then(|p| p.assigned_verifier_id.clone()));
                let v_mod = wave_verifier_models.get(&wid).cloned()
                    .or_else(|| prev.as_ref().and_then(|p| p.assigned_verifier_model.clone()));
                if w_ident.is_some() || w_mod.is_some() {
                    self.prior_assignments.insert(wid.clone(), (w_ident.clone(), w_mod.clone()));
                }
                if w_rt.is_some() || !self.prior_runtimes.contains_key(&wid) {
                    self.prior_runtimes.insert(wid.clone(), w_rt.clone());
                }
                if let Some(res) = self.reservations.get_mut(&wid) {
                    if w_ident.is_some() { res.worker_identity = w_ident.clone(); }
                    if w_rt.is_some() { res.worker_runtime = w_rt.clone(); }
                    if w_mod.is_some() { res.worker_model = w_mod.clone(); }
                }
                let updated = match prev {
                    Some(mut dob) if dob.latched => {
                        let mut changed = false;
                        if wid == task_id {
                            self.next_seq += 1;
                            dob.admission_gen = self.next_seq;
                            dob.cutoff_admission_token = Some(admission_token.to_string());
                            dob.cutoff_receipt_sha256 = None;
                            changed = true;
                        }
                        if w_ident.is_some() && dob.worker_identity != w_ident { dob.worker_identity = w_ident; changed = true; }
                        if w_rt.is_some() && dob.worker_runtime != w_rt { dob.worker_runtime = w_rt; changed = true; }
                        if w_mod.is_some() && dob.worker_model != w_mod { dob.worker_model = w_mod; changed = true; }
                        if v_id.is_some() && dob.assigned_verifier_id != v_id { dob.assigned_verifier_id = v_id; changed = true; }
                        if v_mod.is_some() && dob.assigned_verifier_model != v_mod { dob.assigned_verifier_model = v_mod; changed = true; }
                        if changed {
                            journal_drafts.push(dob.to_journal_draft(&self.repo_key, &self.plan_key));
                        }
                        dob
                    }
                    _ => {
                        self.next_seq += 1;
                        let adm_gen = self.next_seq;
                        let dob = DurableTaskObligation {
                            task_id: wid.clone(),
                            latched: true,
                            admission_gen: adm_gen,
                            cutoff_admission_token: Some(admission_token.to_string()),
                            cutoff_receipt_sha256: None,
                            worker_identity: w_ident,
                            worker_runtime: w_rt,
                            worker_model: w_mod,
                            assigned_verifier_id: v_id,
                            assigned_verifier_model: v_mod,
                        };
                        journal_drafts.push(dob.to_journal_draft(&self.repo_key, &self.plan_key));
                        dob
                    }
                };
                self.obligations.insert(wid, updated);
            }
        }
        (reservation_id, journal_drafts)
    }
}

pub struct FanoutPlanLock {
    _lock_file: File,
    repo_root: PathBuf,
    state_dir: PathBuf,
    state_path: PathBuf,
    latched_marker_path: PathBuf,
    repo_key: String,
    plan_key: String,
}

impl FanoutPlanLock {
    /// Acquire the outer per-`(repo, plan)` cross-process lock before reading `plan.json`,
    /// durable state, obligation journal, or the receipt ledger.
    pub fn acquire(repo_root: &Path, repo_key: &str, plan_key: &str) -> Result<Self, String> {
        let state_dir = resolve_fanout_state_dir(repo_root)?;
        fs::create_dir_all(&state_dir)
            .map_err(|e| format!("Failed creating durable fan-out state directory {}: {e}", state_dir.display()))?;
        let stem = plan_state_stem(repo_key, plan_key);
        let lock_path = state_dir.join(format!("{stem}.lock"));
        let state_path = state_dir.join(format!("{stem}.json"));
        let latched_marker_path = state_dir.join(format!("{stem}.latched"));
        let lock_file = OpenOptions::new()
            .create(true).read(true).write(true).truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("Failed opening fan-out plan lock {}: {e}", lock_path.display()))?;
        lock_file
            .lock()
            .map_err(|e| format!("Failed acquiring fan-out plan lock {}: {e}", lock_path.display()))?;
        Ok(Self {
            _lock_file: lock_file,
            repo_root: repo_root.to_path_buf(),
            state_dir,
            state_path,
            latched_marker_path,
            repo_key: repo_key.to_string(),
            plan_key: plan_key.to_string(),
        })
    }

    pub fn state_file_exists(&self) -> bool {
        self.state_path.is_file()
    }

    pub fn load_state(&self) -> Result<DurableFanoutPlanState, String> {
        let journal_map = read_journal_entries_for_plan(&self.repo_root, &self.repo_key, &self.plan_key)?;
        match fs::metadata(&self.state_path) {
            Ok(md) if md.is_dir() => Err(format!("Durable fan-out state {} is a directory", self.state_path.display())),
            Ok(_) => {
                let mut fh = File::open(&self.state_path)
                    .map_err(|e| format!("Failed opening durable fan-out state {}: {e}", self.state_path.display()))?;
                let mut raw = String::new();
                fh.read_to_string(&mut raw)
                    .map_err(|e| format!("Failed reading durable fan-out state {}: {e}", self.state_path.display()))?;
                let val = parse_json_no_duplicate_keys(&raw)
                    .map_err(|e| format!("Corrupt durable fan-out state JSON in {}: {e}", self.state_path.display()))?;
                let mut parsed: DurableFanoutPlanState = serde_json::from_value(val)
                    .map_err(|e| format!("Invalid durable fan-out state schema in {}: {e}", self.state_path.display()))?;
                if parsed.schema_version != FANOUT_STATE_SCHEMA_VERSION
                    || parsed.repo_key != self.repo_key
                    || parsed.plan_key != self.plan_key
                {
                    return Err(format!(
                        "Durable fan-out state {} does not match expected (repo, plan) binding",
                        self.state_path.display()
                    ));
                }
                for (tid, jent) in &journal_map {
                    let job = DurableTaskObligation::from_journal(jent);
                    if let Some(cur) = parsed.obligations.get(tid) {
                        if matches!((&cur.worker_model, &job.worker_model), (Some(a), Some(b)) if a != b)
                            || matches!((&cur.worker_runtime, &job.worker_runtime), (Some(a), Some(b)) if a != b)
                            || matches!((&cur.assigned_verifier_model, &job.assigned_verifier_model), (Some(a), Some(b)) if a != b)
                        {
                            return Err(format!(
                                "Durable fan-out state {} contradicts obligation journal for task '{tid}'",
                                self.state_path.display()
                            ));
                        }
                        if cur.admission_gen < job.admission_gen {
                            parsed.obligations.insert(tid.clone(), job);
                        }
                    } else {
                        parsed.obligations.insert(tid.clone(), job);
                    }
                    parsed.next_seq = parsed.next_seq.max(jent.admission_gen);
                }
                Ok(parsed)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !journal_map.is_empty() {
                    let mut recovered = DurableFanoutPlanState::empty(&self.repo_key, &self.plan_key);
                    for (tid, jent) in &journal_map {
                        recovered.next_seq = recovered.next_seq.max(jent.admission_gen);
                        if jent.worker_identity.is_some() || jent.worker_model.is_some() {
                            recovered.prior_assignments.insert(
                                tid.clone(),
                                (jent.worker_identity.clone(), jent.worker_model.clone()),
                            );
                        }
                        if jent.worker_runtime.is_some() {
                            recovered.prior_runtimes.insert(tid.clone(), jent.worker_runtime.clone());
                        }
                        recovered.obligations.insert(tid.clone(), DurableTaskObligation::from_journal(jent));
                    }
                    return Ok(recovered);
                }
                if self.latched_marker_path.exists() {
                    return Err(format!(
                        "Missing durable fan-out state {} and obligation journal for latched plan",
                        self.state_path.display()
                    ));
                }
                Ok(DurableFanoutPlanState::empty(&self.repo_key, &self.plan_key))
            }
            Err(e) => Err(format!("Failed inspecting durable fan-out state {}: {e}", self.state_path.display())),
        }
    }

    /// Prove the state directory is writable before recording a passing admission.
    pub fn preflight_writable(&self) -> Result<PathBuf, String> {
        let tmp_path = self.state_dir.join(format!(
            ".{}.tmp.{}", plan_state_stem(&self.repo_key, &self.plan_key), std::process::id()
        ));
        let mut tmp = OpenOptions::new()
            .create(true).write(true).truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("Failed staging durable fan-out state {}: {e}", tmp_path.display()))?;
        tmp.write_all(b"{}").and_then(|_| tmp.flush()).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("Failed writing staged fan-out state {}: {e}", tmp_path.display())
        })?;
        Ok(tmp_path)
    }

    pub fn commit_staged_state(&self, staged_tmp: &Path, state: &DurableFanoutPlanState) -> Result<(), String> {
        let payload = serde_json::to_string_pretty(state)
            .map_err(|e| format!("Failed serializing durable fan-out state: {e}"))?;
        let write_and_sync = || -> Result<(), String> {
            let mut fh = OpenOptions::new()
                .create(true).write(true).truncate(true)
                .open(staged_tmp)
                .map_err(|e| format!("Failed opening staged fan-out state {}: {e}", staged_tmp.display()))?;
            fh.write_all(payload.as_bytes())
                .map_err(|e| format!("Failed writing durable fan-out state {}: {e}", staged_tmp.display()))?;
            fh.sync_all()
                .map_err(|e| format!("Failed syncing durable fan-out state {}: {e}", staged_tmp.display()))?;
            drop(fh);
            fs::rename(staged_tmp, &self.state_path)
                .map_err(|e| format!("Failed committing durable fan-out state {}: {e}", self.state_path.display()))?;
            sync_parent_dir(&self.state_dir)?;
            Ok(())
        };
        let res = write_and_sync();
        if res.is_err() {
            let _ = fs::remove_file(staged_tmp);
        }
        res
    }

    pub fn save_state(&self, state: &DurableFanoutPlanState) -> Result<(), String> {
        let staged = self.preflight_writable()?;
        self.commit_staged_state(&staged, state)
    }

    pub fn commit_state_and_journal(
        &self,
        staged_tmp: &Path,
        orig_existed: bool,
        orig_state: &DurableFanoutPlanState,
        new_state: &DurableFanoutPlanState,
        journal_drafts: Vec<JournalObligationEntry>,
    ) -> Result<(), String> {
        self.commit_staged_state(staged_tmp, new_state)?;
        if !journal_drafts.is_empty() {
            if let Err(e) = append_journal_entries(&self.repo_root, journal_drafts) {
                self.rollback_state_only(orig_existed, orig_state);
                return Err(e);
            }
        }
        if !new_state.obligations.is_empty() && !self.latched_marker_path.exists() {
            let write_marker = || -> Result<(), String> {
                let mut m = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&self.latched_marker_path)
                    .map_err(|e| {
                        format!(
                            "Failed creating fan-out latch marker {}: {e}",
                            self.latched_marker_path.display()
                        )
                    })?;
                m.write_all(b"latched\n")
                    .and_then(|_| m.sync_all())
                    .map_err(|e| {
                        format!(
                            "Failed syncing fan-out latch marker {}: {e}",
                            self.latched_marker_path.display()
                        )
                    })?;
                sync_parent_dir(&self.state_dir)
            };
            if let Err(e) = write_marker() {
                self.rollback_state_only(orig_existed, orig_state);
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn rollback_state_only(&self, orig_existed: bool, orig_state: &DurableFanoutPlanState) {
        if orig_existed || !orig_state.obligations.is_empty() {
            let _ = self.save_state(orig_state);
        } else {
            let _ = fs::remove_file(&self.state_path);
            let _ = sync_parent_dir(&self.state_dir);
        }
    }
}

/// Acquire `FanoutPlanLock` before checking file existence or reading durable state so a
/// reader can never race a concurrent first write.
pub fn read_durable_plan_state_readonly(
    repo_root: &Path,
    repo_key: &str,
    plan_key: &str,
) -> Result<DurableFanoutPlanState, String> {
    let lock = FanoutPlanLock::acquire(repo_root, repo_key, plan_key)?;
    lock.load_state()
}
