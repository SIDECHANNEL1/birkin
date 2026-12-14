//! In-memory durable `(repo, plan)` reservation and review-obligation models backed by
//! `src/fanout_journal.rs` and `src/fanout_state_lock.rs` (Layer 2 `utils`).

pub use crate::fanout_journal::{
    canonical_repo_key, canonical_repo_plan_keys, normalize_host_path_key,
    obligation_journal_path, parse_json_no_duplicate_keys, resolve_canonical_repo_plan,
    resolve_fanout_state_dir, resolve_git_birkin_dir, sync_parent_dir,
};
pub use crate::fanout_state_lock::{
    read_durable_plan_state_readonly, CommittedPlanStateTx, FanoutPlanLock,
};
use crate::config_utils::sha256_hex;
use crate::fanout_journal::JournalObligationEntry;
use crate::workflow_models::{FanoutReviewObligation, PlanTaskSpec};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const FANOUT_STATE_SCHEMA_VERSION: u32 = 1;
pub const LEGACY_RECOVERED_RES_PREFIX: &str = "legacy-journal-unreconciled:";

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

pub(crate) fn plan_state_stem(repo_key: &str, plan_key: &str) -> String {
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

#[derive(Debug, Clone, Default)]
pub struct ReservationBoardProvenance {
    pub kanban_card_id: Option<String>,
    pub explicit_card_mapping: bool,
    pub board_provenance: Option<String>,
    pub bound_card_model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DurableTaskReservation {
    pub reservation_id: String,
    pub task_id: String,
    pub role: String,
    #[serde(default)]
    pub kanban_card_id: Option<String>,
    #[serde(default)]
    pub explicit_card_mapping: bool,
    #[serde(default)]
    pub board_provenance: Option<String>,
    #[serde(default)]
    pub bound_card_model: Option<String>,
    pub worker_identity: Option<String>,
    #[serde(default)]
    pub worker_runtime: Option<String>,
    pub worker_model: Option<String>,
    pub admitted_seq: u64,
}

impl DurableTaskReservation {
    pub(crate) fn from_journal(ent: &JournalObligationEntry) -> Option<Self> {
        let rid = ent.reservation_id.clone()?;
        Some(Self {
            reservation_id: rid,
            task_id: ent.task_id.clone(),
            role: ent.role.clone().unwrap_or_else(|| "implement".into()),
            kanban_card_id: ent.kanban_card_id.clone(),
            explicit_card_mapping: ent.explicit_card_mapping.unwrap_or(false),
            board_provenance: ent.board_provenance.clone(),
            bound_card_model: ent.bound_card_model.clone(),
            worker_identity: ent.worker_identity.clone(),
            worker_runtime: ent.worker_runtime.clone(),
            worker_model: ent.worker_model.clone(),
            admitted_seq: ent.admission_gen,
        })
    }

    fn to_journal_draft(&self, repo_key: &str, plan_key: &str) -> JournalObligationEntry {
        let mut draft =
            JournalObligationEntry::empty_draft(repo_key, plan_key, &self.task_id, self.admitted_seq);
        draft.record_kind = Some("reservation".into());
        draft.reservation_id = Some(self.reservation_id.clone());
        draft.role = Some(self.role.clone());
        draft.kanban_card_id = self.kanban_card_id.clone();
        draft.explicit_card_mapping = Some(self.explicit_card_mapping);
        draft.board_provenance = self.board_provenance.clone();
        draft.bound_card_model = self.bound_card_model.clone();
        draft.worker_identity = self.worker_identity.clone();
        draft.worker_runtime = self.worker_runtime.clone();
        draft.worker_model = self.worker_model.clone();
        draft
    }
}

fn make_release_journal_draft(
    repo_key: &str,
    plan_key: &str,
    task_id: &str,
    seq: u64,
    kind: &str,
    reservation_id: Option<String>,
) -> JournalObligationEntry {
    let mut draft = JournalObligationEntry::empty_draft(repo_key, plan_key, task_id, seq);
    draft.record_kind = Some(kind.to_string());
    draft.reservation_id = reservation_id;
    draft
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
    pub(crate) fn from_journal(ent: &JournalObligationEntry) -> Self {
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
        let mut draft = JournalObligationEntry::empty_draft(
            repo_key,
            plan_key,
            &self.task_id,
            self.admission_gen,
        );
        draft.cutoff_admission_token = self.cutoff_admission_token.clone();
        draft.cutoff_receipt_sha256 = self.cutoff_receipt_sha256.clone();
        draft.worker_identity = self.worker_identity.clone();
        draft.worker_runtime = self.worker_runtime.clone();
        draft.worker_model = self.worker_model.clone();
        draft.assigned_verifier_id = self.assigned_verifier_id.clone();
        draft.assigned_verifier_model = self.assigned_verifier_model.clone();
        draft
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

    pub fn reconcile_finished_tasks(&mut self, terminal_ids: &BTreeSet<String>) -> bool {
        !self.collect_and_retire_finished_tasks(terminal_ids).is_empty()
    }

    pub fn collect_and_retire_finished_tasks(
        &mut self,
        terminal_ids: &BTreeSet<String>,
    ) -> Vec<JournalObligationEntry> {
        let mut drafts = Vec::new();
        for tid in terminal_ids {
            if let Some(res) = self.reservations.remove(tid) {
                self.next_seq += 1;
                drafts.push(make_release_journal_draft(
                    &self.repo_key,
                    &self.plan_key,
                    tid,
                    self.next_seq,
                    "retire_reservation",
                    Some(res.reservation_id),
                ));
            }
            self.admitted_roles.remove(tid);
        }
        drafts
    }

    /// Reconcile legacy-journal-synthesized reservations against verified ledger receipts:
    /// removes reservations with trustworthy `unit-cancel` PASS receipts and upgrades surviving
    /// ones with their verified `unit-admit` `reservation_id` so legitimate cancellation works.
    pub fn reconcile_legacy_recovered_reservations_from_ledger(
        &mut self,
        entries: &[Map<String, Value>],
        repo_root: &Path,
    ) {
        let legacy_tids: Vec<String> = self
            .reservations
            .iter()
            .filter(|(_, r)| r.reservation_id.starts_with(LEGACY_RECOVERED_RES_PREFIX))
            .map(|(k, _)| k.clone())
            .collect();
        if legacy_tids.is_empty() {
            return;
        }
        let mut ledger_state: BTreeMap<String, (Option<String>, bool)> = BTreeMap::new();
        for ent in entries {
            if ent.get("_corrupt").and_then(Value::as_bool).unwrap_or(false)
                || ent.get("exit_code").and_then(Value::as_i64) != Some(0)
                || ent.get("outcome").and_then(Value::as_str) != Some("PASS")
            {
                continue;
            }
            let Some(cmd) = ent.get("command").and_then(Value::as_str) else {
                continue;
            };
            let Some(meta) = ent.get("meta").and_then(Value::as_object) else {
                continue;
            };
            let e_rk = meta
                .get("repo_key")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| ent.get("repo").and_then(Value::as_str).map(|r| canonical_repo_key(Path::new(r))));
            let e_pk = meta
                .get("plan_key")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| {
                    meta.get("plan")
                        .and_then(Value::as_str)
                        .map(|p| resolve_canonical_repo_plan(repo_root, Path::new(p)).1)
                });
            if e_rk.as_deref() != Some(self.repo_key.as_str())
                || e_pk.as_deref() != Some(self.plan_key.as_str())
            {
                continue;
            }
            let Some(tid) = meta.get("task").and_then(Value::as_str) else {
                continue;
            };
            if !legacy_tids.iter().any(|t| t == tid) {
                continue;
            }
            match cmd {
                "unit-admit" if meta.get("admitted").and_then(Value::as_bool) == Some(true) => {
                    let role = meta.get("role").and_then(Value::as_str).unwrap_or("implement");
                    if is_mutating_role_str(role) {
                        let rid = meta.get("reservation_id").and_then(Value::as_str).map(ToOwned::to_owned);
                        ledger_state.insert(tid.to_string(), (rid, false));
                    }
                }
                "unit-cancel" if meta.get("cancelled").and_then(Value::as_bool) == Some(true) => {
                    let crid = meta.get("reservation_id").and_then(Value::as_str);
                    let matches_prior = match ledger_state.get(tid) {
                        Some((Some(pr), _)) => Some(pr.as_str()) == crid,
                        _ => true,
                    };
                    if matches_prior {
                        ledger_state.insert(tid.to_string(), (None, true));
                    }
                }
                _ => {}
            }
        }
        for tid in legacy_tids {
            match ledger_state.get(&tid) {
                Some((_, true)) => {
                    self.reservations.remove(&tid);
                    if self.admitted_roles.get(&tid).is_some_and(|r| is_mutating_role_str(r)) {
                        self.admitted_roles.remove(&tid);
                    }
                }
                Some((Some(real_rid), false)) => {
                    if let Some(res) = self.reservations.get_mut(&tid) {
                        res.reservation_id = real_rid.clone();
                    }
                }
                _ => {}
            }
        }
    }

    pub fn record_cancelled_reservation(&mut self, task_id: &str) -> Vec<JournalObligationEntry> {
        let mut drafts = Vec::new();
        if let Some(res) = self.reservations.remove(task_id) {
            self.next_seq += 1;
            let rid = (!res.reservation_id.starts_with(LEGACY_RECOVERED_RES_PREFIX))
                .then_some(res.reservation_id);
            drafts.push(make_release_journal_draft(
                &self.repo_key,
                &self.plan_key,
                task_id,
                self.next_seq,
                "cancel_reservation",
                rid,
            ));
        }
        if self.admitted_roles.get(task_id).is_some_and(|r| is_mutating_role_str(r)) {
            self.admitted_roles.remove(task_id);
        }
        drafts
    }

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
        prov: ReservationBoardProvenance,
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
        let mut journal_drafts = Vec::new();
        let mut reservation_id = None;
        if is_mutating_role {
            let prev_res = self.reservations.get(task_id);
            let sticky_cid = prev_res
                .and_then(|r| r.kanban_card_id.clone())
                .or(prov.kanban_card_id);
            let sticky_exp =
                prev_res.is_some_and(|r| r.explicit_card_mapping) || prov.explicit_card_mapping;
            let sticky_prov = match (
                prev_res.and_then(|r| r.board_provenance.as_deref()),
                prov.board_provenance.as_deref(),
            ) {
                (Some("board_bound"), _) | (_, Some("board_bound")) => Some("board_bound".into()),
                (Some("board_uncertain"), _)
                | (_, Some("board_uncertain"))
                | (None, Some("local_no_hermes")) if prev_res.is_some() => {
                    Some("board_uncertain".into())
                }
                _ => prov.board_provenance,
            };
            let sticky_bmod = prev_res
                .and_then(|r| r.bound_card_model.clone())
                .or(prov.bound_card_model);
            self.next_seq += 1;
            let seq = self.next_seq;
            let rid = format!("res-{}-{seq:06}", &sha256_hex(self.plan_key.as_bytes())[..8]);
            let res_rec = DurableTaskReservation {
                reservation_id: rid.clone(),
                task_id: task_id.to_string(),
                role: role_str.to_string(),
                kanban_card_id: sticky_cid,
                explicit_card_mapping: sticky_exp,
                board_provenance: sticky_prov,
                bound_card_model: sticky_bmod,
                worker_identity: eff_wid.clone(),
                worker_runtime: eff_wrt.clone(),
                worker_model: eff_wmod.clone(),
                admitted_seq: seq,
            };
            journal_drafts.push(res_rec.to_journal_draft(&self.repo_key, &self.plan_key));
            self.reservations.insert(task_id.to_string(), res_rec);
            self.prior_assignments.insert(task_id.to_string(), (eff_wid, eff_wmod));
            self.prior_runtimes.insert(task_id.to_string(), eff_wrt);
            reservation_id = Some(rid);
        }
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
                let w_mod = wave_worker_models.get(&wid).cloned().or_else(|| prev.as_ref().and_then(|p| p.worker_model.clone()));
                let w_ident = wave_worker_identities.get(&wid).cloned().or_else(|| prev.as_ref().and_then(|p| p.worker_identity.clone()));
                let v_id = wave_verifier_ids.get(&wid).cloned().or_else(|| prev.as_ref().and_then(|p| p.assigned_verifier_id.clone()));
                let v_mod = wave_verifier_models.get(&wid).cloned().or_else(|| prev.as_ref().and_then(|p| p.assigned_verifier_model.clone()));
                if w_ident.is_some() || w_mod.is_some() {
                    self.prior_assignments.insert(wid.clone(), (w_ident.clone(), w_mod.clone()));
                }
                if w_rt.is_some() || !self.prior_runtimes.contains_key(&wid) {
                    self.prior_runtimes.insert(wid.clone(), w_rt.clone());
                }
                if let Some(res) = self.reservations.get_mut(&wid) {
                    if w_ident.is_some() { res.worker_identity = w_ident.clone(); }
                    if w_rt.is_some() { res.worker_runtime = w_rt.clone(); }
                    if w_mod.is_some() {
                        res.worker_model = w_mod.clone();
                        if res.bound_card_model.is_none() { res.bound_card_model = w_mod.clone(); }
                    }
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
                        let dob = DurableTaskObligation {
                            task_id: wid.clone(), latched: true, admission_gen: self.next_seq,
                            cutoff_admission_token: Some(admission_token.to_string()), cutoff_receipt_sha256: None,
                            worker_identity: w_ident, worker_runtime: w_rt, worker_model: w_mod,
                            assigned_verifier_id: v_id, assigned_verifier_model: v_mod,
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
