//! Cross-process locked `(repo, plan)` state persistence, legacy journal reservation
//! recovery, and fail-closed transactional rollback with uncertainty markers (Layer 2 `utils`).

use crate::fanout_io::{
    create_exclusive_temp_file, parse_json_no_duplicate_keys, sync_parent_dir, PersistenceIo,
    RealPersistenceIo,
};
use crate::fanout_journal::{
    begin_journal_append_with_io, replay_journal_for_plan, resolve_fanout_state_dir,
    JournalAppendTx, JournalObligationEntry,
};
use crate::fanout_state::{
    is_mutating_role_str, plan_state_stem, DurableFanoutPlanState, DurableTaskObligation,
    DurableTaskReservation, FANOUT_STATE_SCHEMA_VERSION, LEGACY_RECOVERED_RES_PREFIX,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub struct FanoutPlanLock {
    _lock_file: File,
    repo_root: PathBuf,
    state_dir: PathBuf,
    state_path: PathBuf,
    active_marker_path: PathBuf,
    latched_marker_path: PathBuf,
    uncertain_marker_path: PathBuf,
    repo_key: String,
    plan_key: String,
}

pub struct CommittedPlanStateTx<'a> {
    lock: &'a FanoutPlanLock,
    journal_tx: Option<JournalAppendTx>,
    orig_bytes: Option<Vec<u8>>,
    orig_active: bool,
    orig_latched: bool,
    committed: bool,
}

impl CommittedPlanStateTx<'_> {
    pub fn commit(mut self) {
        self.committed = true;
        if let Some(jtx) = self.journal_tx.take() {
            jtx.commit();
        }
    }

    pub fn rollback_with_io(mut self, io: &dyn PersistenceIo) -> Result<(), String> {
        self.committed = true;
        self.lock.rollback_state_and_journal(
            self.orig_bytes.as_deref(),
            self.orig_active,
            self.orig_latched,
            self.journal_tx.take(),
            io,
        )
    }
}

impl Drop for CommittedPlanStateTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.lock.rollback_state_and_journal(
                self.orig_bytes.as_deref(),
                self.orig_active,
                self.orig_latched,
                self.journal_tx.take(),
                &RealPersistenceIo,
            );
        }
    }
}

impl FanoutPlanLock {
    pub fn acquire(repo_root: &Path, repo_key: &str, plan_key: &str) -> Result<Self, String> {
        let state_dir = resolve_fanout_state_dir(repo_root)?;
        fs::create_dir_all(&state_dir).map_err(|e| {
            format!("Failed creating durable fan-out state directory {}: {e}", state_dir.display())
        })?;
        let stem = plan_state_stem(repo_key, plan_key);
        let lock_path = state_dir.join(format!("{stem}.lock"));
        let state_path = state_dir.join(format!("{stem}.json"));
        let active_marker_path = state_dir.join(format!("{stem}.active"));
        let latched_marker_path = state_dir.join(format!("{stem}.latched"));
        let uncertain_marker_path = state_dir.join(format!("{stem}.uncertain"));
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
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
            active_marker_path,
            latched_marker_path,
            uncertain_marker_path,
            repo_key: repo_key.to_string(),
            plan_key: plan_key.to_string(),
        })
    }

    /// Record an explicit rollback-uncertainty marker so subsequent admissions, cancellations,
    /// reviews, and evaluations fail closed rather than trusting an unverified receipt or cutoff.
    pub fn mark_rollback_uncertain(&self, detail: &str) {
        if let Ok(mut fh) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.uncertain_marker_path)
        {
            let _ = fh.write_all(detail.as_bytes());
            let _ = fh.write_all(b"\n");
            let _ = fh.sync_all();
        }
        let _ = sync_parent_dir(&self.state_dir);
    }

    pub fn load_state(&self) -> Result<DurableFanoutPlanState, String> {
        if self.uncertain_marker_path.exists() {
            return Err(format!(
                "Durable fan-out state {} has an unresolved rollback-uncertainty marker ({}); refusing to trust unverified state or cutoff",
                self.state_path.display(),
                self.uncertain_marker_path.display()
            ));
        }
        let replay = replay_journal_for_plan(&self.repo_root, &self.repo_key, &self.plan_key)?;
        match fs::metadata(&self.state_path) {
            Ok(md) if md.is_dir() => Err(format!(
                "Durable fan-out state {} is a directory",
                self.state_path.display()
            )),
            Ok(_) => {
                let mut fh = File::open(&self.state_path).map_err(|e| {
                    format!("Failed opening durable fan-out state {}: {e}", self.state_path.display())
                })?;
                let mut raw = String::new();
                fh.read_to_string(&mut raw).map_err(|e| {
                    format!("Failed reading durable fan-out state {}: {e}", self.state_path.display())
                })?;
                let val = parse_json_no_duplicate_keys(&raw).map_err(|e| {
                    format!("Corrupt durable fan-out state JSON in {}: {e}", self.state_path.display())
                })?;
                let mut parsed: DurableFanoutPlanState = serde_json::from_value(val).map_err(|e| {
                    format!("Invalid durable fan-out state schema in {}: {e}", self.state_path.display())
                })?;
                if parsed.schema_version != FANOUT_STATE_SCHEMA_VERSION
                    || parsed.repo_key != self.repo_key
                    || parsed.plan_key != self.plan_key
                {
                    return Err(format!(
                        "Durable fan-out state {} does not match expected (repo, plan) binding",
                        self.state_path.display()
                    ));
                }
                parsed.next_seq = parsed.next_seq.max(replay.max_seq);
                for (tid, jent) in &replay.obligations {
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
                }
                for (tid, jres) in &replay.reservations {
                    if !parsed.reservations.contains_key(tid) {
                        if let Some(rec) = DurableTaskReservation::from_journal(jres) {
                            parsed
                                .admitted_roles
                                .entry(tid.clone())
                                .or_insert_with(|| rec.role.clone());
                            parsed.reservations.insert(tid.clone(), rec);
                        }
                    }
                }
                Ok(parsed)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if replay.has_any_plan_entry {
                    let mut recovered = DurableFanoutPlanState::empty(&self.repo_key, &self.plan_key);
                    recovered.next_seq = replay.max_seq;
                    recovered.prior_assignments = replay.prior_assignments;
                    recovered.prior_runtimes = replay.prior_runtimes;
                    recovered.admitted_roles = replay.roles;
                    for (tid, jres) in &replay.reservations {
                        if let Some(rec) = DurableTaskReservation::from_journal(jres) {
                            recovered.reservations.insert(tid.clone(), rec);
                        }
                    }
                    for (tid, jent) in &replay.obligations {
                        recovered
                            .obligations
                            .insert(tid.clone(), DurableTaskObligation::from_journal(jent));
                        // Mixed-version safety: legacy obligation-only journals carry no v2
                        // reservation/cancel/retire records, so synthesize conservative mutating
                        // reservations until reconciled by terminal plan completion or verified cancellation.
                        if !replay.v2_tracked_tasks.contains(tid)
                            && !recovered.reservations.contains_key(tid)
                        {
                            let role = recovered
                                .admitted_roles
                                .get(tid)
                                .cloned()
                                .unwrap_or_else(|| "implement".into());
                            if is_mutating_role_str(&role) {
                                recovered.admitted_roles.insert(tid.clone(), role.clone());
                                recovered.reservations.insert(
                                    tid.clone(),
                                    DurableTaskReservation {
                                        reservation_id: format!("{LEGACY_RECOVERED_RES_PREFIX}{tid}"),
                                        task_id: tid.clone(),
                                        role,
                                        kanban_card_id: None,
                                        explicit_card_mapping: false,
                                        board_provenance: Some("board_bound".into()),
                                        bound_card_model: jent.worker_model.clone(),
                                        worker_identity: jent.worker_identity.clone(),
                                        worker_runtime: jent.worker_runtime.clone(),
                                        worker_model: jent.worker_model.clone(),
                                        admitted_seq: jent.admission_gen,
                                    },
                                );
                            }
                        }
                    }
                    return Ok(recovered);
                }
                if self.latched_marker_path.exists() || self.active_marker_path.exists() {
                    return Err(format!(
                        "Missing durable fan-out state {} and obligation journal for active/latched plan",
                        self.state_path.display()
                    ));
                }
                Ok(DurableFanoutPlanState::empty(&self.repo_key, &self.plan_key))
            }
            Err(e) => Err(format!(
                "Failed inspecting durable fan-out state {}: {e}",
                self.state_path.display()
            )),
        }
    }

    /// Exclusively prove the state directory is writable (`A9`).
    pub fn preflight_writable(&self) -> Result<(), String> {
        let prefix = format!(".{}.probe", plan_state_stem(&self.repo_key, &self.plan_key));
        let (owned, mut fh) = create_exclusive_temp_file(&self.state_dir, &prefix)?;
        fh.write_all(b"{}")
            .and_then(|_| fh.flush())
            .map_err(|e| format!("Failed writing staged fan-out state {}: {e}", owned.path().display()))?;
        drop(fh);
        owned.cleanup_now();
        Ok(())
    }

    fn write_marker_with_io(&self, marker: &Path, label: &[u8], io: &dyn PersistenceIo) -> Result<(), String> {
        let mut m = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(marker)
            .map_err(|e| format!("Failed creating fan-out marker {}: {e}", marker.display()))?;
        io.write_bytes(marker, &mut m, label)
            .and_then(|_| io.sync_file(marker, &m))
            .map_err(|e| format!("Failed syncing fan-out marker {}: {e}", marker.display()))?;
        io.sync_dir(&self.state_dir)
    }

    pub fn commit_tx_with_io<'a>(
        &'a self,
        new_state: &DurableFanoutPlanState,
        journal_drafts: Vec<JournalObligationEntry>,
        io: &dyn PersistenceIo,
    ) -> Result<CommittedPlanStateTx<'a>, String> {
        let orig_bytes = match fs::read(&self.state_path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(format!("Failed reading prior durable state {}: {e}", self.state_path.display()));
            }
        };
        let orig_active = self.active_marker_path.exists();
        let orig_latched = self.latched_marker_path.exists();
        let payload = serde_json::to_string_pretty(new_state)
            .map_err(|e| format!("Failed serializing durable fan-out state: {e}"))?;
        let prefix = format!(".{}.tmp", plan_state_stem(&self.repo_key, &self.plan_key));
        let (mut staged_guard, mut staged_fh) = create_exclusive_temp_file(&self.state_dir, &prefix)?;
        io.write_bytes(staged_guard.path(), &mut staged_fh, payload.as_bytes())
            .map_err(|e| format!("Failed writing durable fan-out state {}: {e}", staged_guard.path().display()))?;
        io.sync_file(staged_guard.path(), &staged_fh)
            .map_err(|e| format!("Failed syncing durable fan-out state {}: {e}", staged_guard.path().display()))?;
        drop(staged_fh);

        let journal_tx = begin_journal_append_with_io(&self.repo_root, journal_drafts, io)?;
        let mut apply = || -> Result<(), String> {
            io.rename_file(staged_guard.path(), &self.state_path).map_err(|e| {
                format!("Failed committing durable fan-out state {}: {e}", self.state_path.display())
            })?;
            staged_guard.disarm();
            io.sync_dir(&self.state_dir)?;
            if (!new_state.reservations.is_empty() || !new_state.obligations.is_empty()) && !orig_active {
                self.write_marker_with_io(&self.active_marker_path, b"active\n", io)?;
            }
            if !new_state.obligations.is_empty() && !orig_latched {
                self.write_marker_with_io(&self.latched_marker_path, b"latched\n", io)?;
            }
            Ok(())
        };
        if let Err(err) = apply() {
            if let Err(rb_err) = self.rollback_state_and_journal(
                orig_bytes.as_deref(),
                orig_active,
                orig_latched,
                journal_tx,
                io,
            ) {
                return Err(format!("{err}; state/journal rollback uncertain ({rb_err})"));
            }
            return Err(err);
        }
        Ok(CommittedPlanStateTx {
            lock: self,
            journal_tx,
            orig_bytes,
            orig_active,
            orig_latched,
            committed: false,
        })
    }

    pub fn save_state(&self, state: &DurableFanoutPlanState) -> Result<(), String> {
        let tx = self.commit_tx_with_io(state, Vec::new(), &RealPersistenceIo)?;
        tx.commit();
        Ok(())
    }

    fn remove_if_present(path: &Path) -> Result<(), String> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Failed removing {} during rollback: {e}", path.display())),
        }
    }

    fn restore_raw_snapshot_with_io(
        &self,
        orig_bytes: Option<&[u8]>,
        orig_active: bool,
        orig_latched: bool,
        io: &dyn PersistenceIo,
    ) -> Result<(), String> {
        let mut errs = Vec::new();
        if !orig_active {
            if let Err(e) = Self::remove_if_present(&self.active_marker_path) {
                errs.push(e);
            }
        }
        if !orig_latched {
            if let Err(e) = Self::remove_if_present(&self.latched_marker_path) {
                errs.push(e);
            }
        }
        match orig_bytes {
            Some(bytes) => {
                let prefix = format!(".{}.rb", plan_state_stem(&self.repo_key, &self.plan_key));
                match create_exclusive_temp_file(&self.state_dir, &prefix) {
                    Ok((mut guard, mut fh)) => {
                        let res = io
                            .write_bytes(guard.path(), &mut fh, bytes)
                            .and_then(|_| io.sync_file(guard.path(), &fh))
                            .map_err(|e| format!("Failed staging rollback snapshot {}: {e}", guard.path().display()))
                            .and_then(|_| {
                                drop(fh);
                                io.rename_file(guard.path(), &self.state_path)
                                    .map(|()| guard.disarm())
                                    .map_err(|e| format!("Failed restoring snapshot {}: {e}", self.state_path.display()))
                            });
                        if let Err(e) = res {
                            errs.push(e);
                        }
                    }
                    Err(e) => errs.push(e),
                }
            }
            None => {
                if let Err(e) = Self::remove_if_present(&self.state_path) {
                    errs.push(e);
                }
            }
        }
        if let Err(e) = io.sync_dir(&self.state_dir) {
            errs.push(e);
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    fn rollback_state_and_journal(
        &self,
        orig_bytes: Option<&[u8]>,
        orig_active: bool,
        orig_latched: bool,
        journal_tx: Option<JournalAppendTx>,
        io: &dyn PersistenceIo,
    ) -> Result<(), String> {
        let mut errs = Vec::new();
        if let Err(e) = self.restore_raw_snapshot_with_io(orig_bytes, orig_active, orig_latched, io) {
            errs.push(e);
        }
        if let Some(jtx) = journal_tx {
            if let Err(e) = jtx.rollback_with_io(io) {
                errs.push(e);
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            let combined = errs.join("; ");
            self.mark_rollback_uncertain(&combined);
            Err(combined)
        }
    }
}

pub fn read_durable_plan_state_readonly(
    repo_root: &Path,
    repo_key: &str,
    plan_key: &str,
) -> Result<DurableFanoutPlanState, String> {
    let lock = FanoutPlanLock::acquire(repo_root, repo_key, plan_key)?;
    lock.load_state()
}
