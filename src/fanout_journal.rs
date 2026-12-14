//! Pure-Rust Git/worktree admin directory discovery and transactional hash-chained
//! repo-scoped fan-out journal (Layer 2 `utils`).

pub use crate::fanout_io::{
    canonical_repo_key, canonical_repo_plan_keys, canonicalize_preserving_tail,
    normalize_host_path_key, parse_json_no_duplicate_keys, resolve_canonical_repo_plan,
    sync_parent_dir,
};
use crate::config_utils::{canonicalize_json, sha256_hex};
use crate::fanout_io::{PersistenceIo, RealPersistenceIo};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

/// Resolve `<git-admin-dir>/birkin` strictly outside tracked/untracked working-tree snapshots.
/// Recognizes both standard `.git` directories and linked-worktree `.git` (`gitdir: ...`) files
/// directly in Rust; fails closed rather than falling back into the working tree if Git admin
/// discovery fails on a recognized checkout or linked worktree.
pub fn resolve_git_birkin_dir(repo_root: &Path) -> Result<PathBuf, String> {
    let start = canonicalize_preserving_tail(repo_root);
    let mut cur_opt = Some(start.as_path());
    while let Some(dir) = cur_opt {
        let dot_git = dir.join(".git");
        match fs::symlink_metadata(&dot_git) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                cur_opt = dir.parent();
                continue;
            }
            Err(e) => {
                return Err(format!("Failed inspecting Git metadata {}: {e}", dot_git.display()));
            }
            Ok(sym_meta) => {
                let is_link = sym_meta.file_type().is_symlink();
                let target_meta = if is_link {
                    fs::metadata(&dot_git)
                        .map_err(|e| format!("Broken .git symlink {}: {e}", dot_git.display()))?
                } else {
                    sym_meta
                };
                let canon_wt = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
                if target_meta.is_dir() {
                    let canon_admin = fs::canonicalize(&dot_git).map_err(|e| {
                        format!("Failed resolving Git admin directory {}: {e}", dot_git.display())
                    })?;
                    if is_link
                        && canon_admin.starts_with(&canon_wt)
                        && !canon_admin.starts_with(canon_wt.join(".git"))
                    {
                        return Err(format!(
                            "Git admin symlink {} resolves inside working tree {}",
                            dot_git.display(),
                            canon_wt.display()
                        ));
                    }
                    return Ok(canon_admin.join("birkin"));
                }
                if target_meta.is_file() {
                    let raw = fs::read_to_string(&dot_git).map_err(|e| {
                        format!("Failed reading linked worktree .git file {}: {e}", dot_git.display())
                    })?;
                    let mut lines = raw.lines().map(str::trim).filter(|l| !l.is_empty());
                    let Some(first) = lines.next() else {
                        return Err(format!("Empty linked worktree .git file {}", dot_git.display()));
                    };
                    if lines.next().is_some() {
                        return Err(format!(
                            "Malformed multi-line linked worktree .git file {}",
                            dot_git.display()
                        ));
                    }
                    let Some(gitdir_raw) = first
                        .strip_prefix("gitdir:")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return Err(format!(
                            "Invalid linked worktree .git file {}: missing 'gitdir:' target",
                            dot_git.display()
                        ));
                    };
                    let raw_target = PathBuf::from(gitdir_raw);
                    let joined = if raw_target.is_absolute() {
                        raw_target
                    } else {
                        dir.join(raw_target)
                    };
                    let md = fs::metadata(&joined).map_err(|e| {
                        format!(
                            "Linked worktree Git admin directory {} is unavailable: {e}",
                            joined.display()
                        )
                    })?;
                    if !md.is_dir() {
                        return Err(format!(
                            "Linked worktree Git admin path {} is not a directory",
                            joined.display()
                        ));
                    }
                    let canon_admin = fs::canonicalize(&joined).map_err(|e| {
                        format!(
                            "Failed canonicalizing linked worktree Git admin directory {}: {e}",
                            joined.display()
                        )
                    })?;
                    if canon_admin.starts_with(&canon_wt)
                        && !canon_admin.starts_with(canon_wt.join(".git"))
                    {
                        return Err(format!(
                            "Linked worktree Git admin directory {} resolves inside working tree {}",
                            canon_admin.display(),
                            canon_wt.display()
                        ));
                    }
                    return Ok(canon_admin.join("birkin"));
                }
                return Err(format!("Unsupported .git entry {}", dot_git.display()));
            }
        }
    }
    let ext_base = std::env::var_os("HERMES_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let slug = sha256_hex(canonical_repo_key(repo_root).as_bytes());
    Ok(ext_base.join("birkin-fanout-nongit").join(slug))
}

pub fn resolve_fanout_state_dir(repo_root: &Path) -> Result<PathBuf, String> {
    Ok(resolve_git_birkin_dir(repo_root)?.join("fanout"))
}

pub fn obligation_journal_path(repo_root: &Path) -> Result<PathBuf, String> {
    Ok(resolve_git_birkin_dir(repo_root)?.join("obligations.journal.jsonl"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JournalObligationEntry {
    pub schema_version: u32,
    pub repo_key: String,
    pub plan_key: String,
    pub task_id: String,
    pub admission_gen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kanban_card_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_card_mapping: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_provenance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_card_model: Option<String>,
    #[serde(default)]
    pub cutoff_admission_token: Option<String>,
    #[serde(default)]
    pub cutoff_receipt_sha256: Option<String>,
    #[serde(default)]
    pub worker_identity: Option<String>,
    #[serde(default)]
    pub worker_runtime: Option<String>,
    #[serde(default)]
    pub worker_model: Option<String>,
    #[serde(default)]
    pub assigned_verifier_id: Option<String>,
    #[serde(default)]
    pub assigned_verifier_model: Option<String>,
    pub prev_entry_sha256: String,
    pub entry_sha256: String,
}

impl JournalObligationEntry {
    pub fn empty_draft(repo_key: &str, plan_key: &str, task_id: &str, admission_gen: u64) -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            repo_key: repo_key.to_string(),
            plan_key: plan_key.to_string(),
            task_id: task_id.to_string(),
            admission_gen,
            record_kind: None,
            reservation_id: None,
            role: None,
            kanban_card_id: None,
            explicit_card_mapping: None,
            board_provenance: None,
            bound_card_model: None,
            cutoff_admission_token: None,
            cutoff_receipt_sha256: None,
            worker_identity: None,
            worker_runtime: None,
            worker_model: None,
            assigned_verifier_id: None,
            assigned_verifier_model: None,
            prev_entry_sha256: String::new(),
            entry_sha256: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PlanJournalReplay {
    pub obligations: BTreeMap<String, JournalObligationEntry>,
    pub reservations: BTreeMap<String, JournalObligationEntry>,
    pub v2_tracked_tasks: BTreeSet<String>,
    pub roles: BTreeMap<String, String>,
    pub prior_assignments: BTreeMap<String, (Option<String>, Option<String>)>,
    pub prior_runtimes: BTreeMap<String, Option<String>>,
    pub max_seq: u64,
    pub has_any_plan_entry: bool,
}

pub fn compute_journal_entry_hash(entry: &JournalObligationEntry) -> Result<String, String> {
    let mut val = serde_json::to_value(entry).map_err(|e| e.to_string())?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("entry_sha256");
    }
    let canon = canonicalize_json(&val, false);
    let payload = serde_json::to_string(&canon).map_err(|e| e.to_string())?;
    Ok(sha256_hex(payload.as_bytes()))
}

fn ensure_no_file_ancestor(target: &Path) -> Result<(), String> {
    if let Ok(md) = fs::metadata(target) {
        if md.is_dir() {
            return Err(format!(
                "Path {} is a directory, expected regular file",
                target.display()
            ));
        }
    }
    let mut cur = target.parent();
    while let Some(anc) = cur {
        if anc.as_os_str().is_empty() {
            break;
        }
        if let Ok(md) = fs::metadata(anc) {
            if !md.is_dir() {
                return Err(format!(
                    "Ancestor {} of {} is not a directory",
                    anc.display(),
                    target.display()
                ));
            }
            break;
        }
        cur = anc.parent();
    }
    Ok(())
}

fn parse_and_verify_journal(
    text: &str,
    journal_path: &Path,
) -> Result<(Vec<JournalObligationEntry>, String), String> {
    let mut entries = Vec::new();
    let mut prev = String::from("GENESIS");
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let val = parse_json_no_duplicate_keys(line).map_err(|e| {
            format!("Corrupt fan-out obligation journal {} at line {}: {e}", journal_path.display(), idx + 1)
        })?;
        let parsed: JournalObligationEntry = serde_json::from_value(val).map_err(|e| {
            format!("Invalid fan-out obligation journal schema {} at line {}: {e}", journal_path.display(), idx + 1)
        })?;
        if parsed.schema_version != JOURNAL_SCHEMA_VERSION || parsed.prev_entry_sha256 != prev {
            return Err(format!(
                "Fan-out obligation journal {} hash chain broken at line {}",
                journal_path.display(),
                idx + 1
            ));
        }
        let expected = compute_journal_entry_hash(&parsed)?;
        if parsed.entry_sha256 != expected {
            return Err(format!(
                "Fan-out obligation journal {} tampered at line {}",
                journal_path.display(),
                idx + 1
            ));
        }
        prev = parsed.entry_sha256.clone();
        entries.push(parsed);
    }
    Ok((entries, prev))
}

pub fn replay_journal_for_plan(
    repo_root: &Path,
    repo_key: &str,
    plan_key: &str,
) -> Result<PlanJournalReplay, String> {
    let journal_path = obligation_journal_path(repo_root)?;
    ensure_no_file_ancestor(&journal_path)?;
    let mut fh = match File::open(&journal_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(PlanJournalReplay::default()),
        Err(e) => {
            return Err(format!("Failed opening fan-out obligation journal {}: {e}", journal_path.display()));
        }
    };
    fh.lock_shared().map_err(|e| {
        format!("Failed locking fan-out obligation journal {}: {e}", journal_path.display())
    })?;
    let mut text = String::new();
    fh.read_to_string(&mut text).map_err(|e| {
        format!("Failed reading fan-out obligation journal {}: {e}", journal_path.display())
    })?;
    let (all_entries, _) = parse_and_verify_journal(&text, &journal_path)?;
    let mut out = PlanJournalReplay::default();
    for ent in all_entries {
        if ent.repo_key != repo_key || ent.plan_key != plan_key {
            continue;
        }
        out.has_any_plan_entry = true;
        out.max_seq = out.max_seq.max(ent.admission_gen);
        match ent.record_kind.as_deref().unwrap_or("obligation") {
            "obligation" => {
                if let Some(prev) = out.obligations.get(&ent.task_id) {
                    if ent.admission_gen < prev.admission_gen {
                        return Err(format!(
                            "Fan-out obligation journal {} regression for task '{}'",
                            journal_path.display(),
                            ent.task_id
                        ));
                    }
                }
                if ent.worker_identity.is_some() || ent.worker_model.is_some() {
                    out.prior_assignments.insert(
                        ent.task_id.clone(),
                        (ent.worker_identity.clone(), ent.worker_model.clone()),
                    );
                }
                if ent.worker_runtime.is_some() {
                    out.prior_runtimes.insert(ent.task_id.clone(), ent.worker_runtime.clone());
                }
                out.obligations.insert(ent.task_id.clone(), ent);
            }
            "reservation" => {
                out.v2_tracked_tasks.insert(ent.task_id.clone());
                if let Some(ref r) = ent.role {
                    out.roles.insert(ent.task_id.clone(), r.clone());
                }
                out.prior_assignments.insert(
                    ent.task_id.clone(),
                    (ent.worker_identity.clone(), ent.worker_model.clone()),
                );
                out.prior_runtimes.insert(ent.task_id.clone(), ent.worker_runtime.clone());
                out.reservations.insert(ent.task_id.clone(), ent);
            }
            "cancel_reservation" | "retire_reservation" => {
                out.v2_tracked_tasks.insert(ent.task_id.clone());
                let matches_id = match (&ent.reservation_id, out.reservations.get(&ent.task_id)) {
                    (Some(rid), Some(cur)) => cur.reservation_id.as_ref() == Some(rid),
                    (None, Some(_)) | (_, None) => true,
                };
                if matches_id {
                    out.reservations.remove(&ent.task_id);
                    out.roles.remove(&ent.task_id);
                }
            }
            other => {
                return Err(format!(
                    "Unsupported journal record_kind '{other}' in {}",
                    journal_path.display()
                ));
            }
        }
    }
    Ok(out)
}

pub fn read_journal_entries_for_plan(
    repo_root: &Path,
    repo_key: &str,
    plan_key: &str,
) -> Result<BTreeMap<String, JournalObligationEntry>, String> {
    replay_journal_for_plan(repo_root, repo_key, plan_key).map(|r| r.obligations)
}

fn rollback_journal_tail(
    journal_path: &Path,
    fh: &File,
    orig_len: u64,
    parent_dir: &Path,
    io: &dyn PersistenceIo,
) -> Result<(), String> {
    let cur_len = fh
        .metadata()
        .map_err(|e| format!("Failed inspecting journal {} during rollback: {e}", journal_path.display()))?
        .len();
    if cur_len > orig_len {
        io.truncate_file(journal_path, fh, orig_len).map_err(|e| {
            format!(
                "Failed truncating uncommitted journal tail in {} to {orig_len}: {e}",
                journal_path.display()
            )
        })?;
    }
    io.sync_file(journal_path, fh)
        .map_err(|e| format!("Failed syncing journal {} after rollback: {e}", journal_path.display()))?;
    io.sync_dir(parent_dir)
}

fn write_and_sync_journal(
    journal_path: &Path,
    fh: &mut File,
    parent: &Path,
    buf: &[u8],
    io: &dyn PersistenceIo,
) -> Result<(), String> {
    io.write_bytes(journal_path, fh, buf).map_err(|e| {
        format!("Failed writing fan-out obligation journal {}: {e}", journal_path.display())
    })?;
    io.sync_file(journal_path, fh).map_err(|e| {
        format!("Failed syncing fan-out obligation journal {}: {e}", journal_path.display())
    })?;
    io.sync_dir(parent)
}

/// Exclusive-lock journal append transaction that truncates only its own tentative tail if any
/// downstream state, marker, or required receipt commit fails (`N1`, `N4`, `N9`, `N12`).
pub struct JournalAppendTx {
    fh: File,
    journal_path: PathBuf,
    orig_len: u64,
    parent_dir: PathBuf,
    committed: bool,
}

impl JournalAppendTx {
    pub fn commit(mut self) {
        self.committed = true;
    }

    pub fn rollback_with_io(mut self, io: &dyn PersistenceIo) -> Result<(), String> {
        self.committed = true;
        rollback_journal_tail(&self.journal_path, &self.fh, self.orig_len, &self.parent_dir, io)
    }
}

impl Drop for JournalAppendTx {
    fn drop(&mut self) {
        if !self.committed {
            let _ = rollback_journal_tail(
                &self.journal_path,
                &self.fh,
                self.orig_len,
                &self.parent_dir,
                &RealPersistenceIo,
            );
        }
    }
}

pub fn begin_journal_append_with_io(
    repo_root: &Path,
    mut draft_entries: Vec<JournalObligationEntry>,
    io: &dyn PersistenceIo,
) -> Result<Option<JournalAppendTx>, String> {
    if draft_entries.is_empty() {
        return Ok(None);
    }
    let journal_path = obligation_journal_path(repo_root)?;
    let parent_dir = journal_path
        .parent()
        .ok_or_else(|| format!("Invalid journal path {}", journal_path.display()))?
        .to_path_buf();
    fs::create_dir_all(&parent_dir).map_err(|e| {
        format!("Failed creating fan-out obligation journal directory {}: {e}", parent_dir.display())
    })?;
    ensure_no_file_ancestor(&journal_path)?;
    let mut fh = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&journal_path)
        .map_err(|e| format!("Failed opening fan-out obligation journal {}: {e}", journal_path.display()))?;
    fh.lock()
        .map_err(|e| format!("Failed locking fan-out obligation journal {}: {e}", journal_path.display()))?;
    let orig_len = fh
        .metadata()
        .map_err(|e| format!("Failed inspecting fan-out obligation journal {}: {e}", journal_path.display()))?
        .len();
    fh.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Failed seeking journal {}: {e}", journal_path.display()))?;
    let mut text = String::new();
    fh.read_to_string(&mut text)
        .map_err(|e| format!("Failed reading fan-out obligation journal {}: {e}", journal_path.display()))?;
    // Fail closed BEFORE writing if existing journal history is corrupt; never discard corrupt data.
    let (_, mut prev_hash) = parse_and_verify_journal(&text, &journal_path)?;
    let mut buf = String::new();
    if !text.is_empty() && !text.ends_with('\n') {
        buf.push('\n');
    }
    for ent in &mut draft_entries {
        ent.prev_entry_sha256 = prev_hash;
        ent.entry_sha256 = compute_journal_entry_hash(ent)?;
        prev_hash = ent.entry_sha256.clone();
        let val = serde_json::to_value(&ent).map_err(|e| e.to_string())?;
        let line = serde_json::to_string(&canonicalize_json(&val, false)).map_err(|e| e.to_string())?;
        buf.push_str(&line);
        buf.push('\n');
    }
    fh.seek(SeekFrom::Start(orig_len))
        .map_err(|e| format!("Failed seeking journal {}: {e}", journal_path.display()))?;
    if let Err(err) = write_and_sync_journal(&journal_path, &mut fh, &parent_dir, buf.as_bytes(), io) {
        if let Err(rb_err) = rollback_journal_tail(&journal_path, &fh, orig_len, &parent_dir, io) {
            return Err(format!("{err}; journal rollback uncertain ({rb_err})"));
        }
        return Err(err);
    }
    Ok(Some(JournalAppendTx {
        fh,
        journal_path,
        orig_len,
        parent_dir,
        committed: false,
    }))
}

pub fn append_journal_entries(
    repo_root: &Path,
    draft_entries: Vec<JournalObligationEntry>,
) -> Result<(), String> {
    if let Some(tx) = begin_journal_append_with_io(repo_root, draft_entries, &RealPersistenceIo)? {
        tx.commit();
    }
    Ok(())
}
