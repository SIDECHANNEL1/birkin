//! Timeout-enforced streaming shell check runner, exclusive attempt-history locking,
//! check-set fingerprinting, and verified pinned ledger receipt lookups for `birkin unit evaluate`.

use crate::config_utils::sha256_hex;
use crate::fanout_state::{
    canonical_repo_key, canonical_repo_plan_keys, is_readonly_role_str, DurableFanoutPlanState,
};
use crate::ledger::{canonical_spec_sha256, VerifiedLedgerSnapshot};
use crate::project_models::ProjectSpec;
use crate::unit_models::{
    AttemptRecord, CheckDefinition, ReplayedCheckResult, WorkerClaimedCheck,
    DEFAULT_CHECK_TIMEOUT_SECS,
};
use chrono::Utc;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ShellCheckRun {
    pub exit_code: i32,
    pub timed_out: bool,
    pub output_sha256: String,
    pub duration_ms: u64,
}

#[cfg(unix)]
fn terminate_process_tree(child: &mut std::process::Child) {
    let pid = child.id() as libc::pid_t;
    if pid > 0 {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(windows)]
fn terminate_process_tree(child: &mut std::process::Child) {
    let pid = child.id().to_string();
    let _ = Command::new("taskkill")
        .args(["/PID", &pid, "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

fn spawn_stream_hasher<R: Read + Send + 'static>(pipe: Option<R>) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut hasher = Sha256::new();
        if let Some(mut reader) = pipe {
            let mut buf = [0u8; 8192];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        }
        let _ = tx.send(format!("{:x}", hasher.finalize()));
    });
    rx
}

/// Run a declared shell check while streaming stdout/stderr into O(1)-memory SHA-256
/// hashers, enforcing an absolute wall-clock timeout across both child execution and
/// pipe draining, and terminating lingering process trees.
pub fn run_shell_check_with_timeout(
    repo_root: &Path,
    command: &str,
    timeout_secs: u64,
) -> Result<ShellCheckRun, String> {
    let t0 = Instant::now();
    let deadline = Duration::from_secs(timeout_secs.max(1));

    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                c.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
        }
        c
    };

    let mut child = cmd
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed spawning check command '{command}': {e}"))?;

    let out_rx = spawn_stream_hasher(child.stdout.take());
    let err_rx = spawn_stream_hasher(child.stderr.take());

    let mut timed_out = false;
    let mut exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if t0.elapsed() >= deadline {
                    timed_out = true;
                    terminate_process_tree(&mut child);
                    break 124;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                terminate_process_tree(&mut child);
                return Err(format!("Failed waiting on check command '{command}': {e}"));
            }
        }
    };

    // Bounded pipe drain so detached descendants holding FDs can never block indefinitely.
    let grace = deadline.saturating_sub(t0.elapsed()).max(Duration::from_millis(250));
    let out_digest = match out_rx.recv_timeout(grace) {
        Ok(d) => d,
        Err(_) => {
            timed_out = true;
            exit_code = 124;
            terminate_process_tree(&mut child);
            "stream_timeout".to_string()
        }
    };
    let rem = deadline.saturating_sub(t0.elapsed()).max(Duration::from_millis(100));
    let err_digest = match err_rx.recv_timeout(rem) {
        Ok(d) => d,
        Err(_) => {
            timed_out = true;
            exit_code = 124;
            terminate_process_tree(&mut child);
            "stream_timeout".to_string()
        }
    };

    let mut combined = Sha256::new();
    combined.update(out_digest.as_bytes());
    combined.update(b"\n");
    combined.update(err_digest.as_bytes());
    if timed_out {
        combined.update(b"\n[BIRKIN_CHECK_TIMEOUT]");
    }
    let output_sha256 = format!("{:x}", combined.finalize());
    Ok(ShellCheckRun {
        exit_code,
        timed_out,
        output_sha256,
        duration_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Exclusive advisory file lock guarding read -> evaluate -> certify -> append
/// on a unit convergence history file so concurrent evaluations cannot double-allocate slots.
#[derive(Debug)]
pub struct HistoryLockGuard {
    _lock_file: File,
    pub history_path: PathBuf,
}

impl HistoryLockGuard {
    pub fn acquire(history_path: &Path) -> Result<Self, String> {
        if let Some(parent) = history_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("Failed creating history dir {}: {e}", parent.display())
                })?;
            }
        }
        let mut lock_os = history_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("Failed opening history lock {}: {e}", lock_path.display()))?;
        lock_file
            .lock()
            .map_err(|e| format!("Failed locking history {}: {e}", lock_path.display()))?;
        Ok(Self {
            _lock_file: lock_file,
            history_path: history_path.to_path_buf(),
        })
    }
}

pub fn load_attempt_history(path: &Path, task_id: &str) -> Result<Vec<AttemptRecord>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading attempt history {}: {e}", path.display()))?;
    let mut records = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: AttemptRecord = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "Corrupt attempt history line {} in {}: {e}",
                idx + 1,
                path.display()
            )
        })?;
        if rec.task_id == task_id {
            records.push(rec);
        }
    }
    Ok(records)
}

pub fn append_attempt_history(path: &Path, record: &AttemptRecord) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating history dir {}: {e}", parent.display()))?;
        }
    }
    let mut fh = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Failed opening history {}: {e}", path.display()))?;
    let line = serde_json::to_string(record).map_err(|e| e.to_string())?;
    writeln!(fh, "{line}")
        .map_err(|e| format!("Failed appending history {}: {e}", path.display()))?;
    fh.flush()
        .map_err(|e| format!("Failed flushing history {}: {e}", path.display()))?;
    Ok(())
}

/// Deterministic SHA-256 fingerprint of the disclosed check set (including effective
/// timeout) so progress is only compared across equivalent check definitions.
pub fn compute_check_set_sha256(defs: &[CheckDefinition]) -> String {
    let mut canonical: Vec<Value> = defs
        .iter()
        .map(|d| {
            json!({
                "id": d.id.trim(),
                "kind": d.kind.trim(),
                "command": d.command.trim(),
                "pass_condition": d.pass_condition.trim(),
                "boundary": d.boundary.trim(),
                "timeout_seconds": d.timeout_seconds.unwrap_or(DEFAULT_CHECK_TIMEOUT_SECS),
                "receipt_command": d.receipt_command.as_deref().map(str::trim),
            })
        })
        .collect();
    canonical.sort_by_key(|a| a.to_string());
    sha256_hex(Value::Array(canonical).to_string().as_bytes())
}

#[derive(Debug, Clone)]
pub struct MatchedLedgerReceipt {
    pub command: String,
    pub exit_code: i32,
    pub outcome: String,
    pub receipt_sha256: String,
    pub duration_ms: u64,
    pub meta: Map<String, Value>,
}

pub fn lookup_latest_receipt_in_snapshot(
    snapshot: &VerifiedLedgerSnapshot,
    spec: &ProjectSpec,
    command: &str,
    expected_tree_digest: Option<&str>,
    expected_git_head: Option<&str>,
    require_pass: bool,
) -> (bool, Option<MatchedLedgerReceipt>) {
    if !snapshot.chain_ok {
        return (false, None);
    }
    let Some(td) = expected_tree_digest else {
        return (true, None);
    };
    let spec_sha = canonical_spec_sha256(spec);
    for entry in snapshot.entries.iter().rev() {
        if entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false)
            || entry.get("command").and_then(Value::as_str) != Some(command)
            || entry.get("spec_sha256").and_then(Value::as_str) != Some(spec_sha.as_str())
            || entry.get("tree_digest").and_then(Value::as_str) != Some(td)
            || expected_git_head.is_some_and(|gh| entry.get("git_head").and_then(Value::as_str) != Some(gh))
        {
            continue;
        }
        let Some(exit_code) = entry.get("exit_code").and_then(Value::as_i64) else {
            return (true, None);
        };
        let Some(outcome) = entry.get("outcome").and_then(Value::as_str) else {
            return (true, None);
        };
        if require_pass && (exit_code != 0 || outcome != "PASS") {
            return (true, None);
        }
        let receipt_sha256 = entry.get("receipt_sha256").and_then(Value::as_str).unwrap_or_default().to_string();
        let duration_ms = entry.get("duration_ms").and_then(Value::as_u64).unwrap_or(0);
        let meta = entry.get("meta").and_then(Value::as_object).cloned().unwrap_or_default();
        return (
            true,
            Some(MatchedLedgerReceipt {
                command: command.to_string(),
                exit_code: exit_code as i32,
                outcome: outcome.to_string(),
                receipt_sha256,
                duration_ms,
                meta,
            }),
        );
    }
    (true, None)
}

/// Look up the latest verified ledger receipt pinned to an exact `(tree_digest, git_head, spec_sha256)`.
pub fn lookup_latest_receipt_for_pinned_state(
    repo_root: &Path,
    spec: &ProjectSpec,
    command: &str,
    expected_tree_digest: Option<&str>,
    expected_git_head: Option<&str>,
    require_pass: bool,
) -> (bool, Option<MatchedLedgerReceipt>) {
    let snapshot = VerifiedLedgerSnapshot::capture(repo_root, spec);
    lookup_latest_receipt_in_snapshot(&snapshot, spec, command, expected_tree_digest, expected_git_head, require_pass)
}

pub fn lookup_latest_task_admit_worker_identity_in_snapshot(
    snapshot: &VerifiedLedgerSnapshot, durable: Option<&DurableFanoutPlanState>,
    repo_root: &Path, task_id: &str, plan_path: Option<&Path>,
) -> Option<String> {
    let (exp_repo, exp_plan) = match plan_path {
        Some(p) => { let (rk, pk) = canonical_repo_plan_keys(repo_root, p); (rk, Some(pk)) }
        None => (canonical_repo_key(repo_root), None),
    };
    lookup_latest_task_admit_worker_identity_for_keys(snapshot, durable, repo_root, &exp_repo, exp_plan.as_deref(), task_id)
}

pub fn lookup_latest_task_admit_worker_identity_for_keys(
    snapshot: &VerifiedLedgerSnapshot, durable: Option<&DurableFanoutPlanState>,
    repo_root: &Path, exp_repo: &str, exp_plan: Option<&str>, task_id: &str,
) -> Option<String> {
    if !snapshot.chain_ok { return None; }
    if let Some(d) = durable.filter(|d| !d.obligations.get(task_id).is_some_and(|o| o.latched)) {
        if d.reservations.contains_key(task_id) || d.prior_assignments.contains_key(task_id) {
            return d.reservations.get(task_id).and_then(|r| r.worker_identity.clone())
                .or_else(|| d.prior_assignments.get(task_id).and_then(|(w, _)| w.clone()));
        }
    }
    let mut ro_fallback: Option<String> = None;
    for entry in snapshot.entries.iter().rev() {
        if entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false)
            || entry.get("command").and_then(Value::as_str) != Some("unit-admit")
            || entry.get("exit_code").and_then(Value::as_i64) != Some(0)
            || entry.get("outcome").and_then(Value::as_str) != Some("PASS")
        { continue; }
        let Some(meta) = entry.get("meta").and_then(Value::as_object) else { continue };
        let entry_repo = meta.get("repo_key").and_then(Value::as_str).map(ToOwned::to_owned)
            .or_else(|| entry.get("repo").and_then(Value::as_str).map(|r| canonical_repo_key(Path::new(r))));
        if entry_repo.as_deref() != Some(exp_repo) { continue; }
        if let Some(ep) = exp_plan {
            let rec_plan = meta.get("plan_key").and_then(Value::as_str).map(ToOwned::to_owned)
                .or_else(|| meta.get("plan").and_then(Value::as_str).map(|s| canonical_repo_plan_keys(repo_root, Path::new(s)).1));
            if rec_plan.as_deref() != Some(ep) { continue; }
        }
        let is_ro = meta.get("role").and_then(Value::as_str).is_some_and(is_readonly_role_str);
        if !is_ro {
            if let Some(wid) = meta.get("wave_worker_identities").and_then(Value::as_object)
                .and_then(|m| m.get(task_id)).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
            { return Some(wid.to_string()); }
        }
        if meta.get("task").and_then(Value::as_str) == Some(task_id) {
            let found = meta.get("worker_identity").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
            if !is_ro { return found; }
            if ro_fallback.is_none() { ro_fallback = found; }
        }
    }
    durable.and_then(|d| {
        d.obligations.get(task_id).and_then(|o| o.worker_identity.clone())
            .or_else(|| d.prior_assignments.get(task_id).and_then(|(w, _)| w.clone()))
    }).or(ro_fallback)
}

/// Look up the trusted worker identity from the MOST RECENT passing `unit-admit` receipt.
pub fn lookup_latest_task_admit_worker_identity(
    repo_root: &Path,
    spec: &ProjectSpec,
    task_id: &str,
    plan_path: Option<&Path>,
) -> Option<String> {
    let snapshot = VerifiedLedgerSnapshot::capture(repo_root, spec);
    lookup_latest_task_admit_worker_identity_in_snapshot(&snapshot, None, repo_root, task_id, plan_path)
}

/// Detect whether the working tree has ANY unstaged tracked modification (including
/// partially staged `MM` files) or untracked file.
pub fn find_unstaged_or_untracked_paths(repo_root: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["status", "--porcelain=v1", "-z", "--no-renames", "-uall"])
        .output()
        .map_err(|e| format!("Failed invoking git status: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let mut dirty = Vec::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if rec.len() <= 3 {
            continue;
        }
        let is_untracked = rec[0] == b'?' && rec[1] == b'?';
        let has_worktree_change = rec[1] != b' ';
        if is_untracked || has_worktree_change {
            dirty.push(String::from_utf8_lossy(&rec[3..]).into_owned());
        }
    }
    Ok(dirty)
}

/// Transactional handle holding the exclusive history lock until final admission
/// (including optional Mode B `--certify`) completes and is persisted.
#[derive(Debug)]
pub struct PendingHistoryCommit {
    pub(crate) _lock: HistoryLockGuard,
    pub(crate) enabled: bool,
    pub(crate) path: PathBuf,
    pub(crate) task_id: String,
    pub(crate) attempt: usize,
    pub(crate) tree_digest: Option<String>,
    pub(crate) check_set_sha256: String,
    pub(crate) authorized_check_set_sha256: String,
    pub(crate) observed_check_count: usize,
    pub(crate) failed_check_count: usize,
    pub(crate) failure_signature: Option<String>,
}

impl PendingHistoryCommit {
    pub fn history_path(&self) -> &Path {
        &self.path
    }

    pub fn commit(self, final_admitted: bool, final_next_action: &str) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let rec = AttemptRecord {
            task_id: self.task_id,
            attempt: self.attempt,
            tree_digest: self.tree_digest,
            check_set_sha256: Some(self.check_set_sha256),
            authorized_check_set_sha256: Some(self.authorized_check_set_sha256),
            observed_check_count: self.observed_check_count,
            failed_check_count: self.failed_check_count,
            failure_signature: self.failure_signature,
            next_action: final_next_action.to_string(),
            admitted: final_admitted,
            recorded_at: Utc::now().to_rfc3339(),
        };
        append_attempt_history(&self.path, &rec)
    }
}

pub fn normalize_rel_path(p: &str) -> String {
    let slash = p.trim().replace('\\', "/");
    slash.strip_prefix("./").unwrap_or(&slash).to_string()
}

pub fn compare_claimed_check(
    def_id: &str,
    observed_code: i32,
    observed_digest: &str,
    timed_out: bool,
    claimed: Option<&WorkerClaimedCheck>,
    claim_mismatches: &mut Vec<String>,
) -> bool {
    let mut matched = true;
    match claimed {
        None => {
            matched = false;
            claim_mismatches.push(format!(
                "check '{def_id}': missing from worker claimed_checks (observed exit={observed_code})"
            ));
        }
        Some(c) => {
            if timed_out {
                matched = false;
                claim_mismatches.push(format!(
                    "check '{def_id}': timed out during independent replay (worker claimed exit={})",
                    c.exit_code
                ));
            } else if c.exit_code != observed_code {
                matched = false;
                claim_mismatches.push(format!(
                    "check '{def_id}': worker claimed exit={}, orchestrator observed exit={observed_code}",
                    c.exit_code
                ));
            }
            if let Some(ref claimed_sha) = c.output_sha256 {
                if claimed_sha.trim() != observed_digest {
                    matched = false;
                    claim_mismatches.push(format!(
                        "check '{def_id}': worker output_sha256 mismatch"
                    ));
                }
            }
        }
    }
    matched
}

#[allow(clippy::too_many_arguments)]
pub fn compute_failure_signature(
    replayed: &[ReplayedCheckResult],
    scope_ok: bool,
    mutation_clean: bool,
    claim_mismatches: &[String],
    tree_bound: bool,
    defs_ok: bool,
    replayed_ok: bool,
    review_ok: bool,
    check_set_changed: bool,
) -> Option<String> {
    let failed_ids: Vec<String> = replayed
        .iter()
        .filter(|c| !c.passed)
        .map(|c| {
            if c.timed_out {
                format!("{}:timeout", c.id)
            } else {
                format!("{}:{}", c.id, c.observed_exit_code)
            }
        })
        .collect();
    if failed_ids.is_empty()
        && scope_ok
        && mutation_clean
        && claim_mismatches.is_empty()
        && tree_bound
        && defs_ok
        && replayed_ok
        && review_ok
        && !check_set_changed
    {
        return None;
    }
    let payload = json!({
        "failed_checks": failed_ids,
        "scope_ok": scope_ok,
        "mutation_clean": mutation_clean,
        "claim_mismatches": claim_mismatches,
        "tree_bound": tree_bound,
        "defs_ok": defs_ok,
        "replayed_ok": replayed_ok,
        "review_ok": review_ok,
        "check_set_changed": check_set_changed,
    });
    Some(sha256_hex(payload.to_string().as_bytes()))
}
