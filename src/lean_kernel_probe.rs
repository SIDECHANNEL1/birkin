//! Bounded `birkin-kernel` capability handshake, subprocess reaping, and identity-keyed
//! probe cache (`N8`, `A15`, `T2`; Layer 2 `utils`).

use crate::constants::home_dir;
use crate::lean_kernel::KERNEL_CONTRACT_VERSION;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

pub const DEFAULT_KERNEL_PROBE_TIMEOUT: Duration = Duration::from_millis(2000);

fn kernel_bin_name() -> &'static str {
    if cfg!(windows) {
        "birkin-kernel.exe"
    } else {
        "birkin-kernel"
    }
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelProbeOutcome {
    SkippedNonExecutable,
    CacheHit,
    SpawnFailed(String),
    TimedOut,
    HandshakeCompleted,
    HandshakeFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelProbeAttempt {
    pub candidate: PathBuf,
    pub spawned_pid: Option<u32>,
    pub reaped: bool,
    pub outcome: KernelProbeOutcome,
}

impl KernelProbeAttempt {
    fn skipped(path: &Path) -> Self {
        Self {
            candidate: path.to_path_buf(),
            spawned_pid: None,
            reaped: false,
            outcome: KernelProbeOutcome::SkippedNonExecutable,
        }
    }

    fn record(
        path: &Path,
        spawned_pid: Option<u32>,
        reaped: bool,
        outcome: KernelProbeOutcome,
    ) -> Self {
        Self {
            candidate: path.to_path_buf(),
            spawned_pid,
            reaped,
            outcome,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCompatibilityReport {
    pub selected_bin: PathBuf,
    pub kernel_version: String,
    pub contract_version: u64,
    pub supported_ops: Vec<String>,
}

impl KernelCompatibilityReport {
    pub(crate) fn supports_op(&self, required_op: Option<&str>) -> bool {
        let Some(op) = required_op else {
            return true;
        };
        if !self.supported_ops.is_empty() {
            return self.supported_ops.iter().any(|s| s == op);
        }
        // Legacy pre-manifest binaries do not implement newer operations like `fanout_admit` or `approval_admit`.
        op != "fanout_admit" && op != "approval_admit"
    }
}

#[derive(Debug, Clone)]
struct CachedKernelInfo {
    kernel_version: String,
    contract_version: u64,
    supported_ops: Vec<String>,
}

impl CachedKernelInfo {
    fn to_report(&self, candidate_bin: &Path) -> KernelCompatibilityReport {
        KernelCompatibilityReport {
            selected_bin: candidate_bin.to_path_buf(),
            kernel_version: self.kernel_version.clone(),
            contract_version: self.contract_version,
            supported_ops: self.supported_ops.clone(),
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct KernelFileIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    modified: Option<SystemTime>,
}

#[cfg(not(unix))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct KernelFileIdentity {
    canonical_path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

fn kernel_file_identity(path: &Path) -> Option<KernelFileIdentity> {
    let md = std::fs::metadata(path).ok()?;
    if !md.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(KernelFileIdentity {
            dev: md.dev(),
            ino: md.ino(),
            len: md.len(),
            modified: md.modified().ok(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(KernelFileIdentity {
            canonical_path: std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
            len: md.len(),
            modified: md.modified().ok(),
        })
    }
}

type ProbeCacheMap = BTreeMap<KernelFileIdentity, CachedKernelInfo>;

fn probe_cache() -> &'static Mutex<ProbeCacheMap> {
    static CACHE: OnceLock<Mutex<ProbeCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn force_kill_probe_tree(child: &mut Child) -> bool {
    let pid = child.id();
    #[cfg(unix)]
    if pid > 0 {
        // SAFETY: `child` was spawned with `process_group(0)`, so its PGID equals `pid`.
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    if pid > 0 {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    child.wait().is_ok()
}

fn terminate_and_reap_probe_child(child: &mut Child, immediate: bool) -> bool {
    if !immediate {
        for _ in 0..8 {
            match child.try_wait() {
                Ok(Some(_)) => return true,
                Err(_) => break,
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }
    force_kill_probe_tree(child)
}

fn parse_kernel_info_json(bin: &Path, raw: &str) -> Result<CachedKernelInfo, String> {
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|e| format!("invalid info JSON from {}: {e}", bin.display()))?;
    if parsed.get("ok").and_then(Value::as_bool) != Some(true)
        || parsed.get("kernel").and_then(Value::as_str) != Some("birkin-kernel")
    {
        let err = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unexpected handshake");
        return Err(format!(
            "kernel {} rejected info handshake ({err})",
            bin.display()
        ));
    }
    let contract_version = parsed
        .get("contract_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("kernel {} response missing contract_version", bin.display()))?;
    if contract_version != KERNEL_CONTRACT_VERSION {
        return Err(format!(
            "kernel {} contract_version mismatch (expected {KERNEL_CONTRACT_VERSION}, got {contract_version})",
            bin.display()
        ));
    }
    let kernel_version = parsed
        .get("kernel_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let supported_ops = match parsed.get("supported_ops") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect(),
        None => Vec::new(),
        Some(_) => {
            return Err(format!(
                "kernel {} returned non-array supported_ops",
                bin.display()
            ))
        }
    };
    Ok(CachedKernelInfo {
        kernel_version,
        contract_version,
        supported_ops,
    })
}

/// True when an exec failed because the binary is still held open for writing.
///
/// On Linux `execve` reports `ETXTBSY` for a file another process has open for
/// writing. A kernel copied into place moments earlier can be transiently busy:
/// a concurrent `fork` in this process inherits the copy's descriptor until the
/// child execs. The condition clears on its own, and it says nothing about the
/// binary's compatibility, so the probe retries briefly instead of reporting the
/// kernel as unusable.
pub(crate) fn is_text_file_busy(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(26)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// Spawn a kernel probe process, retrying only while the binary is busy.
///
/// The retry is bounded (about 1.6s of backoff in total) so a binary that is
/// genuinely unusable still fails, and any other spawn error is returned at once.
pub(crate) fn spawn_probe_with_busy_retry(
    cmd: &mut std::process::Command,
) -> std::io::Result<std::process::Child> {
    const ATTEMPTS: u32 = 20;
    let mut delay = std::time::Duration::from_millis(5);
    let mut last: Option<std::io::Error> = None;
    for _ in 0..ATTEMPTS {
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if is_text_file_busy(&e) => {
                last = Some(e);
                std::thread::sleep(delay);
                delay = (delay * 2).min(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("kernel probe spawn retries exhausted")))
}

fn probe_kernel_info_observed(
    bin: &Path,
    probe_timeout: Duration,
    attempts: &mut Vec<KernelProbeAttempt>,
) -> Result<KernelCompatibilityReport, String> {
    if !is_executable_file(bin) {
        attempts.push(KernelProbeAttempt::skipped(bin));
        return Err(format!(
            "missing or non-executable binary {}",
            bin.display()
        ));
    }
    let Some(file_id) = kernel_file_identity(bin) else {
        attempts.push(KernelProbeAttempt::skipped(bin));
        return Err(format!("missing or non-regular binary {}", bin.display()));
    };
    if let Some(cached) = probe_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&file_id)
        .cloned()
    {
        attempts.push(KernelProbeAttempt::record(
            bin,
            None,
            false,
            KernelProbeOutcome::CacheHit,
        ));
        return Ok(cached.to_report(bin));
    }

    let mut cmd = Command::new(bin);
    cmd.arg("--serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = match spawn_probe_with_busy_retry(&mut cmd) {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("Failed spawning Lean kernel {}: {e}", bin.display());
            attempts.push(KernelProbeAttempt::record(
                bin,
                None,
                false,
                KernelProbeOutcome::SpawnFailed(msg.clone()),
            ));
            return Err(msg);
        }
    };
    let child_pid = child.id();
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let reaped = terminate_and_reap_probe_child(&mut child, true);
        let msg = format!(
            "Failed opening stdio pipes for Lean kernel {}",
            bin.display()
        );
        attempts.push(KernelProbeAttempt::record(
            bin,
            Some(child_pid),
            reaped,
            KernelProbeOutcome::HandshakeFailed(msg.clone()),
        ));
        return Err(msg);
    };

    let (tx, rx) = mpsc::sync_channel::<Result<String, String>>(1);
    let bin_disp = bin.display().to_string();
    std::thread::spawn(move || {
        let res = (|| -> Result<String, String> {
            stdin
                .write_all(b"{\"op\":\"info\"}\n")
                .and_then(|_| stdin.flush())
                .map_err(|e| format!("Failed writing to Lean kernel {bin_disp} stdin: {e}"))?;
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("Failed reading from Lean kernel {bin_disp} stdout: {e}"))?;
            drop(stdin);
            if n == 0 {
                return Err(format!("Lean kernel {bin_disp} closed stdout unexpectedly"));
            }
            Ok(line.trim().to_string())
        })();
        let _ = tx.send(res);
    });

    let (raw, reaped) = match rx.recv_timeout(probe_timeout) {
        Ok(Ok(line)) => (line, terminate_and_reap_probe_child(&mut child, false)),
        Ok(Err(err)) => {
            let reaped = terminate_and_reap_probe_child(&mut child, false);
            attempts.push(KernelProbeAttempt::record(
                bin,
                Some(child_pid),
                reaped,
                KernelProbeOutcome::HandshakeFailed(err.clone()),
            ));
            return Err(err);
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let reaped = terminate_and_reap_probe_child(&mut child, true);
            attempts.push(KernelProbeAttempt::record(
                bin,
                Some(child_pid),
                reaped,
                KernelProbeOutcome::TimedOut,
            ));
            return Err(format!(
                "Lean kernel {} (pid {child_pid}) info handshake timed out after {}ms",
                bin.display(),
                probe_timeout.as_millis()
            ));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let reaped = terminate_and_reap_probe_child(&mut child, true);
            let msg = format!(
                "Lean kernel {} (pid {child_pid}) info handshake channel disconnected",
                bin.display()
            );
            attempts.push(KernelProbeAttempt::record(
                bin,
                Some(child_pid),
                reaped,
                KernelProbeOutcome::HandshakeFailed(msg.clone()),
            ));
            return Err(msg);
        }
    };

    let info = match parse_kernel_info_json(bin, &raw) {
        Ok(i) => i,
        Err(err) => {
            attempts.push(KernelProbeAttempt::record(
                bin,
                Some(child_pid),
                reaped,
                KernelProbeOutcome::HandshakeFailed(err.clone()),
            ));
            return Err(err);
        }
    };
    attempts.push(KernelProbeAttempt::record(
        bin,
        Some(child_pid),
        reaped,
        KernelProbeOutcome::HandshakeCompleted,
    ));
    let report = info.to_report(bin);
    probe_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(file_id, info);
    Ok(report)
}

pub fn select_compatible_kernel_from(
    explicit_override: Option<&Path>,
    trusted_candidates: &[PathBuf],
    fallback_candidates: &[PathBuf],
    required_op: Option<&str>,
) -> Result<KernelCompatibilityReport, String> {
    select_compatible_kernel_from_with_timeout(
        explicit_override,
        trusted_candidates,
        fallback_candidates,
        required_op,
        DEFAULT_KERNEL_PROBE_TIMEOUT,
    )
}

pub fn select_compatible_kernel_from_with_timeout(
    explicit_override: Option<&Path>,
    trusted_candidates: &[PathBuf],
    fallback_candidates: &[PathBuf],
    required_op: Option<&str>,
    probe_timeout: Duration,
) -> Result<KernelCompatibilityReport, String> {
    let mut attempts = Vec::new();
    select_compatible_kernel_observed(
        explicit_override,
        trusted_candidates,
        fallback_candidates,
        required_op,
        probe_timeout,
        &mut attempts,
    )
}

pub fn select_compatible_kernel_observed(
    explicit_override: Option<&Path>,
    trusted_candidates: &[PathBuf],
    fallback_candidates: &[PathBuf],
    required_op: Option<&str>,
    probe_timeout: Duration,
    attempts: &mut Vec<KernelProbeAttempt>,
) -> Result<KernelCompatibilityReport, String> {
    let remediation = "Rebuild and install a matching kernel alongside `birkin` via `(cd lean && lake build) && cp lean/.lake/build/bin/birkin-kernel <install-bin-dir>/`.";
    if let Some(path) = explicit_override {
        if !is_executable_file(path) {
            attempts.push(KernelProbeAttempt::skipped(path));
            return Err(format!(
                "BIRKIN_KERNEL_BIN points to missing or non-executable Lean kernel binary: {}",
                path.display()
            ));
        }
        let rep = probe_kernel_info_observed(path, probe_timeout, attempts).map_err(|e| {
            format!(
                "Explicit Lean kernel {} is incompatible: {e}. {remediation}",
                path.display()
            )
        })?;
        if !rep.supports_op(required_op) {
            return Err(format!(
                "Explicit Lean kernel {} (version {}, contract_version {}) does not support operation '{}'. {remediation}",
                path.display(),
                rep.kernel_version,
                rep.contract_version,
                required_op.unwrap_or("unknown")
            ));
        }
        return Ok(rep);
    }

    let mut seen_ids = BTreeSet::new();
    let mut existing_trusted = Vec::new();
    for p in trusted_candidates {
        let fid = if is_executable_file(p) {
            kernel_file_identity(p)
        } else {
            None
        };
        if let Some(fid) = fid {
            if seen_ids.insert(fid) {
                existing_trusted.push(p.clone());
            }
        } else {
            attempts.push(KernelProbeAttempt::skipped(p));
        }
    }
    if !existing_trusted.is_empty() {
        let mut rejected_notes = Vec::new();
        for cand in &existing_trusted {
            match probe_kernel_info_observed(cand, probe_timeout, attempts) {
                Ok(rep) if rep.supports_op(required_op) => return Ok(rep),
                Ok(rep) => rejected_notes.push(format!(
                    "{} (version {}, contract_version {} lacks operation '{}')",
                    cand.display(),
                    rep.kernel_version,
                    rep.contract_version,
                    required_op.unwrap_or("unknown")
                )),
                Err(e) => rejected_notes.push(format!("{} ({e})", cand.display())),
            }
        }
        return Err(format!(
            "No compatible Lean 4 `birkin-kernel` found for operation '{}'; inspected: {}. {remediation}",
            required_op.unwrap_or("info"),
            rejected_notes.join("; ")
        ));
    }

    let mut seen_fb = BTreeSet::new();
    for fb in fallback_candidates {
        if !is_executable_file(fb) {
            continue;
        }
        let Some(fid) = kernel_file_identity(fb) else {
            continue;
        };
        if !seen_fb.insert(fid) {
            continue;
        }
        let rep = probe_kernel_info_observed(fb, probe_timeout, attempts).map_err(|e| {
            format!(
                "Selected fallback Lean kernel {} is incompatible: {e}. {remediation}",
                fb.display()
            )
        })?;
        if !rep.supports_op(required_op) {
            return Err(format!(
                "Selected fallback Lean kernel {} (version {}, contract_version {}) does not support operation '{}'. {remediation}",
                fb.display(),
                rep.kernel_version,
                rep.contract_version,
                required_op.unwrap_or("unknown")
            ));
        }
        return Ok(rep);
    }

    Err("Lean 4 decision kernel binary `birkin-kernel` not found. Build it with `cd lean && lake build` or set BIRKIN_KERNEL_BIN.".into())
}

fn cli_derived_build_kernel(exe_dir: &Path, kernel_name: &str) -> Option<PathBuf> {
    let mut cur = Some(exe_dir);
    for _ in 0..4 {
        let dir = cur?;
        if dir.file_name().and_then(|n| n.to_str()) == Some("target") {
            return dir
                .parent()
                .map(|root| root.join("lean/.lake/build/bin").join(kernel_name));
        }
        cur = dir.parent();
    }
    None
}

/// Collect trusted kernel candidates strictly from the CLI sibling directory, a Cargo
/// `target/` build tree enclosing the CLI binary, and the known Birkin source build —
/// never from arbitrary working-directory (`cwd`) ancestors.
pub fn collect_trusted_kernel_candidates(
    exe_path: Option<&Path>,
    known_source_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let name = kernel_bin_name();
    let mut trusted = Vec::new();
    if let Some(exe) = exe_path {
        if let Some(dir) = exe.parent() {
            trusted.push(dir.join(name));
            if let Some(bk) = cli_derived_build_kernel(dir, name) {
                trusted.push(bk);
            }
        }
        if let Ok(canon) = std::fs::canonicalize(exe) {
            if let Some(dir) = canon.parent() {
                trusted.push(dir.join(name));
                if let Some(bk) = cli_derived_build_kernel(dir, name) {
                    trusted.push(bk);
                }
            }
        }
    }
    if let Some(src_dir) = known_source_dir {
        trusted.push(src_dir.join("lean/.lake/build/bin").join(name));
    }
    trusted
}

pub(crate) fn collect_kernel_candidates() -> (Option<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let explicit = env::var("BIRKIN_KERNEL_BIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let name = kernel_bin_name();
    let exe = env::current_exe().ok();
    let trusted = collect_trusted_kernel_candidates(
        exe.as_deref(),
        Some(Path::new(env!("CARGO_MANIFEST_DIR"))),
    );
    let mut fallbacks = Vec::new();
    if let Some(path_var) = env::var_os("PATH") {
        fallbacks.extend(env::split_paths(&path_var).map(|dir| dir.join(name)));
    }
    let home = home_dir();
    fallbacks.extend([
        home.join(".local/bin").join(name),
        home.join(".hermes/scripts").join(name),
    ]);
    (explicit, trusted, fallbacks)
}

pub fn diagnose_kernel_compatibility(
    required_op: &str,
) -> Result<KernelCompatibilityReport, String> {
    let (explicit, trusted, fallbacks) = collect_kernel_candidates();
    select_compatible_kernel_from(explicit.as_deref(), &trusted, &fallbacks, Some(required_op))
}

pub fn resolve_kernel_bin() -> Result<PathBuf, String> {
    let (explicit, trusted, fallbacks) = collect_kernel_candidates();
    select_compatible_kernel_from(explicit.as_deref(), &trusted, &fallbacks, None)
        .map(|r| r.selected_bin)
}

#[cfg(all(test, target_os = "linux"))]
mod busy_retry_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc;

    fn busy_script(dir: &Path, name: &str) -> PathBuf {
        let script = dir.join(name);
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    // ETXTBSY is a Linux behaviour: on macOS a binary stays executable while a
    // writer holds it open, so there is no busy window to retry. This module is
    // therefore Linux-only, which also keeps its imports used on every target.
    #[test]
    fn probe_spawn_retries_while_the_binary_is_busy() {
        let dir = std::env::temp_dir().join(format!("birkin-busy-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = busy_script(&dir, "busy-probe.sh");

        // A writer that lives just long enough to make `exec` report ETXTBSY.
        let (tx, rx) = mpsc::channel();
        let holder_path = script.clone();
        let holder = std::thread::spawn(move || {
            let writer = std::fs::OpenOptions::new()
                .write(true)
                .open(&holder_path)
                .unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(150));
            drop(writer);
        });
        rx.recv().unwrap();

        // The condition is real: a plain spawn fails while the writer is open.
        match std::process::Command::new(&script).spawn() {
            Err(e) => assert!(
                is_text_file_busy(&e),
                "expected ETXTBSY while the script is open for writing, got {e}"
            ),
            Ok(mut child) => {
                let _ = child.wait();
                panic!("plain spawn unexpectedly succeeded while the script was open for writing");
            }
        }

        // The probe retries and succeeds once the writer goes away.
        let mut cmd = std::process::Command::new(&script);
        let mut child = spawn_probe_with_busy_retry(&mut cmd)
            .expect("probe spawn must succeed once the writer closes");
        child.wait().unwrap();
        holder.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix))]
mod missing_binary_tests {
    use super::*;

    #[test]
    fn probe_spawn_reports_a_missing_binary_without_retrying() {
        let dir = std::env::temp_dir().join(format!("birkin-missing-probe-{}", std::process::id()));
        let missing = dir.join("does-not-exist");
        let mut cmd = std::process::Command::new(&missing);
        let err = spawn_probe_with_busy_retry(&mut cmd).expect_err("missing binary must fail");
        assert!(
            !is_text_file_busy(&err),
            "missing binary is not a busy binary"
        );
    }
}
