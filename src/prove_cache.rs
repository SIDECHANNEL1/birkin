//! Precompiled Lean 4 prelude cache (`.olean`) and content-addressed proof result cache.
//!
//! Eliminates repeated prelude re-elaboration on cold runs and caches passing kernel
//! verification results keyed by exact Lean toolchain version, memory limit, and input hashes.
//! Failing proofs are never cached; `--no-cache` or `BIRKIN_NO_CACHE=1` bypasses the cache.

use crate::config_utils::sha256_hex;
use crate::constants::home_dir;
use crate::project_models::ProjectFinding;
use crate::proof_models::{lean_memory_args, LeanProjectSpec};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};
use walkdir::WalkDir;

pub enum ProcResult {
    Finished { code: i32, ok: bool, stdout: String, stderr: String },
    TimedOut { stdout: String, stderr: String },
    NotFound(String),
    SpawnError(String),
}

fn kill_process_tree(child: &mut Child) {
    #[cfg(unix)]
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &child.id().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run an external process with a unified deadline covering process exit and pipe collection.
pub fn run_timed_process(
    program: &str,
    args: &[&str],
    cwd: &Path,
    stdin_payload: Option<&str>,
    timeout_secs: u64,
    extra_env: &[(&str, &str)],
) -> ProcResult {
    run_timed_process_duration(
        program, args, cwd, stdin_payload, Duration::from_secs(timeout_secs.max(1)), extra_env,
    )
}

pub fn run_timed_process_duration(
    program: &str,
    args: &[&str],
    cwd: &Path,
    stdin_payload: Option<&str>,
    limit: Duration,
    extra_env: &[(&str, &str)],
) -> ProcResult {
    if limit.is_zero() {
        return ProcResult::TimedOut { stdout: String::new(), stderr: String::new() };
    }
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(cwd).stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k, v) in extra_env { cmd.env(k, v); }
    cmd.stdin(if stdin_payload.is_some() { Stdio::piped() } else { Stdio::null() });
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return ProcResult::NotFound(format!("Required executable '{program}' not found in PATH"));
        }
        Err(err) => return ProcResult::SpawnError(err.to_string()),
    };

    if let Some(input) = stdin_payload {
        if let Some(mut sin) = child.stdin.take() {
            let bytes = input.as_bytes().to_vec();
            thread::spawn(move || { let _ = sin.write_all(&bytes); });
        }
    }

    let spawn_reader = |pipe: Option<std::process::ChildStdout>| {
        pipe.map(|mut p| {
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || { let mut b = Vec::new(); let _ = p.read_to_end(&mut b); let _ = tx.send(b); });
            rx
        })
    };
    let out_rx = spawn_reader(child.stdout.take());
    let err_rx = child.stderr.take().map(|mut p| {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || { let mut b = Vec::new(); let _ = p.read_to_end(&mut b); let _ = tx.send(b); });
        rx
    });

    let started = Instant::now();
    let (mut timed_out, mut code, mut ok) = (false, 1, false);
    let poll_step = Duration::from_millis(10).min(limit);

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                code = status.code().unwrap_or(1);
                ok = status.success();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= limit {
                    timed_out = true;
                    kill_process_tree(&mut child);
                    break;
                }
                thread::sleep(poll_step.min(limit.saturating_sub(started.elapsed())));
            }
            Err(_) => {
                kill_process_tree(&mut child);
                break;
            }
        }
    }

    let mut collect_stream = |rx: Option<mpsc::Receiver<Vec<u8>>>| -> String {
        let Some(rx) = rx else { return String::new() };
        let wait = if timed_out { Duration::from_millis(100) } else { limit.saturating_sub(started.elapsed()) };
        match rx.recv_timeout(wait) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !timed_out { timed_out = true; kill_process_tree(&mut child); }
                String::new()
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => String::new(),
        }
    };
    let (stdout, stderr) = (collect_stream(out_rx), collect_stream(err_rx));
    if timed_out { ProcResult::TimedOut { stdout, stderr } } else { ProcResult::Finished { code, ok, stdout, stderr } }
}

type LeanVersionCache = Mutex<BTreeMap<(PathBuf, String), Option<String>>>;
static LEAN_VERSION_BY_DIR: OnceLock<LeanVersionCache> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedProofEntry {
    pub lean_version: String,
    pub theorems_proved: Vec<String>,
    pub axioms_audited: BTreeMap<String, Vec<String>>,
    pub cached_at: String,
}

/// Resolve the root cache directory (`$BIRKIN_CACHE_DIR` or `~/.birkin/cache`) as an absolute path.
pub fn default_cache_dir() -> PathBuf {
    let raw = env::var("BIRKIN_CACHE_DIR").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
        .map(PathBuf::from).unwrap_or_else(|| home_dir().join(".birkin").join("cache"));
    if raw.is_absolute() { raw } else { env::current_dir().map(|cwd| cwd.join(&raw)).unwrap_or(raw) }
}

/// Returns true unless cache is explicitly disabled via CLI flag or `BIRKIN_NO_CACHE=1`.
pub fn cache_enabled(no_cache_flag: bool) -> bool {
    if no_cache_flag {
        return false;
    }
    match env::var("BIRKIN_NO_CACHE") {
        Ok(v) => {
            let low = v.trim().to_ascii_lowercase();
            !(low == "1" || low == "true" || low == "yes")
        }
        Err(_) => true,
    }
}

fn toolchain_selection_fingerprint(dir: &Path) -> String {
    let env_tc = env::var("ELAN_TOOLCHAIN").unwrap_or_default();
    let file_tc = dir.ancestors().find_map(|anc| {
        let p = anc.join("lean-toolchain");
        fs::read_to_string(&p).ok().map(|s| format!("{}={}", p.display(), s.trim()))
    }).unwrap_or_default();
    format!("{env_tc}|{file_tc}")
}

/// Detect installed `lean --version` resolved from `target_dir` (scoped to active toolchain selection).
pub fn detect_lean_version_in(target_dir: &Path) -> Option<String> {
    let dir_key = fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
    let key = (dir_key.clone(), toolchain_selection_fingerprint(&dir_key));
    let map = LEAN_VERSION_BY_DIR.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Ok(guard) = map.lock() {
        if let Some(cached) = guard.get(&key) { return cached.clone(); }
    }
    let probed = match run_timed_process("lean", &["--version"], &dir_key, None, 15, &[]) {
        ProcResult::Finished { ok: true, stdout, .. } => {
            let s = stdout.trim().to_string();
            if s.is_empty() { None } else { Some(s) }
        }
        _ => None,
    };
    if let Ok(mut guard) = map.lock() { guard.insert(key, probed.clone()); }
    probed
}

/// Detect installed `lean --version` from the current working directory.
pub fn detect_lean_version() -> Option<String> {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    detect_lean_version_in(&cwd)
}

/// Ensure `BirkinProofPrelude.olean` is compiled once per `(lean_version, prelude_src)`,
/// resolving the Lean toolchain from `target_dir` under a bounded deadline.
///
/// Returns `(prelude_dir, prelude_hash, was_cache_hit)`.
pub fn ensure_precompiled_prelude(
    target_dir: &Path,
    prelude_src: &str,
    memory_limit_mb: u64,
    timeout_secs: u64,
) -> Result<(PathBuf, String, bool), String> {
    let lean_ver = detect_lean_version_in(target_dir)
        .ok_or_else(|| "Required executable 'lean' not found in PATH".to_string())?;
    let key_material = format!("prelude-v1\n{lean_ver}\n{prelude_src}");
    let hash = sha256_hex(key_material.as_bytes());
    let short = &hash[..24];
    let dir = default_cache_dir().join("prelude").join(short);
    let olean = dir.join("BirkinProofPrelude.olean");
    if olean.is_file() {
        return Ok((dir, hash, true));
    }

    fs::create_dir_all(&dir)
        .map_err(|e| format!("Failed creating prelude cache dir {}: {e}", dir.display()))?;
    let abs_dir = fs::canonicalize(&dir).unwrap_or(dir);
    let abs_olean = abs_dir.join("BirkinProofPrelude.olean");
    let lean_file = abs_dir.join("BirkinProofPrelude.lean");
    let pid = std::process::id();
    let tmp_lean = abs_dir.join(format!("BirkinProofPrelude.{pid}.lean"));
    let tmp_olean = abs_dir.join(format!("BirkinProofPrelude.{pid}.olean"));

    let full_prelude = format!("{prelude_src}\nend BirkinProof\n");
    if !lean_file.is_file() {
        fs::write(&tmp_lean, &full_prelude)
            .map_err(|e| format!("Failed writing prelude source: {e}"))?;
        let _ = fs::rename(&tmp_lean, &lean_file);
    }

    let mut args = lean_memory_args(memory_limit_mb);
    args.push("-R".into());
    args.push(abs_dir.to_string_lossy().into_owned());
    args.push("-o".into());
    args.push(tmp_olean.to_string_lossy().into_owned());
    args.push(lean_file.to_string_lossy().into_owned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    let prep_timeout = timeout_secs.clamp(5, 60);
    match run_timed_process("lean", &arg_refs, target_dir, None, prep_timeout, &[]) {
        ProcResult::Finished { ok: true, .. } => {}
        ProcResult::Finished { stdout, stderr, .. } => {
            let _ = fs::remove_file(&tmp_olean);
            return Err(format!(
                "Failed compiling BirkinProofPrelude.olean: {} {}",
                stdout.trim(),
                stderr.trim()
            ));
        }
        ProcResult::TimedOut { .. } => {
            let _ = fs::remove_file(&tmp_olean);
            return Err(format!(
                "Timed out compiling BirkinProofPrelude.olean after {prep_timeout}s"
            ));
        }
        ProcResult::NotFound(e) | ProcResult::SpawnError(e) => {
            let _ = fs::remove_file(&tmp_olean);
            return Err(format!("Failed spawning lean for prelude compilation: {e}"));
        }
    }

    fs::rename(&tmp_olean, &abs_olean)
        .or_else(|_| {
            if abs_olean.is_file() {
                let _ = fs::remove_file(&tmp_olean);
                Ok(())
            } else {
                fs::copy(&tmp_olean, &abs_olean).map(|_| {
                    let _ = fs::remove_file(&tmp_olean);
                })
            }
        })
        .map_err(|e| format!("Failed finalizing {}: {e}", abs_olean.display()))?;

    Ok((abs_dir, hash, false))
}

/// Compute content-addressed cache key for generated proof obligations.
pub fn generated_obligation_cache_key(
    lean_version: &str,
    prelude_hash: &str,
    obligation_source: &str,
    require_standard_axioms_only: bool,
    memory_limit_mb: u64,
) -> String {
    let mut h = Sha256::new();
    h.update(b"birkin-proof-gen-v1\n");
    h.update(lean_version.as_bytes());
    h.update(b"\n");
    h.update(prelude_hash.as_bytes());
    h.update(b"\n");
    h.update(if require_standard_axioms_only {
        b"std1\n"
    } else {
        b"std0\n"
    });
    h.update(memory_limit_mb.to_be_bytes());
    h.update(b"\n");
    h.update(obligation_source.as_bytes());
    format!("{:x}", h.finalize())
}

fn unquote_toml_key(raw: &str) -> &str {
    raw.trim().trim_matches(|c| c == '"' || c == '\'')
}

fn lakefile_has_local_path_dependency(filename: &str, content: &str) -> bool {
    if filename == "lakefile.toml" {
        let mut in_require = false;
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            if line.starts_with('[') {
                let header = line.split('#').next().unwrap_or("").trim().trim_matches(|c| c == '[' || c == ']');
                let first = header.split('.').next().map(unquote_toml_key).unwrap_or("");
                in_require = first == "require";
                continue;
            }
            if let Some((lhs, rhs)) = line.split_once('=') {
                let segs: Vec<&str> = lhs.split('.').map(unquote_toml_key).filter(|s| !s.is_empty()).collect();
                if in_require && segs.as_slice() == ["path"] { return true; }
                if segs.first().copied() == Some("require") {
                    if segs.contains(&"path") { return true; }
                    if rhs.contains("path") && rhs.contains('=') { return true; }
                }
            }
        }
        return false;
    }
    if filename == "lakefile.lean" {
        let cleaned: String = content.lines().map(|l| l.split("--").next().unwrap_or("")).collect::<Vec<_>>().join("\n");
        let tokens: Vec<&str> = cleaned.split_whitespace().collect();
        for i in 0..tokens.len() {
            if tokens[i] == "require" {
                let window = &tokens[i + 1..(i + 12).min(tokens.len())];
                if let Some(pos) = window.iter().position(|t| *t == "from") {
                    if window.get(pos + 1).is_some_and(|next| *next != "git") { return true; }
                }
            }
        }
    }
    false
}

/// Snapshot all Lean sources, manifests, and file metadata inside a custom Lean project directory.
/// Returns `Some((content_cache_key, metadata_fingerprint))` or `None` if symlinks, walk errors,
/// or local path dependencies exist. Comparing pre-build and post-build snapshots guards against
/// concurrent edits during verification (including edit-and-revert races).
pub fn snapshot_lean_project_inputs(
    project_dir: &Path,
    modules: &[String],
    theorems: &[String],
    require_zero_sorry: bool,
    require_standard_axioms_only: bool,
    memory_limit_mb: u64,
    lean_version: &str,
) -> Option<(String, String)> {
    if !project_dir.is_dir() {
        return None;
    }
    let mut h = Sha256::new();
    let mut mh = Sha256::new();
    h.update(b"birkin-proof-proj-v1\n");
    h.update(lean_version.as_bytes());
    h.update(b"\n");
    h.update(if require_zero_sorry { b"z1" } else { b"z0" });
    h.update(if require_standard_axioms_only { b"a1" } else { b"a0" });
    h.update(memory_limit_mb.to_be_bytes());
    for m in modules {
        h.update(b"M:");
        h.update(m.as_bytes());
        h.update(b"\n");
    }
    for t in theorems {
        h.update(b"T:");
        h.update(t.as_bytes());
        h.update(b"\n");
    }

    let mut files = Vec::new();
    for entry_res in WalkDir::new(project_dir)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| e.file_name().to_str() != Some(".lake"))
    {
        let entry = entry_res.ok()?;
        if entry.path_is_symlink() {
            return None;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext == "lean"
            || name == "lakefile.toml"
            || name == "lakefile.lean"
            || name == "lake-manifest.json"
            || name == "lean-toolchain"
        {
            files.push(p.to_path_buf());
        }
    }
    files.sort();
    let files_ref = &files;
    let n_workers = thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(files.len().max(1));
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let mut read_rows: Vec<(usize, &PathBuf, fs::Metadata, Vec<u8>)> = Vec::with_capacity(files.len());
    let failed = std::sync::atomic::AtomicBool::new(false);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..n_workers).map(|_| {
            let (ir, fr) = (&next_idx, &failed);
            scope.spawn(move || {
                let mut local = Vec::new();
                while !fr.load(std::sync::atomic::Ordering::Relaxed) {
                    let i = ir.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(f) = files_ref.get(i) else { break };
                    let (Ok(meta), Ok(bytes)) = (fs::symlink_metadata(f), fs::read(f)) else {
                        fr.store(true, std::sync::atomic::Ordering::Relaxed); break;
                    };
                    let name = f.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if (name == "lakefile.toml" || name == "lakefile.lean")
                        && lakefile_has_local_path_dependency(name, &String::from_utf8_lossy(&bytes))
                    {
                        fr.store(true, std::sync::atomic::Ordering::Relaxed); break;
                    }
                    local.push((i, f, meta, bytes));
                }
                local
            })
        }).collect();
        for ch in handles {
            if let Ok(rows) = ch.join() { read_rows.extend(rows); } else { failed.store(true, std::sync::atomic::Ordering::Relaxed); }
        }
    });
    if failed.load(std::sync::atomic::Ordering::Relaxed) || read_rows.len() != files.len() { return None; }
    read_rows.sort_by_key(|(i, _, _, _)| *i);
    for (_, f, meta, bytes) in read_rows {
        let rel = f.strip_prefix(project_dir).unwrap_or(f);
        h.update(b"F:"); h.update(rel.to_string_lossy().as_bytes()); h.update(b"\0");
        h.update((bytes.len() as u64).to_be_bytes()); h.update(&bytes);
        mh.update(rel.to_string_lossy().as_bytes()); mh.update(b"\0"); mh.update(meta.len().to_be_bytes());
        if let Ok(mtime) = meta.modified().and_then(|t| t.duration_since(UNIX_EPOCH).map_err(std::io::Error::other)) {
            mh.update(mtime.as_secs().to_be_bytes()); mh.update(mtime.subsec_nanos().to_be_bytes());
        }
        #[cfg(unix)]
        { mh.update(meta.dev().to_be_bytes()); mh.update(meta.ino().to_be_bytes()); mh.update(meta.ctime().to_be_bytes()); mh.update(meta.ctime_nsec().to_be_bytes()); }
    }
    Some((format!("{:x}", h.finalize()), format!("{:x}", mh.finalize())))
}

/// Hash all Lean sources and Lake manifests inside a custom Lean project directory.
/// Returns `None` conservatively if symlinks, walk errors, or local path dependencies exist.
pub fn hash_lean_project_inputs(
    project_dir: &Path, modules: &[String], theorems: &[String],
    require_zero_sorry: bool, require_standard_axioms_only: bool,
    memory_limit_mb: u64, lean_version: &str,
) -> Option<String> {
    snapshot_lean_project_inputs(
        project_dir, modules, theorems, require_zero_sorry,
        require_standard_axioms_only, memory_limit_mb, lean_version,
    )
    .map(|(key, _)| key)
}

pub fn lookup_proof_cache(key: &str) -> Option<CachedProofEntry> {
    let path = default_cache_dir().join("proofs").join(format!("{key}.json"));
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn store_proof_cache(
    key: &str, lean_version: &str, theorems_proved: &[String], axioms_audited: &BTreeMap<String, Vec<String>>,
) {
    let dir = default_cache_dir().join("proofs");
    if fs::create_dir_all(&dir).is_err() { return; }
    let entry = CachedProofEntry {
        lean_version: lean_version.to_string(), theorems_proved: theorems_proved.to_vec(),
        axioms_audited: axioms_audited.clone(), cached_at: Utc::now().to_rfc3339(),
    };
    let Ok(payload) = serde_json::to_string_pretty(&entry) else { return; };
    let target = dir.join(format!("{key}.json"));
    if let Ok(mut staged) = tempfile::Builder::new().prefix(".proof-").suffix(".tmp").tempfile_in(&dir) {
        if staged.write_all(payload.as_bytes()).is_ok() {
            let _ = staged.persist(&target);
        }
    }
}

fn binding_finding(rule: String, severity: &str, file: String, message: String, remediation: &str) -> ProjectFinding {
    ProjectFinding {
        rule, category: "proof".into(), severity: severity.into(), file: Some(file),
        line: None, message, remediation: remediation.into(), details: BTreeMap::new(),
    }
}

/// Audit whether a custom Lean project is bound to executable code via `bindings` / `parity_cmd`.
pub fn audit_lean_project_bindings(
    resolved_root: &Path,
    lp: &LeanProjectSpec,
    require_bound_specs: bool,
    timeout_secs: u64,
) -> Vec<ProjectFinding> {
    let mut findings = Vec::new();
    let has_bindings = lp.bindings.iter().any(|b| !b.trim().is_empty());
    let has_parity = lp.parity_cmd.as_deref().is_some_and(|c| !c.trim().is_empty());
    if !lp.allow_abstract && !has_bindings && !has_parity {
        findings.push(binding_finding(
            "PROOF_UNBOUND_SPEC".into(),
            if require_bound_specs { "error" } else { "warning" },
            lp.dir.clone(),
            format!("Lean project '{}' declares no `bindings` or `parity_cmd` linking formal theorems to executable code (vacuous-proof risk).", lp.name),
            "Declare `bindings: [...]` and/or `parity_cmd: \"...\"` in proofs.lean_projects[], or set `allow_abstract: true` for pure kernel specs.",
        ));
    }
    for rel in &lp.bindings {
        let trimmed = rel.trim();
        let target = resolved_root.join(trimmed);
        if trimmed.is_empty() || !target.is_file() {
            findings.push(binding_finding(
                "PROOF_BINDING_MISSING".into(),
                "error",
                rel.clone(),
                format!("Lean project '{}' binding path '{}' is not an existing file.", lp.name, rel),
                "Fix proofs.lean_projects[].bindings to point to real source/parity test files.",
            ));
        }
    }
    if let Some(ref cmd) = lp.parity_cmd {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            #[cfg(unix)]
            let res = run_timed_process("sh", &["-c", trimmed], resolved_root, None, timeout_secs, &[]);
            #[cfg(windows)]
            let res = run_timed_process("cmd", &["/C", trimmed], resolved_root, None, timeout_secs, &[]);
            match res {
                ProcResult::Finished { ok: true, .. } => {}
                ProcResult::Finished { code, stdout, stderr, .. } => {
                    let snippet: String = format!("{} {}", stdout.trim(), stderr.trim()).chars().take(300).collect();
                    findings.push(binding_finding(
                        format!("PROOF_PARITY_FAILED:{}", lp.name), "error", lp.dir.clone(),
                        format!("Differential parity command `{trimmed}` failed for '{}' (exit {code}): {snippet}", lp.name),
                        "Restore parity between the Lean specification and executable implementation.",
                    ));
                }
                ProcResult::TimedOut { .. } => {
                    findings.push(binding_finding(
                        format!("PROOF_PARITY_TIMEOUT:{}", lp.name), "error", lp.dir.clone(),
                        format!("Differential parity command `{trimmed}` timed out after {}s for '{}'.", timeout_secs.max(1), lp.name),
                        "Keep parity checks bounded or raise proofs.timeout_seconds.",
                    ));
                }
                ProcResult::NotFound(e) | ProcResult::SpawnError(e) => {
                    findings.push(binding_finding(
                        format!("PROOF_PARITY_ERROR:{}", lp.name), "error", lp.dir.clone(),
                        format!("Failed spawning parity command `{trimmed}`: {e}"),
                        "Ensure the parity test runner is available on PATH.",
                    ));
                }
            }
        }
    }
    findings
}
