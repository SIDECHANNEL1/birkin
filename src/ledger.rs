//! Append-only, hash-chained receipt ledger bound to git revision and spec digest.

use crate::config_utils::{canonicalize_json, sha256_hex};
use crate::constants::home_dir;
use crate::fanout_io::{create_exclusive_temp_file, PersistenceIo, RealPersistenceIo};
use crate::project_models::ProjectSpec;
use chrono::Utc;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn default_ledger_dir() -> PathBuf {
    if let Ok(val) = env::var("BIRKIN_LEDGER_DIR") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    home_dir().join(".birkin").join("ledger")
}

pub fn default_unit_history_path(repo_root: &Path) -> PathBuf {
    default_ledger_dir()
        .join("unit-history")
        .join(format!("{}.jsonl", repo_slug(repo_root)))
}

pub fn repo_slug(repo_root: &Path) -> String {
    let resolved = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let short_hash = &sha256_hex(resolved.to_string_lossy().as_bytes())[..10];
    let raw_name = resolved.file_name().and_then(|s| s.to_str()).unwrap_or("repo");
    let safe = Regex::new(r"[^A-Za-z0-9._-]+").unwrap().replace_all(raw_name, "-");
    let safe_trimmed = safe.trim_matches('-');
    let name = if safe_trimmed.is_empty() { "repo" } else { safe_trimmed };
    format!("{name}-{short_hash}")
}

pub fn resolve_ledger_path(repo_root: &Path, spec: &ProjectSpec) -> PathBuf {
    if let Some(custom) = &spec.telemetry.ledger_path {
        let expanded = if let Some(rest) = custom.strip_prefix("~/") {
            home_dir().join(rest)
        } else {
            PathBuf::from(custom)
        };
        return if expanded.is_absolute() {
            expanded
        } else {
            repo_root.join(expanded)
        };
    }
    default_ledger_dir().join(format!("{}.jsonl", repo_slug(repo_root)))
}

pub fn canonical_spec_sha256(spec: &ProjectSpec) -> String {
    let val = serde_json::to_value(spec).unwrap_or(Value::Null);
    let canon = canonicalize_json(&val, false);
    let payload = serde_json::to_string(&canon).unwrap_or_default();
    sha256_hex(payload.as_bytes())
}

#[derive(Debug, Clone)]
pub struct GitRevisionState {
    pub is_git: bool,
    pub git_head: Option<String>,
    pub git_dirty: bool,
    pub tree_digest: Option<String>,
}

pub fn git_revision_state(repo_root: &Path, ignore_rel: Option<&str>) -> GitRevisionState {
    snapshot(repo_root, ignore_rel).unwrap_or(GitRevisionState {
        is_git: false, git_head: None, git_dirty: true, tree_digest: None,
    })
}

fn git_bytes(root: &Path, args: &[&str], ignore: Option<&str>) -> io::Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    cmd.current_dir(root).args(args);
    if let Some(rel) = ignore {
        cmd.args(["--", ".", &format!(":(top,exclude,literal){rel}")]);
    }
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&out.stderr).into_owned()));
    }
    Ok(out.stdout)
}

#[cfg(unix)]
fn git_path(bytes: &[u8]) -> io::Result<&Path> {
    use std::os::unix::ffi::OsStrExt;
    Ok(Path::new(std::ffi::OsStr::from_bytes(bytes)))
}

#[cfg(not(unix))]
fn git_path(bytes: &[u8]) -> io::Result<&Path> {
    std::str::from_utf8(bytes).map(Path::new).map_err(io::Error::other)
}

fn snapshot(root: &Path, ignore: Option<&str>) -> io::Result<GitRevisionState> {
    let status = git_bytes(root, &["status", "--porcelain=v1", "-z", "--no-renames", "-uall"], ignore)?;
    let head = Command::new("git").current_dir(root).args(["rev-parse", "--verify", "--quiet", "HEAD"]).output()?;
    let revision = match head.status.code() {
        Some(0) => Some(String::from_utf8(head.stdout).map_err(io::Error::other)?.trim().to_owned()),
        Some(1) => None,
        _ => return Err(io::Error::other("cannot resolve HEAD")),
    };
    let mut hash = Sha256::new();
    hash.update(revision.as_deref().unwrap_or_default());
    hash.update(b"\n---\n");
    hash.update(&status);
    hash.update(b"\n---\n");
    if !status.is_empty() {
        for args in [vec!["diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv"],
                     vec!["diff", "--binary", "--no-ext-diff", "--no-textconv"]] {
            let diff = git_bytes(root, &args, ignore)?;
            hash.update((diff.len() as u64).to_be_bytes());
            hash.update(diff);
        }
        for path in status.split(|&b| b == 0).filter_map(|row| row.strip_prefix(b"?? ")) {
            let file = root.join(git_path(path)?);
            let kind = fs::symlink_metadata(&file)?.file_type();
            hash.update((path.len() as u64).to_be_bytes());
            hash.update(path);
            if kind.is_symlink() {
                hash.update(b"L");
                hash.update(Sha256::digest(fs::read_link(file)?.as_os_str().as_encoded_bytes()));
            } else if kind.is_file() {
                hash.update(b"F");
                let mut contents = Sha256::new();
                io::copy(&mut fs::File::open(file)?, &mut contents)?;
                hash.update(contents.finalize());
            } else {
                return Err(io::Error::other(format!("unsupported untracked path {}", file.display())));
            }
        }
    }
    Ok(GitRevisionState { is_git: true, git_head: revision, git_dirty: !status.is_empty(),
        tree_digest: Some(format!("{:x}", hash.finalize())) })
}

fn relative_ignore(repo_root: &Path, ledger_path: &Path) -> Option<String> {
    let root = fs::canonicalize(repo_root).ok()?;
    let lp = fs::canonicalize(ledger_path).unwrap_or_else(|_| ledger_path.to_path_buf());
    Some(lp.strip_prefix(&root).ok()?.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/"))
}

pub fn receipt_hash(entry: &Map<String, Value>) -> String {
    let copy: Map<String, Value> = entry.iter().filter(|(k, _)| k.as_str() != "receipt_sha256").map(|(k, v)| (k.clone(), v.clone())).collect();
    let payload = serde_json::to_string(&canonicalize_json(&Value::Object(copy), false)).unwrap_or_default();
    sha256_hex(payload.as_bytes())
}

pub fn read_receipts(ledger_path: &Path) -> Vec<Map<String, Value>> {
    let read = || -> io::Result<_> {
        let mut file = fs::File::open(ledger_path)?;
        file.lock_shared()?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        Ok(parse_receipts(&text))
    };
    match read() {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(_) => vec![Map::from_iter([("_corrupt".into(), Value::Bool(true))])],
    }
}

fn write_and_sync_ledger(lp: &Path, fh: &mut fs::File, buf: &[u8], sync_durable: bool, io: &dyn PersistenceIo) -> Result<(), String> {
    io.write_bytes(lp, fh, buf).map_err(|e| format!("Failed writing ledger {}: {e}", lp.display()))?;
    if sync_durable {
        io.sync_file(lp, fh).map_err(|e| format!("Failed syncing ledger {}: {e}", lp.display()))?;
        if let Some(parent) = lp.parent() { io.sync_dir(parent)?; }
    }
    Ok(())
}

fn rollback_ledger_tail(lp: &Path, fh: &fs::File, orig_len: u64, sync_durable: bool, io: &dyn PersistenceIo) -> Result<(), String> {
    let cur_len = fh.metadata().map_err(|e| format!("stat ledger {} during rollback failed: {e}", lp.display()))?.len();
    if cur_len > orig_len {
        io.truncate_file(lp, fh, orig_len).map_err(|e| format!("truncate ledger {} to {orig_len} failed: {e}", lp.display()))?;
    }
    io.sync_file(lp, fh).map_err(|e| format!("sync ledger {} after rollback failed: {e}", lp.display()))?;
    if sync_durable {
        if let Some(parent) = lp.parent() { io.sync_dir(parent)?; }
    }
    Ok(())
}
fn check_ledger_ancestors(ledger_path: &Path) -> Result<(), String> {
    if fs::metadata(ledger_path).is_ok_and(|m| m.is_dir()) {
        return Err(format!("Receipt ledger path {} is a directory", ledger_path.display()));
    }
    let mut cur = ledger_path.parent();
    while let Some(anc) = cur {
        if anc.as_os_str().is_empty() {
            break;
        }
        if let Ok(md) = fs::metadata(anc) {
            if !md.is_dir() {
                return Err(format!("Receipt ledger parent {} is not a directory", anc.display()));
            }
            break;
        }
        cur = anc.parent();
    }
    Ok(())
}

/// Fail-closed receipt reader propagating I/O, locking, duplicate-key, and JSON errors.
pub fn read_receipts_strict(ledger_path: &Path) -> Result<Vec<Map<String, Value>>, String> {
    check_ledger_ancestors(ledger_path)?;
    let mut file = match fs::File::open(ledger_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Failed opening receipt ledger {}: {e}", ledger_path.display())),
    };
    file.lock_shared()
        .map_err(|e| format!("Failed locking receipt ledger {}: {e}", ledger_path.display()))?;
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| format!("Failed reading receipt ledger {}: {e}", ledger_path.display()))?;
    let mut entries = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        match crate::fanout_journal::parse_json_no_duplicate_keys(line) {
            Ok(Value::Object(map)) => entries.push(map),
            Ok(_) => return Err(format!("Receipt ledger {} line {} is not a JSON object", ledger_path.display(), idx + 1)),
            Err(e) => return Err(format!("Receipt ledger {} line {} corrupt JSON: {e}", ledger_path.display(), idx + 1)),
        }
    }
    Ok(entries)
}

fn parse_receipts(text: &str) -> Vec<Map<String, Value>> {
    let mut entries = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(map)) => entries.push(map),
            _ => {
                let mut m = Map::new();
                m.insert("_corrupt".into(), Value::Bool(true));
                m.insert("raw".into(), Value::String(line.to_string()));
                entries.push(m);
            }
        }
    }
    entries
}

pub fn verify_chain(entries: &[Map<String, Value>]) -> (bool, Vec<String>) {
    let mut errors = Vec::new();
    let mut prev_hash = String::from("GENESIS");
    for (idx, entry) in entries.iter().enumerate() {
        if entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false) {
            errors.push(format!("Line {}: corrupt JSON entry", idx + 1));
            continue;
        }
        let got_prev = entry.get("prev_receipt_sha256").and_then(Value::as_str).unwrap_or("");
        if got_prev != prev_hash {
            let exp_short: String = prev_hash.chars().take(12).collect();
            let got_short: String = got_prev.chars().take(12).collect();
            errors.push(format!("Line {}: prev_receipt_sha256 mismatch (expected {}, got {})", idx + 1, exp_short, got_short));
        }
        let expected_hash = receipt_hash(entry);
        let actual_hash = entry.get("receipt_sha256").and_then(Value::as_str).unwrap_or("");
        if actual_hash != expected_hash {
            errors.push(format!("Line {}: receipt_sha256 tampered or invalid", idx + 1));
        }
        prev_hash = actual_hash.to_string();
    }
    (errors.is_empty(), errors)
}

#[derive(Debug, Clone)]
pub struct VerifiedLedgerSnapshot {
    pub ledger_path: PathBuf,
    pub entries: Vec<Map<String, Value>>,
    pub chain_ok: bool,
    pub chain_errors: Vec<String>,
}

impl VerifiedLedgerSnapshot {
    pub fn capture(repo_root: &Path, spec: &ProjectSpec) -> Self {
        let ledger_path = resolve_ledger_path(repo_root, spec);
        let entries = read_receipts(&ledger_path);
        let (chain_ok, chain_errors) = verify_chain(&entries);
        Self { ledger_path, entries, chain_ok, chain_errors }
    }

    /// Strict fail-closed ledger snapshot propagating I/O, parse, and hash-chain errors.
    pub fn capture_strict(repo_root: &Path, spec: &ProjectSpec) -> Result<Self, String> {
        let ledger_path = resolve_ledger_path(repo_root, spec);
        let entries = read_receipts_strict(&ledger_path)?;
        let (chain_ok, chain_errors) = verify_chain(&entries);
        if !chain_ok {
            return Err(format!(
                "Receipt ledger {} hash chain is corrupt ({})",
                ledger_path.display(),
                chain_errors.join("; ")
            ));
        }
        Ok(Self { ledger_path, entries, chain_ok: true, chain_errors: Vec::new() })
    }
}

/// Preflight working-tree snapshot and receipt ledger writability using an exclusive probe (`A9`).
pub fn preflight_ledger_writable(repo_root: &Path, spec: &ProjectSpec) -> Result<(), String> {
    let ledger_path = resolve_ledger_path(repo_root, spec);
    check_ledger_ancestors(&ledger_path)?;
    if let Some(parent) = ledger_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating ledger dir {}: {e}", parent.display()))?;
        let (owned, mut fh) = create_exclusive_temp_file(parent, ".ledger-preflight")
            .map_err(|e| format!("Receipt ledger dir {} is not writable: {e}", parent.display()))?;
        fh.write_all(b"")
            .map_err(|e| format!("Receipt ledger dir {} is not writable: {e}", parent.display()))?;
        drop(fh);
        owned.cleanup_now();
    }
    if ledger_path.exists() {
        OpenOptions::new()
            .read(true).write(true).truncate(false)
            .open(&ledger_path)
            .map_err(|e| format!("Failed opening ledger {} for append: {e}", ledger_path.display()))?;
    }
    let ignore_rel = relative_ignore(repo_root, &ledger_path);
    snapshot(repo_root, ignore_rel.as_deref())
        .map(|_| ())
        .map_err(|e| format!("Cannot snapshot working tree: {e}"))
}

pub struct DurableReceiptRequest<'a> {
    pub repo_root: &'a Path,
    pub spec: &'a ProjectSpec,
    pub command: &'a str,
    pub surface: &'a str,
    pub outcome: &'a str,
    pub exit_code: i32,
    pub duration_ms: u128,
    pub findings: &'a [Value],
    pub files: &'a [String],
    pub meta: Map<String, Value>,
}

#[allow(clippy::too_many_arguments)]
pub fn append_receipt(
    repo_root: &Path,
    spec: &ProjectSpec,
    command: &str,
    surface: &str,
    outcome: &str,
    exit_code: i32,
    duration_ms: u128,
    findings: &[Value],
    files: &[String],
    meta: Map<String, Value>,
) -> Result<Map<String, Value>, String> {
    append_receipt_durable_with_io(
        DurableReceiptRequest {
            repo_root, spec, command, surface, outcome, exit_code, duration_ms, findings, files, meta,
        },
        false,
        &RealPersistenceIo,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn append_receipt_durable(
    repo_root: &Path,
    spec: &ProjectSpec,
    command: &str,
    surface: &str,
    outcome: &str,
    exit_code: i32,
    duration_ms: u128,
    findings: &[Value],
    files: &[String],
    meta: Map<String, Value>,
    sync_durable: bool,
) -> Result<Map<String, Value>, String> {
    append_receipt_durable_with_io(
        DurableReceiptRequest {
            repo_root, spec, command, surface, outcome, exit_code, duration_ms, findings, files, meta,
        },
        sync_durable,
        &RealPersistenceIo,
    )
}

pub fn append_receipt_durable_with_io(
    req: DurableReceiptRequest<'_>,
    sync_durable: bool,
    io: &dyn PersistenceIo,
) -> Result<Map<String, Value>, String> {
    let DurableReceiptRequest {
        repo_root, spec, command, surface, outcome, exit_code, duration_ms, findings, files, meta,
    } = req;
    let ledger_path = resolve_ledger_path(repo_root, spec);
    check_ledger_ancestors(&ledger_path)?;
    if let Some(parent) = ledger_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating ledger dir {}: {e}", parent.display()))?;
    }

    let mut fh = OpenOptions::new().create(true).read(true).write(true).truncate(false).open(&ledger_path)
        .map_err(|e| format!("Failed opening ledger {}: {e}", ledger_path.display()))?;
    fh.lock().map_err(|e| format!("Failed locking ledger: {e}"))?;
    let orig_len = fh.metadata().map_err(|e| format!("Failed inspecting ledger: {e}"))?.len();
    fh.seek(SeekFrom::Start(0)).map_err(|e| format!("Failed seeking ledger: {e}"))?;
    let mut text = String::new();
    fh.read_to_string(&mut text).map_err(|e| format!("Failed reading ledger: {e}"))?;
    let existing = parse_receipts(&text);
    if sync_durable && existing.iter().any(|e| e.get("_corrupt").and_then(Value::as_bool) == Some(true)) {
        return Err(format!("Receipt ledger {} contains corrupt JSON entry", ledger_path.display()));
    }
    let prev_hash = match existing.last() {
        Some(entry) => entry.get("receipt_sha256").and_then(Value::as_str).ok_or("Invalid receipt at end of ledger")?,
        None => "GENESIS",
    };
    let ignore_rel = relative_ignore(repo_root, &ledger_path);
    let rev = snapshot(repo_root, ignore_rel.as_deref()).map_err(|e| format!("Cannot snapshot working tree: {e}"))?;

    let mut rule_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut affected_files: Vec<String> = Vec::new();
    let mut error_count = 0usize;
    for item in findings {
        let rule = item.get("rule").and_then(Value::as_str).unwrap_or("UNKNOWN").to_string();
        *rule_counts.entry(rule).or_insert(0) += 1;
        if item.get("severity").and_then(Value::as_str) == Some("error") {
            error_count += 1;
        }
        if let Some(f) = item.get("file").and_then(Value::as_str) {
            if !affected_files.iter().any(|x| x == f) {
                affected_files.push(f.to_string());
            }
        }
    }

    let resolved_repo = fs::canonicalize(repo_root)
        .unwrap_or_else(|_| repo_root.to_path_buf())
        .to_string_lossy()
        .into_owned();

    let mut entry = Map::new();
    entry.insert("schema_version".into(), json!(1));
    entry.insert("recorded_at".into(), json!(Utc::now().to_rfc3339()));
    entry.insert("repo".into(), json!(resolved_repo));
    entry.insert("project".into(), json!(spec.project.name));
    entry.insert("command".into(), json!(command));
    entry.insert("surface".into(), json!(surface));
    entry.insert("outcome".into(), json!(outcome));
    entry.insert("exit_code".into(), json!(exit_code));
    entry.insert("duration_ms".into(), json!(duration_ms as u64));
    entry.insert("git_head".into(), json!(rev.git_head));
    entry.insert("git_dirty".into(), json!(rev.git_dirty));
    entry.insert("tree_digest".into(), json!(rev.tree_digest));
    entry.insert("spec_sha256".into(), json!(canonical_spec_sha256(spec)));
    entry.insert("finding_count".into(), json!(findings.len()));
    entry.insert("error_count".into(), json!(error_count));
    entry.insert("rule_counts".into(), json!(rule_counts));
    entry.insert("files_checked".into(), json!(files));
    entry.insert("affected_files".into(), json!(affected_files));
    entry.insert("meta".into(), Value::Object(meta));
    entry.insert("prev_receipt_sha256".into(), json!(prev_hash));

    let hash = receipt_hash(&entry);
    entry.insert("receipt_sha256".into(), json!(hash));

    let canon_entry = canonicalize_json(&Value::Object(entry.clone()), false);
    let serialized = serde_json::to_string(&canon_entry)
        .map_err(|e| format!("Failed serializing receipt: {e}"))?;
    let mut buf = String::with_capacity(serialized.len() + 2);
    if !text.is_empty() && !text.ends_with('\n') {
        buf.push('\n');
    }
    buf.push_str(&serialized);
    buf.push('\n');

    fh.seek(SeekFrom::Start(orig_len)).map_err(|e| format!("Failed seeking ledger: {e}"))?;
    if let Err(err) = write_and_sync_ledger(&ledger_path, &mut fh, buf.as_bytes(), sync_durable, io) {
        if let Err(rb_err) = rollback_ledger_tail(&ledger_path, &fh, orig_len, sync_durable, io) {
            return Err(format!("{err}; ledger rollback uncertain ({rb_err})"));
        }
        return Err(err);
    }

    Ok(entry)
}

fn receipt_satisfies_base(entry: &Map<String, Value>, req: &str, spec: &ProjectSpec, spec_sha: &str) -> bool {
    let base_ok = !entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false)
        && entry.get("command").and_then(Value::as_str) == Some(req)
        && entry.get("exit_code").and_then(Value::as_i64) == Some(0)
        && entry.get("outcome").and_then(Value::as_str) == Some("PASS")
        && entry.get("spec_sha256").and_then(Value::as_str) == Some(spec_sha);
    if !base_ok { return false; }
    let meta = entry.get("meta").and_then(Value::as_object);
    if (req == "check" || req == "verify")
        && meta.and_then(|m| m.get("partial")).and_then(Value::as_bool) == Some(true)
    {
        return false;
    }
    if req == "prove" && spec.proofs.prove_architecture {
        let swift_disabled_only = !spec.swift_enabled()
            && !spec.project.languages.is_empty()
            && spec.project.languages.iter().all(|l| l == "swift")
            && !entry.get("files_checked").and_then(Value::as_array)
                .is_some_and(|a| a.iter().filter_map(Value::as_str).any(|r| crate::constants::is_code_path(r, false)));
        let (n_layers, has_forb) = (spec.architecture.layers.len(), !spec.architecture.forbidden_imports.is_empty());
        let dag_ok = meta.and_then(|m| m.get("architecture_dag_proved")).and_then(Value::as_bool) == Some(true);
        let cross = meta.and_then(|m| m.get("cross_layer_edges_proved")).and_then(Value::as_u64).unwrap_or(0);
        let forb = meta.and_then(|m| m.get("forbidden_imports_proved")).and_then(Value::as_u64).unwrap_or(0);
        if swift_disabled_only {
            if n_layers >= 1 && !dag_ok { return false; }
        } else if (n_layers >= 2 && (!dag_ok || cross == 0))
            || (n_layers == 1 && (!dag_ok || !has_forb || forb == 0))
            || (n_layers == 0 && has_forb && forb == 0)
        { return false; }
    }
    true
}

fn match_required_receipts<F>(
    entries: &[Map<String, Value>], required_commands: &[String], spec: &ProjectSpec, spec_sha: &str, pred: F,
) -> (Map<String, Value>, Vec<String>)
where F: Fn(&Map<String, Value>) -> bool {
    let (mut matched, mut missing) = (Map::new(), Vec::new());
    for req in required_commands {
        let found = entries.iter().rev().find_map(|entry| {
            let ok = receipt_satisfies_base(entry, req.as_str(), spec, spec_sha) && pred(entry);
            ok.then(|| json!({
                "recorded_at": entry.get("recorded_at"), "surface": entry.get("surface"),
                "receipt_sha256": entry.get("receipt_sha256"), "duration_ms": entry.get("duration_ms"),
            }))
        });
        match found { Some(v) => { matched.insert(req.clone(), v); } None => missing.push(req.clone()), }
    }
    (matched, missing)
}

pub fn verify_receipts_for_current_state(
    repo_root: &Path, spec: &ProjectSpec, required_commands: &[String], require_clean: bool,
) -> Value {
    let ledger_path = resolve_ledger_path(repo_root, spec);
    let entries = read_receipts(&ledger_path);
    let (chain_ok, chain_errors) = verify_chain(&entries);
    let rev = git_revision_state(repo_root, relative_ignore(repo_root, &ledger_path).as_deref());
    let spec_sha = canonical_spec_sha256(spec);
    if rev.tree_digest.is_none() || (require_clean && rev.git_dirty) {
        let reason = if rev.tree_digest.is_none() { "Cannot snapshot working tree" } else { "Working tree is dirty while --require-clean is set" };
        return json!({
            "status": "FAIL", "reason": reason, "chain_ok": chain_ok, "chain_errors": chain_errors,
            "ledger_path": ledger_path.to_string_lossy(), "git_head": rev.git_head,
            "git_dirty": rev.git_dirty, "tree_digest": rev.tree_digest, "spec_sha256": spec_sha,
            "matched": {}, "missing": required_commands,
        });
    }
    let (matched, missing) = match_required_receipts(&entries, required_commands, spec, &spec_sha, |entry| {
        rev.tree_digest.as_deref().is_none_or(|td| entry.get("tree_digest").and_then(Value::as_str) == Some(td))
            && rev.git_head.as_deref().is_none_or(|gh| entry.get("git_head").and_then(Value::as_str) == Some(gh))
    });
    let ok = chain_ok && missing.is_empty() && !required_commands.is_empty();
    json!({
        "status": if ok { "PASS" } else { "FAIL" }, "chain_ok": chain_ok, "chain_errors": chain_errors,
        "ledger_path": ledger_path.to_string_lossy(), "git_head": rev.git_head, "git_dirty": rev.git_dirty,
        "tree_digest": rev.tree_digest, "spec_sha256": spec_sha, "matched": matched, "missing": missing,
    })
}

/// Verify passing clean-tree receipts bound to a specific Git commit SHA.
pub fn verify_receipts_for_commit_sha(
    repo_root: &Path, spec: &ProjectSpec, required_commands: &[String], commit_sha: &str,
) -> Value {
    let ledger_path = resolve_ledger_path(repo_root, spec);
    let entries = read_receipts(&ledger_path);
    let (chain_ok, chain_errors) = verify_chain(&entries);
    let spec_sha = canonical_spec_sha256(spec);
    let (matched, missing) = match_required_receipts(&entries, required_commands, spec, &spec_sha, |entry| {
        entry.get("git_dirty").and_then(Value::as_bool) == Some(false)
            && entry.get("git_head").and_then(Value::as_str) == Some(commit_sha)
    });
    let ok = chain_ok && missing.is_empty() && !required_commands.is_empty();
    json!({
        "status": if ok { "PASS" } else { "FAIL" }, "chain_ok": chain_ok, "chain_errors": chain_errors,
        "ledger_path": ledger_path.to_string_lossy(), "git_head": commit_sha, "spec_sha256": spec_sha,
        "matched": matched, "missing": missing,
    })
}
