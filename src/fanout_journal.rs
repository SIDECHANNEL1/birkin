//! Strict duplicate-key-rejecting JSON parser, platform-faithful canonical `(repo, plan)` keys,
//! pure-Rust Git/worktree admin directory discovery, durability `fsync`, and hash-chained
//! repo-scoped fan-out obligation journal (Layer 2 `utils`).

use crate::config_utils::{canonicalize_json, sha256_hex};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

struct StrictJsonSeed;

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonSeed)? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut seen = BTreeSet::new();
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON key '{key}' is forbidden"
                )));
            }
            let val = access.next_value_seed(StrictJsonSeed)?;
            map.insert(key, val);
        }
        Ok(Value::Object(map))
    }
}

/// Parse RFC 8259 JSON text while rejecting duplicate object keys at any nesting depth.
pub fn parse_json_no_duplicate_keys(raw: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let val = StrictJsonSeed
        .deserialize(&mut de)
        .map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(val)
}

/// Normalize host filesystem path separators on Windows only, preserving literal Unix backslashes.
pub fn normalize_host_path_key(path: &Path) -> String {
    #[cfg(windows)]
    {
        let norm = path.to_string_lossy().replace('\\', "/");
        norm.strip_prefix("//?/").unwrap_or(&norm).to_string()
    }
    #[cfg(not(windows))]
    {
        path.to_string_lossy().into_owned()
    }
}

pub fn canonicalize_preserving_tail(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut rebuilt = canon_parent;
            for part in tail.into_iter().rev() {
                rebuilt.push(part);
            }
            return rebuilt;
        }
        cur = parent;
    }
    path.to_path_buf()
}

pub fn canonical_repo_key(repo_root: &Path) -> String {
    let canon_repo = canonicalize_preserving_tail(repo_root);
    normalize_host_path_key(&canon_repo)
}

pub fn canonical_repo_plan_keys(repo_root: &Path, plan_path: &Path) -> (String, String) {
    let canon_repo = canonicalize_preserving_tail(repo_root);
    let repo_key = normalize_host_path_key(&canon_repo);
    let abs_plan = if plan_path.is_absolute() {
        plan_path.to_path_buf()
    } else if plan_path.exists() {
        canonicalize_preserving_tail(plan_path)
    } else if let Ok(cwd) = std::env::current_dir() {
        let cwd_cand = cwd.join(plan_path);
        if cwd_cand.exists() {
            cwd_cand
        } else {
            canon_repo.join(plan_path)
        }
    } else {
        canon_repo.join(plan_path)
    };
    let canon_plan = canonicalize_preserving_tail(&abs_plan);
    let plan_key = match canon_plan.strip_prefix(&canon_repo) {
        Ok(rel) => rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
        Err(_) => normalize_host_path_key(&canon_plan),
    };
    (repo_key, plan_key)
}

/// Synchronize a parent directory entry on Unix, propagating open and `sync_all` errors (`A16`).
pub fn sync_parent_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let dir_fh = File::open(dir).map_err(|e| {
            format!(
                "Failed opening directory {} for durability sync: {e}",
                dir.display()
            )
        })?;
        dir_fh.sync_all().map_err(|e| {
            format!(
                "Failed syncing directory {} for durability: {e}",
                dir.display()
            )
        })?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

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
                return Err(format!(
                    "Failed inspecting Git metadata {}: {e}",
                    dot_git.display()
                ));
            }
            Ok(sym_meta) => {
                let is_link = sym_meta.file_type().is_symlink();
                let target_meta = if is_link {
                    fs::metadata(&dot_git).map_err(|e| {
                        format!("Broken .git symlink {}: {e}", dot_git.display())
                    })?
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
                        format!(
                            "Failed reading linked worktree .git file {}: {e}",
                            dot_git.display()
                        )
                    })?;
                    let mut lines = raw.lines().map(str::trim).filter(|l| !l.is_empty());
                    let Some(first) = lines.next() else {
                        return Err(format!(
                            "Empty linked worktree .git file {}",
                            dot_git.display()
                        ));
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

/// Resolve the per-repo / per-worktree durable fan-out state directory outside the working tree.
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
            return Err(format!("Path {} is a directory, expected regular file", target.display()));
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
            format!(
                "Corrupt fan-out obligation journal {} at line {}: {e}",
                journal_path.display(),
                idx + 1
            )
        })?;
        let parsed: JournalObligationEntry = serde_json::from_value(val).map_err(|e| {
            format!(
                "Invalid fan-out obligation journal schema {} at line {}: {e}",
                journal_path.display(),
                idx + 1
            )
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

pub fn read_journal_entries_for_plan(
    repo_root: &Path,
    repo_key: &str,
    plan_key: &str,
) -> Result<BTreeMap<String, JournalObligationEntry>, String> {
    let journal_path = obligation_journal_path(repo_root)?;
    ensure_no_file_ancestor(&journal_path)?;
    let mut fh = match File::open(&journal_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => {
            return Err(format!(
                "Failed opening fan-out obligation journal {}: {e}",
                journal_path.display()
            ));
        }
    };
    fh.lock_shared().map_err(|e| {
        format!(
            "Failed locking fan-out obligation journal {}: {e}",
            journal_path.display()
        )
    })?;
    let mut text = String::new();
    fh.read_to_string(&mut text).map_err(|e| {
        format!(
            "Failed reading fan-out obligation journal {}: {e}",
            journal_path.display()
        )
    })?;
    let (all_entries, _) = parse_and_verify_journal(&text, &journal_path)?;
    let mut by_task: BTreeMap<String, JournalObligationEntry> = BTreeMap::new();
    for ent in all_entries {
        if ent.repo_key != repo_key || ent.plan_key != plan_key {
            continue;
        }
        if let Some(prev) = by_task.get(&ent.task_id) {
            if ent.admission_gen < prev.admission_gen {
                return Err(format!(
                    "Fan-out obligation journal {} regression for task '{}'",
                    journal_path.display(),
                    ent.task_id
                ));
            }
        }
        by_task.insert(ent.task_id.clone(), ent);
    }
    Ok(by_task)
}

pub fn append_journal_entries(
    repo_root: &Path,
    mut draft_entries: Vec<JournalObligationEntry>,
) -> Result<(), String> {
    if draft_entries.is_empty() {
        return Ok(());
    }
    let journal_path = obligation_journal_path(repo_root)?;
    let parent = journal_path
        .parent()
        .ok_or_else(|| format!("Invalid journal path {}", journal_path.display()))?;
    fs::create_dir_all(parent).map_err(|e| {
        format!(
            "Failed creating fan-out obligation journal directory {}: {e}",
            parent.display()
        )
    })?;
    ensure_no_file_ancestor(&journal_path)?;
    let mut fh = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(&journal_path)
        .map_err(|e| {
            format!(
                "Failed opening fan-out obligation journal {}: {e}",
                journal_path.display()
            )
        })?;
    fh.lock().map_err(|e| {
        format!(
            "Failed locking fan-out obligation journal {}: {e}",
            journal_path.display()
        )
    })?;
    let mut text = String::new();
    fh.read_to_string(&mut text).map_err(|e| {
        format!(
            "Failed reading fan-out obligation journal {}: {e}",
            journal_path.display()
        )
    })?;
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
    fh.write_all(buf.as_bytes()).map_err(|e| {
        format!(
            "Failed writing fan-out obligation journal {}: {e}",
            journal_path.display()
        )
    })?;
    fh.sync_all().map_err(|e| {
        format!(
            "Failed syncing fan-out obligation journal {}: {e}",
            journal_path.display()
        )
    })?;
    sync_parent_dir(parent)?;
    Ok(())
}
