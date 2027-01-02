//! Worktree-safe external caches for `birkin prove` import extraction and Lean source audits.
//!
//! All cache files are strictly kept outside the enclosing Git worktree and repository root.
//! Symlinked cache paths and in-worktree directories are refused fail-closed, and stale or
//! corrupt entries fall back to real extraction/auditing.

use crate::config_utils::sha256_hex;
use crate::ledger::repo_slug;
use crate::project_models::ProjectFinding;
use crate::prove::cache::{cache_enabled, default_cache_dir};
use crate::rust_ast_imports::{CachedRustItem, CachedRustItemKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use tempfile::Builder;

pub const PROVE_IMPORT_CACHE_VERSION: u32 = 2;
pub const PROVE_IMPORT_CACHE_FILENAME: &str = "prove-imports-v2.json";
pub const LEAN_AUDIT_CACHE_VERSION: u32 = 2;
pub const LEAN_AUDIT_CACHE_FILENAME: &str = "prove-lean-audit-v1.json";
const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

type WorktreeCache = Mutex<BTreeMap<PathBuf, Option<PathBuf>>>;
static GIT_WORKTREE_CACHE: OnceLock<WorktreeCache> = OnceLock::new();

#[derive(Debug, Clone, Copy)]
pub enum ProveCacheMode<'a> {
    Default,
    Disabled,
    Dir(&'a Path),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedLineTarget {
    pub line: usize,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "lang", content = "items", rename_all = "snake_case")]
pub enum CachedFileItems {
    Rust(Vec<CachedRustItem>),
    Go(Vec<CachedLineTarget>),
    Ts(Vec<CachedLineTarget>),
    Lean(Vec<CachedLineTarget>),
    Swift(Vec<CachedLineTarget>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedImportFileEntry {
    pub path: String,
    pub content_sha256: String,
    pub payload: CachedFileItems,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportCacheDiskFile {
    version: u32,
    tool_version: String,
    entries: BTreeMap<String, CachedImportFileEntry>,
}

#[derive(Debug, Serialize)]
struct ImportCacheWriteFile<'a> {
    version: u32,
    tool_version: &'a str,
    entries: &'a BTreeMap<String, CachedImportFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedLeanAuditEntry {
    pub path: String,
    pub flags: u8,
    pub content_sha256: String,
    pub findings: Vec<ProjectFinding>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeanAuditCacheDiskFile {
    version: u32,
    tool_version: String,
    entries: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct LeanAuditCacheWriteFile<'a> {
    version: u32,
    tool_version: &'a str,
    entries: &'a BTreeMap<String, CachedLeanAuditEntry>,
}

fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

fn normalize_abs_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn resolve_path_best_effort(path: &Path) -> PathBuf {
    let norm = normalize_abs_path(path);
    if let Ok(canon) = fs::canonicalize(&norm) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cur = norm.as_path();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(canon) = fs::canonicalize(parent) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        cur = parent;
    }
    norm
}

fn find_git_ancestor(dir: &Path) -> Option<PathBuf> {
    for anc in dir.ancestors() {
        if fs::symlink_metadata(anc.join(".git")).is_ok() {
            return Some(resolve_path_best_effort(anc));
        }
    }
    None
}

fn detect_git_worktree_root(resolved_root: &Path) -> Option<PathBuf> {
    let cache = GIT_WORKTREE_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(found) = guard.get(resolved_root) {
            return found.clone();
        }
    }
    let detected = match Command::new("git")
        .current_dir(resolved_root)
        .args(["rev-parse", "--show-toplevel"])
        .output()
    {
        Ok(out) if out.status.success() => {
            let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!trimmed.is_empty()).then(|| resolve_path_best_effort(Path::new(&trimmed)))
        }
        Ok(_) => None,
        Err(_) => find_git_ancestor(resolved_root),
    };
    if let Ok(mut guard) = cache.lock() {
        guard.insert(resolved_root.to_path_buf(), detected.clone());
    }
    detected
}

fn is_inside_worktree_or_root(
    candidate: &Path,
    resolved_root: &Path,
    worktree_root: Option<&Path>,
) -> bool {
    let norm = normalize_abs_path(candidate);
    let best = resolve_path_best_effort(candidate);
    if best.starts_with(resolved_root) || norm.starts_with(resolved_root) {
        return true;
    }
    if let Some(wt) = worktree_root {
        if best.starts_with(wt) || norm.starts_with(wt) {
            return true;
        }
    }
    if let Some(anc) = find_git_ancestor(resolved_root) {
        if best.starts_with(&anc) || norm.starts_with(&anc) {
            return true;
        }
    }
    false
}

fn has_symlink_component(path: &Path, stop_at: Option<&Path>) -> bool {
    let norm = normalize_abs_path(path);
    for anc in norm.ancestors() {
        if stop_at.is_some_and(|s| anc == s) {
            break;
        }
        if fs::symlink_metadata(anc).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

fn has_env_home() -> bool {
    ["HOME", "USERPROFILE"]
        .iter()
        .any(|k| env::var(k).is_ok_and(|v| !v.trim().is_empty()))
}

fn is_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn has_env_cache_dir() -> bool {
    env::var("BIRKIN_CACHE_DIR").is_ok_and(|v| !v.trim().is_empty())
}

/// Return true iff the default proof cache directory resolves strictly outside
/// `repo_root` and any enclosing Git worktree (and is not a symlink into it).
pub fn is_default_cache_outside_repo(repo_root: &Path) -> bool {
    if !has_env_cache_dir() && !has_env_home() {
        return false;
    }
    let resolved_root = resolve_path_best_effort(repo_root);
    let worktree_root = detect_git_worktree_root(&resolved_root);
    let dir = default_cache_dir();
    let norm = normalize_abs_path(&dir);
    let best = resolve_path_best_effort(&dir);
    if is_inside_worktree_or_root(&norm, &resolved_root, worktree_root.as_deref()) {
        return false;
    }
    if is_inside_worktree_or_root(&best, &resolved_root, worktree_root.as_deref()) {
        return false;
    }
    if is_symlink_file(&norm) && has_symlink_component(&norm, None) {
        return !is_inside_worktree_or_root(&best, &resolved_root, worktree_root.as_deref());
    }
    true
}

/// Resolve a cache file path outside any repository or enclosing Git worktree.
/// Returns `None` if caching is disabled, the candidate is inside the worktree,
/// or the target cache path is a symlink.
pub fn resolve_prove_cache_path(
    repo_root: &Path,
    mode: ProveCacheMode<'_>,
    filename: &str,
) -> Option<PathBuf> {
    let resolved_root = resolve_path_best_effort(repo_root);
    let worktree_root = detect_git_worktree_root(&resolved_root);
    let check_outside = |candidate: PathBuf| -> Option<PathBuf> {
        if is_inside_worktree_or_root(&candidate, &resolved_root, worktree_root.as_deref()) {
            return None;
        }
        if is_symlink_file(&candidate) {
            return None;
        }
        Some(candidate)
    };
    match mode {
        ProveCacheMode::Disabled => None,
        ProveCacheMode::Dir(dir) => check_outside(normalize_abs_path(dir).join(filename)),
        ProveCacheMode::Default => {
            if !cache_enabled(false) {
                return None;
            }
            let enclosing = worktree_root
                .as_deref()
                .filter(|wt| resolved_root.starts_with(wt))
                .unwrap_or(&resolved_root);
            let mut rel_key = PathBuf::from("prove-scan").join(repo_slug(enclosing));
            if resolved_root != enclosing {
                let sub = rel_posix(&resolved_root, enclosing)
                    .unwrap_or_else(|| resolved_root.to_string_lossy().into_owned());
                rel_key.push(&sha256_hex(sub.as_bytes())[..12]);
            }
            if let Ok(raw) = env::var("BIRKIN_CACHE_DIR") {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return check_outside(
                        normalize_abs_path(Path::new(trimmed))
                            .join(&rel_key)
                            .join(filename),
                    );
                }
            }
            if has_env_home() {
                return check_outside(default_cache_dir().join(&rel_key).join(filename));
            }
            None
        }
    }
}

fn write_json_atomic(path: &Path, prefix: &str, payload: &str) {
    let Some(parent) = path.parent() else {
        return;
    };
    if is_symlink_file(path) || fs::create_dir_all(parent).is_err() {
        return;
    }
    if let Ok(mut staged) = Builder::new().prefix(prefix).suffix(".tmp").tempfile_in(parent) {
        if staged.write_all(payload.as_bytes()).is_ok() {
            let _ = staged.persist(path);
        }
    }
}

fn expected_cache_lang(path: &str) -> Option<&'static str> {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    match ext.as_str() {
        "rs" => Some("rust"),
        "go" => Some("go"),
        "lean" => Some("lean"),
        "swift" => Some("swift"),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some("ts"),
        _ => None,
    }
}

fn is_valid_import_entry(key: &str, entry: &CachedImportFileEntry) -> bool {
    let Some(expected_lang) = expected_cache_lang(&entry.path) else {
        return false;
    };
    if key != entry.path || entry.path.is_empty() || !is_valid_sha256(&entry.content_sha256) {
        return false;
    }
    match &entry.payload {
        CachedFileItems::Rust(items) => {
            expected_lang == "rust"
                && items.iter().all(|item| {
                    item.line >= 1
                        && !item.segments.is_empty()
                        && item.segments.iter().all(|s| !s.is_empty())
                        && match item.kind {
                            CachedRustItemKind::Path => true,
                            CachedRustItemKind::ExternalMod | CachedRustItemKind::ExternCrate => {
                                item.segments.len() == 1
                            }
                        }
                })
        }
        CachedFileItems::Go(items) => {
            expected_lang == "go" && items.iter().all(|it| it.line >= 1 && !it.target.is_empty())
        }
        CachedFileItems::Ts(items) => {
            expected_lang == "ts" && items.iter().all(|it| it.line >= 1 && !it.target.is_empty())
        }
        CachedFileItems::Lean(items) => {
            expected_lang == "lean" && items.iter().all(|it| it.line >= 1 && !it.target.is_empty())
        }
        CachedFileItems::Swift(items) => {
            expected_lang == "swift" && items.iter().all(|it| it.line >= 1 && !it.target.is_empty())
        }
    }
}

/// Content-addressed unresolved import-item cache keyed by tool version and per-file SHA-256.
pub struct ProveImportCache {
    path: PathBuf,
    entries: BTreeMap<String, CachedImportFileEntry>,
    had_invalid: bool,
}

impl ProveImportCache {
    pub fn load(repo_root: &Path, mode: ProveCacheMode<'_>) -> Option<Self> {
        let path = resolve_prove_cache_path(repo_root, mode, PROVE_IMPORT_CACHE_FILENAME)?;
        if is_symlink_file(&path) {
            return None;
        }
        let mut entries = BTreeMap::new();
        let mut had_invalid = false;
        if let Ok(raw) = fs::read_to_string(&path) {
            match serde_json::from_str::<ImportCacheDiskFile>(&raw) {
                Ok(disk)
                    if disk.version == PROVE_IMPORT_CACHE_VERSION
                        && disk.tool_version == TOOL_VERSION =>
                {
                    for (key, entry) in disk.entries {
                        if is_valid_import_entry(&key, &entry) {
                            entries.insert(key, entry);
                        } else {
                            had_invalid = true;
                        }
                    }
                }
                _ => had_invalid = true,
            }
        } else if path.exists() {
            had_invalid = true;
        }
        Some(Self {
            path,
            entries,
            had_invalid,
        })
    }

    pub fn get(&self, rel: &str, content_sha256: &str) -> Option<&CachedFileItems> {
        let entry = self.entries.get(rel)?;
        if entry.content_sha256 != content_sha256 {
            return None;
        }
        Some(&entry.payload)
    }

    pub fn save_updates(
        &mut self,
        updates: Vec<CachedImportFileEntry>,
        active_paths: &HashSet<String>,
    ) {
        let before = self.entries.len();
        self.entries.retain(|k, _| active_paths.contains(k));
        let pruned = self.entries.len() != before;
        let has_updates = !updates.is_empty();
        for entry in updates {
            if is_valid_import_entry(&entry.path, &entry) {
                self.entries.insert(entry.path.clone(), entry);
            }
        }
        if !self.had_invalid && !has_updates && !pruned {
            return;
        }
        let disk = ImportCacheWriteFile {
            version: PROVE_IMPORT_CACHE_VERSION,
            tool_version: TOOL_VERSION,
            entries: &self.entries,
        };
        if let Ok(payload) = serde_json::to_string(&disk) {
            write_json_atomic(&self.path, ".prove-imp-", &payload);
        }
    }
}

fn lean_audit_cache_key(path: &str, flags: u8) -> String {
    format!("{flags:02x}:{path}")
}

fn is_valid_lean_audit_entry(key: &str, entry: &CachedLeanAuditEntry) -> bool {
    if key != lean_audit_cache_key(&entry.path, entry.flags)
        || entry.path.is_empty()
        || entry.flags > 0x0f
        || !is_valid_sha256(&entry.content_sha256)
    {
        return false;
    }
    entry.findings.iter().all(|f| {
        !f.rule.is_empty()
            && f.category == "proof"
            && matches!(f.severity.as_str(), "error" | "warning" | "info")
            && f.file.as_deref() == Some(entry.path.as_str())
            && f.line.is_some_and(|l| l >= 1)
    })
}

/// Content-addressed Lean source audit cache keyed by `(flags, path)`, tool version, and SHA-256.
pub struct LeanSourceAuditCache {
    path: PathBuf,
    entries: BTreeMap<String, CachedLeanAuditEntry>,
    had_invalid: bool,
}

impl LeanSourceAuditCache {
    pub fn load(repo_root: &Path, mode: ProveCacheMode<'_>) -> Option<Self> {
        let path = resolve_prove_cache_path(repo_root, mode, LEAN_AUDIT_CACHE_FILENAME)?;
        if is_symlink_file(&path) {
            return None;
        }
        let mut entries = BTreeMap::new();
        let mut had_invalid = false;
        if let Ok(raw) = fs::read_to_string(&path) {
            match serde_json::from_str::<LeanAuditCacheDiskFile>(&raw) {
                Ok(disk)
                    if disk.version == LEAN_AUDIT_CACHE_VERSION
                        && disk.tool_version == TOOL_VERSION =>
                {
                    for (key, val) in disk.entries {
                        match serde_json::from_value::<CachedLeanAuditEntry>(val) {
                            Ok(entry) if is_valid_lean_audit_entry(&key, &entry) => {
                                entries.insert(key, entry);
                            }
                            _ => had_invalid = true,
                        }
                    }
                }
                _ => had_invalid = true,
            }
        } else if path.exists() {
            had_invalid = true;
        }
        Some(Self {
            path,
            entries,
            had_invalid,
        })
    }

    pub fn get(&self, rel: &str, flags: u8, content_sha256: &str) -> Option<&[ProjectFinding]> {
        let key = lean_audit_cache_key(rel, flags);
        let entry = self.entries.get(&key)?;
        if entry.content_sha256 != content_sha256 {
            return None;
        }
        Some(&entry.findings)
    }

    pub fn save_updates(&mut self, updates: Vec<CachedLeanAuditEntry>) {
        if !self.had_invalid && updates.is_empty() {
            return;
        }
        for entry in updates {
            let key = lean_audit_cache_key(&entry.path, entry.flags);
            if is_valid_lean_audit_entry(&key, &entry) {
                self.entries.insert(key, entry);
            }
        }
        let disk = LeanAuditCacheWriteFile {
            version: LEAN_AUDIT_CACHE_VERSION,
            tool_version: TOOL_VERSION,
            entries: &self.entries,
        };
        if let Ok(payload) = serde_json::to_string(&disk) {
            write_json_atomic(&self.path, ".prove-audit-", &payload);
        }
    }
}
