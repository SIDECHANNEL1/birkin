//! Persistence I/O seam, exclusive probe file guards (`A9`), durability directory sync,
//! and single-acquisition canonical `(repo, plan)` identity binding (`N10`, `A14`) (Layer 2 `utils`).

use crate::config_utils::sha256_hex;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> { Ok(Value::Bool(v)) }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> { Ok(Value::Number(v.into())) }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> { Ok(Value::Number(v.into())) }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v).map(Value::Number).ok_or_else(|| E::custom("non-finite JSON number"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> { Ok(Value::String(v.to_owned())) }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> { Ok(Value::String(v)) }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> { Ok(Value::Null) }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonSeed)? { items.push(elem); }
        Ok(Value::Array(items))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let (mut seen, mut map) = (BTreeSet::new(), Map::new());
        while let Some(key) = access.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate JSON key '{key}' is forbidden")));
            }
            map.insert(key, access.next_value_seed(StrictJsonSeed)?);
        }
        Ok(Value::Object(map))
    }
}

/// Parse RFC 8259 JSON text while rejecting duplicate object keys at any nesting depth.
pub fn parse_json_no_duplicate_keys(raw: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let val = StrictJsonSeed.deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(val)
}

static TEMP_PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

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

pub fn resolve_canonical_repo_plan(repo_root: &Path, plan_path: &Path) -> (String, String, PathBuf) {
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
    (repo_key, plan_key, canon_plan)
}

pub fn canonical_repo_plan_keys(repo_root: &Path, plan_path: &Path) -> (String, String) {
    let (rk, pk, _) = resolve_canonical_repo_plan(repo_root, plan_path);
    (rk, pk)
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

#[derive(Debug, Clone)]
pub struct ParsedKanbanCard {
    pub id: String,
    pub status: String,
    pub has_assignee: bool,
    pub raw_pinned_model: Option<String>,
    pub canonical_model: Option<String>,
    pub parents: BTreeSet<String>,
    pub children: BTreeSet<String>,
}

/// Operation-level persistence seam allowing deterministic fault injection in tests while keeping
/// production completely independent of test flags or environment variables.
pub trait PersistenceIo: Send + Sync {
    fn write_bytes(&self, target: &Path, fh: &mut File, buf: &[u8]) -> io::Result<()> {
        let _ = target;
        fh.write_all(buf)
    }

    fn sync_file(&self, target: &Path, fh: &File) -> io::Result<()> {
        let _ = target;
        fh.sync_all()
    }

    fn truncate_file(&self, target: &Path, fh: &File, len: u64) -> io::Result<()> {
        let _ = target;
        fh.set_len(len)
    }

    fn rename_file(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn sync_dir(&self, dir: &Path) -> Result<(), String> {
        sync_parent_dir(dir)
    }

    fn simulated_kanban_card(&self, _card_id: &str) -> Option<Result<ParsedKanbanCard, String>> {
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RealPersistenceIo;

impl PersistenceIo for RealPersistenceIo {}

/// RAII guard for an exclusively created (`O_CREAT | O_EXCL`) temporary probe/staging file (`A9`).
/// Removes only the exact file created by this guard, never touching pre-existing paths.
#[derive(Debug)]
pub struct OwnedTempFile {
    path: PathBuf,
    armed: bool,
}

impl OwnedTempFile {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }

    pub fn cleanup_now(mut self) {
        if self.armed {
            self.armed = false;
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Drop for OwnedTempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Exclusively create a new temporary file under `dir` using `create_new(true)` (`A9`).
pub fn create_exclusive_temp_file(
    dir: &Path,
    prefix: &str,
) -> Result<(OwnedTempFile, File), String> {
    let pid = std::process::id();
    for attempt in 0..32u32 {
        let seq = TEMP_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = &sha256_hex(format!("{prefix}:{pid}:{seq}:{attempt}").as_bytes())[..12];
        let cand = dir.join(format!("{prefix}.{pid}.{seq}.{nonce}"));
        match OpenOptions::new().create_new(true).write(true).open(&cand) {
            Ok(fh) => {
                return Ok((
                    OwnedTempFile {
                        path: cand,
                        armed: true,
                    },
                    fh,
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Failed creating exclusive probe file in {}: {e}",
                    dir.display()
                ));
            }
        }
    }
    Err(format!(
        "Exhausted exclusive probe filename attempts in {}",
        dir.display()
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlanFileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    canonical_path: PathBuf,
}

impl PlanFileIdentity {
    fn from_metadata(md: &fs::Metadata, canon_path: &Path) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let _ = canon_path;
            Self {
                dev: md.dev(),
                ino: md.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = md;
            Self {
                canonical_path: canon_path.to_path_buf(),
            }
        }
    }
}

/// Immutable canonical `(repo_key, plan_key)` and target-file identity captured once so
/// downstream loading, obligation lookup, review binding, and receipts never re-resolve a
/// mutable path or miss a swapped external plan symlink (`N10`, `A14`).
#[derive(Debug, Clone)]
pub struct AcquiredCanonicalPlan {
    pub repo_key: String,
    pub plan_key: String,
    pub canonical_plan_path: PathBuf,
    pub canonical_plan_display: String,
    file_id: Option<PlanFileIdentity>,
}

impl AcquiredCanonicalPlan {
    /// Capture canonical plan keys and underlying file identity (if the file exists on disk).
    pub fn capture_optional_existing(repo_root: &Path, raw_plan: &Path) -> Result<Self, String> {
        let (repo_key, plan_key, canonical_plan_path) =
            resolve_canonical_repo_plan(repo_root, raw_plan);
        let file_id = match fs::metadata(raw_plan) {
            Ok(md) if md.is_dir() => {
                return Err(format!("Plan path {} is a directory", raw_plan.display()));
            }
            Ok(md) => Some(PlanFileIdentity::from_metadata(&md, &canonical_plan_path)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(format!(
                    "Failed inspecting plan path {}: {e}",
                    raw_plan.display()
                ));
            }
        };
        let canonical_plan_display = normalize_host_path_key(&canonical_plan_path);
        Ok(Self {
            repo_key,
            plan_key,
            canonical_plan_path,
            canonical_plan_display,
            file_id,
        })
    }

    /// Capture canonical plan keys and read the plan JSON text from the verified open file handle.
    pub fn capture_and_read(repo_root: &Path, raw_plan: &Path) -> Result<(Self, String), String> {
        let mut fh = File::open(raw_plan)
            .map_err(|e| format!("Failed reading plan {}: {e}", raw_plan.display()))?;
        let md = fh
            .metadata()
            .map_err(|e| format!("Failed inspecting plan {}: {e}", raw_plan.display()))?;
        if md.is_dir() {
            return Err(format!("Plan path {} is a directory", raw_plan.display()));
        }
        let (repo_key, plan_key, canonical_plan_path) =
            resolve_canonical_repo_plan(repo_root, raw_plan);
        let file_id = PlanFileIdentity::from_metadata(&md, &canonical_plan_path);
        let mut raw_text = String::new();
        fh.read_to_string(&mut raw_text)
            .map_err(|e| format!("Failed reading plan {}: {e}", raw_plan.display()))?;
        if resolve_canonical_repo_plan(repo_root, raw_plan)
            != (
                repo_key.clone(),
                plan_key.clone(),
                canonical_plan_path.clone(),
            )
        {
            return Err("Plan path or symlink target changed concurrently during read".into());
        }
        let canonical_plan_display = normalize_host_path_key(&canonical_plan_path);
        Ok((
            Self {
                repo_key,
                plan_key,
                canonical_plan_path,
                canonical_plan_display,
                file_id: Some(file_id),
            },
            raw_text,
        ))
    }

    /// Verify after lock acquisition (or post-replay snapshot) that `raw_plan` still points to
    /// the exact same canonical path and underlying file identity, returning fresh text if requested.
    pub fn verify_unchanged_and_read(
        &self,
        repo_root: &Path,
        raw_plan: &Path,
        need_text: bool,
    ) -> Result<Option<String>, String> {
        let (post_rk, post_pk, post_canon) = resolve_canonical_repo_plan(repo_root, raw_plan);
        if post_rk != self.repo_key
            || post_pk != self.plan_key
            || post_canon != self.canonical_plan_path
        {
            return Err(
                "Plan path or external symlink target changed concurrently during lock acquisition"
                    .into(),
            );
        }
        match (&self.file_id, need_text) {
            (Some(exp_id), true) => {
                let mut fh = File::open(raw_plan)
                    .map_err(|e| format!("Failed reading plan {}: {e}", raw_plan.display()))?;
                let md = fh
                    .metadata()
                    .map_err(|e| format!("Failed inspecting plan {}: {e}", raw_plan.display()))?;
                let got_id = PlanFileIdentity::from_metadata(&md, &post_canon);
                if &got_id != exp_id {
                    return Err(
                        "Plan file or external symlink target changed concurrently during lock acquisition"
                            .into(),
                    );
                }
                let mut text = String::new();
                fh.read_to_string(&mut text)
                    .map_err(|e| format!("Failed reading plan {}: {e}", raw_plan.display()))?;
                Ok(Some(text))
            }
            (Some(exp_id), false) => {
                let md = fs::metadata(raw_plan).map_err(|e| {
                    format!(
                        "Plan path {} disappeared or became unreadable during lock acquisition: {e}",
                        raw_plan.display()
                    )
                })?;
                let got_id = PlanFileIdentity::from_metadata(&md, &post_canon);
                if &got_id != exp_id {
                    return Err(
                        "Plan file or external symlink target changed concurrently during evaluation"
                            .into(),
                    );
                }
                Ok(None)
            }
            (None, false) => {
                if fs::metadata(raw_plan).is_ok() {
                    return Err(
                        "Plan path appeared or changed concurrently during lock acquisition".into(),
                    );
                }
                Ok(None)
            }
            (None, true) => Err(format!("Failed reading plan {}: file not found", raw_plan.display())),
        }
    }
}
