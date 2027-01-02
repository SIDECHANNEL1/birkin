//! SwiftPM manifest indexing (`Package.swift` and `Package@swift-*.swift`), c99name module
//! resolution, filesystem source-root probing, target-subdivision checks, and unresolved-import
//! safety net (Layer 2: `utils`).

mod deps;
mod manifest;
mod types;

use crate::arch_vacuity::CompiledArchRules;
use crate::glob::{fnmatch, CompiledGlobSet};
use crate::project_models::{ForbiddenImportRule, ProjectFinding};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub use crate::swift_lex::parse_swift_raw_imports;
use manifest::parse_manifest_source;
use types::{manifest_dir_of, normalize_manifest_path};
pub use types::{
    has_swift_files, is_swift_manifest_filename, swift_c99_name, DeclaredDep,
    SwiftManifestDiagKind, SwiftManifestDiagnostic, SwiftTarget, SwiftTargetKind,
};

#[derive(Debug, Clone, Default)]
pub struct SwiftPackageIndex {
    targets: Vec<SwiftTarget>,
    by_module: BTreeMap<String, usize>,
    diagnostics: Vec<SwiftManifestDiagnostic>,
    local_dir_names: BTreeMap<String, String>,
    remote_package_names: BTreeSet<String>,
    local_package_paths: Vec<(String, usize, String)>,
    manifest_dirs: BTreeSet<String>,
    swift_files: Vec<String>,
}

fn pattern_matches_module_path(pat: &str, mod_name: &str, mod_c99: &str) -> bool {
    if !pat.contains('/') {
        return false;
    }
    for prefix in ["Sources", "Source", "src"] {
        if fnmatch(&format!("{prefix}/{mod_name}"), pat) || fnmatch(&format!("{prefix}/{mod_c99}"), pat) {
            return true;
        }
    }
    let segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
    let leaf = match segs.iter().position(|s| s.contains(['*', '?', '['])) {
        Some(idx) if idx > 0 => Some(segs[idx - 1]),
        None => segs.last().copied(),
        _ => None,
    };
    leaf.is_some_and(|l| {
        !matches!(l, "Sources" | "Source" | "src" | "srcs" | "Tests" | "Plugins")
            && (fnmatch(mod_name, l) || fnmatch(mod_c99, l))
    })
}

impl SwiftPackageIndex {
    fn diag(&mut self, manifest_rel: &str, line: usize, kind: SwiftManifestDiagKind) {
        self.diagnostics.push(SwiftManifestDiagnostic {
            manifest_rel: manifest_rel.to_string(),
            line,
            kind,
        });
    }

    fn insert_module_key(&mut self, key: String, idx: usize, target: &SwiftTarget) -> bool {
        if let Some(&prev_idx) = self.by_module.get(&key) {
            let prev = &self.targets[prev_idx];
            let same_pkg_versioned = prev.manifest_rel != target.manifest_rel
                && manifest_dir_of(&prev.manifest_rel) == manifest_dir_of(&target.manifest_rel)
                && prev.dir == target.dir;
            if !same_pkg_versioned {
                self.diag(
                    &target.manifest_rel,
                    target.line,
                    SwiftManifestDiagKind::DuplicateTargetName {
                        target: target.name.clone(),
                        first_manifest: prev.manifest_rel.clone(),
                        first_dir: prev.dir.clone().unwrap_or_else(|| "<none>".into()),
                    },
                );
            }
            return false;
        }
        self.by_module.insert(key, idx);
        true
    }

    fn push_target(&mut self, target: SwiftTarget) {
        let idx = self.targets.len();
        if !self.insert_module_key(target.name.clone(), idx, &target) {
            return;
        }
        let c99 = swift_c99_name(&target.name);
        if c99 != target.name && !self.insert_module_key(c99, idx, &target) {
            self.by_module.remove(&target.name);
            return;
        }
        self.targets.push(target);
    }

    /// Parse a single SwiftPM manifest source string at repo-relative path `manifest_rel`.
    pub fn parse_manifest(manifest_rel: &str, source: &str) -> Self {
        let parsed = parse_manifest_source(manifest_rel, source);
        let mut index = Self::default();
        index.manifest_dirs.insert(parsed.manifest_dir);
        index.diagnostics.extend(parsed.diagnostics);
        index.remote_package_names.extend(parsed.remote_package_names);
        for (line, path) in parsed.local_package_paths {
            index.local_package_paths.push((manifest_rel.to_string(), line, path));
        }
        for target in parsed.targets {
            index.push_target(target);
        }
        index
    }

    fn merge(&mut self, other: Self) {
        self.diagnostics.extend(other.diagnostics);
        self.remote_package_names.extend(other.remote_package_names);
        self.local_package_paths.extend(other.local_package_paths);
        self.manifest_dirs.extend(other.manifest_dirs);
        for target in other.targets {
            self.push_target(target);
        }
    }

    fn resolve_dirs_and_source_roots(&mut self, resolved_root: &Path, known_swift_files: Vec<String>) {
        for (m_rel, line, local_dir) in self.local_package_paths.clone() {
            let key = if local_dir == "." { "" } else { local_dir.as_str() };
            if !self.manifest_dirs.contains(key) {
                self.diag(&m_rel, line, SwiftManifestDiagKind::UnindexedLocalPackage { package_path: local_dir });
            }
        }
        let mut extra_roots = BTreeSet::new();
        for target in &mut self.targets {
            if target.is_remote_binary {
                continue;
            }
            let mdir = manifest_dir_of(&target.manifest_rel);
            if target.has_explicit_path {
                if let Some(ref dir) = target.dir {
                    if !resolved_root.join(dir).is_dir() {
                        target.dir = None;
                    } else if let Some(p) = Path::new(dir)
                        .parent()
                        .map(|x| x.to_string_lossy().replace('\\', "/"))
                        .filter(|s| !s.is_empty())
                    {
                        extra_roots.insert(p);
                    }
                }
                continue;
            }
            let roots: &[&str] = match target.kind {
                SwiftTargetKind::Test => &["Tests", "Test"],
                SwiftTargetKind::Plugin => &["Plugins", "Plugin"],
                _ => &["Sources", "Source", "src", "srcs"],
            };
            let c99 = swift_c99_name(&target.name);
            let mut found = None;
            'outer: for cand_name in [target.name.as_str(), c99.as_str()] {
                for r in roots {
                    if let Some(norm) = normalize_manifest_path(&mdir, &format!("{r}/{cand_name}")) {
                        if resolved_root.join(&norm).is_dir() {
                            found = Some(norm);
                            break 'outer;
                        }
                    }
                }
            }
            target.dir = found;
        }
        let mut scan_roots = BTreeSet::new();
        let mdirs: Vec<String> = if self.manifest_dirs.is_empty() {
            vec![String::new()]
        } else {
            self.manifest_dirs.iter().cloned().collect()
        };
        for mdir in &mdirs {
            for r in ["Sources", "Source", "src", "srcs"] {
                if let Some(norm) = normalize_manifest_path(mdir, r) {
                    scan_roots.insert(norm);
                }
            }
            let dir_abs = if mdir.is_empty() { resolved_root.to_path_buf() } else { resolved_root.join(mdir) };
            if let Ok(entries) = fs::read_dir(dir_abs) {
                let mut dir_names: Vec<String> = entries
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|name| {
                        !matches!(
                            name.as_str(),
                            ".git" | ".birkin" | ".build" | ".swiftpm" | "target" | "node_modules" | "Tests" | "Test" | "Plugins" | "docs"
                        )
                    })
                    .collect();
                dir_names.sort();
                for name in dir_names {
                    if let Some(norm) = normalize_manifest_path(mdir, &name) {
                        self.record_local_dir(&name, &norm);
                    }
                }
            }
        }
        scan_roots.extend(extra_roots);
        for root_rel in scan_roots {
            let root_abs = resolved_root.join(&root_rel);
            if !root_abs.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&root_abs)
                .sort_by_file_name()
                .into_iter()
                .filter_entry(|e| {
                    e.depth() == 0
                        || !e.file_name().to_str().is_some_and(|s| matches!(s, ".git" | ".build" | ".swiftpm" | ".birkin"))
                })
                .filter_map(Result::ok)
            {
                if entry.depth() > 0 && entry.file_type().is_dir() {
                    if let Ok(rel) = entry.path().strip_prefix(resolved_root) {
                        let rel_s = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
                        self.record_local_dir(&entry.file_name().to_string_lossy(), &rel_s);
                    }
                }
            }
        }
        let needs_rep = |t: &SwiftTarget| {
            t.dir.as_deref() == Some(".") || !t.explicit_sources.is_empty() || !t.excluded_paths.is_empty()
        };
        self.swift_files = known_swift_files;
        if self.swift_files.is_empty() && self.targets.iter().any(needs_rep) {
            self.swift_files = WalkDir::new(resolved_root)
                .sort_by_file_name()
                .into_iter()
                .filter_entry(|e| {
                    e.depth() == 0 || !e.file_name().to_str().is_some_and(|s| matches!(s, ".git" | ".build" | ".swiftpm" | ".birkin"))
                })
                .filter_map(Result::ok)
                .filter(|e| {
                    e.file_type().is_file()
                        && e.path().extension().and_then(|x| x.to_str()).is_some_and(|x| x.eq_ignore_ascii_case("swift"))
                        && !e.file_name().to_str().is_some_and(is_swift_manifest_filename)
                })
                .filter_map(|e| e.path().strip_prefix(resolved_root).ok().map(|r| r.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/")))
                .collect();
        }
        for idx in 0..self.targets.len() {
            if needs_rep(&self.targets[idx]) {
                let rep = self.swift_files.iter().find(|rel| self.target_index_for_file(rel) == Some(idx)).cloned();
                self.targets[idx].rep_path = rep;
            }
        }
    }

    fn record_local_dir(&mut self, dir_name: &str, rel_dir: &str) {
        self.local_dir_names.entry(dir_name.to_string()).or_insert_with(|| rel_dir.to_string());
        let c99 = swift_c99_name(dir_name);
        if c99 != dir_name {
            self.local_dir_names.entry(c99).or_insert_with(|| rel_dir.to_string());
        }
    }

    /// Build merged index from pre-collected repository files and probe source directories on disk.
    pub fn from_files(resolved_root: &Path, files: &[PathBuf]) -> Self {
        let (mut manifests, mut swift_files) = (Vec::new(), BTreeSet::new());
        for p in files {
            let Ok(rel) = p.strip_prefix(resolved_root) else { continue; };
            let rel_s = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
            if rel_s.split('/').any(|s| s == ".build" || s == ".swiftpm") { continue; }
            if p.file_name().and_then(|n| n.to_str()).is_some_and(is_swift_manifest_filename) {
                manifests.push((rel_s, p.clone()));
            } else if p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("swift")) {
                swift_files.insert(rel_s);
            }
        }
        manifests.sort_by(|a, b| a.0.cmp(&b.0));
        let mut merged = Self::default();
        for (rel, path) in manifests {
            match fs::read_to_string(&path) {
                Ok(src) => merged.merge(Self::parse_manifest(&rel, &src)),
                Err(err) => {
                    merged.manifest_dirs.insert(manifest_dir_of(&rel));
                    merged.diag(&rel, 1, SwiftManifestDiagKind::UnreadableManifest { reason: err.to_string() });
                }
            }
        }
        merged.resolve_dirs_and_source_roots(resolved_root, swift_files.into_iter().collect());
        merged
    }

    /// Walk `repo_root` deterministically for SwiftPM manifests (`Package.swift`, `Package@swift-*.swift`).
    pub fn discover(repo_root: &Path, excludes: &CompiledGlobSet) -> Self {
        let resolved = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let files: Vec<PathBuf> = WalkDir::new(&resolved)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                let Ok(rel) = e.path().strip_prefix(&resolved) else { return false; };
                let rel_s = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
                if rel_s.split('/').any(|s| matches!(s, ".git" | ".build" | ".swiftpm"))
                    || rel_s == ".birkin/cache"
                    || rel_s.starts_with(".birkin/cache/")
                {
                    return false;
                }
                if e.file_type().is_dir() {
                    !excludes.is_match(&rel_s) && !excludes.is_match(&format!("{rel_s}/x"))
                } else {
                    !excludes.is_match(&rel_s)
                }
            })
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_type().is_file()
                    && (e.file_name().to_str().is_some_and(is_swift_manifest_filename)
                        || e.path().extension().and_then(|x| x.to_str()).is_some_and(|x| x.eq_ignore_ascii_case("swift")))
            })
            .map(|e| e.into_path())
            .collect();
        Self::from_files(&resolved, &files)
    }

    /// Shared SwiftPM index builder used across `check`, `check --files`, and `prove`.
    pub fn build_for_scan(resolved_root: &Path, targets: &[PathBuf], is_partial_files: bool, excludes: &CompiledGlobSet) -> Option<Self> {
        if !has_swift_files(targets) {
            return None;
        }
        Some(if is_partial_files {
            Self::discover(resolved_root, excludes)
        } else {
            Self::from_files(resolved_root, targets)
        })
    }

    pub fn module_dir(&self, module: &str) -> Option<&str> {
        let idx = self.by_module.get(module).or_else(|| self.by_module.get(&swift_c99_name(module)))?;
        self.targets.get(*idx).and_then(|t| t.dir.as_deref())
    }

    pub fn resolve_raw_import(&self, raw: &str) -> Option<String> {
        let mod_name = raw.split('.').next()?.trim();
        let idx = self.by_module.get(mod_name).or_else(|| self.by_module.get(&swift_c99_name(mod_name)))?;
        let t = self.targets.get(*idx)?;
        if t.dir.as_deref() == Some(".") || !t.explicit_sources.is_empty() || !t.excluded_paths.is_empty() {
            t.rep_path.clone().or_else(|| t.dir.clone())
        } else {
            t.dir.clone()
        }
    }

    pub fn targets(&self) -> &[SwiftTarget] {
        &self.targets
    }

    pub fn diagnostics(&self) -> &[SwiftManifestDiagnostic] {
        &self.diagnostics
    }

    /// Convert manifest ambiguity diagnostics into `ProjectFinding`s (`rule`, `category`).
    pub fn ambiguity_findings(&self, rule: &str, category: &str) -> Vec<ProjectFinding> {
        self.diagnostics
            .iter()
            .map(|d| {
                let (tag, msg) = match &d.kind {
                    SwiftManifestDiagKind::NonLiteralTargetName => (
                        "non_literal_target_name",
                        format!("SwiftPM target in {}:{} uses a non-literal `name:` expression.", d.manifest_rel, d.line),
                    ),
                    SwiftManifestDiagKind::NonLiteralTargetPath { target } => (
                        "non_literal_target_path",
                        format!("SwiftPM target '{target}' in {}:{} uses a non-literal `path:` expression.", d.manifest_rel, d.line),
                    ),
                    SwiftManifestDiagKind::PathEscapesRepo { target, raw_path } => (
                        "path_escapes_repo",
                        format!("SwiftPM target '{target}' in {}:{} specifies invalid path '{raw_path}' outside repository root.", d.manifest_rel, d.line),
                    ),
                    SwiftManifestDiagKind::DuplicateTargetName { target, first_manifest, first_dir } => (
                        "duplicate_target_name",
                        format!("Duplicate SwiftPM target '{target}' in {}:{} (previously defined in {first_manifest} at {first_dir}).", d.manifest_rel, d.line),
                    ),
                    SwiftManifestDiagKind::UnresolvedTargetsExpr { ident } => (
                        "unresolved_targets_expr",
                        format!("SwiftPM `targets:` expression '{ident}' in {}:{} cannot be resolved statically.", d.manifest_rel, d.line),
                    ),
                    SwiftManifestDiagKind::UnrecognizedTargetElement { expr } => (
                        "unrecognized_target_element",
                        format!("SwiftPM target element '{expr}' in {}:{} is not a recognized Target constructor.", d.manifest_rel, d.line),
                    ),
                    SwiftManifestDiagKind::UnindexedLocalPackage { package_path } => (
                        "unindexed_local_package",
                        format!("SwiftPM local `.package(path: \"{package_path}\")` in {}:{} is not indexed (excluded or missing Package.swift).", d.manifest_rel, d.line),
                    ),
                    SwiftManifestDiagKind::MalformedPackageCall => (
                        "malformed_package_call",
                        format!("SwiftPM manifest {}:{} has a malformed or missing `Package(...)` declaration.", d.manifest_rel, d.line),
                    ),
                    SwiftManifestDiagKind::UnreadableManifest { reason } => (
                        "unreadable_manifest",
                        format!("SwiftPM manifest {} could not be read as UTF-8: {reason}.", d.manifest_rel),
                    ),
                };
                ProjectFinding {
                    rule: rule.to_string(),
                    category: category.to_string(),
                    severity: "error".into(),
                    file: Some(d.manifest_rel.clone()),
                    line: Some(d.line),
                    message: msg,
                    remediation: "Use literal string names and repo-relative paths inside `Package(targets: [...])` so Birkin can resolve targets deterministically without running `swift`.".into(),
                    details: BTreeMap::from([("diagnostic".into(), json!(tag))]),
                }
            })
            .collect()
    }

    fn target_index_for_file(&self, file_rel: &str) -> Option<usize> {
        if Path::new(file_rel).file_name().and_then(|n| n.to_str()).is_some_and(is_swift_manifest_filename) {
            return None;
        }
        let path_matches = |base: &str| -> Option<usize> {
            if base == "." { Some(0) } else if file_rel == base || file_rel.strip_prefix(base).is_some_and(|r| r.starts_with('/')) { Some(base.len()) } else { None }
        };
        self.targets
            .iter()
            .enumerate()
            .filter_map(|(idx, t)| {
                let d = t.dir.as_deref()?;
                if t.excluded_paths.iter().any(|ex| path_matches(ex).is_some()) {
                    return None;
                }
                if !t.explicit_sources.is_empty() {
                    t.explicit_sources.iter().filter_map(|s| path_matches(s)).max().map(|len| (len, idx))
                } else {
                    path_matches(d).map(|len| (len, idx))
                }
            })
            .max_by_key(|(len, _)| *len)
            .map(|(_, idx)| idx)
    }

    /// Detect SwiftPM targets subdivided across multiple layers or whose source files classify to a
    /// layer while the target directory root does not (`arch.layer_for_path(dir)` mismatches).
    pub fn subdivided_target_findings(
        &self,
        arch: &CompiledArchRules<'_>,
        swift_files: &[&str],
        rule: &str,
        category: &str,
    ) -> Vec<ProjectFinding> {
        let mut by_target: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
        for &rel in swift_files {
            if let Some(idx) = self.target_index_for_file(rel) {
                by_target.entry(idx).or_default().push(rel);
            }
        }
        let mut findings = Vec::new();
        for (idx, files) in by_target {
            let target = &self.targets[idx];
            let Some(dir) = target.dir.as_deref() else { continue; };
            let has_scoped = dir == "." || !target.explicit_sources.is_empty() || !target.excluded_paths.is_empty();
            let root_layer = if has_scoped { None } else { arch.layer_for_path(dir).map(|l| l.name.as_str()) };
            let file_layers: BTreeSet<Option<&str>> = files
                .iter()
                .map(|rel| arch.layer_for_path(rel).map(|l| l.name.as_str()))
                .collect();
            if !file_layers.iter().any(Option::is_some) {
                continue;
            }
            let single_file_layer = (file_layers.len() == 1).then(|| *file_layers.iter().next().unwrap()).flatten();
            let subdivided = if has_scoped { file_layers.len() > 1 } else { file_layers.len() > 1 || single_file_layer != root_layer };
            if subdivided {
                let layer_names: Vec<&str> = file_layers.iter().map(|l| l.unwrap_or("<unlayered>")).collect();
                findings.push(ProjectFinding {
                    rule: rule.to_string(),
                    category: category.to_string(),
                    severity: "error".into(),
                    file: Some(target.manifest_rel.clone()),
                    line: Some(target.line),
                    message: format!(
                        "SwiftPM target '{}' ({dir}) is subdivided or inconsistently classified across layers [{}] (target root layer: {}).",
                        target.name,
                        layer_names.join(", "),
                        root_layer.unwrap_or("<none>")
                    ),
                    remediation: "Align architecture.layers with SwiftPM target boundaries so each SwiftPM target maps to a single layer, or split the target in Package.swift.".into(),
                    details: BTreeMap::from([
                        ("target".into(), json!(target.name)),
                        ("target_dir".into(), json!(dir)),
                        ("file_layers".into(), json!(layer_names)),
                        ("root_layer".into(), json!(root_layer)),
                    ]),
                });
            }
        }
        findings
    }

    /// Partial-scan check for an imported SwiftPM target path (`dst`), honoring `exclude_globs`.
    pub fn subdivided_imported_target_finding(
        &self,
        arch: &CompiledArchRules<'_>,
        dst: &str,
        rule: &str,
        category: &str,
    ) -> Option<ProjectFinding> {
        let target_idx = self.target_index_for_file(dst)?;
        let refs: Vec<&str> = self
            .swift_files
            .iter()
            .filter(|rel| self.target_index_for_file(rel) == Some(target_idx))
            .map(String::as_str)
            .collect();
        self.subdivided_target_findings(arch, &refs, rule, category).into_iter().next()
    }

    fn is_remote_dep(&self, dep: &DeclaredDep) -> bool {
        match &dep.package {
            Some(pkg) => self.remote_package_names.contains(&pkg.to_ascii_lowercase()),
            None => self.remote_package_names.contains(&dep.name.to_ascii_lowercase()),
        }
    }

    fn has_missing_declared_dep(&self, file_rel: &str, mod_name: &str, mod_c99: &str) -> bool {
        let dep_matches = |dep: &DeclaredDep| {
            (dep.name == mod_name || swift_c99_name(&dep.name) == mod_c99)
                && !self.is_remote_dep(dep)
                && self.module_dir(&dep.name).is_none()
        };
        if let Some(src_idx) = self.target_index_for_file(file_rel) {
            let (mut queue, mut seen) = (std::collections::VecDeque::from([src_idx]), BTreeSet::from([src_idx]));
            while let Some(idx) = queue.pop_front() {
                for dep in &self.targets[idx].declared_deps {
                    if dep_matches(dep) { return true; }
                    if let Some(&dep_idx) = self.by_module.get(&dep.name).or_else(|| self.by_module.get(&swift_c99_name(&dep.name))) {
                        if seen.insert(dep_idx) { queue.push_back(dep_idx); }
                    }
                }
            }
        }
        self.targets.iter().any(|t| t.declared_deps.iter().any(dep_matches))
    }

    /// Safety net for unresolved Swift imports (`resolved_path == None`) when architecture rules are active.
    pub fn unresolved_import_finding(
        &self,
        file_rel: &str,
        line: usize,
        raw: &str,
        active_forbidden: &[(&ForbiddenImportRule, &CompiledGlobSet)],
        rule: &str,
        category: &str,
    ) -> Option<ProjectFinding> {
        let mod_name = raw.split('.').next().unwrap_or(raw).trim();
        let mod_c99 = swift_c99_name(mod_name);
        let dir_hit = self.local_dir_names.get(mod_name).or_else(|| self.local_dir_names.get(&mod_c99)).map(String::as_str);
        let unmapped_target = self
            .targets
            .iter()
            .any(|t| !t.is_remote_binary && t.dir.is_none() && (t.name == mod_name || swift_c99_name(&t.name) == mod_c99));
        let declared_dep_missing = self.has_missing_declared_dep(file_rel, mod_name, &mod_c99);
        let forbidden_match = active_forbidden.iter().any(|(frule, forbid_set)| {
            forbid_set.is_match(raw)
                || forbid_set.is_match(mod_name)
                || forbid_set.is_match(&mod_c99)
                || ["Sources", "Source", "src"]
                    .iter()
                    .any(|p| forbid_set.is_match(&format!("{p}/{mod_name}")) || forbid_set.is_match(&format!("{p}/{mod_c99}")))
                || frule.forbid_patterns.iter().any(|p| pattern_matches_module_path(p, mod_name, &mod_c99))
        });
        let reason = if let Some(d) = dir_hit {
            format!("local directory '{d}' matches module '{mod_name}'")
        } else if unmapped_target {
            format!("declared SwiftPM target '{mod_name}' has no resolvable directory")
        } else if declared_dep_missing {
            format!("'{mod_name}' is a declared target dependency not present in the SwiftPM index")
        } else if forbidden_match {
            format!("module '{mod_name}' matches a forbidden_imports rule")
        } else {
            return None;
        };
        Some(ProjectFinding {
            rule: rule.to_string(),
            category: category.to_string(),
            severity: "error".into(),
            file: Some(file_rel.to_string()),
            line: Some(line),
            message: format!("Unresolved Swift import `{raw}` in {file_rel}:{line} ({reason})."),
            remediation: "Ensure the target is declared with literal name/path in Package.swift (or Package@swift-*.swift) and its source directory exists on disk.".into(),
            details: BTreeMap::from([("import".into(), json!(raw)), ("reason".into(), json!(reason))]),
        })
    }
}
