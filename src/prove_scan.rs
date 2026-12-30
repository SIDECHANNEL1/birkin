//! Precompiled glob matching, parallel import extraction, and parallel+cached Lean source audit
//! for `birkin prove`.

use crate::config_utils::sha256_hex;
use crate::imports_parser::{detect_go_module, extract_imports_for_file, ImportEdge};
use crate::project_models::{ForbiddenImportRule, LayerSpec, ProjectFinding, ProjectSpec};
use crate::prove_lean::{LayerEdgeFact, ScopedImportFact};
use crate::prove_scan_cache::{
    CachedImportEdge, CachedImportFileEntry, CachedLeanAuditEntry, LeanSourceAuditCache,
    ProveCacheMode, ProveImportCache,
};
use regex::{Regex, RegexSet};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use walkdir::WalkDir;

const CODE_EXTENSIONS: &[&str] = &[
    ".py", ".go", ".rs", ".lean", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
];

fn escape_char_class(inner: &str) -> String {
    let mut out = String::new();
    for ch in inner.chars() {
        match ch { '\\' => out.push_str("\\\\"), ']' => out.push_str("\\]"), c => out.push(c) }
    }
    out
}

fn fnmatch_to_regex_str(pattern: &str) -> String {
    let mut regex_str = String::from("^");
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => regex_str.push_str(".*"),
            '?' => regex_str.push('.'),
            '[' => {
                if let Some(end) = chars[i + 1..].iter().position(|&c| c == ']') {
                    let inner: String = chars[i + 1..i + 1 + end].iter().collect();
                    let (prefix, body) = inner.strip_prefix('!').map_or(("", inner.as_str()), |r| ("^", r));
                    regex_str.push('[');
                    regex_str.push_str(prefix);
                    regex_str.push_str(&escape_char_class(body));
                    regex_str.push(']');
                    i += end + 2;
                    continue;
                }
                regex_str.push_str("\\[");
            }
            c => regex_str.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    regex_str.push('$');
    regex_str
}

fn glob_to_regex_str(pattern: &str) -> Option<String> {
    let pat = pattern.trim().trim_start_matches("./");
    if pat.is_empty() { return None; }
    if !pat.contains("**") { return Some(fnmatch_to_regex_str(pat)); }
    let (mut out, mut i) = (String::from("^"), 0usize);
    while i < pat.len() {
        if pat[i..].starts_with("**/") { out.push_str("(?:.*/)?"); i += 3; }
        else if pat[i..].starts_with("**") { out.push_str(".*"); i += 2; }
        else {
            let ch = pat[i..].chars().next()?;
            match ch { '*' => out.push_str("[^/]*"), '?' => out.push_str("[^/]"), c => out.push_str(&regex::escape(&c.to_string())) }
            i += ch.len_utf8();
        }
    }
    out.push('$');
    Some(out)
}

enum CompiledRegexes {
    Empty,
    Set(RegexSet),
    Fallback(Vec<Regex>),
}

/// Precompiled glob or fnmatch pattern set matching `crate::glob` semantics exactly.
pub struct CompiledPatternSet {
    literals: HashSet<String>,
    regexes: CompiledRegexes,
}

impl CompiledPatternSet {
    fn build<I, F>(patterns: I, is_glob: bool, to_regex: F) -> Self
    where
        I: IntoIterator<Item = String>,
        F: Fn(&str) -> Option<String>,
    {
        let mut literals = HashSet::new();
        let mut valid_strs = Vec::new();
        let mut valid_res = Vec::new();
        for raw in patterns {
            let pat = if is_glob {
                raw.trim().trim_start_matches("./").to_string()
            } else {
                raw
            };
            if is_glob && pat.is_empty() {
                continue;
            }
            if !pat.contains('*') && !pat.contains('?') && !pat.contains('[') {
                literals.insert(pat);
                continue;
            }
            let Some(re_str) = to_regex(&pat) else {
                continue;
            };
            if let Ok(re) = Regex::new(&re_str) {
                valid_strs.push(re_str);
                valid_res.push(re);
            }
        }
        let regexes = if valid_strs.is_empty() {
            CompiledRegexes::Empty
        } else if let Ok(set) = RegexSet::new(&valid_strs) {
            CompiledRegexes::Set(set)
        } else {
            CompiledRegexes::Fallback(valid_res)
        };
        Self { literals, regexes }
    }

    pub fn from_globs(patterns: &[String]) -> Self {
        Self::build(patterns.iter().cloned(), true, glob_to_regex_str)
    }

    pub fn from_fnmatch(patterns: &[String]) -> Self {
        Self::build(patterns.iter().cloned(), false, |p| {
            Some(fnmatch_to_regex_str(p))
        })
    }

    pub fn is_match(&self, text: &str) -> bool {
        if self.literals.contains(text) {
            return true;
        }
        match &self.regexes {
            CompiledRegexes::Empty => false,
            CompiledRegexes::Set(set) => set.is_match(text),
            CompiledRegexes::Fallback(res) => res.iter().any(|re| re.is_match(text)),
        }
    }
}

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/"))
}

fn collect_prove_target_files(resolved_root: &Path, spec: &ProjectSpec) -> Vec<PathBuf> {
    let excludes = CompiledPatternSet::from_globs(&spec.project.exclude_globs);
    let walker = WalkDir::new(resolved_root).sort_by_file_name().into_iter().filter_entry(|entry| {
        if entry.depth() == 0 { return true; }
        let Some(rel) = rel_posix(entry.path(), resolved_root) else { return false; };
        if entry.file_type().is_dir() {
            let probe = format!("{rel}/x");
            return !excludes.is_match(&rel) && !excludes.is_match(&probe);
        }
        !excludes.is_match(&rel)
    });
    walker.filter_map(Result::ok).filter(|e| e.file_type().is_file()).map(|e| e.into_path()).collect()
}

fn compute_file_set_sha256(go_mod: Option<&str>, checked: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(b"prove-file-set-v1\n");
    h.update(go_mod.unwrap_or("").as_bytes());
    h.update(b"\n");
    for rel in checked { h.update(rel.as_bytes()); h.update(b"\n"); }
    format!("{:x}", h.finalize())
}

fn worker_count_for(items: usize) -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(items.max(1))
}

fn layer_for_rel<'a>(rel: &str, compiled_layers: &'a [(&'a LayerSpec, CompiledPatternSet)]) -> Option<&'a LayerSpec> {
    compiled_layers.iter().find(|(_, set)| set.is_match(rel)).map(|(layer, _)| *layer)
}

type CodebaseFacts = (
    Vec<LayerEdgeFact>,
    Vec<ScopedImportFact>,
    Vec<String>,
    usize,
    Vec<ProjectFinding>,
);

/// Extract concrete import-graph facts and counterexamples using precompiled globs,
/// parallel per-file extraction, and an external content-addressed import cache.
pub fn extract_codebase_facts_with_cache_mode(
    repo_root: &Path,
    spec: &ProjectSpec,
    cache_mode: ProveCacheMode<'_>,
) -> CodebaseFacts {
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let targets = collect_prove_target_files(&resolved_root, spec);
    let go_mod = detect_go_module(&resolved_root);

    let mut checked = Vec::with_capacity(targets.len());
    let mut code_files: Vec<(usize, PathBuf, String)> = Vec::new();
    for path in targets {
        let Some(rel) = rel_posix(&path, &resolved_root) else {
            continue;
        };
        checked.push(rel.clone());
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| format!(".{}", s.to_lowercase()))
            .unwrap_or_default();
        if CODE_EXTENSIONS.contains(&ext.as_str()) {
            let idx = code_files.len();
            code_files.push((idx, path, rel));
        }
    }

    let file_set_sha = compute_file_set_sha256(go_mod.as_deref(), &checked);
    let mut cache = ProveImportCache::load(&resolved_root, cache_mode, &file_set_sha);
    let cache_ref = cache.as_ref();
    let root_ref = &resolved_root;
    let go_mod_ref = go_mod.as_deref();
    let files_ref = &code_files;
    let next_idx = AtomicUsize::new(0);
    let n_workers = worker_count_for(code_files.len());

    let mut extracted: Vec<(usize, Vec<ImportEdge>, Option<CachedImportFileEntry>)> =
        Vec::with_capacity(code_files.len());
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let idx_ref = &next_idx;
            handles.push(scope.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= files_ref.len() {
                        break;
                    }
                    let (orig_idx, ref path, ref rel) = files_ref[i];
                    if let Some(c) = cache_ref {
                        if let Ok(bytes) = fs::read(path) {
                            let sha = sha256_hex(&bytes);
                            if let Some(hit_edges) = c.get(rel, &sha) {
                                local.push((orig_idx, hit_edges, None));
                                continue;
                            }
                            let edges = extract_imports_for_file(path, root_ref, go_mod_ref);
                            let entry = CachedImportFileEntry {
                                path: rel.clone(),
                                content_sha256: sha,
                                edges: edges
                                    .iter()
                                    .map(|e| CachedImportEdge {
                                        line: e.line,
                                        raw: e.raw.clone(),
                                        resolved_path: e.resolved_path.clone(),
                                    })
                                    .collect(),
                            };
                            local.push((orig_idx, edges, Some(entry)));
                            continue;
                        }
                    }
                    let edges = extract_imports_for_file(path, root_ref, go_mod_ref);
                    local.push((orig_idx, edges, None));
                }
                local
            }));
        }
        for h in handles {
            if let Ok(batch) = h.join() {
                extracted.extend(batch);
            }
        }
    });

    extracted.sort_by_key(|(idx, _, _)| *idx);
    let mut updates = Vec::new();
    for (_, _, upd) in &mut extracted {
        if let Some(entry) = upd.take() {
            updates.push(entry);
        }
    }
    if let Some(ref mut c) = cache {
        let active: HashSet<String> = code_files.iter().map(|(_, _, rel)| rel.clone()).collect();
        c.save_updates(updates, &active);
    }

    let compiled_layers: Vec<(&LayerSpec, CompiledPatternSet)> = spec.architecture.layers.iter()
        .map(|l| (l, CompiledPatternSet::from_globs(&l.paths))).collect();
    let compiled_frules: Vec<(&ForbiddenImportRule, CompiledPatternSet, CompiledPatternSet)> = spec
        .architecture.forbidden_imports.iter()
        .map(|r| (r, CompiledPatternSet::from_globs(&r.from_globs), CompiledPatternSet::from_fnmatch(&r.forbid_patterns)))
        .collect();

    let mut layer_edges = Vec::new();
    let mut scoped_imports = Vec::new();
    let mut counterexamples = Vec::new();
    let mut total_edges = 0usize;

    for (idx, edges, _) in extracted {
        let rel = &code_files[idx].2;
        total_edges += edges.len();
        let src_layer = layer_for_rel(rel, &compiled_layers);
        let active_frules: Vec<(&ForbiddenImportRule, &CompiledPatternSet)> = compiled_frules
            .iter()
            .filter(|(_, from_set, _)| from_set.is_match(rel))
            .map(|(rule, _, forbid_set)| (*rule, forbid_set))
            .collect();

        for edge in edges {
            if let (Some(sl), Some(ref dst_rel)) = (src_layer, &edge.resolved_path) {
                if let Some(dl) = layer_for_rel(dst_rel, &compiled_layers) {
                    layer_edges.push(LayerEdgeFact { src_layer: sl.name.clone(), dst_layer: dl.name.clone() });
                    if dl.name != sl.name && !sl.allowed_dependencies.iter().any(|a| a == &dl.name) {
                        let rem = if sl.remediation.is_empty() {
                            format!("Remove disallowed cross-layer import from '{}'.", sl.name)
                        } else {
                            sl.remediation.clone()
                        };
                        counterexamples.push(proof_finding(
                            "PROOF_ARCH_LAYER_VIOLATION".into(), rel, edge.line,
                            format!("Layer '{}' ({rel}) imports layer '{}' ({dst_rel}) via `{}`.", sl.name, dl.name, edge.raw),
                            &rem,
                        ));
                    }
                }
            }
            for (frule, forbid_set) in &active_frules {
                scoped_imports.push(ScopedImportFact {
                    rule_id: frule.id.clone(),
                    raw_import: edge.raw.clone(),
                    resolved_path: edge.resolved_path.clone(),
                });
                let hit = forbid_set.is_match(&edge.raw)
                    || edge.resolved_path.as_deref().is_some_and(|rp| forbid_set.is_match(rp));
                if hit {
                    counterexamples.push(proof_finding(
                        format!("PROOF_FORBIDDEN_IMPORT:{}", frule.id), rel, edge.line,
                        format!("{} (found import `{}`)", frule.message, edge.raw),
                        &frule.remediation,
                    ));
                }
            }
        }
    }

    (
        layer_edges,
        scoped_imports,
        checked,
        total_edges,
        counterexamples,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeanSourceAuditOptions {
    pub require_zero_sorry: bool,
    pub require_standard_axioms_only: bool,
    pub check_semantic_integrity: bool,
    pub require_shadow_pairs: bool,
}

impl LeanSourceAuditOptions {
    pub fn flags_mask(&self) -> u8 {
        (u8::from(self.require_zero_sorry))
            | (u8::from(self.require_standard_axioms_only) << 1)
            | (u8::from(self.check_semantic_integrity) << 2)
            | (u8::from(self.require_shadow_pairs) << 3)
    }
}

pub fn sort_findings_deterministic(findings: &mut [ProjectFinding]) {
    findings.sort_by(|a, b| {
        (&a.file, a.line.unwrap_or(0), &a.rule, &a.message)
            .cmp(&(&b.file, b.line.unwrap_or(0), &b.rule, &b.message))
    });
}

fn sorry_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:sorry|admit)\b").unwrap())
}

fn axiom_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(?:(?:private|protected|local)\s+)*axiom\b").unwrap())
}

fn collect_lean_files(project_dir: &Path) -> Vec<PathBuf> {
    WalkDir::new(project_dir).sort_by_file_name().into_iter()
        .filter_entry(|e| e.file_name().to_str() != Some(".lake"))
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file() && e.path().extension().and_then(|s| s.to_str()) == Some("lean"))
        .map(|e| e.into_path())
        .collect()
}

fn proof_finding(rule: String, rel: &str, line: usize, message: String, remediation: &str) -> ProjectFinding {
    ProjectFinding {
        rule,
        category: "proof".into(),
        severity: "error".into(),
        file: Some(rel.to_string()),
        line: Some(line),
        message,
        remediation: remediation.into(),
        details: BTreeMap::new(),
    }
}

fn audit_lean_file_content(
    rel: &str,
    raw: &str,
    opts: LeanSourceAuditOptions,
) -> Vec<ProjectFinding> {
    let cleaned = crate::prove_audit::strip_lean_comments(raw);
    let mut findings = Vec::new();
    if opts.require_zero_sorry || opts.require_standard_axioms_only {
        let (sorry_re, axiom_re) = (sorry_regex(), axiom_regex());
        for (idx, line) in cleaned.lines().enumerate() {
            if opts.require_zero_sorry && sorry_re.is_match(line) {
                findings.push(proof_finding(
                    "PROOF_LEAN_SORRY".into(), rel, idx + 1,
                    format!("Unproved `sorry`/`admit` found in {rel}:{}.", idx + 1),
                    "Complete the formal proof without `sorry` or `admit`.",
                ));
            }
            if opts.require_standard_axioms_only && axiom_re.is_match(line) {
                findings.push(proof_finding(
                    "PROOF_CUSTOM_AXIOM_DECL".into(), rel, idx + 1,
                    format!("Custom `axiom` declaration found in {rel}:{}.", idx + 1),
                    "Prove the statement as a theorem instead of postulating a custom `axiom`.",
                ));
            }
        }
    }
    if opts.check_semantic_integrity {
        findings.extend(crate::verification_separation::audit_lean_source_semantics(
            rel, &cleaned, opts.require_shadow_pairs,
        ));
    }
    sort_findings_deterministic(&mut findings);
    findings
}

/// Audit all `.lean` files under `project_dir` in parallel with optional external caching.
pub fn audit_lean_project_sources_with_cache(
    repo_root: &Path,
    project_dir: &Path,
    opts: LeanSourceAuditOptions,
    cache_mode: ProveCacheMode<'_>,
) -> Vec<ProjectFinding> {
    let flags = opts.flags_mask();
    if flags == 0 {
        return Vec::new();
    }
    let files = collect_lean_files(project_dir);
    if files.is_empty() {
        return Vec::new();
    }
    let mut cache = LeanSourceAuditCache::load(repo_root, cache_mode);
    let cache_ref = cache.as_ref();
    let files_ref = &files;
    let next_idx = AtomicUsize::new(0);
    let n_workers = worker_count_for(files.len());

    let mut findings = Vec::new();
    let mut updates = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let idx_ref = &next_idx;
            handles.push(scope.spawn(move || {
                let mut local_findings = Vec::new();
                let mut local_updates = Vec::new();
                loop {
                    let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= files_ref.len() {
                        break;
                    }
                    let path = &files_ref[i];
                    let Ok(bytes) = fs::read(path) else {
                        continue;
                    };
                    let rel = rel_posix(path, repo_root)
                        .unwrap_or_else(|| path.to_string_lossy().into_owned());
                    if let Some(c) = cache_ref {
                        let sha = sha256_hex(&bytes);
                        if let Some(cached) = c.get(&rel, flags, &sha) {
                            local_findings.extend_from_slice(cached);
                            continue;
                        }
                        let Ok(raw) = String::from_utf8(bytes) else {
                            continue;
                        };
                        let file_findings = audit_lean_file_content(&rel, &raw, opts);
                        local_updates.push(CachedLeanAuditEntry {
                            path: rel,
                            flags,
                            content_sha256: sha,
                            findings: file_findings.clone(),
                        });
                        local_findings.extend(file_findings);
                    } else {
                        let Ok(raw) = String::from_utf8(bytes) else {
                            continue;
                        };
                        local_findings.extend(audit_lean_file_content(&rel, &raw, opts));
                    }
                }
                (local_findings, local_updates)
            }));
        }
        for h in handles {
            if let Ok((lf, lu)) = h.join() {
                findings.extend(lf);
                updates.extend(lu);
            }
        }
    });

    if let Some(ref mut c) = cache {
        c.save_updates(updates);
    }
    sort_findings_deterministic(&mut findings);
    findings
}

/// Parallel uncached shortcut scan preserving the `scan_lean_project_shortcuts` contract.
pub fn scan_lean_project_shortcuts_parallel(
    repo_root: &Path,
    project_dir: &Path,
    require_zero_sorry: bool,
    require_standard_axioms_only: bool,
) -> Vec<ProjectFinding> {
    audit_lean_project_sources_with_cache(
        repo_root,
        project_dir,
        LeanSourceAuditOptions {
            require_zero_sorry,
            require_standard_axioms_only,
            check_semantic_integrity: false,
            require_shadow_pairs: false,
        },
        ProveCacheMode::Disabled,
    )
}
