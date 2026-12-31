//! Precompiled glob matching, parallel import extraction, and parallel+cached Lean source audit
//! for `birkin prove`.

use crate::config_utils::sha256_hex;
use crate::glob::{CompiledFnmatchSet, CompiledGlobSet};
use crate::imports_parser::{
    detect_go_module, extract_imports_for_file_with_content, resolve_go_import,
    resolve_lean_import, resolve_ts_import, ImportEdge,
};
use crate::project_models::{ForbiddenImportRule, LayerSpec, ProjectFinding, ProjectSpec};
use crate::prove::lean::{LayerEdgeFact, ScopedImportFact};
use crate::prove::scan_cache::{
    CachedFileItems, CachedImportFileEntry, CachedLeanAuditEntry, CachedLineTarget,
    LeanSourceAuditCache, ProveCacheMode, ProveImportCache,
};
use crate::rust_ast_imports::{parse_rust_ast_items, resolve_cached_items};
use crate::swiftpm::SwiftPackageIndex;
use regex::Regex;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use walkdir::WalkDir;

const CODE_EXTENSIONS: &[&str] = &[
    ".py", ".go", ".rs", ".lean", ".swift", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
];

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/"))
}

fn is_birkin_cache_path(rel: &str) -> bool {
    rel == ".birkin/cache"
        || rel.starts_with(".birkin/cache/")
        || rel.ends_with("/.birkin/cache")
        || rel.contains("/.birkin/cache/")
}

fn collect_prove_target_files(resolved_root: &Path, spec: &ProjectSpec) -> Vec<PathBuf> {
    let excludes = CompiledGlobSet::new(&spec.project.exclude_globs);
    WalkDir::new(resolved_root)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 { return true; }
            let Some(rel) = rel_posix(entry.path(), resolved_root) else { return false; };
            if is_birkin_cache_path(&rel) { return false; }
            if entry.file_type().is_dir() {
                let probe = format!("{rel}/x");
                return !excludes.is_match(&rel) && !excludes.is_match(&probe);
            }
            !excludes.is_match(&rel)
        })
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect()
}

fn lower_ext(path: &Path) -> String {
    path.extension().and_then(|e| e.to_str()).map(|s| format!(".{}", s.to_lowercase())).unwrap_or_default()
}

fn worker_count_for(items: usize) -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(items.max(1))
}

fn layer_for_rel<'a>(rel: &str, compiled_layers: &'a [(&'a LayerSpec, CompiledGlobSet)]) -> Option<&'a LayerSpec> {
    compiled_layers.iter().find(|(_, set)| set.is_match(rel)).map(|(layer, _)| *layer)
}

fn resolve_cached_import_items(
    payload: &CachedFileItems, path: &Path, rel: &str, resolved_root: &Path,
    go_mod: Option<&str>, swift_pkg: Option<&SwiftPackageIndex>,
) -> Vec<ImportEdge> {
    match payload {
        CachedFileItems::Rust(rust_items) => resolve_cached_items(rust_items, path, resolved_root)
            .into_iter()
            .map(|hit| ImportEdge {
                source_file: rel.to_string(), line: hit.line, raw: hit.raw, resolved_path: hit.resolved_path,
            })
            .collect(),
        CachedFileItems::Go(items) => items.iter().map(|it| ImportEdge {
            source_file: rel.to_string(), line: it.line, raw: it.target.clone(),
            resolved_path: resolve_go_import(&it.target, go_mod, resolved_root),
        }).collect(),
        CachedFileItems::Ts(items) => items.iter().map(|it| ImportEdge {
            source_file: rel.to_string(), line: it.line, raw: it.target.clone(),
            resolved_path: resolve_ts_import(&it.target, path, resolved_root),
        }).collect(),
        CachedFileItems::Lean(items) => items.iter().map(|it| ImportEdge {
            source_file: rel.to_string(), line: it.line, raw: it.target.clone(),
            resolved_path: resolve_lean_import(&it.target, path, resolved_root),
        }).collect(),
        CachedFileItems::Swift(items) => items.iter().map(|it| ImportEdge {
            source_file: rel.to_string(), line: it.line, raw: it.target.clone(),
            resolved_path: swift_pkg.and_then(|pkg| pkg.resolve_raw_import(&it.target)),
        }).collect(),
    }
}

/// Extract imports directly from the already-read `bytes` buffer so caching always pairs
/// extracted items with the exact SHA-256 of the bytes that were parsed.
pub fn extract_imports_from_bytes_with_sha(
    path: &Path, rel: &str, bytes: &[u8], content_sha256: Option<String>,
    resolved_root: &Path, go_mod: Option<&str>,
) -> (Vec<ImportEdge>, Option<CachedImportFileEntry>) {
    extract_imports_from_bytes_with_context(path, rel, bytes, content_sha256, resolved_root, go_mod, None)
}

fn extract_imports_from_bytes_with_context(
    path: &Path, rel: &str, bytes: &[u8], content_sha256: Option<String>,
    resolved_root: &Path, go_mod: Option<&str>, swift_pkg: Option<&SwiftPackageIndex>,
) -> (Vec<ImportEdge>, Option<CachedImportFileEntry>) {
    let Ok(text) = std::str::from_utf8(bytes) else { return (Vec::new(), None); };
    let ext = lower_ext(path);
    if ext == ".rs" {
        if let Some(ast_items) = parse_rust_ast_items(text) {
            let edges = resolve_cached_items(&ast_items, path, resolved_root)
                .into_iter()
                .map(|h| ImportEdge {
                    source_file: rel.to_string(), line: h.line, raw: h.raw, resolved_path: h.resolved_path,
                })
                .collect();
            let entry = content_sha256.map(|sha| CachedImportFileEntry {
                path: rel.to_string(), content_sha256: sha, payload: CachedFileItems::Rust(ast_items),
            });
            return (edges, entry);
        }
        let (edges, _) = extract_imports_for_file_with_content(path, resolved_root, rel, text, go_mod, None, swift_pkg);
        return (edges, None);
    }
    let (edges, _) = extract_imports_for_file_with_content(path, resolved_root, rel, text, go_mod, None, swift_pkg);
    let entry = content_sha256.and_then(|sha| {
        let targets = || edges.iter().map(|e| CachedLineTarget { line: e.line, target: e.raw.clone() }).collect();
        let payload = match ext.as_str() {
            ".go" => CachedFileItems::Go(targets()),
            ".lean" => CachedFileItems::Lean(targets()),
            ".swift" => CachedFileItems::Swift(targets()),
            ".ts" | ".tsx" | ".js" | ".jsx" | ".mjs" | ".cjs" => CachedFileItems::Ts(targets()),
            _ => return None,
        };
        Some(CachedImportFileEntry { path: rel.to_string(), content_sha256: sha, payload })
    });
    (edges, entry)
}

type CodebaseFacts = (
    Vec<LayerEdgeFact>,
    Vec<ScopedImportFact>,
    Vec<String>,
    usize,
    Vec<ProjectFinding>,
);

/// Extract concrete import-graph facts and counterexamples using precompiled globs,
/// parallel per-file extraction, single-read hashing, and live resolution over an
/// external unresolved-import cache.
pub(crate) type DetailedCodebaseFacts = (
    Vec<LayerEdgeFact>,
    Vec<ScopedImportFact>,
    Vec<String>,
    usize,
    usize,
    Vec<ProjectFinding>,
);

/// Extract concrete import-graph facts and counterexamples using precompiled globs,
/// parallel per-file extraction, single-read hashing, and live resolution over an
/// external unresolved-import cache.
pub fn extract_codebase_facts_with_cache_mode(
    repo_root: &Path, spec: &ProjectSpec, cache_mode: ProveCacheMode<'_>,
) -> CodebaseFacts {
    let (layer_edges, scoped_imports, checked, total_edges, _, counterexamples) =
        extract_codebase_facts_detailed(repo_root, spec, cache_mode);
    (layer_edges, scoped_imports, checked, total_edges, counterexamples)
}

pub(crate) fn extract_codebase_facts_detailed(
    repo_root: &Path, spec: &ProjectSpec, cache_mode: ProveCacheMode<'_>,
) -> DetailedCodebaseFacts {
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let targets = collect_prove_target_files(&resolved_root, spec);
    let go_mod = detect_go_module(&resolved_root);

    let mut checked = Vec::with_capacity(targets.len());
    let mut code_files: Vec<(usize, PathBuf, String, String)> = Vec::new();
    let mut has_swift = false;
    for path in &targets {
        let Some(rel) = rel_posix(path, &resolved_root) else { continue; };
        checked.push(rel.clone());
        let ext = lower_ext(path);
        if CODE_EXTENSIONS.contains(&ext.as_str()) {
            if ext == ".swift" { has_swift = true; }
            let idx = code_files.len();
            code_files.push((idx, path.clone(), rel, ext));
        }
    }
    let arch_active = !spec.architecture.layers.is_empty() || !spec.architecture.forbidden_imports.is_empty();
    let swift_pkg = (arch_active && has_swift).then(|| SwiftPackageIndex::from_files(&resolved_root, &targets));

    let mut cache = ProveImportCache::load(&resolved_root, cache_mode);
    let (cache_ref, root_ref, go_mod_ref, swift_ref, files_ref) =
        (cache.as_ref(), &resolved_root, go_mod.as_deref(), swift_pkg.as_ref(), &code_files);
    let next_idx = AtomicUsize::new(0);
    let n_workers = worker_count_for(code_files.len());

    let mut extracted: Vec<(usize, Vec<ImportEdge>, Option<CachedImportFileEntry>)> =
        Vec::with_capacity(code_files.len());
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..n_workers).map(|_| {
            let idx_ref = &next_idx;
            scope.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= files_ref.len() { break; }
                    let (orig_idx, ref path, ref rel, ref ext) = files_ref[i];
                    let Ok(bytes) = fs::read(path) else {
                        local.push((orig_idx, Vec::new(), None));
                        continue;
                    };
                    if ext != ".py" {
                        if let Some(c) = cache_ref {
                            let sha = sha256_hex(&bytes);
                            if let Some(hit_items) = c.get(rel, &sha) {
                                let edges = resolve_cached_import_items(hit_items, path, rel, root_ref, go_mod_ref, swift_ref);
                                local.push((orig_idx, edges, None));
                                continue;
                            }
                            let (edges, entry) = extract_imports_from_bytes_with_context(
                                path, rel, &bytes, Some(sha), root_ref, go_mod_ref, swift_ref,
                            );
                            local.push((orig_idx, edges, entry));
                            continue;
                        }
                    }
                    let (edges, _) = extract_imports_from_bytes_with_context(
                        path, rel, &bytes, None, root_ref, go_mod_ref, swift_ref,
                    );
                    local.push((orig_idx, edges, None));
                }
                local
            })
        }).collect();
        for h in handles {
            if let Ok(batch) = h.join() { extracted.extend(batch); }
        }
    });

    extracted.sort_by_key(|(idx, _, _)| *idx);
    let mut updates = Vec::new();
    for (_, _, upd) in &mut extracted {
        if let Some(entry) = upd.take() { updates.push(entry); }
    }
    if let Some(ref mut c) = cache {
        let active: HashSet<String> = code_files
            .iter()
            .filter(|(_, _, _, ext)| ext != ".py")
            .map(|(_, _, rel, _)| rel.clone())
            .collect();
        c.save_updates(updates, &active);
    }

    let compiled_layers: Vec<(&LayerSpec, CompiledGlobSet)> = spec.architecture.layers.iter()
        .map(|l| (l, CompiledGlobSet::for_layer_paths(&l.paths))).collect();
    let compiled_frules: Vec<(&ForbiddenImportRule, CompiledGlobSet, CompiledFnmatchSet)> = spec
        .architecture.forbidden_imports.iter()
        .map(|r| (r, CompiledGlobSet::new(&r.from_globs), CompiledFnmatchSet::new(&r.forbid_patterns)))
        .collect();

    let (mut layer_edges, mut scoped_imports, mut counterexamples, mut total_edges, mut layered_code_files) =
        (Vec::new(), Vec::new(), Vec::new(), 0usize, 0usize);
    if !spec.architecture.layers.is_empty() {
        if let Some(ref pkg) = swift_pkg {
            counterexamples.extend(pkg.ambiguity_findings("PROOF_SWIFTPM_MANIFEST_AMBIGUOUS", "proof"));
        }
    }

    for (idx, edges, _) in extracted {
        let rel = &code_files[idx].2;
        total_edges += edges.len();
        let src_layer = layer_for_rel(rel, &compiled_layers);
        if src_layer.is_some() {
            layered_code_files += 1;
        }
        let active_frules: Vec<(&ForbiddenImportRule, &CompiledFnmatchSet)> = compiled_frules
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
                    rule_id: frule.id.clone(), raw_import: edge.raw.clone(), resolved_path: edge.resolved_path.clone(),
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

    (layer_edges, scoped_imports, checked, total_edges, layered_code_files, counterexamples)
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

/// `admit` is the unproved-goal tactic only when it stands on its own. A
/// constructor declaration (`| admit` inside an `inductive` block) or a
/// projection (`Decision.admit`) is a name, and reading either as the tactic
/// turned a file with no `sorry` into false positives.
///
/// A leading `|` on its own is not enough to clear the line: `by first | admit`
/// and a `| sorry` alternative are tactics, so the exemption only applies while
/// the enclosing declaration is an `inductive`.
fn has_unproved_goal(line: &str, in_inductive: bool) -> bool {
    sorry_regex().find_iter(line).any(|m| {
        let prefix = &line[..m.start()];
        let trimmed = prefix.trim_end();
        if prefix.ends_with('.') {
            return false;
        }
        !(in_inductive && trimmed.ends_with('|'))
    })
}

/// True when this line opens an `inductive` declaration, which is the only
/// place a `| name` line declares a constructor rather than a tactic branch.
fn opens_inductive(line: &str) -> bool {
    let t = line.trim_start();
    let t = t
        .strip_prefix("private ")
        .or_else(|| t.strip_prefix("protected "))
        .or_else(|| t.strip_prefix("noncomputable "))
        .unwrap_or(t);
    t.starts_with("inductive ") || t.starts_with("mutual inductive ")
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
        rule, category: "proof".into(), severity: "error".into(), file: Some(rel.to_string()),
        line: Some(line), message, remediation: remediation.into(), details: BTreeMap::new(),
    }
}

fn audit_lean_file_content(rel: &str, raw: &str, opts: LeanSourceAuditOptions) -> Vec<ProjectFinding> {
    let cleaned = crate::prove::audit::strip_lean_comments(raw);
    let mut findings = Vec::new();
    if opts.require_zero_sorry || opts.require_standard_axioms_only {
        let axiom_re = axiom_regex();
        let mut in_inductive = false;
        for (idx, line) in cleaned.lines().enumerate() {
            if opens_inductive(line) {
                in_inductive = true;
            } else if !line.trim().is_empty() && !line.starts_with(char::is_whitespace) {
                // A new top-level declaration ends the inductive block.
                in_inductive = false;
            }
            if opts.require_zero_sorry && has_unproved_goal(line, in_inductive) {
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
    repo_root: &Path, project_dir: &Path, opts: LeanSourceAuditOptions, cache_mode: ProveCacheMode<'_>,
) -> Vec<ProjectFinding> {
    let flags = opts.flags_mask();
    if flags == 0 { return Vec::new(); }
    let files = collect_lean_files(project_dir);
    if files.is_empty() { return Vec::new(); }
    let mut cache = LeanSourceAuditCache::load(repo_root, cache_mode);
    let (cache_ref, files_ref, next_idx) = (cache.as_ref(), &files, AtomicUsize::new(0));
    let n_workers = worker_count_for(files.len());

    let (mut findings, mut updates) = (Vec::new(), Vec::new());
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..n_workers).map(|_| {
            let idx_ref = &next_idx;
            scope.spawn(move || {
                let (mut local_findings, mut local_updates) = (Vec::new(), Vec::new());
                loop {
                    let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= files_ref.len() { break; }
                    let path = &files_ref[i];
                    let Ok(bytes) = fs::read(path) else { continue; };
                    let rel = rel_posix(path, repo_root).unwrap_or_else(|| path.to_string_lossy().into_owned());
                    if let Some(c) = cache_ref {
                        let sha = sha256_hex(&bytes);
                        if let Some(cached) = c.get(&rel, flags, &sha) {
                            local_findings.extend_from_slice(cached);
                            continue;
                        }
                        let Ok(raw) = String::from_utf8(bytes) else { continue; };
                        let file_findings = audit_lean_file_content(&rel, &raw, opts);
                        local_updates.push(CachedLeanAuditEntry {
                            path: rel, flags, content_sha256: sha, findings: file_findings.clone(),
                        });
                        local_findings.extend(file_findings);
                    } else {
                        let Ok(raw) = String::from_utf8(bytes) else { continue; };
                        local_findings.extend(audit_lean_file_content(&rel, &raw, opts));
                    }
                }
                (local_findings, local_updates)
            })
        }).collect();
        for h in handles {
            if let Ok((lf, lu)) = h.join() { findings.extend(lf); updates.extend(lu); }
        }
    });

    if let Some(ref mut c) = cache { c.save_updates(updates); }
    sort_findings_deterministic(&mut findings);
    findings
}

/// Parallel uncached shortcut scan preserving the `scan_lean_project_shortcuts` contract.
pub fn scan_lean_project_shortcuts_parallel(
    repo_root: &Path, project_dir: &Path, require_zero_sorry: bool, require_standard_axioms_only: bool,
) -> Vec<ProjectFinding> {
    audit_lean_project_sources_with_cache(
        repo_root, project_dir,
        LeanSourceAuditOptions {
            require_zero_sorry, require_standard_axioms_only,
            check_semantic_integrity: false, require_shadow_pairs: false,
        },
        ProveCacheMode::Disabled,
    )
}
