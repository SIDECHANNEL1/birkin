//! Precompiled glob matching, parallel import extraction, and parallel+cached Lean source audit
//! for `birkin prove`.

use crate::arch_vacuity::{ArchEvalStyle, CompiledArchRules};
use crate::config_utils::sha256_hex;
use crate::constants::is_code_extension;
use crate::glob::CompiledGlobSet;
use crate::imports_parser::{
    detect_go_module, extract_imports_for_file_with_content, resolve_go_import,
    resolve_lean_import, resolve_ts_import, ImportEdge,
};
use crate::project_models::{ProjectFinding, ProjectSpec};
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

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/"))
}

fn lower_ext(path: &Path) -> String {
    path.extension().and_then(|e| e.to_str()).map(|s| format!(".{}", s.to_lowercase())).unwrap_or_default()
}

fn worker_count_for(items: usize) -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(items.max(1))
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
pub(crate) struct DetailedCodebaseFacts {
    pub layer_edges: Vec<LayerEdgeFact>,
    pub scoped_imports: Vec<ScopedImportFact>,
    pub checked: Vec<String>,
    pub total_edges: usize,
    pub layered_code_files: usize,
    pub forbidden_from_files: usize,
    pub layer_file_counts: Vec<usize>,
    pub forbidden_file_counts: Vec<usize>,
    pub counterexamples: Vec<ProjectFinding>,
}

/// Extract concrete import-graph facts and counterexamples using precompiled globs,
/// parallel per-file extraction, single-read hashing, and live resolution over an
/// external unresolved-import cache.
pub fn extract_codebase_facts_with_cache_mode(
    repo_root: &Path, spec: &ProjectSpec, cache_mode: ProveCacheMode<'_>,
) -> CodebaseFacts {
    let d = extract_codebase_facts_detailed(repo_root, spec, cache_mode);
    (d.layer_edges, d.scoped_imports, d.checked, d.total_edges, d.counterexamples)
}

pub(crate) fn extract_codebase_facts_detailed(
    repo_root: &Path, spec: &ProjectSpec, cache_mode: ProveCacheMode<'_>,
) -> DetailedCodebaseFacts {
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let targets = crate::sensors::collect_target_files(&resolved_root, spec, None);
    let go_mod = detect_go_module(&resolved_root);

    let swift_enabled = spec.swift_enabled();
    let mut checked = Vec::with_capacity(targets.len());
    let mut code_files: Vec<(usize, PathBuf, String, String)> = Vec::new();
    for path in &targets {
        let Some(rel) = path.strip_prefix(&resolved_root).ok().map(|p| {
            p.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/")
        }) else { continue; };
        checked.push(rel.clone());
        let ext = lower_ext(path);
        if is_code_extension(&ext, swift_enabled) {
            let idx = code_files.len();
            code_files.push((idx, path.clone(), rel, ext));
        }
    }
    let arch = CompiledArchRules::new(spec);
    let excludes = CompiledGlobSet::new(&spec.project.exclude_globs);
    let swift_pkg = swift_enabled
        .then(|| SwiftPackageIndex::build_for_scan(&resolved_root, &targets, false, &excludes))
        .flatten();
    let empty_swift_pkg = SwiftPackageIndex::default();
    let swift_ctx = swift_pkg.as_ref().unwrap_or(&empty_swift_pkg);

    let mut cache = ProveImportCache::load(&resolved_root, cache_mode);
    let (cache_ref, root_ref, go_mod_ref, swift_ref, files_ref) =
        (cache.as_ref(), &resolved_root, go_mod.as_deref(), Some(swift_ctx), &code_files);
    let next_idx = AtomicUsize::new(0);
    let n_workers = worker_count_for(code_files.len());

    type WorkerItem = (usize, Vec<ImportEdge>, Option<CachedImportFileEntry>, Option<ProjectFinding>);
    let mut extracted: Vec<WorkerItem> = Vec::with_capacity(code_files.len());
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..n_workers).map(|_| {
            let idx_ref = &next_idx;
            scope.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= files_ref.len() { break; }
                    let (orig_idx, ref path, ref rel, ref ext) = files_ref[i];
                    let bytes = match fs::read(path) {
                        Ok(b) => b,
                        Err(err) => {
                            local.push((orig_idx, Vec::new(), None, Some(ProjectFinding {
                                rule: "PROOF_CODE_FILE_UNREADABLE".into(), category: "proof".into(),
                                severity: "error".into(), file: Some(rel.clone()), line: None,
                                message: format!("Failed reading code file {rel}: {err}."),
                                remediation: "Ensure all tracked source files are readable and valid UTF-8.".into(),
                                details: BTreeMap::new(),
                            })));
                            continue;
                        }
                    };
                    if bytes.contains(&0u8) {
                        local.push((orig_idx, Vec::new(), None, Some(ProjectFinding {
                            rule: "PROOF_CODE_FILE_UNREADABLE".into(), category: "proof".into(),
                            severity: "error".into(), file: Some(rel.clone()), line: None,
                            message: format!("Code file {rel} contains binary NUL bytes."),
                            remediation: "Ensure source files are valid UTF-8 text.".into(),
                            details: BTreeMap::new(),
                        })));
                        continue;
                    }
                    let Ok(text) = std::str::from_utf8(&bytes) else {
                        let err_off = std::str::from_utf8(&bytes).unwrap_err().valid_up_to();
                        local.push((orig_idx, Vec::new(), None, Some(ProjectFinding {
                            rule: "PROOF_CODE_FILE_UNREADABLE".into(), category: "proof".into(),
                            severity: "error".into(), file: Some(rel.clone()), line: None,
                            message: format!("Code file {rel} is not valid UTF-8 (byte offset {err_off}): cannot extract verified imports."),
                            remediation: "Convert the source file to valid UTF-8 so `birkin check` and `birkin prove` analyze identical bytes.".into(),
                            details: BTreeMap::new(),
                        })));
                        continue;
                    };
                    let lex_finding = (ext == ".swift")
                        .then(|| crate::swift_lex::swift_lex_errors(text))
                        .and_then(|v| v.into_iter().next())
                        .map(|(line, msg)| ProjectFinding {
                            rule: "PROOF_SWIFT_LEX_ERROR".into(), category: "proof".into(),
                            severity: "error".into(), file: Some(rel.clone()), line: Some(line),
                            message: format!("Swift lexical error in {rel}:{line}: {msg}."),
                            remediation: "Fix the unterminated literal or invalid byte in the Swift source file.".into(),
                            details: BTreeMap::new(),
                        });
                    if ext != ".py" && lex_finding.is_none() {
                        if let Some(c) = cache_ref {
                            let sha = sha256_hex(&bytes);
                            if let Some(hit_items) = c.get(rel, &sha) {
                                let edges = resolve_cached_import_items(hit_items, path, rel, root_ref, go_mod_ref, swift_ref);
                                local.push((orig_idx, edges, None, None));
                                continue;
                            }
                            let (edges, entry) = extract_imports_from_bytes_with_context(
                                path, rel, &bytes, Some(sha), root_ref, go_mod_ref, swift_ref,
                            );
                            local.push((orig_idx, edges, entry, None));
                            continue;
                        }
                    }
                    let (edges, _) = extract_imports_from_bytes_with_context(
                        path, rel, &bytes, None, root_ref, go_mod_ref, swift_ref,
                    );
                    local.push((orig_idx, edges, None, lex_finding));
                }
                local
            })
        }).collect();
        for h in handles {
            if let Ok(batch) = h.join() { extracted.extend(batch); }
        }
    });

    extracted.sort_by_key(|(idx, _, _, _)| *idx);
    let mut updates = Vec::new();
    for (_, _, upd, _) in &mut extracted {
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

    let (mut layer_edges, mut scoped_imports, mut counterexamples, mut total_edges, mut layered_code_files, mut forbidden_from_files) =
        (Vec::new(), Vec::new(), Vec::new(), 0usize, 0usize, 0usize);
    let mut layer_file_counts = vec![0usize; spec.architecture.layers.len()];
    let mut forbidden_file_counts = vec![0usize; spec.architecture.forbidden_imports.len()];
    let mut swift_rels: Vec<&str> = Vec::new();
    if arch.is_active() {
        if let Some(ref pkg) = swift_pkg {
            counterexamples.extend(pkg.ambiguity_findings("PROOF_SWIFTPM_MANIFEST_AMBIGUOUS", "proof"));
        }
    }

    for (idx, edges, _, read_err) in extracted {
        let rel = &code_files[idx].2;
        let ext = &code_files[idx].3;
        if ext == ".swift" {
            swift_rels.push(rel.as_str());
        }
        if let Some(err_finding) = read_err {
            counterexamples.push(err_finding);
            if edges.is_empty() { continue; }
        }
        total_edges += edges.len();
        let src_layer = arch.layer_index_for_path(rel).map(|(li, l)| {
            layer_file_counts[li] += 1;
            l
        });
        if src_layer.is_some() {
            layered_code_files += 1;
        }
        let active_indexed = arch.matching_forbidden_indices_for_path(rel);
        for &(fi, _, _) in &active_indexed {
            forbidden_file_counts[fi] += 1;
        }
        let active_frules: Vec<_> = active_indexed.into_iter().map(|(_, r, s)| (r, s)).collect();
        if !active_frules.is_empty() {
            forbidden_from_files += 1;
        }
        let eval = arch.eval_file_edges(
            rel,
            src_layer,
            &active_frules,
            edges.iter().map(|e| (e.line, e.raw.as_str(), e.resolved_path.as_deref())),
            ArchEvalStyle {
                category: "proof",
                layer_rule: "PROOF_ARCH_LAYER_VIOLATION",
                forbidden_prefix: "PROOF_FORBIDDEN_IMPORT:",
                include_details: false,
            },
        );
        for (src_l, dst_l) in eval.layer_edges {
            layer_edges.push(LayerEdgeFact { src_layer: src_l, dst_layer: dst_l });
        }
        for (rule_id, raw_import, resolved_path) in eval.scoped_imports {
            scoped_imports.push(ScopedImportFact { rule_id, raw_import, resolved_path });
        }
        counterexamples.extend(eval.findings);
        if arch.is_active() && ext == ".swift" {
            if let Some(ref pkg) = swift_pkg {
                for edge in &edges {
                    if edge.resolved_path.is_none() {
                        counterexamples.extend(pkg.unresolved_import_finding(
                            rel,
                            edge.line,
                            &edge.raw,
                            &active_frules,
                            "PROOF_SWIFT_IMPORT_UNRESOLVED",
                            "proof",
                        ));
                    }
                }
            }
        }
    }
    if arch.is_active() {
        if let Some(ref pkg) = swift_pkg {
            counterexamples.extend(pkg.subdivided_target_findings(
                &arch,
                &swift_rels,
                "PROOF_SWIFT_TARGET_SUBDIVIDED",
                "proof",
            ));
        }
    }

    DetailedCodebaseFacts {
        layer_edges,
        scoped_imports,
        checked,
        total_edges,
        layered_code_files,
        forbidden_from_files,
        layer_file_counts,
        forbidden_file_counts,
        counterexamples,
    }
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
