//! Deterministic computational sensors for multi-language repositories.
//!
//! Enforces architecture layer DAG acyclicity & boundaries, forbidden imports, file line budgets,
//! secret leaks, debug leftovers, English-prose invariants, custom regex rules, and verify gates.

use crate::arch_vacuity::{maybe_arch_no_edges_finding, ArchEvalStyle, ArchVacuityCounts, CompiledArchRules};
use crate::constants::is_code_extension;
use crate::glob::CompiledGlobSet;
use crate::imports_parser::{detect_go_module, extract_imports_for_file_with_content};
use crate::project_models::{LayerSpec, ProjectFinding, ProjectSpec, RegexRule};
use crate::rust_ast_imports::{CachedRustFileEntry, ParseCacheMode, RustAstParseCache};
use crate::swiftpm::SwiftPackageIndex;
use regex::{Regex, RegexSet};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::thread;
use walkdir::WalkDir;

const TEXT_EXTENSIONS: &[&str] = &[
    ".py", ".go", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".lean", ".swift", ".md",
    ".yaml", ".yml", ".toml", ".json", ".sh", ".bash", ".zsh", ".txt",
];

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

fn is_birkin_cache_path(rel: &str) -> bool {
    rel == ".birkin/cache" || rel.starts_with(".birkin/cache/") || rel.contains("/.birkin/cache/")
}

struct SecretPatterns {
    set: RegexSet,
    patterns: Vec<(&'static str, Regex)>,
}

fn secret_patterns() -> &'static SecretPatterns {
    static SECRETS: OnceLock<SecretPatterns> = OnceLock::new();
    SECRETS.get_or_init(|| {
        let defs: [(&str, &str); 6] = [
            ("PRIVATE_KEY_HEADER", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            ("AWS_ACCESS_KEY", r"\bAKIA[0-9A-Z]{16}\b"),
            ("GITHUB_PAT", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
            ("ANTHROPIC_KEY", r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b"),
            ("OPENAI_KEY", r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b"),
            ("SLACK_TOKEN", r"\bxox[baprs]-[0-9]{10,}-[A-Za-z0-9\-]{10,}\b"),
        ];
        SecretPatterns {
            set: RegexSet::new(defs.iter().map(|(_, p)| *p)).unwrap(),
            patterns: defs.into_iter().map(|(l, p)| (l, Regex::new(p).unwrap())).collect(),
        }
    })
}

fn debug_regexes() -> &'static [Regex; 3] {
    static DEBUG_RE: OnceLock<[Regex; 3]> = OnceLock::new();
    DEBUG_RE.get_or_init(|| [
        Regex::new(r"\b(?:breakpoint\(\)|pdb\.set_trace\(\))").unwrap(),
        Regex::new(r"^\s*debugger\s*;?\s*$").unwrap(),
        Regex::new(r"\bdbg!\s*\(").unwrap(),
    ])
}

struct CompiledSensorSpec<'a> {
    file_line_exemptions: CompiledGlobSet,
    arch: CompiledArchRules<'a>,
    secret_exempt_globs: CompiledGlobSet,
    prose_exempt_globs: CompiledGlobSet,
    custom_rules: Vec<(&'a RegexRule, CompiledGlobSet, CompiledGlobSet, Regex)>,
}

impl<'a> CompiledSensorSpec<'a> {
    fn new(spec: &'a ProjectSpec) -> Self {
        Self {
            file_line_exemptions: CompiledGlobSet::new(&spec.architecture.file_line_exemptions),
            arch: CompiledArchRules::new(spec),
            secret_exempt_globs: CompiledGlobSet::new(&spec.invariants.secret_exempt_globs),
            prose_exempt_globs: CompiledGlobSet::new(&spec.invariants.prose_exempt_globs),
            custom_rules: spec.invariants.custom_regex_rules.iter()
                .filter_map(|r| Regex::new(&r.pattern).ok().map(|re| (r, CompiledGlobSet::new(&r.globs), CompiledGlobSet::new(&r.exclude_globs), re)))
                .collect(),
        }
    }
}

/// Check whether the declared layer dependency graph is a DAG (no directed cycles).
pub fn find_layer_dag_cycles(layers: &[LayerSpec]) -> Vec<String> {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for layer in layers {
        adj.insert(
            layer.name.as_str(),
            layer.allowed_dependencies.iter().map(String::as_str).collect(),
        );
    }
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state: HashMap<&str, u8> = HashMap::new();
    let mut cyclic_nodes: Vec<String> = Vec::new();

    fn dfs<'a>(
        node: &'a str,
        adj: &HashMap<&'a str, Vec<&'a str>>,
        state: &mut HashMap<&'a str, u8>,
        cyclic: &mut Vec<String>,
    ) -> bool {
        state.insert(node, 1);
        let mut found = false;
        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                match state.get(next).copied().unwrap_or(0) {
                    1 => {
                        cyclic.push(format!("{node} -> {next}"));
                        found = true;
                    }
                    0 if dfs(next, adj, state, cyclic) => {
                        found = true;
                    }
                    _ => {}
                }
            }
        }
        state.insert(node, 2);
        found
    }

    for layer in layers {
        let name = layer.name.as_str();
        if state.get(name).copied().unwrap_or(0) == 0 {
            dfs(name, &adj, &mut state, &mut cyclic_nodes);
        }
    }
    cyclic_nodes
}

pub fn collect_target_files(
    repo_root: &Path,
    spec: &ProjectSpec,
    files: Option<&[PathBuf]>,
) -> Vec<PathBuf> {
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let exclude_set = CompiledGlobSet::new(&spec.project.exclude_globs);

    if let Some(explicit) = files {
        let (mut out, mut seen) = (Vec::new(), HashSet::new());
        for f in explicit {
            let candidate = if f.is_absolute() { f.clone() } else { resolved_root.join(f) };
            let Ok(canon) = fs::canonicalize(&candidate) else { continue };
            if !canon.is_file() { continue; }
            let Some(rel) = rel_posix(&canon, &resolved_root) else { continue };
            if !is_birkin_cache_path(&rel) && !exclude_set.is_match(&rel) && seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
        out.sort();
        return out;
    }

    let mut out = Vec::new();
    let walker = WalkDir::new(&resolved_root)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let Some(rel) = rel_posix(entry.path(), &resolved_root) else { return false };
            if is_birkin_cache_path(&rel) {
                return false;
            }
            if entry.file_type().is_dir() {
                let probe = format!("{rel}/x");
                return !exclude_set.is_match(&rel) && !exclude_set.is_match(&probe);
            }
            !exclude_set.is_match(&rel)
        });

    for entry in walker.filter_map(Result::ok) {
        if entry.file_type().is_file() {
            out.push(entry.into_path());
        }
    }
    out
}

fn is_comment_line(ext: &str, line: &str) -> bool {
    let stripped = line.trim_start();
    if matches!(ext, ".py" | ".sh" | ".bash" | ".zsh" | ".yaml" | ".yml" | ".toml") {
        return stripped.starts_with('#');
    }
    if matches!(
        ext,
        ".go" | ".rs" | ".swift" | ".ts" | ".tsx" | ".js" | ".jsx" | ".mjs" | ".cjs"
    ) {
        return stripped.starts_with("//") || stripped.starts_with("/*") || stripped.starts_with('*');
    }
    if ext == ".lean" {
        return stripped.starts_with("--") || stripped.starts_with("/-");
    }
    false
}

fn has_cjk(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c as u32,
            0x3040..=0x309F | 0x30A0..=0x30FF | 0x4E00..=0x9FFF
        )
    })
}

#[derive(Default)]
struct FileScanResult {
    checked_rel: Option<String>,
    findings: Vec<ProjectFinding>,
    cache_entry: Option<CachedRustFileEntry>,
    layer_idx: Option<usize>,
    forbidden_indices: Vec<usize>,
    unresolved_swift_dsts: Vec<String>,
    cross_layer_edges: usize,
    scoped_import_facts: usize,
    import_edges: usize,
}

fn code_unreadable_finding(rel: &str, message: String, remediation: &str) -> ProjectFinding {
    ProjectFinding {
        rule: "ARCH_CODE_FILE_UNREADABLE".into(), category: "architecture".into(),
        severity: "error".into(), file: Some(rel.to_string()), line: None,
        message, remediation: remediation.into(), details: BTreeMap::new(),
    }
}

fn scan_single_file(
    path: &Path,
    resolved_root: &Path,
    spec: &ProjectSpec,
    compiled: &CompiledSensorSpec<'_>,
    go_mod: Option<&str>,
    rust_cache: Option<&RustAstParseCache>,
    swift_pkg: Option<&SwiftPackageIndex>,
) -> FileScanResult {
    let mut findings = Vec::new();
    let Some(rel) = rel_posix(path, resolved_root) else {
        return FileScanResult::default();
    };
    let ext = path.extension().and_then(|e| e.to_str()).map(|s| format!(".{}", s.to_lowercase())).unwrap_or_default();
    let checked_rel = Some(rel.clone());

    let swift_enabled = spec.swift_enabled();
    if (ext == ".swift" && !swift_enabled) || (!ext.is_empty() && !TEXT_EXTENSIONS.contains(&ext.as_str())) {
        return FileScanResult { checked_rel, ..Default::default() };
    }
    let is_code = is_code_extension(&ext, swift_enabled);
    let raw_bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            if is_code {
                findings.push(code_unreadable_finding(&rel, format!("Failed reading code file {rel}: {err}."), "Ensure all tracked source files are readable and valid UTF-8."));
            }
            return FileScanResult { checked_rel, findings, ..Default::default() };
        }
    };
    if (is_code && raw_bytes.contains(&0u8)) || (!is_code && raw_bytes[..raw_bytes.len().min(4096)].contains(&0u8)) {
        if is_code {
            findings.push(code_unreadable_finding(&rel, format!("Code file {rel} contains binary NUL bytes."), "Ensure source files are valid UTF-8 text."));
        }
        return FileScanResult { checked_rel, findings, ..Default::default() };
    }
    if is_code {
        if let Err(err) = std::str::from_utf8(&raw_bytes) {
            findings.push(code_unreadable_finding(&rel, format!("Code file {rel} is not valid UTF-8 (byte offset {}).", err.valid_up_to()), "Convert the source file to valid UTF-8 so `birkin check` and `birkin prove` analyze identical bytes."));
        }
    }
    let text = String::from_utf8_lossy(&raw_bytes);
    let lines: Vec<&str> = text.lines().collect();
    let (mut cache_entry, mut layer_idx, mut forbidden_indices, mut unresolved_swift_dsts, mut cross_layer_edges, mut scoped_import_facts, mut import_edges) =
        (None, None, Vec::new(), Vec::new(), 0, 0, 0);

    // 1. File line budget (code files only)
    if is_code
        && lines.len() > spec.architecture.max_file_lines
        && !compiled.file_line_exemptions.is_match(&rel)
    {
        findings.push(ProjectFinding {
            rule: "ARCH_FILE_TOO_LARGE".into(),
            category: "architecture".into(),
            severity: "warning".into(),
            file: Some(rel.clone()),
            line: Some(lines.len()),
            message: format!("{rel} has {} lines (budget: {}).", lines.len(), spec.architecture.max_file_lines),
            remediation: format!(
                "Split {rel} along cohesive responsibility boundaries or add a justified exemption in architecture.file_line_exemptions."
            ),
            details: BTreeMap::new(),
        });
    }

    // 2. Architecture layer DAG & forbidden imports
    if is_code && compiled.arch.is_active() {
        let (edges, new_entry) =
            extract_imports_for_file_with_content(path, resolved_root, &rel, &text, go_mod, rust_cache, swift_pkg);
        cache_entry = new_entry;
        let src_layer = compiled.arch.layer_index_for_path(&rel).map(|(li, l)| { layer_idx = Some(li); l });
        import_edges = edges.len();
        let indexed_forbidden = compiled.arch.matching_forbidden_indices_for_path(&rel);
        forbidden_indices = indexed_forbidden.iter().map(|(fi, _, _)| *fi).collect();
        let matching_forbidden: Vec<_> = indexed_forbidden.into_iter().map(|(_, r, s)| (r, s)).collect();
        let eval = compiled.arch.eval_file_edges(
            &rel,
            src_layer,
            &matching_forbidden,
            edges.iter().map(|e| (e.line, e.raw.as_str(), e.resolved_path.as_deref())),
            ArchEvalStyle {
                category: "architecture",
                layer_rule: "ARCH_LAYER_VIOLATION",
                forbidden_prefix: "ARCH_FORBIDDEN_IMPORT:",
                include_details: true,
            },
        );
        cross_layer_edges = eval.cross_layer_edges;
        scoped_import_facts = eval.scoped_imports.len();
        findings.extend(eval.findings);
        if ext == ".swift" {
            for (line, msg) in crate::swift_lex::swift_lex_errors(&text) {
                findings.push(ProjectFinding { rule: "ARCH_SWIFT_LEX_ERROR".into(), category: "architecture".into(), severity: "error".into(), file: Some(rel.clone()), line: Some(line), message: format!("Swift lexical error in {rel}:{line}: {msg}."), remediation: "Fix the unterminated literal or invalid byte in the Swift source file.".into(), details: BTreeMap::new() });
            }
            if let Some(pkg) = swift_pkg {
                for edge in &edges {
                    match edge.resolved_path.as_deref() {
                        None => findings.extend(pkg.unresolved_import_finding(
                            &rel, edge.line, &edge.raw, &matching_forbidden,
                            "ARCH_SWIFT_IMPORT_UNRESOLVED", "architecture",
                        )),
                        Some(dst) => unresolved_swift_dsts.push(dst.to_string()),
                    }
                }
            }
        }
    }

    // 3. Hardcoded secret scan
    let secrets = secret_patterns();
    if spec.invariants.forbid_secrets
        && !compiled.secret_exempt_globs.is_match(&rel)
        && secrets.set.is_match(&text)
    {
        for (idx, line) in lines.iter().enumerate() {
            for (label, pat) in &secrets.patterns {
                if pat.is_match(line) {
                    let mut details = BTreeMap::new();
                    details.insert("secret_type".into(), json!(label));
                    findings.push(ProjectFinding {
                        rule: format!("INVARIANT_SECRET_LEAK:{label}"),
                        category: "invariant".into(),
                        severity: "error".into(),
                        file: Some(rel.clone()),
                        line: Some(idx + 1),
                        message: format!("Potential hardcoded secret ({label}) detected in {rel}:{}.", idx + 1),
                        remediation: "Remove the secret immediately, rotate credentials if committed, and read from environment variables instead.".into(),
                        details,
                    });
                }
            }
        }
    }

    // 4. Debug leftovers
    if spec.invariants.forbid_debug_leftovers {
        let [py_re, js_re, rs_re] = debug_regexes();
        let hit_spec = if ext == ".py" && (text.contains("breakpoint(") || text.contains("pdb.set_trace(")) {
            Some(("PYTHON_BREAKPOINT", py_re))
        } else if matches!(ext.as_str(), ".js" | ".jsx" | ".ts" | ".tsx" | ".mjs" | ".cjs") && text.contains("debugger") {
            Some(("JS_DEBUGGER", js_re))
        } else if ext == ".rs" && text.contains("dbg!") {
            Some(("RUST_DBG_MACRO", rs_re))
        } else {
            None
        };
        if let Some((label, re)) = hit_spec {
            for (idx, line) in lines.iter().enumerate() {
                if re.is_match(line) {
                    findings.push(ProjectFinding {
                        rule: format!("INVARIANT_DEBUG_LEFTOVER:{label}"),
                        category: "invariant".into(),
                        severity: "error".into(),
                        file: Some(rel.clone()),
                        line: Some(idx + 1),
                        message: format!("Debug leftover ({label}) in {rel}:{}.", idx + 1),
                        remediation: "Remove debug breakpoints before committing.".into(),
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }

    // 5. English-prose invariant
    if spec.invariants.english_prose_only
        && !text.is_ascii()
        && !compiled.prose_exempt_globs.is_match(&rel)
    {
        let is_md = ext == ".md";
        for (idx, line) in lines.iter().enumerate() {
            if (is_md || is_comment_line(&ext, line)) && has_cjk(line) {
                findings.push(ProjectFinding {
                    rule: "INVARIANT_NON_ENGLISH_PROSE".into(),
                    category: "invariant".into(),
                    severity: "error".into(),
                    file: Some(rel.clone()),
                    line: Some(idx + 1),
                    message: format!("Non-English prose detected in {rel}:{}.", idx + 1),
                    remediation: "Keep repository documentation and inline comments in English (or exempt intentional multilingual test fixtures in invariants.prose_exempt_globs).".into(),
                    details: BTreeMap::new(),
                });
                break;
            }
        }
    }

    // 6. Custom regex rules
    for (rule, globs_set, exclude_set, pat) in &compiled.custom_rules {
        if !globs_set.is_match(&rel) || exclude_set.is_match(&rel) {
            continue;
        }
        for (idx, line) in lines.iter().enumerate() {
            if pat.is_match(line) {
                findings.push(ProjectFinding {
                    rule: format!("CUSTOM_REGEX:{}", rule.id),
                    category: "invariant".into(),
                    severity: rule.severity.clone(),
                    file: Some(rel.clone()),
                    line: Some(idx + 1),
                    message: rule.message.clone(),
                    remediation: rule.remediation.clone(),
                    details: BTreeMap::from([("rule_id".into(), json!(rule.id))]),
                });
            }
        }
    }

    FileScanResult {
        checked_rel, findings, cache_entry, layer_idx, forbidden_indices, unresolved_swift_dsts,
        cross_layer_edges, scoped_import_facts, import_edges,
    }
}

pub fn run_project_sensors(
    repo_root: &Path,
    spec: &ProjectSpec,
    files: Option<&[PathBuf]>,
) -> (Vec<ProjectFinding>, Vec<String>) {
    run_project_sensors_with_cache_mode(repo_root, spec, files, ParseCacheMode::Default)
}

pub fn run_project_sensors_with_cache_mode(
    repo_root: &Path,
    spec: &ProjectSpec,
    files: Option<&[PathBuf]>,
    cache_mode: ParseCacheMode<'_>,
) -> (Vec<ProjectFinding>, Vec<String>) {
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let targets = collect_target_files(&resolved_root, spec, files);
    let go_mod = detect_go_module(&resolved_root);
    let compiled = CompiledSensorSpec::new(spec);
    let mut findings = Vec::new();

    // 0. Formally required DAG acyclicity check on declared layers
    for cycle_edge in find_layer_dag_cycles(&spec.architecture.layers) {
        findings.push(ProjectFinding {
            rule: "ARCH_LAYER_DAG_CYCLE".into(),
            category: "architecture".into(),
            severity: "error".into(),
            file: None,
            line: None,
            message: format!("Declared architecture.layers graph contains a cycle at edge {cycle_edge}."),
            remediation: "Remove cyclic allowed_dependencies entries so layers form a strict DAG.".into(),
            details: BTreeMap::new(),
        });
    }

    let (arch_active, swift_enabled) = (compiled.arch.is_active(), spec.swift_enabled());
    let has_rust = targets.iter().any(|p| p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("rs")));
    let excludes = CompiledGlobSet::new(&spec.project.exclude_globs);
    let swift_pkg = (arch_active && swift_enabled).then(|| SwiftPackageIndex::build_for_scan(&resolved_root, &targets, files.is_some(), &excludes)).flatten();
    if let Some(ref pkg) = swift_pkg {
        findings.extend(pkg.ambiguity_findings("ARCH_SWIFTPM_MANIFEST_AMBIGUOUS", "architecture"));
    }
    let mut rust_cache = (arch_active && has_rust).then(|| RustAstParseCache::load(&resolved_root, cache_mode)).flatten();

    let worker_count = thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(targets.len().max(1));
    let mut ordered_results: Vec<Option<FileScanResult>> = (0..targets.len()).map(|_| None).collect();
    if worker_count <= 1 {
        for (idx, path) in targets.iter().enumerate() {
            ordered_results[idx] = Some(scan_single_file(path, &resolved_root, spec, &compiled, go_mod.as_deref(), rust_cache.as_ref(), swift_pkg.as_ref()));
        }
    } else {
        let next_idx = AtomicUsize::new(0);
        let (cache_ref, go_mod_ref, swift_ref) = (rust_cache.as_ref(), go_mod.as_deref(), swift_pkg.as_ref());
        let batches: Vec<Vec<(usize, FileScanResult)>> = thread::scope(|scope| {
            let handles: Vec<_> = (0..worker_count).map(|_| scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= targets.len() { break; }
                    local.push((idx, scan_single_file(&targets[idx], &resolved_root, spec, &compiled, go_mod_ref, cache_ref, swift_ref)));
                }
                local
            })).collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        for batch in batches {
            for (idx, res) in batch { ordered_results[idx] = Some(res); }
        }
    }

    let (mut checked_rel, mut cache_updates, mut swift_rels, mut partial_dsts) =
        (Vec::with_capacity(targets.len()), Vec::new(), Vec::new(), std::collections::BTreeSet::new());
    let (mut layered_files, mut cross_layer_edges, mut forbidden_from_files, mut scoped_import_facts, mut total_import_edges) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut layer_file_counts = vec![0usize; spec.architecture.layers.len()];
    let mut forbidden_file_counts = vec![0usize; spec.architecture.forbidden_imports.len()];
    for res in ordered_results.into_iter().flatten() {
        if let Some(rel) = res.checked_rel {
            if swift_enabled && rel.ends_with(".swift") { swift_rels.push(rel.clone()); }
            checked_rel.push(rel);
        }
        if let Some(li) = res.layer_idx { layered_files += 1; layer_file_counts[li] += 1; }
        if !res.forbidden_indices.is_empty() {
            forbidden_from_files += 1;
            for fi in res.forbidden_indices { forbidden_file_counts[fi] += 1; }
        }
        partial_dsts.extend(res.unresolved_swift_dsts);
        cross_layer_edges += res.cross_layer_edges;
        scoped_import_facts += res.scoped_import_facts;
        total_import_edges += res.import_edges;
        findings.extend(res.findings);
        if let Some(entry) = res.cache_entry { cache_updates.push(entry); }
    }
    if arch_active {
        if let Some(ref pkg) = swift_pkg {
            if files.is_none() {
                let refs: Vec<&str> = swift_rels.iter().map(String::as_str).collect();
                findings.extend(pkg.subdivided_target_findings(&compiled.arch, &refs, "ARCH_SWIFT_TARGET_SUBDIVIDED", "architecture"));
            } else {
                for dst in &partial_dsts {
                    findings.extend(pkg.subdivided_imported_target_finding(&compiled.arch, dst, "ARCH_SWIFT_TARGET_SUBDIVIDED", "architecture"));
                }
            }
        }
    }
    if files.is_none() {
        let counts = ArchVacuityCounts {
            layered_code_files: layered_files, cross_layer_edges, forbidden_from_files, scoped_import_facts,
            total_import_edges, layer_file_counts: &layer_file_counts, forbidden_file_counts: &forbidden_file_counts,
            checked_files: &checked_rel,
        };
        findings.extend(maybe_arch_no_edges_finding(spec, &counts, "architecture"));
    }
    if let Some(ref mut cache) = rust_cache { cache.save_updates(cache_updates); }
    (findings, checked_rel)
}

pub fn evaluate_regex_rules(spec: &ProjectSpec) -> Value {
    let mut report = Vec::new();
    let mut all_ok = true;
    for rule in &spec.invariants.custom_regex_rules {
        let (fps, fns, compile_err) = match Regex::new(&rule.pattern) {
            Ok(pat) => (
                rule.examples_pass.iter().filter(|ex| pat.is_match(ex)).cloned().collect::<Vec<_>>(),
                rule.examples_fail.iter().filter(|ex| !pat.is_match(ex)).cloned().collect::<Vec<_>>(),
                None,
            ),
            Err(err) => (Vec::new(), Vec::new(), Some(err.to_string())),
        };
        let missing_fixtures = rule.examples_pass.is_empty() || rule.examples_fail.is_empty();
        let passed = compile_err.is_none() && fps.is_empty() && fns.is_empty() && !missing_fixtures;
        if !passed {
            all_ok = false;
        }
        report.push(json!({
            "id": rule.id, "kind": "regex",
            "status": if passed { "PASS" } else { "FAIL" },
            "examples_pass": rule.examples_pass.len(),
            "examples_fail": rule.examples_fail.len(),
            "false_positives": fps, "false_negatives": fns,
            "missing_fixtures": missing_fixtures, "compile_error": compile_err,
        }));
    }
    json!({"status": if all_ok { "PASS" } else { "FAIL" }, "rules": report})
}
