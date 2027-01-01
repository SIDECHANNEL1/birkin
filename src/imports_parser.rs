//! Multi-language static import extractor for architectural fitness checks.
//!
//! Supports Python, Go, Rust, Lean 4, and TypeScript/JavaScript natively with zero external runtimes.

use crate::glob::CompiledGlobSet;
use crate::rust_ast_imports::{CachedRustFileEntry, RustAstParseCache};
use crate::swift_lex::parse_swift_raw_imports;
use crate::swiftpm::SwiftPackageIndex;
use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportEdge {
    pub source_file: String,
    pub line: usize,
    pub raw: String,
    pub resolved_path: Option<String>,
}

impl ImportEdge {
    fn new(source_file: &str, line: usize, raw: impl Into<String>, resolved_path: Option<String>) -> Self {
        Self {
            source_file: source_file.to_string(),
            line,
            raw: raw.into(),
            resolved_path,
        }
    }
}

const TS_EXTENSIONS: &[&str] = &[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/"))
}

/// Strip `//` and `/* ... */` comments while preserving line numbers and string literals.
fn strip_c_comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_str: Option<char> = None;

    while i < n {
        let ch = chars[i];
        if let Some(q) = in_str {
            out.push(ch);
            if ch == '\\' && i + 1 < n {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' || ch == '`' {
            in_str = Some(ch);
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '/' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '*' {
            i += 2;
            while i < n {
                if chars[i] == '\n' {
                    out.push('\n');
                }
                if chars[i] == '*' && i + 1 < n && chars[i + 1] == '/' {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// Detect the Go module path declared in `go.mod`, if present.
pub fn detect_go_module(repo_root: &Path) -> Option<String> {
    let text = fs::read_to_string(repo_root.join("go.mod")).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("module ") {
            let mod_name = rest.trim();
            if !mod_name.is_empty() {
                return Some(mod_name.to_string());
            }
        }
    }
    None
}

fn python_roots(repo_root: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let src = repo_root.join("src");
    if src.is_dir() {
        roots.push(src);
    }
    roots.push(repo_root.to_path_buf());
    roots
}

fn resolve_python_module(module: &str, repo_root: &Path, roots: &[PathBuf]) -> Option<String> {
    let parts: Vec<&str> = module.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    for root in roots {
        for len in (1..=parts.len()).rev() {
            let mut candidate = root.clone();
            for p in &parts[..len] {
                candidate.push(p);
            }
            let py_file = candidate.with_extension("py");
            if py_file.is_file() {
                return rel_posix(&py_file, repo_root);
            }
            let pkg_init = candidate.join("__init__.py");
            if pkg_init.is_file() {
                return rel_posix(&pkg_init, repo_root);
            }
        }
    }
    None
}

/// Extract Python `import` and `from ... import` edges, skipping triple-quoted strings and comments.
pub fn extract_python_imports(file_path: &Path, repo_root: &Path) -> Vec<ImportEdge> {
    let (Some(rel), Ok(source)) = (rel_posix(file_path, repo_root), fs::read_to_string(file_path)) else {
        return Vec::new();
    };
    extract_python_imports_from_str(file_path, repo_root, &rel, &source)
}

fn extract_python_imports_from_str(file_path: &Path, repo_root: &Path, rel: &str, source: &str) -> Vec<ImportEdge> {
    static IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    static FROM_RE: OnceLock<Regex> = OnceLock::new();
    let import_re = IMPORT_RE.get_or_init(|| Regex::new(r"^\s*import\s+(.+)$").unwrap());
    let from_re = FROM_RE.get_or_init(|| Regex::new(r"^\s*from\s+(\.*(?:[A-Za-z_][A-Za-z0-9_.]*)?)\s+import\s+(.+)$").unwrap());
    let roots = python_roots(repo_root);
    let mut cur_pkg_parts: Vec<String> = Vec::new();
    for root in &roots {
        if let Ok(sub_rel) = file_path.strip_prefix(root) {
            let mut parts: Vec<String> = sub_rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            if !parts.is_empty() {
                parts.pop();
            }
            cur_pkg_parts = parts;
            break;
        }
    }

    let mut edges = Vec::new();
    let mut in_triple: Option<&str> = None;
    let lines: Vec<&str> = source.lines().collect();
    let mut idx = 0;

    while idx < lines.len() {
        let line_no = idx + 1;
        let line = lines[idx];
        let trimmed = line.trim();

        // Track triple-quoted multiline docstrings / string literals
        if let Some(delim) = in_triple {
            if trimmed.contains(delim) {
                in_triple = None;
            }
            idx += 1;
            continue;
        }
        for delim in ["\"\"\"", "'''"] {
            let count = trimmed.matches(delim).count();
            if count % 2 == 1 {
                in_triple = Some(delim);
            }
        }
        if in_triple.is_some() || trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }

        // Strip trailing inline comment
        let code = line.split('#').next().unwrap_or(line);

        if let Some(caps) = import_re.captures(code) {
            let targets = caps[1].trim();
            for part in targets.split(',') {
                let mod_name = part
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim();
                if mod_name.is_empty() {
                    continue;
                }
                let resolved = resolve_python_module(mod_name, repo_root, &roots);
                edges.push(ImportEdge::new(rel, line_no, mod_name, resolved));
            }
            idx += 1;
            continue;
        }

        if let Some(caps) = from_re.captures(code) {
            let raw_mod = caps[1].trim();
            let mut names_str = caps[2].trim().to_string();
            // Handle parenthesized multi-line `from x import (\n a, b\n)`
            if names_str.starts_with('(') && !names_str.contains(')') {
                while idx + 1 < lines.len() {
                    idx += 1;
                    let next_code = lines[idx].split('#').next().unwrap_or("");
                    names_str.push(' ');
                    names_str.push_str(next_code.trim());
                    if next_code.contains(')') {
                        break;
                    }
                }
            }
            let level = raw_mod.chars().take_while(|&c| c == '.').count();
            let mod_tail = &raw_mod[level..];
            let full_mod = if level > 0 {
                let base_len = cur_pkg_parts.len().saturating_sub(level - 1);
                let mut prefix = cur_pkg_parts[..base_len].to_vec();
                if !mod_tail.is_empty() {
                    prefix.push(mod_tail.to_string());
                }
                prefix.join(".")
            } else {
                mod_tail.to_string()
            };

            let cleaned_names = names_str.trim_matches(|c| c == '(' || c == ')');
            let aliases: Vec<&str> = cleaned_names
                .split(',')
                .filter_map(|item| {
                    let sym = item.split_whitespace().next().unwrap_or("").trim();
                    if sym.is_empty() || sym == "*" {
                        None
                    } else {
                        Some(sym)
                    }
                })
                .collect();

            let mut emitted = false;
            for sym in &aliases {
                let candidate = if full_mod.is_empty() {
                    (*sym).to_string()
                } else {
                    format!("{full_mod}.{sym}")
                };
                if let Some(res_sub) = resolve_python_module(&candidate, repo_root, &roots) {
                    let raw = if raw_mod.is_empty() { (*sym).to_string() } else { format!("{raw_mod}.{sym}") };
                    edges.push(ImportEdge::new(rel, line_no, raw, Some(res_sub)));
                    emitted = true;
                }
            }
            if !emitted && !full_mod.is_empty() {
                let resolved = resolve_python_module(&full_mod, repo_root, &roots);
                edges.push(ImportEdge::new(rel, line_no, raw_mod, resolved));
            }
        }
        idx += 1;
    }

    edges
}

pub fn resolve_go_import(pkg: &str, go_module: Option<&str>, repo_root: &Path) -> Option<String> {
    let gm = go_module?;
    if !pkg.starts_with(gm) {
        return None;
    }
    let sub = pkg[gm.len()..].trim_start_matches('/');
    if sub.is_empty() {
        return Some(".".to_string());
    }
    if repo_root.join(sub).is_dir() {
        return Some(sub.to_string());
    }
    None
}

pub fn extract_go_imports(file_path: &Path, repo_root: &Path, go_module: Option<&str>) -> Vec<ImportEdge> {
    let (Some(rel), Ok(text)) = (rel_posix(file_path, repo_root), fs::read_to_string(file_path)) else {
        return Vec::new();
    };
    extract_go_imports_from_str(repo_root, &rel, &text, go_module)
}

fn extract_go_imports_from_str(repo_root: &Path, rel: &str, text: &str, go_module: Option<&str>) -> Vec<ImportEdge> {
    static SINGLE_RE: OnceLock<Regex> = OnceLock::new();
    static BLOCK_START_RE: OnceLock<Regex> = OnceLock::new();
    static BLOCK_ITEM_RE: OnceLock<Regex> = OnceLock::new();
    let single_re = SINGLE_RE.get_or_init(|| Regex::new(r#"^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)""#).unwrap());
    let block_start_re = BLOCK_START_RE.get_or_init(|| Regex::new(r"^\s*import\s*\(\s*$").unwrap());
    let block_item_re = BLOCK_ITEM_RE.get_or_init(|| Regex::new(r#"^\s*(?:[A-Za-z0-9_.]+\s+)?"([^"]+)""#).unwrap());
    let detected;
    let effective_mod = match go_module {
        Some(m) => Some(m),
        None => {
            detected = detect_go_module(repo_root);
            detected.as_deref()
        }
    };
    let cleaned = strip_c_comments(text);

    let mut edges = Vec::new();
    let mut in_block = false;
    for (idx, line) in cleaned.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = line.trim();
        if !in_block {
            if block_start_re.is_match(line) {
                in_block = true;
                continue;
            }
            if let Some(caps) = single_re.captures(line) {
                let pkg = &caps[1];
                edges.push(ImportEdge::new(rel, line_no, pkg, resolve_go_import(pkg, effective_mod, repo_root)));
            }
        } else {
            if stripped.starts_with(')') {
                in_block = false;
                continue;
            }
            if let Some(caps) = block_item_re.captures(line) {
                let pkg = &caps[1];
                edges.push(ImportEdge::new(rel, line_no, pkg, resolve_go_import(pkg, effective_mod, repo_root)));
            }
        }
    }
    edges
}

pub fn extract_rust_imports(file_path: &Path, repo_root: &Path) -> Vec<ImportEdge> {
    let Some(rel) = rel_posix(file_path, repo_root) else {
        return Vec::new();
    };
    crate::rust_ast_imports::extract_rust_ast_imports(file_path, repo_root)
        .into_iter()
        .map(|hit| ImportEdge::new(&rel, hit.line, hit.raw, hit.resolved_path))
        .collect()
}

pub fn resolve_ts_import(specifier: &str, file_path: &Path, repo_root: &Path) -> Option<String> {
    let mut bases: Vec<PathBuf> = Vec::new();
    if specifier.starts_with('.') {
        bases.push(file_path.parent()?.join(specifier));
    } else {
        let rest = specifier
            .strip_prefix("@/")
            .or_else(|| specifier.strip_prefix("~/"))?;
        bases.push(repo_root.join(rest));
        bases.push(repo_root.join("src").join(rest));
    }

    let mut candidates = Vec::new();
    for joined in bases {
        candidates.push(joined.clone());
        if let Some(ext) = joined.extension().and_then(|e| e.to_str()) {
            if matches!(ext, "js" | "mjs" | "cjs") {
                candidates.push(joined.with_extension("ts"));
                candidates.push(joined.with_extension("tsx"));
            }
        }
        for ext in TS_EXTENSIONS {
            candidates.push(PathBuf::from(format!("{}{ext}", joined.display())));
        }
        for ext in TS_EXTENSIONS {
            candidates.push(joined.join(format!("index{ext}")));
        }
    }
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    for cand in candidates {
        if cand.is_file() {
            let canon = fs::canonicalize(&cand).unwrap_or(cand);
            if let Some(r) = rel_posix(&canon, &resolved_root) {
                return Some(r);
            }
        }
    }
    None
}

pub fn extract_ts_imports(file_path: &Path, repo_root: &Path) -> Vec<ImportEdge> {
    let (Some(rel), Ok(text)) = (rel_posix(file_path, repo_root), fs::read_to_string(file_path)) else {
        return Vec::new();
    };
    extract_ts_imports_from_str(file_path, repo_root, &rel, &text)
}

fn extract_ts_imports_from_str(file_path: &Path, repo_root: &Path, rel: &str, text: &str) -> Vec<ImportEdge> {
    static TS_RE: OnceLock<Regex> = OnceLock::new();
    let ts_re = TS_RE.get_or_init(|| {
        Regex::new(
            r#"(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)|require\(\s*['"]([^'"]+)['"]\s*\)"#,
        )
        .unwrap()
    });
    let cleaned = strip_c_comments(text);

    let mut edges = Vec::new();
    for caps in ts_re.captures_iter(&cleaned) {
        let m = caps.get(0).unwrap();
        let specifier = caps
            .get(1)
            .or_else(|| caps.get(2))
            .or_else(|| caps.get(3))
            .map(|x| x.as_str())
            .unwrap_or("");
        if specifier.is_empty() {
            continue;
        }
        let line_no = cleaned[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
        let resolved = resolve_ts_import(specifier, file_path, repo_root);
        edges.push(ImportEdge::new(rel, line_no, specifier, resolved));
    }
    edges
}

fn strip_lean_comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let (n, mut i, mut depth, mut in_str) = (chars.len(), 0usize, 0usize, false);
    let mut out = String::with_capacity(text.len());
    while i < n {
        let ch = chars[i];
        if depth > 0 {
            if ch == '/' && i + 1 < n && chars[i + 1] == '-' { depth += 1; i += 2; continue; }
            if ch == '-' && i + 1 < n && chars[i + 1] == '/' { depth -= 1; i += 2; continue; }
            if ch == '\n' { out.push('\n'); }
            i += 1;
            continue;
        }
        if in_str {
            out.push(ch);
            if ch == '\\' && i + 1 < n { out.push(chars[i + 1]); i += 2; continue; }
            if ch == '"' { in_str = false; }
            i += 1;
            continue;
        }
        if ch == '"' { in_str = true; out.push(ch); i += 1; continue; }
        if ch == '-' && i + 1 < n && chars[i + 1] == '-' {
            while i < n && chars[i] != '\n' { i += 1; }
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '-' { depth = 1; i += 2; continue; }
        out.push(ch);
        i += 1;
    }
    out
}

pub fn resolve_lean_import(module: &str, file_path: &Path, repo_root: &Path) -> Option<String> {
    let mut rel_mod = module.split('.').filter(|s| !s.is_empty()).collect::<PathBuf>();
    rel_mod.set_extension("lean");
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if dir.join("lakefile.toml").is_file() || dir.join("lakefile.lean").is_file() {
            roots.push(dir.to_path_buf());
        }
        if dir == repo_root || dir == resolved_root { break; }
        cur = dir.parent();
    }
    roots.extend([resolved_root.join("lean"), resolved_root.clone()]);
    for root in roots {
        let cand = root.join(&rel_mod);
        if cand.is_file() {
            let canon = fs::canonicalize(&cand).unwrap_or(cand);
            if let Some(r) = rel_posix(&canon, &resolved_root) { return Some(r); }
        }
    }
    None
}

/// Extract Lean 4 `import` statements, skipping `--` and nested `/- ... -/` comments.
pub fn extract_lean_imports(file_path: &Path, repo_root: &Path) -> Vec<ImportEdge> {
    let (Some(rel), Ok(text)) = (rel_posix(file_path, repo_root), fs::read_to_string(file_path)) else {
        return Vec::new();
    };
    extract_lean_imports_from_str(file_path, repo_root, &rel, &text)
}

fn extract_lean_imports_from_str(file_path: &Path, repo_root: &Path, rel: &str, text: &str) -> Vec<ImportEdge> {
    static IMP_RE: OnceLock<Regex> = OnceLock::new();
    let imp_re = IMP_RE.get_or_init(|| {
        Regex::new(r"^\s*(?:(?:public|private|meta)\s+)*import\s+(?:all\s+)?([A-Za-z_][A-Za-z0-9_'.]*)").unwrap()
    });
    let cleaned = strip_lean_comments(text);
    cleaned
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let module = imp_re.captures(line)?[1].to_string();
            let resolved = resolve_lean_import(&module, file_path, repo_root);
            Some(ImportEdge::new(rel, idx + 1, module, resolved))
        })
        .collect()
}

/// Extract Swift `import` statements using the unified Swift lexer and SwiftPM index.
pub fn extract_swift_imports_from_str(
    repo_root: &Path, rel: &str, text: &str, swift_pkg: Option<&SwiftPackageIndex>,
) -> Vec<ImportEdge> {
    let owned_pkg;
    let pkg = match swift_pkg {
        Some(p) => p,
        None => { owned_pkg = SwiftPackageIndex::discover(repo_root, &CompiledGlobSet::new(&[])); &owned_pkg }
    };
    parse_swift_raw_imports(text)
        .into_iter()
        .map(|(line, raw)| ImportEdge::new(rel, line, raw.clone(), pkg.resolve_raw_import(&raw)))
        .collect()
}

/// Extract Swift `import` statements from `file_path` on disk.
pub fn extract_swift_imports(
    file_path: &Path, repo_root: &Path, swift_pkg: Option<&SwiftPackageIndex>,
) -> Vec<ImportEdge> {
    let (Some(rel), Ok(text)) = (rel_posix(file_path, repo_root), fs::read_to_string(file_path)) else {
        return Vec::new();
    };
    extract_swift_imports_from_str(repo_root, &rel, &text, swift_pkg)
}

/// Extract imports using already-loaded file text and an optional Rust AST parse cache.
pub fn extract_imports_for_file_with_content(
    file_path: &Path, repo_root: &Path, rel_path: &str, content: &str,
    go_module: Option<&str>, rust_cache: Option<&RustAstParseCache>, swift_pkg: Option<&SwiftPackageIndex>,
) -> (Vec<ImportEdge>, Option<CachedRustFileEntry>) {
    let ext = file_path.extension().and_then(|e| e.to_str()).map(|s| format!(".{}", s.to_lowercase())).unwrap_or_default();
    match ext.as_str() {
        ".py" => (extract_python_imports_from_str(file_path, repo_root, rel_path, content), None),
        ".go" => (extract_go_imports_from_str(repo_root, rel_path, content, go_module), None),
        ".rs" => {
            let (hits, entry, _) = crate::rust_ast_imports::extract_rust_ast_imports_cached(
                file_path, repo_root, rel_path, content, rust_cache,
            );
            (hits.into_iter().map(|h| ImportEdge::new(rel_path, h.line, h.raw, h.resolved_path)).collect(), entry)
        }
        ".lean" => (extract_lean_imports_from_str(file_path, repo_root, rel_path, content), None),
        ".swift" => (extract_swift_imports_from_str(repo_root, rel_path, content, swift_pkg), None),
        s if TS_EXTENSIONS.contains(&s) => (extract_ts_imports_from_str(file_path, repo_root, rel_path, content), None),
        _ => (Vec::new(), None),
    }
}

/// Dispatch import extraction by file suffix.
pub fn extract_imports_for_file(file_path: &Path, repo_root: &Path, go_module: Option<&str>) -> Vec<ImportEdge> {
    let ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| format!(".{}", s.to_lowercase()))
        .unwrap_or_default();
    match ext.as_str() {
        ".py" => extract_python_imports(file_path, repo_root),
        ".go" => extract_go_imports(file_path, repo_root, go_module),
        ".rs" => extract_rust_imports(file_path, repo_root),
        ".lean" => extract_lean_imports(file_path, repo_root),
        ".swift" => extract_swift_imports(file_path, repo_root, None),
        s if TS_EXTENSIONS.contains(&s) => extract_ts_imports(file_path, repo_root),
        _ => Vec::new(),
    }
}
