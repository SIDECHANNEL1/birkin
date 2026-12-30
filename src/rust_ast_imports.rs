//! AST-backed Rust import and qualified-path extractor powered by `syn`.
//!
//! Extracts `use` trees, external `mod` declarations, `extern crate` items,
//! qualified crate/module paths (`ExprPath`, `TypePath`, `Attribute`, `Macro`),
//! and qualified paths inside macro token trees so fully-qualified references
//! like `ax_ng::CaptureOptions` or `#[tauri::command]` cannot bypass layer or
//! forbidden-import checks.

use crate::config_utils::sha256_hex;
use crate::ledger::repo_slug;
use crate::prove_cache::{cache_enabled, default_cache_dir};
use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use syn::visit::{self, Visit};
use syn::{Attribute, ItemExternCrate, ItemMod, ItemUse, Macro, Path as SynPath, UseTree};

pub const PARSE_CACHE_VERSION: u32 = 1;
pub const PARSE_CACHE_REL_DIR: &str = ".birkin/cache";
const PARSE_CACHE_FILENAME: &str = "rust-ast-v1.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustImportHit {
    pub line: usize,
    pub raw: String,
    pub resolved_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CachedRustItemKind {
    Path,
    ExternalMod,
    ExternCrate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedRustItem {
    pub line: usize,
    pub kind: CachedRustItemKind,
    pub segments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedRustFileEntry {
    pub path: String,
    pub content_sha256: String,
    pub items: Vec<CachedRustItem>,
}

#[derive(Debug, Clone, Copy)]
pub enum ParseCacheMode<'a> {
    Default,
    Disabled,
    Dir(&'a Path),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParseCacheDiskFile {
    version: u32,
    entries: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct ParseCacheWriteFile<'a> {
    version: u32,
    entries: &'a BTreeMap<String, CachedRustFileEntry>,
}

fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_entry(key: &str, entry: &CachedRustFileEntry) -> bool {
    if key != entry.path || entry.path.is_empty() || !is_valid_sha256(&entry.content_sha256) {
        return false;
    }
    entry.items.iter().all(|item| {
        if item.line < 1 || item.segments.is_empty() || item.segments.iter().any(String::is_empty) {
            return false;
        }
        match item.kind {
            CachedRustItemKind::Path => true,
            CachedRustItemKind::ExternalMod | CachedRustItemKind::ExternCrate => {
                item.segments.len() == 1
            }
        }
    })
}

fn gitignore_ignores_birkin_cache(repo_root: &Path) -> bool {
    let root_matches = [
        ".birkin/cache",
        ".birkin/cache/",
        "/.birkin/cache",
        "/.birkin/cache/",
        ".birkin/",
        "/.birkin/",
        ".birkin",
        "/.birkin",
        "**/.birkin/cache",
        "**/.birkin/cache/",
    ];
    if let Ok(text) = fs::read_to_string(repo_root.join(".gitignore")) {
        if text.lines().map(str::trim).any(|l| !l.starts_with('#') && root_matches.contains(&l)) {
            return true;
        }
    }
    let nested_matches = ["cache", "cache/", "/cache", "/cache/"];
    if let Ok(text) = fs::read_to_string(repo_root.join(".birkin").join(".gitignore")) {
        if text.lines().map(str::trim).any(|l| !l.starts_with('#') && nested_matches.contains(&l)) {
            return true;
        }
    }
    false
}

/// Resolve the on-disk parse cache file path, falling back outside unconfigured Git repos.
pub fn resolve_parse_cache_path(repo_root: &Path, mode: ParseCacheMode<'_>) -> Option<PathBuf> {
    match mode {
        ParseCacheMode::Disabled => None,
        ParseCacheMode::Dir(dir) => Some(dir.join(PARSE_CACHE_FILENAME)),
        ParseCacheMode::Default => {
            if !cache_enabled(false) {
                return None;
            }
            if let Ok(raw) = env::var("BIRKIN_PARSE_CACHE_DIR") {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return Some(PathBuf::from(trimmed).join(PARSE_CACHE_FILENAME));
                }
            }
            if repo_root.join(PARSE_CACHE_REL_DIR).is_dir()
                || !repo_root.join(".git").exists()
                || gitignore_ignores_birkin_cache(repo_root)
            {
                Some(repo_root.join(PARSE_CACHE_REL_DIR).join(PARSE_CACHE_FILENAME))
            } else {
                Some(default_cache_dir().join("parse").join(repo_slug(repo_root)).join(PARSE_CACHE_FILENAME))
            }
        }
    }
}

/// Content-addressed Rust AST extraction cache (stores unresolved items only).
pub struct RustAstParseCache {
    path: PathBuf,
    entries: BTreeMap<String, CachedRustFileEntry>,
    had_invalid: bool,
}

impl RustAstParseCache {
    pub fn load(repo_root: &Path, mode: ParseCacheMode<'_>) -> Option<Self> {
        let path = resolve_parse_cache_path(repo_root, mode)?;
        let mut entries = BTreeMap::new();
        let mut had_invalid = false;
        if let Ok(raw) = fs::read_to_string(&path) {
            match serde_json::from_str::<ParseCacheDiskFile>(&raw) {
                Ok(disk) if disk.version == PARSE_CACHE_VERSION => {
                    for (key, val) in disk.entries {
                        match serde_json::from_value::<CachedRustFileEntry>(val) {
                            Ok(entry) if is_valid_entry(&key, &entry) => {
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
        Some(Self { path, entries, had_invalid })
    }

    pub fn lookup(&self, rel_path: &str, content_sha256: &str) -> Option<&[CachedRustItem]> {
        let entry = self.entries.get(rel_path)?;
        if entry.path == rel_path && entry.content_sha256 == content_sha256 {
            Some(&entry.items)
        } else {
            None
        }
    }

    pub fn save_updates(&mut self, updates: Vec<CachedRustFileEntry>) {
        if updates.is_empty() && !self.had_invalid {
            return;
        }
        for entry in updates {
            self.entries.insert(entry.path.clone(), entry);
        }
        let Some(parent) = self.path.parent() else { return };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let payload = ParseCacheWriteFile { version: PARSE_CACHE_VERSION, entries: &self.entries };
        let Ok(bytes) = serde_json::to_vec(&payload) else { return };
        if let Ok(mut staged) = tempfile::Builder::new().prefix(".rust-ast-").suffix(".tmp").tempfile_in(parent) {
            if staged.write_all(&bytes).is_ok() {
                let _ = staged.persist(&self.path);
            }
        }
        self.had_invalid = false;
    }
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

fn find_crate_src_dir(file_path: &Path, repo_root: &Path) -> PathBuf {
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if dir.file_name().and_then(|n| n.to_str()) == Some("src") {
            return dir.to_path_buf();
        }
        if dir == repo_root {
            break;
        }
        cur = dir.parent();
    }
    repo_root.join("src")
}

fn is_module_root_file(file_path: &Path) -> bool {
    matches!(
        file_path.file_name().and_then(|n| n.to_str()),
        Some("mod.rs" | "lib.rs" | "main.rs")
    )
}

fn resolve_rust_path(parts: &[&str], repo_root: &Path, base_dir: &Path) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    for len in (1..=parts.len()).rev() {
        let mut candidate = base_dir.to_path_buf();
        for p in &parts[..len] {
            candidate.push(p);
        }
        let rs_file = candidate.with_extension("rs");
        if rs_file.is_file() {
            return rel_posix(&rs_file, repo_root);
        }
        let mod_rs = candidate.join("mod.rs");
        if mod_rs.is_file() {
            return rel_posix(&mod_rs, repo_root);
        }
    }
    None
}

fn resolve_segments(
    segments: &[String],
    file_path: &Path,
    repo_root: &Path,
    crate_src: &Path,
) -> Option<String> {
    let parts: Vec<&str> = segments
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && *s != "*")
        .collect();
    if parts.is_empty() {
        return None;
    }
    match parts[0] {
        "crate" if crate_src.is_dir() => resolve_rust_path(&parts[1..], repo_root, crate_src),
        "self" => {
            let base = if is_module_root_file(file_path) {
                file_path.parent().unwrap_or(repo_root).to_path_buf()
            } else {
                file_path.with_extension("")
            };
            resolve_rust_path(&parts[1..], repo_root, &base)
        }
        "super" => {
            let mut ups = 0usize;
            while ups < parts.len() && parts[ups] == "super" {
                ups += 1;
            }
            if ups >= parts.len() {
                return None;
            }
            let mut dir = file_path.parent().unwrap_or(repo_root).to_path_buf();
            // For `foo/bar.rs`, `super` is `foo/` (0 extra parent hops).
            // For `foo/mod.rs`, `super` is the parent of `foo/` (1 hop per `super`).
            let extra_hops = if is_module_root_file(file_path) {
                ups
            } else {
                ups.saturating_sub(1)
            };
            for _ in 0..extra_hops {
                if let Some(p) = dir.parent() {
                    dir = p.to_path_buf();
                }
            }
            resolve_rust_path(&parts[ups..], repo_root, &dir)
        }
        _ => None,
    }
}

fn is_crate_or_module_qualified(leading_colon: bool, segments: &[String]) -> bool {
    if segments.len() < 2 {
        return false;
    }
    if leading_colon {
        return true;
    }
    let first = segments[0].as_str();
    matches!(first, "crate" | "super" | "self")
        || first.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
}

struct RustAstVisitor {
    items: Vec<CachedRustItem>,
    seen: HashSet<(CachedRustItemKind, Vec<String>)>,
}

impl RustAstVisitor {
    fn new() -> Self {
        Self { items: Vec::new(), seen: HashSet::new() }
    }

    fn record_item(&mut self, line: usize, kind: CachedRustItemKind, segments: Vec<String>) {
        if segments.is_empty() || segments.iter().any(String::is_empty) {
            return;
        }
        if self.seen.insert((kind.clone(), segments.clone())) {
            self.items.push(CachedRustItem { line: line.max(1), kind, segments });
        }
    }

    fn record_segments(&mut self, line: usize, segments: &[String]) {
        self.record_item(line, CachedRustItemKind::Path, segments.to_vec());
    }

    fn collect_use_tree(&mut self, tree: &UseTree, prefix: &mut Vec<String>, fallback_line: usize) {
        match tree {
            UseTree::Path(p) => {
                let line = p.ident.span().start().line.max(fallback_line);
                prefix.push(p.ident.to_string());
                self.collect_use_tree(&p.tree, prefix, line);
                prefix.pop();
            }
            UseTree::Name(n) => {
                let line = n.ident.span().start().line.max(fallback_line);
                let name = n.ident.to_string();
                if name == "self" {
                    self.record_segments(line, prefix);
                } else {
                    prefix.push(name);
                    self.record_segments(line, prefix);
                    prefix.pop();
                }
            }
            UseTree::Rename(r) => {
                let line = r.ident.span().start().line.max(fallback_line);
                let name = r.ident.to_string();
                if name == "self" {
                    self.record_segments(line, prefix);
                } else {
                    prefix.push(name);
                    self.record_segments(line, prefix);
                    prefix.pop();
                }
            }
            UseTree::Glob(g) => {
                let line = g.star_token.span.start().line.max(fallback_line);
                prefix.push("*".into());
                self.record_segments(line, prefix);
                prefix.pop();
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.collect_use_tree(item, prefix, fallback_line);
                }
            }
        }
    }

    fn record_syn_path(&mut self, path: &SynPath) {
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        if !is_crate_or_module_qualified(path.leading_colon.is_some(), &segments) {
            return;
        }
        let line = path.segments.first().map(|s| s.ident.span().start().line).unwrap_or(1);
        self.record_segments(line, &segments);
    }

    fn scan_token_stream(&mut self, stream: TokenStream) {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        let mut i = 0;
        while i < tokens.len() {
            if let TokenTree::Group(group) = &tokens[i] {
                if !matches!(group.delimiter(), Delimiter::None) || !group.stream().is_empty() {
                    self.scan_token_stream(group.stream());
                }
                i += 1;
                continue;
            }
            let mut leading_colon = false;
            let mut j = i;
            if j + 1 < tokens.len() && is_colon_pair(&tokens[j], &tokens[j + 1]) {
                leading_colon = true;
                j += 2;
            }
            if let Some(TokenTree::Ident(first_ident)) = tokens.get(j) {
                let line = first_ident.span().start().line;
                let mut segs = vec![first_ident.to_string()];
                j += 1;
                while j + 2 < tokens.len() && is_colon_pair(&tokens[j], &tokens[j + 1]) {
                    if let TokenTree::Ident(next_ident) = &tokens[j + 2] {
                        segs.push(next_ident.to_string());
                        j += 3;
                    } else {
                        break;
                    }
                }
                if is_crate_or_module_qualified(leading_colon, &segs) {
                    self.record_segments(line, &segs);
                    i = j;
                    continue;
                }
            }
            i += 1;
        }
    }
}

fn is_colon_pair(a: &TokenTree, b: &TokenTree) -> bool {
    matches!(
        (a, b),
        (TokenTree::Punct(pa), TokenTree::Punct(pb))
            if pa.as_char() == ':' && pb.as_char() == ':' && pa.spacing() == Spacing::Joint
    )
}

impl<'ast> Visit<'ast> for RustAstVisitor {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        let line = node.use_token.span.start().line;
        let mut prefix = Vec::new();
        self.collect_use_tree(&node.tree, &mut prefix, line);
        visit::visit_item_use(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if node.content.is_none() {
            let line = node.ident.span().start().line;
            self.record_item(line, CachedRustItemKind::ExternalMod, vec![node.ident.to_string()]);
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        let line = node.ident.span().start().line;
        self.record_item(line, CachedRustItemKind::ExternCrate, vec![node.ident.to_string()]);
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_path(&mut self, node: &'ast SynPath) {
        self.record_syn_path(node);
        visit::visit_path(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast Attribute) {
        if let syn::Meta::List(ref list) = node.meta {
            self.scan_token_stream(list.tokens.clone());
        }
        visit::visit_attribute(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.scan_token_stream(node.tokens.clone());
        visit::visit_macro(self, node);
    }
}

fn resolve_cached_items(
    items: &[CachedRustItem],
    file_path: &Path,
    repo_root: &Path,
) -> Vec<RustImportHit> {
    let crate_src = find_crate_src_dir(file_path, repo_root);
    let mut hits = Vec::with_capacity(items.len());
    let mut seen: HashSet<(String, Option<String>)> = HashSet::new();
    for item in items {
        let (raw, resolved) = match item.kind {
            CachedRustItemKind::Path => (
                item.segments.join("::"),
                resolve_segments(&item.segments, file_path, repo_root, &crate_src),
            ),
            CachedRustItemKind::ExternalMod => {
                let mod_name = item.segments[0].as_str();
                let resolved = if is_module_root_file(file_path) {
                    let base = file_path.parent().unwrap_or(repo_root);
                    resolve_rust_path(&[mod_name], repo_root, base)
                } else {
                    let sub_dir = file_path.with_extension("");
                    resolve_rust_path(&[mod_name], repo_root, &sub_dir).or_else(|| {
                        let base = file_path.parent().unwrap_or(repo_root);
                        resolve_rust_path(&[mod_name], repo_root, base)
                    })
                };
                (format!("mod {mod_name}"), resolved)
            }
            CachedRustItemKind::ExternCrate => (item.segments[0].clone(), None),
        };
        if !raw.is_empty() && seen.insert((raw.clone(), resolved.clone())) {
            hits.push(RustImportHit { line: item.line.max(1), raw, resolved_path: resolved });
        }
    }
    hits
}

fn fallback_regex_rust_imports(text: &str, file_path: &Path, repo_root: &Path) -> Vec<RustImportHit> {
    static USE_RE: OnceLock<Regex> = OnceLock::new();
    static MOD_RE: OnceLock<Regex> = OnceLock::new();
    let use_re = USE_RE.get_or_init(|| Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);").unwrap());
    let mod_re = MOD_RE.get_or_init(|| Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;").unwrap());
    let crate_src = find_crate_src_dir(file_path, repo_root);
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if let Some(caps) = use_re.captures(line) {
            let raw = caps[1].trim().to_string();
            let base = raw.split('{').next().unwrap_or(&raw).trim_end_matches(':');
            let segs: Vec<String> = base.split("::").map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
            let resolved = resolve_segments(&segs, file_path, repo_root, &crate_src);
            out.push(RustImportHit { line: line_no, raw, resolved_path: resolved });
        } else if let Some(caps) = mod_re.captures(line) {
            let mod_name = &caps[1];
            let base = file_path.parent().unwrap_or(repo_root);
            let resolved = resolve_rust_path(&[mod_name], repo_root, base);
            out.push(RustImportHit { line: line_no, raw: format!("mod {mod_name}"), resolved_path: resolved });
        }
    }
    out
}

/// Extract Rust imports using an optional unresolved AST parse cache; never caches fallback parses.
pub fn extract_rust_ast_imports_cached(
    file_path: &Path,
    repo_root: &Path,
    rel_path: &str,
    text: &str,
    cache: Option<&RustAstParseCache>,
) -> (Vec<RustImportHit>, Option<CachedRustFileEntry>, bool) {
    let content_sha256 = cache.map(|_| sha256_hex(text.as_bytes()));
    if let (Some(c), Some(hash)) = (cache, content_sha256.as_deref()) {
        if let Some(items) = c.lookup(rel_path, hash) {
            return (resolve_cached_items(items, file_path, repo_root), None, true);
        }
    }
    match syn::parse_file(text) {
        Ok(file) => {
            let mut visitor = RustAstVisitor::new();
            visitor.visit_file(&file);
            let hits = resolve_cached_items(&visitor.items, file_path, repo_root);
            let new_entry = content_sha256.map(|hash| CachedRustFileEntry {
                path: rel_path.to_string(),
                content_sha256: hash,
                items: visitor.items,
            });
            (hits, new_entry, false)
        }
        Err(_) => (fallback_regex_rust_imports(text, file_path, repo_root), None, false),
    }
}

/// Extract Rust imports and qualified module/crate references via `syn` AST parsing.
pub fn extract_rust_ast_imports(file_path: &Path, repo_root: &Path) -> Vec<RustImportHit> {
    let Ok(text) = fs::read_to_string(file_path) else {
        return Vec::new();
    };
    let rel = rel_posix(file_path, repo_root).unwrap_or_default();
    extract_rust_ast_imports_cached(file_path, repo_root, &rel, &text, None).0
}
