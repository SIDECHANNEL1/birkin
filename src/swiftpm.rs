//! SwiftPM manifest indexing (`Package.swift` and `Package@swift-*.swift`), c99name module
//! resolution, filesystem source-root probing, and unresolved-import safety net (Layer 2: `utils`).

use crate::glob::{fnmatch, CompiledGlobSet};
use crate::project_models::{ForbiddenImportRule, ProjectFinding};
use crate::swift_lex::{
    find_matching, is_kw, lex_swift, parse_labeled_args, single_string, split_top_level, step_depth,
    Token, TokenKind,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

pub use crate::swift_lex::parse_swift_raw_imports;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwiftTargetKind { Library, Executable, Test, Plugin, Macro, SystemLibrary, Binary }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftTarget {
    pub name: String,
    pub dir: Option<String>,
    pub kind: SwiftTargetKind,
    pub declared_deps: Vec<String>,
    pub manifest_rel: String,
    pub line: usize,
    pub(crate) has_explicit_path: bool,
    pub(crate) is_remote_binary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwiftManifestDiagKind {
    NonLiteralTargetName,
    NonLiteralTargetPath { target: String },
    PathEscapesRepo { target: String, raw_path: String },
    DuplicateTargetName { target: String, first_manifest: String, first_dir: String },
    UnresolvedTargetsExpr { ident: String },
    UnrecognizedTargetElement { expr: String },
    MalformedPackageCall,
    UnreadableManifest { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftManifestDiagnostic { pub manifest_rel: String, pub line: usize, pub kind: SwiftManifestDiagKind }

#[derive(Debug, Clone, Default)]
pub struct SwiftPackageIndex {
    targets: Vec<SwiftTarget>,
    by_module: BTreeMap<String, usize>,
    diagnostics: Vec<SwiftManifestDiagnostic>,
    local_dir_names: BTreeMap<String, String>,
    remote_package_names: BTreeSet<String>,
    manifest_dirs: BTreeSet<String>,
}

/// SwiftPM mangles `-` and spaces in target names to `_` for Swift module imports (`c99name`).
pub fn swift_c99_name(name: &str) -> String { name.replace(['-', ' '], "_") }

pub fn is_swift_manifest_filename(name: &str) -> bool {
    name == "Package.swift" || (name.starts_with("Package@swift-") && name.ends_with(".swift"))
}

pub fn has_swift_files(targets: &[PathBuf]) -> bool {
    targets.iter().any(|p| p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("swift")))
}

fn manifest_dir_of(manifest_rel: &str) -> String {
    Path::new(manifest_rel).parent().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default()
}

fn normalize_manifest_path(manifest_dir: &str, raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim().replace('\\', "/");
    if trimmed.is_empty() || trimmed.starts_with('/') { return None; }
    let mut segs: Vec<String> = if manifest_dir.is_empty() { Vec::new() } else {
        manifest_dir.split('/').filter(|s| !s.is_empty()).map(String::from).collect()
    };
    for comp in Path::new(&trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => { segs.pop()?; }
            Component::Normal(s) => segs.push(s.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(if segs.is_empty() { ".".into() } else { segs.join("/") })
}

fn strip_newlines(tokens: &[Token]) -> Vec<Token> {
    tokens.iter().filter(|t| t.kind != TokenKind::Newline).cloned().collect()
}

fn preview_tokens(tokens: &[Token]) -> String {
    let s: String = tokens.iter().take(6).map(|t| match &t.kind {
        TokenKind::Ident { text, .. } => text.as_str(),
        TokenKind::StringLiteral(s) => s.as_str(),
        TokenKind::Dot => ".", TokenKind::LParen => "(", TokenKind::RParen => ")", TokenKind::Colon => ":",
        _ => "…",
    }).collect();
    if s.is_empty() { "<expr>".into() } else { s }
}

fn parse_target_deps(tokens: &[Token]) -> Vec<String> {
    if tokens.len() < 2 || tokens[0].kind != TokenKind::LBracket || tokens.last().unwrap().kind != TokenKind::RBracket {
        return Vec::new();
    }
    let mut deps = Vec::new();
    for item in split_top_level(&tokens[1..tokens.len() - 1], &TokenKind::Comma) {
        if let Some(s) = single_string(item) { deps.push(s.to_string()); continue; }
        if item.len() >= 4 && item[0].kind == TokenKind::Dot && item[2].kind == TokenKind::LParen
            && matches!(&item[1].kind, TokenKind::Ident { text, .. } if matches!(text.as_str(), "target" | "byName"))
        {
            if let Some(end) = find_matching(item, 2, &TokenKind::LParen, &TokenKind::RParen) {
                for (lbl, val) in parse_labeled_args(&item[3..end]) {
                    if lbl == Some("name") { if let Some(s) = single_string(val) { deps.push(s.to_string()); } }
                }
            }
        }
    }
    deps
}

fn parse_remote_package_names(tokens: &[Token], out: &mut BTreeSet<String>) {
    if tokens.len() < 2 || tokens[0].kind != TokenKind::LBracket || tokens.last().unwrap().kind != TokenKind::RBracket { return; }
    for item in split_top_level(&tokens[1..tokens.len() - 1], &TokenKind::Comma) {
        if item.len() >= 3 && item[0].kind == TokenKind::Dot && item[2].kind == TokenKind::LParen
            && matches!(&item[1].kind, TokenKind::Ident { text, .. } if text == "package")
        {
            if let Some(end) = find_matching(item, 2, &TokenKind::LParen, &TokenKind::RParen) {
                let args = parse_labeled_args(&item[3..end]);
                if let Some(n) = args.iter().find(|(l, _)| *l == Some("name")).and_then(|(_, v)| single_string(v)) {
                    out.insert(n.to_string());
                } else if let Some(u) = args.iter().find(|(l, _)| *l == Some("url")).and_then(|(_, v)| single_string(v)) {
                    let tail = u.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                    let pkg = tail.strip_suffix(".git").unwrap_or(tail);
                    if !pkg.is_empty() { out.insert(pkg.to_string()); }
                }
            }
        }
    }
}

fn rhs_end_idx(clean: &[Token], mut start: usize) -> usize {
    while start < clean.len() && clean[start].kind == TokenKind::Newline { start += 1; }
    let (mut rp, mut rb, mut rc, mut end) = (0usize, 0usize, 0usize, start);
    while end < clean.len() {
        if rp == 0 && rb == 0 && rc == 0 {
            match &clean[end].kind {
                TokenKind::Semi | TokenKind::RBrace => break,
                TokenKind::Newline => {
                    let prev_cont = end > start && matches!(clean[end - 1].kind,
                        TokenKind::Plus | TokenKind::Eq | TokenKind::PlusEq | TokenKind::Dot | TokenKind::Comma);
                    let next_cont = clean[end + 1..].iter().find(|t| t.kind != TokenKind::Newline)
                        .is_some_and(|t| matches!(t.kind, TokenKind::Plus | TokenKind::Dot));
                    if !prev_cont && !next_cont { break; }
                }
                _ if end > start && is_kw(&clean[end], &["let", "var", "import", "func", "extension", "struct", "class", "enum"]) => break,
                _ => {}
            }
        }
        step_depth(&clean[end].kind, &mut rp, &mut rb, &mut rc);
        end += 1;
    }
    end
}

fn append_binding(bindings: &mut BTreeMap<String, Vec<Token>>, name: &str, line: usize, extra: &[Token]) {
    let entry = bindings.entry(name.to_string()).or_default();
    if !entry.is_empty() { entry.push(Token { kind: TokenKind::Plus, line }); }
    entry.extend(strip_newlines(extra));
}

fn wrap_append_expr(inner: &[Token], line: usize) -> Vec<Token> {
    let stripped = strip_newlines(inner);
    if let [(Some("contentsOf"), rhs)] = parse_labeled_args(&stripped).as_slice() {
        rhs.to_vec()
    } else {
        let mut wrapped = vec![Token { kind: TokenKind::LBracket, line }];
        wrapped.extend(stripped);
        wrapped.push(Token { kind: TokenKind::RBracket, line });
        wrapped
    }
}

fn pattern_matches_module_path(pat: &str, mod_name: &str, mod_c99: &str) -> bool {
    if !pat.contains('/') { return false; }
    for prefix in ["Sources", "Source", "src"] {
        if fnmatch(&format!("{prefix}/{mod_name}"), pat) || fnmatch(&format!("{prefix}/{mod_c99}"), pat) { return true; }
    }
    let segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
    let leaf = match segs.iter().position(|s| s.contains(['*', '?', '['])) {
        Some(idx) if idx > 0 => Some(segs[idx - 1]),
        None => segs.last().copied(),
        _ => None,
    };
    leaf.is_some_and(|l| !matches!(l, "Sources" | "Source" | "src" | "srcs" | "Tests" | "Plugins")
        && (fnmatch(mod_name, l) || fnmatch(mod_c99, l)))
}

impl SwiftPackageIndex {
    fn diag(&mut self, manifest_rel: &str, line: usize, kind: SwiftManifestDiagKind) {
        self.diagnostics.push(SwiftManifestDiagnostic { manifest_rel: manifest_rel.to_string(), line, kind });
    }

    fn insert_module_key(&mut self, key: String, idx: usize, target: &SwiftTarget) -> bool {
        if let Some(&prev_idx) = self.by_module.get(&key) {
            let prev = &self.targets[prev_idx];
            let same_pkg_versioned = prev.manifest_rel != target.manifest_rel
                && manifest_dir_of(&prev.manifest_rel) == manifest_dir_of(&target.manifest_rel)
                && prev.dir == target.dir;
            if !same_pkg_versioned {
                self.diag(&target.manifest_rel, target.line, SwiftManifestDiagKind::DuplicateTargetName {
                    target: target.name.clone(), first_manifest: prev.manifest_rel.clone(),
                    first_dir: prev.dir.clone().unwrap_or_else(|| "<none>".into()),
                });
            }
            return false;
        }
        self.by_module.insert(key, idx);
        true
    }

    fn push_target(&mut self, target: SwiftTarget) {
        let idx = self.targets.len();
        if !self.insert_module_key(target.name.clone(), idx, &target) { return; }
        let c99 = swift_c99_name(&target.name);
        if c99 != target.name && !self.insert_module_key(c99, idx, &target) {
            self.by_module.remove(&target.name);
            return;
        }
        self.targets.push(target);
    }

    fn parse_target_elem(
        &mut self, manifest_rel: &str, manifest_dir: &str, elem: &[Token],
        bindings: &BTreeMap<String, Vec<Token>>, visiting: &mut HashSet<String>,
    ) {
        if elem.is_empty() { return; }
        if let [Token { kind: TokenKind::Ident { text, .. }, line }] = elem {
            if let Some(bound) = bindings.get(text) {
                if visiting.insert(text.clone()) {
                    self.parse_target_elem(manifest_rel, manifest_dir, bound, bindings, visiting);
                    visiting.remove(text);
                }
            } else {
                self.diag(manifest_rel, *line, SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: text.clone() });
            }
            return;
        }
        let (ctor_idx, open_idx) = if elem.len() >= 3 && elem[0].kind == TokenKind::Dot && elem[2].kind == TokenKind::LParen { (1, 2) }
            else if elem.len() >= 4 && matches!(&elem[0].kind, TokenKind::Ident { text, .. } if text == "Target")
                && elem[1].kind == TokenKind::Dot && elem[3].kind == TokenKind::LParen { (2, 3) }
            else {
                self.diag(manifest_rel, elem[0].line, SwiftManifestDiagKind::UnrecognizedTargetElement { expr: preview_tokens(elem) });
                return;
            };
        let TokenKind::Ident { text: ctor_name, .. } = &elem[ctor_idx].kind else {
            self.diag(manifest_rel, elem[0].line, SwiftManifestDiagKind::UnrecognizedTargetElement { expr: preview_tokens(elem) });
            return;
        };
        let kind = match ctor_name.as_str() {
            "target" => SwiftTargetKind::Library, "executableTarget" => SwiftTargetKind::Executable,
            "testTarget" => SwiftTargetKind::Test, "plugin" => SwiftTargetKind::Plugin,
            "macro" => SwiftTargetKind::Macro, "systemLibrary" => SwiftTargetKind::SystemLibrary,
            "binaryTarget" => SwiftTargetKind::Binary,
            _ => {
                self.diag(manifest_rel, elem[ctor_idx].line, SwiftManifestDiagKind::UnrecognizedTargetElement { expr: format!(".{ctor_name}(...)") });
                return;
            }
        };
        let line = elem[ctor_idx].line;
        let Some(close_idx) = find_matching(elem, open_idx, &TokenKind::LParen, &TokenKind::RParen) else {
            self.diag(manifest_rel, line, SwiftManifestDiagKind::MalformedPackageCall); return;
        };
        let args = parse_labeled_args(&elem[open_idx + 1..close_idx]);
        let Some(name) = args.iter().find(|(l, _)| *l == Some("name")).and_then(|(_, v)| single_string(v)).map(str::to_string) else {
            self.diag(manifest_rel, line, SwiftManifestDiagKind::NonLiteralTargetName); return;
        };
        let has_url = args.iter().any(|(l, _)| *l == Some("url"));
        let path_arg = args.iter().find(|(l, _)| *l == Some("path")).map(|(_, v)| *v);
        let has_explicit_path = path_arg.is_some();
        let is_remote_binary = kind == SwiftTargetKind::Binary && has_url && !has_explicit_path;
        let dir = match path_arg {
            Some(toks) => match single_string(toks) {
                Some(raw_p) => normalize_manifest_path(manifest_dir, raw_p).or_else(|| {
                    self.diag(manifest_rel, line, SwiftManifestDiagKind::PathEscapesRepo { target: name.clone(), raw_path: raw_p.to_string() }); None
                }),
                None => { self.diag(manifest_rel, line, SwiftManifestDiagKind::NonLiteralTargetPath { target: name.clone() }); None }
            },
            None if is_remote_binary => None,
            None => {
                let prefix = match kind { SwiftTargetKind::Test => "Tests", SwiftTargetKind::Plugin => "Plugins", _ => "Sources" };
                normalize_manifest_path(manifest_dir, &format!("{prefix}/{name}"))
            }
        };
        let declared_deps = args.iter().find(|(l, _)| *l == Some("dependencies")).map(|(_, v)| parse_target_deps(v)).unwrap_or_default();
        self.push_target(SwiftTarget { name, dir, kind, declared_deps, manifest_rel: manifest_rel.to_string(), line, has_explicit_path, is_remote_binary });
    }

    fn eval_targets_expr(
        &mut self, manifest_rel: &str, manifest_dir: &str, expr: &[Token],
        bindings: &BTreeMap<String, Vec<Token>>, visiting: &mut HashSet<String>,
    ) {
        for term in split_top_level(expr, &TokenKind::Plus) {
            if term.is_empty() { continue; }
            if term.len() >= 2 && term[0].kind == TokenKind::LBracket && term.last().unwrap().kind == TokenKind::RBracket {
                for elem in split_top_level(&term[1..term.len() - 1], &TokenKind::Comma) {
                    self.parse_target_elem(manifest_rel, manifest_dir, elem, bindings, visiting);
                }
            } else if let [Token { kind: TokenKind::Ident { text, .. }, line }] = term {
                if let Some(bound) = bindings.get(text) {
                    if visiting.insert(text.clone()) {
                        self.eval_targets_expr(manifest_rel, manifest_dir, bound, bindings, visiting);
                        visiting.remove(text);
                    }
                } else {
                    self.diag(manifest_rel, *line, SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: text.clone() });
                }
            } else {
                self.diag(manifest_rel, term[0].line, SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: preview_tokens(term) });
            }
        }
    }

    /// Parse a single SwiftPM manifest source string at repo-relative path `manifest_rel`.
    pub fn parse_manifest(manifest_rel: &str, source: &str) -> Self {
        let mut index = Self::default();
        let mdir = manifest_dir_of(manifest_rel);
        index.manifest_dirs.insert(mdir.clone());
        let raw_tokens = lex_swift(source);
        let (mut clean, mut i) = (Vec::with_capacity(raw_tokens.len()), 0usize);
        while i < raw_tokens.len() {
            if matches!(raw_tokens[i].kind, TokenKind::HashIdent(_)) {
                while i < raw_tokens.len() && raw_tokens[i].kind != TokenKind::Newline { i += 1; }
            } else { clean.push(raw_tokens[i].clone()); }
            i += 1;
        }
        let (mut bindings, mut pkg_args, mut extra_targets) = (BTreeMap::<String, Vec<Token>>::new(), None, Vec::<Vec<Token>>::new());
        let (mut p, mut b, mut c, mut k) = (0usize, 0usize, 0usize, 0usize);
        while k < clean.len() {
            if p == 0 && b == 0 && c == 0 && is_kw(&clean[k], &["let", "var"]) {
                if let Some(TokenKind::Ident { text: var_name, .. }) = clean.get(k + 1).map(|t| &t.kind) {
                    let (mut lp, mut lb, mut lc, mut m) = (0usize, 0usize, 0usize, k + 2);
                    while m < clean.len() && !(lp == 0 && lb == 0 && lc == 0 && clean[m].kind == TokenKind::Eq) {
                        step_depth(&clean[m].kind, &mut lp, &mut lb, &mut lc); m += 1;
                    }
                    if m < clean.len() {
                        let rhs_end = rhs_end_idx(&clean, m + 1);
                        bindings.insert(var_name.clone(), strip_newlines(&clean[m + 1..rhs_end]));
                        k = m + 1; continue;
                    }
                }
            }
            if p == 0 && b == 0 && c == 0 {
                if let (Some(Token { kind: TokenKind::Ident { text: var_name, .. }, .. }), Some(op)) = (clean.get(k), clean.get(k + 1)) {
                    if op.kind == TokenKind::PlusEq {
                        let end = rhs_end_idx(&clean, k + 2);
                        append_binding(&mut bindings, var_name, op.line, &clean[k + 2..end]);
                    } else if op.kind == TokenKind::Dot && matches!(clean.get(k + 2).map(|t| &t.kind), Some(TokenKind::Ident { text, .. }) if text == "targets") {
                        if clean.get(k + 3).is_some_and(|t| matches!(t.kind, TokenKind::PlusEq | TokenKind::Eq)) {
                            let end = rhs_end_idx(&clean, k + 4);
                            extra_targets.push(strip_newlines(&clean[k + 4..end]));
                        } else if clean.get(k + 3).is_some_and(|t| t.kind == TokenKind::Dot)
                            && matches!(clean.get(k + 4).map(|t| &t.kind), Some(TokenKind::Ident { text, .. }) if text == "append")
                            && clean.get(k + 5).is_some_and(|t| t.kind == TokenKind::LParen)
                        {
                            if let Some(close) = find_matching(&clean, k + 5, &TokenKind::LParen, &TokenKind::RParen) {
                                extra_targets.push(wrap_append_expr(&clean[k + 6..close], op.line));
                            }
                        }
                    } else if op.kind == TokenKind::Dot
                        && matches!(clean.get(k + 2).map(|t| &t.kind), Some(TokenKind::Ident { text, .. }) if text == "append")
                        && clean.get(k + 3).is_some_and(|t| t.kind == TokenKind::LParen)
                    {
                        if let Some(close) = find_matching(&clean, k + 3, &TokenKind::LParen, &TokenKind::RParen) {
                            let wrapped = wrap_append_expr(&clean[k + 4..close], op.line);
                            append_binding(&mut bindings, var_name, op.line, &wrapped);
                        }
                    }
                }
            }
            if pkg_args.is_none() && is_kw(&clean[k], &["Package"]) && clean.get(k + 1).is_some_and(|t| t.kind == TokenKind::LParen) {
                if let Some(close) = find_matching(&clean, k + 1, &TokenKind::LParen, &TokenKind::RParen) {
                    pkg_args = Some(strip_newlines(&clean[k + 2..close]));
                } else { index.diag(manifest_rel, clean[k].line, SwiftManifestDiagKind::MalformedPackageCall); return index; }
            }
            step_depth(&clean[k].kind, &mut p, &mut b, &mut c); k += 1;
        }
        let Some(args_toks) = pkg_args else {
            index.diag(manifest_rel, 1, SwiftManifestDiagKind::MalformedPackageCall); return index;
        };
        let labeled = parse_labeled_args(&args_toks);
        if let Some((_, deps_expr)) = labeled.iter().find(|(l, _)| *l == Some("dependencies")) {
            parse_remote_package_names(deps_expr, &mut index.remote_package_names);
        }
        if let Some((_, targets_expr)) = labeled.iter().find(|(l, _)| *l == Some("targets")) {
            index.eval_targets_expr(manifest_rel, &mdir, targets_expr, &bindings, &mut HashSet::new());
        }
        for extra in extra_targets {
            index.eval_targets_expr(manifest_rel, &mdir, &extra, &bindings, &mut HashSet::new());
        }
        index
    }

    fn merge(&mut self, other: Self) {
        self.diagnostics.extend(other.diagnostics);
        self.remote_package_names.extend(other.remote_package_names);
        self.manifest_dirs.extend(other.manifest_dirs);
        for target in other.targets { self.push_target(target); }
    }

    fn resolve_dirs_and_source_roots(&mut self, resolved_root: &Path) {
        let mut extra_roots = BTreeSet::new();
        for target in &mut self.targets {
            if target.is_remote_binary { continue; }
            let mdir = manifest_dir_of(&target.manifest_rel);
            if target.has_explicit_path {
                if let Some(ref dir) = target.dir {
                    if !resolved_root.join(dir).is_dir() { target.dir = None; }
                    else if let Some(p) = Path::new(dir).parent().map(|x| x.to_string_lossy().replace('\\', "/")).filter(|s| !s.is_empty()) {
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
                        if resolved_root.join(&norm).is_dir() { found = Some(norm); break 'outer; }
                    }
                }
            }
            target.dir = found;
        }
        let mut scan_roots = BTreeSet::new();
        let mdirs: Vec<String> = if self.manifest_dirs.is_empty() { vec![String::new()] } else { self.manifest_dirs.iter().cloned().collect() };
        for mdir in &mdirs {
            for r in ["Sources", "Source", "src", "srcs"] {
                if let Some(norm) = normalize_manifest_path(mdir, r) { scan_roots.insert(norm); }
            }
            let dir_abs = if mdir.is_empty() { resolved_root.to_path_buf() } else { resolved_root.join(mdir) };
            if let Ok(entries) = fs::read_dir(dir_abs) {
                for entry in entries.filter_map(Result::ok).filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if matches!(name.as_str(), ".git" | ".birkin" | ".build" | ".swiftpm" | "target" | "node_modules" | "Tests" | "Test" | "Plugins" | "docs") { continue; }
                    if let Some(norm) = normalize_manifest_path(mdir, &name) { self.record_local_dir(&name, &norm); }
                }
            }
        }
        scan_roots.extend(extra_roots);
        for root_rel in scan_roots {
            let root_abs = resolved_root.join(&root_rel);
            if !root_abs.is_dir() { continue; }
            for entry in WalkDir::new(&root_abs).sort_by_file_name().into_iter()
                .filter_entry(|e| e.depth() == 0 || !e.file_name().to_str().is_some_and(|s| matches!(s, ".git" | ".build" | ".swiftpm" | ".birkin")))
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
    }

    fn record_local_dir(&mut self, dir_name: &str, rel_dir: &str) {
        self.local_dir_names.entry(dir_name.to_string()).or_insert_with(|| rel_dir.to_string());
        let c99 = swift_c99_name(dir_name);
        if c99 != dir_name { self.local_dir_names.entry(c99).or_insert_with(|| rel_dir.to_string()); }
    }

    /// Build merged index from pre-collected repository files and probe source directories on disk.
    pub fn from_files(resolved_root: &Path, files: &[PathBuf]) -> Self {
        let mut manifests: Vec<(String, PathBuf)> = files.iter()
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(is_swift_manifest_filename))
            .filter_map(|p| {
                let rel = p.strip_prefix(resolved_root).ok()?;
                let rel_s = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
                (!rel_s.split('/').any(|s| s == ".build" || s == ".swiftpm")).then_some((rel_s, p.clone()))
            }).collect();
        manifests.sort_by(|a, b| a.0.cmp(&b.0));
        let mut merged = Self::default();
        for (rel, path) in manifests {
            match fs::read_to_string(&path) {
                Ok(src) => merged.merge(Self::parse_manifest(&rel, &src)),
                Err(err) => { merged.manifest_dirs.insert(manifest_dir_of(&rel)); merged.diag(&rel, 1, SwiftManifestDiagKind::UnreadableManifest { reason: err.to_string() }); }
            }
        }
        merged.resolve_dirs_and_source_roots(resolved_root);
        merged
    }

    /// Walk `repo_root` deterministically for SwiftPM manifests (`Package.swift`, `Package@swift-*.swift`).
    pub fn discover(repo_root: &Path, excludes: &CompiledGlobSet) -> Self {
        let resolved = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let files: Vec<PathBuf> = WalkDir::new(&resolved).sort_by_file_name().into_iter().filter_entry(|e| {
            if e.depth() == 0 { return true; }
            let Ok(rel) = e.path().strip_prefix(&resolved) else { return false; };
            let rel_s = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
            if rel_s.split('/').any(|s| matches!(s, ".git" | ".build" | ".swiftpm")) || rel_s == ".birkin/cache" || rel_s.starts_with(".birkin/cache/") {
                return false;
            }
            if e.file_type().is_dir() { !excludes.is_match(&rel_s) && !excludes.is_match(&format!("{rel_s}/x")) } else { !excludes.is_match(&rel_s) }
        }).filter_map(Result::ok).filter(|e| e.file_type().is_file() && e.file_name().to_str().is_some_and(is_swift_manifest_filename)).map(|e| e.into_path()).collect();
        Self::from_files(&resolved, &files)
    }

    /// Shared SwiftPM index builder used across `check`, `check --files`, and `prove`.
    pub fn build_for_scan(resolved_root: &Path, targets: &[PathBuf], is_partial_files: bool, excludes: &CompiledGlobSet) -> Option<Self> {
        if !has_swift_files(targets) { return None; }
        Some(if is_partial_files { Self::discover(resolved_root, excludes) } else { Self::from_files(resolved_root, targets) })
    }

    pub fn module_dir(&self, module: &str) -> Option<&str> {
        let idx = self.by_module.get(module).or_else(|| self.by_module.get(&swift_c99_name(module)))?;
        self.targets.get(*idx).and_then(|t| t.dir.as_deref())
    }

    pub fn resolve_raw_import(&self, raw: &str) -> Option<String> {
        self.module_dir(raw.split('.').next()?.trim()).map(str::to_owned)
    }

    pub fn targets(&self) -> &[SwiftTarget] { &self.targets }
    pub fn diagnostics(&self) -> &[SwiftManifestDiagnostic] { &self.diagnostics }

    /// Convert manifest ambiguity diagnostics into `ProjectFinding`s (`rule`, `category`).
    pub fn ambiguity_findings(&self, rule: &str, category: &str) -> Vec<ProjectFinding> {
        self.diagnostics.iter().map(|d| {
            let (tag, msg) = match &d.kind {
                SwiftManifestDiagKind::NonLiteralTargetName => ("non_literal_target_name", format!("SwiftPM target in {}:{} uses a non-literal `name:` expression.", d.manifest_rel, d.line)),
                SwiftManifestDiagKind::NonLiteralTargetPath { target } => ("non_literal_target_path", format!("SwiftPM target '{target}' in {}:{} uses a non-literal `path:` expression.", d.manifest_rel, d.line)),
                SwiftManifestDiagKind::PathEscapesRepo { target, raw_path } => ("path_escapes_repo", format!("SwiftPM target '{target}' in {}:{} specifies invalid path '{raw_path}' outside repository root.", d.manifest_rel, d.line)),
                SwiftManifestDiagKind::DuplicateTargetName { target, first_manifest, first_dir } => ("duplicate_target_name", format!("Duplicate SwiftPM target '{target}' in {}:{} (previously defined in {first_manifest} at {first_dir}).", d.manifest_rel, d.line)),
                SwiftManifestDiagKind::UnresolvedTargetsExpr { ident } => ("unresolved_targets_expr", format!("SwiftPM `targets:` expression '{ident}' in {}:{} cannot be resolved statically.", d.manifest_rel, d.line)),
                SwiftManifestDiagKind::UnrecognizedTargetElement { expr } => ("unrecognized_target_element", format!("SwiftPM target element '{expr}' in {}:{} is not a recognized Target constructor.", d.manifest_rel, d.line)),
                SwiftManifestDiagKind::MalformedPackageCall => ("malformed_package_call", format!("SwiftPM manifest {}:{} has a malformed or missing `Package(...)` declaration.", d.manifest_rel, d.line)),
                SwiftManifestDiagKind::UnreadableManifest { reason } => ("unreadable_manifest", format!("SwiftPM manifest {} could not be read as UTF-8: {reason}.", d.manifest_rel)),
            };
            ProjectFinding {
                rule: rule.to_string(), category: category.to_string(), severity: "error".into(),
                file: Some(d.manifest_rel.clone()), line: Some(d.line), message: msg,
                remediation: "Use literal string names and repo-relative paths inside `Package(targets: [...])` so Birkin can resolve targets deterministically without running `swift`.".into(),
                details: BTreeMap::from([("diagnostic".into(), json!(tag))]),
            }
        }).collect()
    }

    fn target_for_file(&self, file_rel: &str) -> Option<&SwiftTarget> {
        self.targets.iter().filter_map(|t| {
            let d = t.dir.as_deref()?;
            (file_rel == d || file_rel.strip_prefix(d).is_some_and(|r| r.starts_with('/'))).then_some((d.len(), t))
        }).max_by_key(|(len, _)| *len).map(|(_, t)| t)
    }

    /// Safety net for unresolved Swift imports (`resolved_path == None`) when architecture rules are active.
    pub fn unresolved_import_finding(
        &self, file_rel: &str, line: usize, raw: &str,
        active_forbidden: &[(&ForbiddenImportRule, &CompiledGlobSet)], rule: &str, category: &str,
    ) -> Option<ProjectFinding> {
        let mod_name = raw.split('.').next().unwrap_or(raw).trim();
        let mod_c99 = swift_c99_name(mod_name);
        let dir_hit = self.local_dir_names.get(mod_name).or_else(|| self.local_dir_names.get(&mod_c99)).map(String::as_str);
        let unmapped_target = self.targets.iter().any(|t| !t.is_remote_binary && t.dir.is_none()
            && (t.name == mod_name || swift_c99_name(&t.name) == mod_c99));
        let declared_dep_missing = self.target_for_file(file_rel).is_some_and(|src| {
            src.declared_deps.iter().any(|dep| (dep == mod_name || swift_c99_name(dep) == mod_c99)
                && !self.remote_package_names.contains(dep) && self.module_dir(dep).is_none())
        });
        let forbidden_match = active_forbidden.iter().any(|(frule, forbid_set)| {
            forbid_set.is_match(raw) || forbid_set.is_match(mod_name) || forbid_set.is_match(&mod_c99)
                || ["Sources", "Source", "src"].iter().any(|p| forbid_set.is_match(&format!("{p}/{mod_name}")) || forbid_set.is_match(&format!("{p}/{mod_c99}")))
                || frule.forbid_patterns.iter().any(|p| pattern_matches_module_path(p, mod_name, &mod_c99))
        });
        let reason = if let Some(d) = dir_hit { format!("local directory '{d}' matches module '{mod_name}'") }
            else if unmapped_target { format!("declared SwiftPM target '{mod_name}' has no resolvable directory") }
            else if declared_dep_missing { format!("'{mod_name}' is a declared target dependency not present in the SwiftPM index") }
            else if forbidden_match { format!("module '{mod_name}' matches a forbidden_imports rule") }
            else { return None; };
        Some(ProjectFinding {
            rule: rule.to_string(), category: category.to_string(), severity: "error".into(),
            file: Some(file_rel.to_string()), line: Some(line),
            message: format!("Unresolved Swift import `{raw}` in {file_rel}:{line} ({reason})."),
            remediation: "Ensure the target is declared with literal name/path in Package.swift (or Package@swift-*.swift) and its source directory exists on disk.".into(),
            details: BTreeMap::from([("import".into(), json!(raw)), ("reason".into(), json!(reason))]),
        })
    }
}
