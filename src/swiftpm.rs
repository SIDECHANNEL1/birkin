//! SwiftPM `Package.swift` target indexing, unified Swift lexical/import extraction,
//! and shared architecture vacuity finding builder (Layer 2: `utils`).

use crate::glob::CompiledGlobSet;
use crate::project_models::{ProjectFinding, ProjectSpec};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwiftManifestDiagKind {
    NonLiteralTargetName,
    NonLiteralTargetPath { target: String },
    PathEscapesRepo { target: String, raw_path: String },
    DuplicateTargetName { target: String, first_manifest: String, first_dir: String },
    UnresolvedTargetsExpr { ident: String },
    MalformedPackageCall,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftManifestDiagnostic { pub manifest_rel: String, pub line: usize, pub kind: SwiftManifestDiagKind }

#[derive(Debug, Clone, Default)]
pub struct SwiftPackageIndex {
    targets: Vec<SwiftTarget>,
    by_module: BTreeMap<String, usize>,
    diagnostics: Vec<SwiftManifestDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident { text: String, backticked: bool },
    HashIdent(String),
    StringLiteral(String),
    InterpolatedString,
    LParen, RParen, LBracket, RBracket, LBrace, RBrace,
    Comma, Colon, Semi, Dot, Plus, PlusEq, Eq, At, Newline, Other,
}

#[derive(Debug, Clone)]
struct Token { kind: TokenKind, line: usize }

enum LexMode {
    Code,
    String { multiline: bool, hashes: usize, has_interp: bool, buf: String, start_line: usize },
    InterpCode { paren_depth: usize },
}

fn is_ident_start(c: char) -> bool { c.is_ascii_alphabetic() || c == '_' }
fn is_ident_cont(c: char) -> bool { c.is_ascii_alphanumeric() || c == '_' }

fn step_depth(kind: &TokenKind, p: &mut usize, b: &mut usize, c: &mut usize) {
    match kind {
        TokenKind::LParen => *p += 1,
        TokenKind::RParen => *p = p.saturating_sub(1),
        TokenKind::LBracket => *b += 1,
        TokenKind::RBracket => *b = b.saturating_sub(1),
        TokenKind::LBrace => *c += 1,
        TokenKind::RBrace => *c = c.saturating_sub(1),
        _ => {}
    }
}

fn lex_swift(source: &str) -> Vec<Token> {
    let chars: Vec<char> = source.chars().collect();
    let (n, mut i, mut line, mut tokens, mut stack) = (chars.len(), 0usize, 1usize, Vec::new(), vec![LexMode::Code]);
    while i < n {
        let in_interp = matches!(stack.last(), Some(LexMode::InterpCode { .. }));
        match stack.last_mut().unwrap() {
            LexMode::String { multiline, hashes, has_interp, buf, start_line } => {
                let (q_len, h) = (if *multiline { 3 } else { 1 }, *hashes);
                if chars[i] == '\\' && (0..h).all(|k| chars.get(i + 1 + k) == Some(&'#')) {
                    let mut after = i + 1 + h;
                    if chars.get(after) == Some(&'(') {
                        *has_interp = true; i = after + 1; stack.push(LexMode::InterpCode { paren_depth: 1 }); continue;
                    }
                    if let Some(&esc) = chars.get(after) {
                        match esc {
                            'n' => buf.push('\n'), 'r' => buf.push('\r'), 't' => buf.push('\t'), '0' => buf.push('\0'),
                            '\n' => line += 1,
                            '\r' => { if chars.get(after + 1) == Some(&'\n') { after += 1; } line += 1; }
                            other => buf.push(other),
                        }
                        i = after + 1; continue;
                    }
                }
                if (0..q_len).all(|k| chars.get(i + k) == Some(&'"')) && (0..h).all(|k| chars.get(i + q_len + k) == Some(&'#')) {
                    let kind = if *has_interp { TokenKind::InterpolatedString } else { TokenKind::StringLiteral(std::mem::take(buf)) };
                    let sl = *start_line;
                    i += q_len + h; stack.pop();
                    if matches!(stack.last(), Some(LexMode::Code)) { tokens.push(Token { kind, line: sl }); }
                    continue;
                }
                let ch = chars[i];
                if ch == '\n' || (!*multiline && ch == '\r') { line += 1; }
                buf.push(ch); i += 1;
            }
            LexMode::Code | LexMode::InterpCode { .. } => {
                let ch = chars[i];
                if ch == '\n' || ch == '\r' {
                    if ch == '\r' && chars.get(i + 1) == Some(&'\n') { i += 1; }
                    line += 1;
                    if !in_interp { tokens.push(Token { kind: TokenKind::Newline, line: line - 1 }); }
                    i += 1;
                } else if ch.is_whitespace() {
                    i += 1;
                } else if ch == '/' && chars.get(i + 1) == Some(&'/') {
                    i += 2;
                    while i < n && chars[i] != '\n' && chars[i] != '\r' { i += 1; }
                } else if ch == '/' && chars.get(i + 1) == Some(&'*') {
                    i += 2;
                    let (mut depth, mut saw_nl) = (1usize, false);
                    while i < n && depth > 0 {
                        if chars[i] == '/' && chars.get(i + 1) == Some(&'*') { depth += 1; i += 2; }
                        else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') { depth -= 1; i += 2; }
                        else { if chars[i] == '\n' { line += 1; saw_nl = true; } i += 1; }
                    }
                    if saw_nl && !in_interp { tokens.push(Token { kind: TokenKind::Newline, line }); }
                } else if ch == '#' {
                    let mut h = 0usize;
                    while chars.get(i + h) == Some(&'#') { h += 1; }
                    let after = i + h;
                    if chars.get(after) == Some(&'"') {
                        let multiline = (0..3).all(|k| chars.get(after + k) == Some(&'"'));
                        i = after + if multiline { 3 } else { 1 };
                        stack.push(LexMode::String { multiline, hashes: h, has_interp: false, buf: String::new(), start_line: line });
                    } else if chars.get(after) == Some(&'/') {
                        i = after + 1;
                        while i < n {
                            if chars[i] == '\n' { line += 1; }
                            else if chars[i] == '/' && (0..h).all(|k| chars.get(i + 1 + k) == Some(&'#')) { i += 1 + h; break; }
                            i += 1;
                        }
                    } else if h == 1 && chars.get(after).is_some_and(|&c| is_ident_start(c)) {
                        let mut end = after + 1;
                        while end < n && is_ident_cont(chars[end]) { end += 1; }
                        if !in_interp { tokens.push(Token { kind: TokenKind::HashIdent(chars[i..end].iter().collect()), line }); }
                        i = end;
                    } else {
                        if !in_interp { tokens.push(Token { kind: TokenKind::Other, line }); }
                        i += 1;
                    }
                } else if ch == '"' {
                    let multiline = (0..3).all(|k| chars.get(i + k) == Some(&'"'));
                    i += if multiline { 3 } else { 1 };
                    stack.push(LexMode::String { multiline, hashes: 0, has_interp: false, buf: String::new(), start_line: line });
                } else if ch == '`' {
                    let mut end = i + 1;
                    while end < n && is_ident_cont(chars[end]) { end += 1; }
                    if end > i + 1 && chars.get(end) == Some(&'`') {
                        if !in_interp { tokens.push(Token { kind: TokenKind::Ident { text: chars[i + 1..end].iter().collect(), backticked: true }, line }); }
                        i = end + 1;
                    } else { i += 1; }
                } else if is_ident_start(ch) {
                    let mut end = i + 1;
                    while end < n && is_ident_cont(chars[end]) { end += 1; }
                    if !in_interp { tokens.push(Token { kind: TokenKind::Ident { text: chars[i..end].iter().collect(), backticked: false }, line }); }
                    i = end;
                } else if in_interp {
                    if let Some(LexMode::InterpCode { paren_depth }) = stack.last_mut() {
                        if ch == '(' { *paren_depth += 1; }
                        else if ch == ')' { *paren_depth -= 1; if *paren_depth == 0 { stack.pop(); } }
                    }
                    i += 1;
                } else {
                    let kind = match ch {
                        '(' => TokenKind::LParen, ')' => TokenKind::RParen, '[' => TokenKind::LBracket, ']' => TokenKind::RBracket,
                        '{' => TokenKind::LBrace, '}' => TokenKind::RBrace, ',' => TokenKind::Comma, ':' => TokenKind::Colon,
                        ';' => TokenKind::Semi, '.' => TokenKind::Dot,
                        '+' if chars.get(i + 1) == Some(&'=') => { i += 1; TokenKind::PlusEq }
                        '+' => TokenKind::Plus, '=' => TokenKind::Eq, '@' => TokenKind::At, _ => TokenKind::Other,
                    };
                    tokens.push(Token { kind, line }); i += 1;
                }
            }
        }
    }
    if let Some(LexMode::String { start_line, .. }) = stack.into_iter().find(|m| matches!(m, LexMode::String { .. })) {
        tokens.push(Token { kind: TokenKind::InterpolatedString, line: start_line });
    }
    tokens
}

fn is_kw(tok: &Token, words: &[&str]) -> bool {
    matches!(&tok.kind, TokenKind::Ident { text, backticked: false } if words.contains(&text.as_str()))
}

/// Extract unresolved `(line, raw_module_path)` pairs from `.swift` source text.
pub fn parse_swift_raw_imports(text: &str) -> Vec<(usize, String)> {
    let tokens = lex_swift(text);
    let (mut out, mut i, n) = (Vec::new(), 0usize, tokens.len());
    while i < n {
        while i < n && matches!(tokens[i].kind, TokenKind::Newline | TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace) { i += 1; }
        if i >= n { break; }
        if matches!(tokens[i].kind, TokenKind::HashIdent(_)) {
            while i < n && !matches!(tokens[i].kind, TokenKind::Newline | TokenKind::Semi) { i += 1; }
            continue;
        }
        let mut broken = false;
        loop {
            if i < n && tokens[i].kind == TokenKind::At {
                i += 1;
                if i < n && matches!(tokens[i].kind, TokenKind::Ident { .. }) {
                    i += 1;
                    if i < n && tokens[i].kind == TokenKind::LParen {
                        if let Some(close) = find_matching(&tokens, i, &TokenKind::LParen, &TokenKind::RParen) { i = close + 1; } else { i = n; }
                    }
                    while i < n && tokens[i].kind == TokenKind::Newline { i += 1; }
                    continue;
                }
                broken = true; break;
            }
            if i < n && is_kw(&tokens[i], &["public", "package", "internal", "fileprivate", "private"]) { i += 1; continue; }
            break;
        }
        if !broken && i < n && is_kw(&tokens[i], &["import"]) {
            let import_line = tokens[i].line;
            i += 1;
            if i + 1 < n && is_kw(&tokens[i], &["typealias", "struct", "class", "enum", "protocol", "actor", "func", "var", "let"])
                && matches!(tokens[i + 1].kind, TokenKind::Ident { .. }) { i += 1; }
            if let Some(TokenKind::Ident { text: first, .. }) = tokens.get(i).map(|t| &t.kind) {
                let mut path = first.clone();
                i += 1;
                while i + 1 < n && tokens[i].kind == TokenKind::Dot {
                    if let TokenKind::Ident { text: seg, .. } = &tokens[i + 1].kind { path.push('.'); path.push_str(seg); i += 2; } else { break; }
                }
                out.push((import_line, path));
            }
        }
        let (mut p, mut b, mut c) = (0usize, 0usize, 0usize);
        while i < n {
            if p == 0 && b == 0 && c == 0 && matches!(tokens[i].kind, TokenKind::Newline | TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace) {
                i += 1; break;
            }
            step_depth(&tokens[i].kind, &mut p, &mut b, &mut c); i += 1;
        }
    }
    out
}

fn find_matching(tokens: &[Token], open_idx: usize, open: &TokenKind, close: &TokenKind) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if &tok.kind == open { depth += 1; } else if &tok.kind == close { depth -= 1; if depth == 0 { return Some(idx); } }
    }
    None
}

fn split_top_level<'a>(tokens: &'a [Token], sep: &TokenKind) -> Vec<&'a [Token]> {
    let (mut parts, mut p, mut b, mut c, mut start) = (Vec::new(), 0usize, 0usize, 0usize, 0usize);
    for (idx, tok) in tokens.iter().enumerate() {
        if p == 0 && b == 0 && c == 0 && &tok.kind == sep { parts.push(&tokens[start..idx]); start = idx + 1; continue; }
        step_depth(&tok.kind, &mut p, &mut b, &mut c);
    }
    parts.push(&tokens[start..]); parts
}

fn parse_labeled_args(tokens: &[Token]) -> Vec<(Option<&str>, &[Token])> {
    split_top_level(tokens, &TokenKind::Comma).into_iter().filter(|p| !p.is_empty()).map(|part| {
        if part.len() >= 2 && part[1].kind == TokenKind::Colon {
            if let TokenKind::Ident { text, .. } = &part[0].kind { return (Some(text.as_str()), &part[2..]); }
        }
        (None, part)
    }).collect()
}

fn single_string(tokens: &[Token]) -> Option<&str> {
    match tokens { [Token { kind: TokenKind::StringLiteral(s), .. }] => Some(s.as_str()), _ => None }
}

fn normalize_manifest_path(manifest_dir: &str, raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim().replace('\\', "/");
    if trimmed.is_empty() || trimmed.starts_with('/') { return None; }
    let mut segs: Vec<String> = if manifest_dir.is_empty() { Vec::new() } else { manifest_dir.split('/').map(String::from).collect() };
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

fn parse_target_deps(tokens: &[Token]) -> Vec<String> {
    if tokens.len() < 2 || tokens[0].kind != TokenKind::LBracket || tokens.last().unwrap().kind != TokenKind::RBracket { return Vec::new(); }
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

fn rhs_end_idx(clean: &[Token], start: usize) -> usize {
    let (mut rp, mut rb, mut rc, mut end) = (0usize, 0usize, 0usize, start);
    while end < clean.len() {
        if rp == 0 && rb == 0 && rc == 0 {
            if clean[end].kind == TokenKind::Semi || (end > start && is_kw(&clean[end], &["let", "var", "import", "func"])) { break; }
            if end > start && matches!(clean[end].kind, TokenKind::Ident { .. })
                && matches!(clean.get(end + 1).map(|t| &t.kind), Some(TokenKind::PlusEq | TokenKind::Dot))
                && clean.get(end - 1).is_none_or(|t| t.kind != TokenKind::Plus) { break; }
        }
        step_depth(&clean[end].kind, &mut rp, &mut rb, &mut rc); end += 1;
    }
    end
}

fn append_binding(bindings: &mut BTreeMap<String, Vec<Token>>, name: &str, line: usize, extra: &[Token]) {
    let entry = bindings.entry(name.to_string()).or_default();
    if !entry.is_empty() { entry.push(Token { kind: TokenKind::Plus, line }); }
    entry.extend_from_slice(extra);
}

impl SwiftPackageIndex {
    fn diag(&mut self, manifest_rel: &str, line: usize, kind: SwiftManifestDiagKind) {
        self.diagnostics.push(SwiftManifestDiagnostic { manifest_rel: manifest_rel.to_string(), line, kind });
    }

    fn push_target(&mut self, target: SwiftTarget) {
        if let Some(&prev_idx) = self.by_module.get(&target.name) {
            let prev = &self.targets[prev_idx];
            let kind = SwiftManifestDiagKind::DuplicateTargetName {
                target: target.name, first_manifest: prev.manifest_rel.clone(), first_dir: prev.dir.clone().unwrap_or_else(|| "<none>".into()),
            };
            self.diag(&target.manifest_rel, target.line, kind);
            return;
        }
        self.by_module.insert(target.name.clone(), self.targets.len());
        self.targets.push(target);
    }

    fn parse_target_elem(&mut self, manifest_rel: &str, manifest_dir: &str, elem: &[Token]) {
        let (ctor_idx, open_idx) = if elem.len() >= 3 && elem[0].kind == TokenKind::Dot && elem[2].kind == TokenKind::LParen { (1, 2) }
            else if elem.len() >= 4 && matches!(&elem[0].kind, TokenKind::Ident { text, .. } if text == "Target") && elem[1].kind == TokenKind::Dot && elem[3].kind == TokenKind::LParen { (2, 3) }
            else { return; };
        let TokenKind::Ident { text: ctor_name, .. } = &elem[ctor_idx].kind else { return; };
        let kind = match ctor_name.as_str() {
            "target" => SwiftTargetKind::Library, "executableTarget" => SwiftTargetKind::Executable,
            "testTarget" => SwiftTargetKind::Test, "plugin" => SwiftTargetKind::Plugin,
            "macro" => SwiftTargetKind::Macro, "systemLibrary" => SwiftTargetKind::SystemLibrary,
            "binaryTarget" => SwiftTargetKind::Binary, _ => return,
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
        let dir = match args.iter().find(|(l, _)| *l == Some("path")).map(|(_, v)| *v) {
            Some(toks) => match single_string(toks) {
                Some(raw_p) => normalize_manifest_path(manifest_dir, raw_p).or_else(|| {
                    self.diag(manifest_rel, line, SwiftManifestDiagKind::PathEscapesRepo { target: name.clone(), raw_path: raw_p.to_string() }); None
                }),
                None => { self.diag(manifest_rel, line, SwiftManifestDiagKind::NonLiteralTargetPath { target: name.clone() }); None }
            },
            None if kind == SwiftTargetKind::Binary && has_url => None,
            None => {
                let prefix = match kind { SwiftTargetKind::Test => "Tests", SwiftTargetKind::Plugin => "Plugins", _ => "Sources" };
                normalize_manifest_path(manifest_dir, &format!("{prefix}/{name}"))
            }
        };
        let declared_deps = args.iter().find(|(l, _)| *l == Some("dependencies")).map(|(_, v)| parse_target_deps(v)).unwrap_or_default();
        self.push_target(SwiftTarget { name, dir, kind, declared_deps, manifest_rel: manifest_rel.to_string(), line });
    }

    fn eval_targets_expr(
        &mut self, manifest_rel: &str, manifest_dir: &str, expr: &[Token],
        bindings: &BTreeMap<String, Vec<Token>>, visiting: &mut HashSet<String>,
    ) {
        for term in split_top_level(expr, &TokenKind::Plus) {
            if term.is_empty() { continue; }
            if term.len() >= 2 && term[0].kind == TokenKind::LBracket && term.last().unwrap().kind == TokenKind::RBracket {
                for elem in split_top_level(&term[1..term.len() - 1], &TokenKind::Comma) {
                    self.parse_target_elem(manifest_rel, manifest_dir, elem);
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
                self.diag(manifest_rel, term[0].line, SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: "<expr>".into() });
            }
        }
    }

    /// Parse a single `Package.swift` source string at repo-relative path `manifest_rel`.
    pub fn parse_manifest(manifest_rel: &str, source: &str) -> Self {
        let mut index = Self::default();
        let raw_tokens = lex_swift(source);
        let (mut clean, mut i) = (Vec::with_capacity(raw_tokens.len()), 0usize);
        while i < raw_tokens.len() {
            if matches!(raw_tokens[i].kind, TokenKind::HashIdent(_)) {
                while i < raw_tokens.len() && raw_tokens[i].kind != TokenKind::Newline { i += 1; }
            } else if raw_tokens[i].kind != TokenKind::Newline { clean.push(raw_tokens[i].clone()); }
            i += 1;
        }
        let (mut bindings, mut pkg_args) = (BTreeMap::<String, Vec<Token>>::new(), None);
        let (mut p, mut b, mut c, mut k) = (0usize, 0usize, 0usize, 0usize);
        while k < clean.len() {
            if p == 0 && b == 0 && c == 0 && is_kw(&clean[k], &["let", "var"]) {
                if let Some(TokenKind::Ident { text: var_name, .. }) = clean.get(k + 1).map(|t| &t.kind) {
                    let (mut lp, mut lb, mut m) = (0usize, 0usize, k + 2);
                    while m < clean.len() && !(lp == 0 && lb == 0 && clean[m].kind == TokenKind::Eq) {
                        step_depth(&clean[m].kind, &mut lp, &mut lb, &mut 0); m += 1;
                    }
                    if m < clean.len() {
                        let rhs_end = rhs_end_idx(&clean, m + 1);
                        bindings.insert(var_name.clone(), clean[m + 1..rhs_end].to_vec());
                        k = m + 1; continue;
                    }
                }
            }
            if p == 0 && b == 0 && c == 0 {
                if let (Some(Token { kind: TokenKind::Ident { text: var_name, .. }, .. }), Some(op)) = (clean.get(k), clean.get(k + 1)) {
                    if op.kind == TokenKind::PlusEq {
                        let end = rhs_end_idx(&clean, k + 2);
                        append_binding(&mut bindings, var_name, op.line, &clean[k + 2..end]);
                    } else if op.kind == TokenKind::Dot && matches!(clean.get(k + 2).map(|t| &t.kind), Some(TokenKind::Ident { text, .. }) if text == "append")
                        && clean.get(k + 3).is_some_and(|t| t.kind == TokenKind::LParen)
                    {
                        if let Some(close) = find_matching(&clean, k + 3, &TokenKind::LParen, &TokenKind::RParen) {
                            let inner = &clean[k + 4..close];
                            if let [(Some("contentsOf"), rhs)] = parse_labeled_args(inner).as_slice() {
                                append_binding(&mut bindings, var_name, op.line, rhs);
                            } else {
                                let mut wrapped = vec![Token { kind: TokenKind::LBracket, line: op.line }];
                                wrapped.extend_from_slice(inner);
                                wrapped.push(Token { kind: TokenKind::RBracket, line: op.line });
                                append_binding(&mut bindings, var_name, op.line, &wrapped);
                            }
                        }
                    }
                }
            }
            if pkg_args.is_none() && is_kw(&clean[k], &["Package"]) && clean.get(k + 1).is_some_and(|t| t.kind == TokenKind::LParen) {
                if let Some(close) = find_matching(&clean, k + 1, &TokenKind::LParen, &TokenKind::RParen) {
                    pkg_args = Some(clean[k + 2..close].to_vec());
                } else { index.diag(manifest_rel, clean[k].line, SwiftManifestDiagKind::MalformedPackageCall); return index; }
            }
            step_depth(&clean[k].kind, &mut p, &mut b, &mut c); k += 1;
        }
        let Some(args_toks) = pkg_args else {
            index.diag(manifest_rel, 1, SwiftManifestDiagKind::MalformedPackageCall); return index;
        };
        let manifest_dir = Path::new(manifest_rel).parent().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default();
        if let Some((_, targets_expr)) = parse_labeled_args(&args_toks).into_iter().find(|(l, _)| *l == Some("targets")) {
            index.eval_targets_expr(manifest_rel, &manifest_dir, targets_expr, &bindings, &mut HashSet::new());
        }
        index
    }

    fn merge(&mut self, other: Self) {
        self.diagnostics.extend(other.diagnostics);
        for target in other.targets { self.push_target(target); }
    }

    /// Build merged index from pre-collected repository files.
    pub fn from_files(resolved_root: &Path, files: &[PathBuf]) -> Self {
        let mut manifests: Vec<(String, PathBuf)> = files.iter()
            .filter(|p| p.file_name().and_then(|n| n.to_str()) == Some("Package.swift"))
            .filter_map(|p| {
                let rel = p.strip_prefix(resolved_root).ok()?;
                let rel_s = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
                (!rel_s.split('/').any(|s| s == ".build" || s == ".swiftpm")).then_some((rel_s, p.clone()))
            }).collect();
        manifests.sort_by(|a, b| a.0.cmp(&b.0));
        let mut merged = Self::default();
        for (rel, path) in manifests {
            if let Ok(src) = fs::read_to_string(&path) { merged.merge(Self::parse_manifest(&rel, &src)); }
        }
        merged
    }

    /// Walk `repo_root` deterministically for `Package.swift` manifests.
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
        }).filter_map(Result::ok).filter(|e| e.file_type().is_file() && e.file_name().to_str() == Some("Package.swift")).map(|e| e.into_path()).collect();
        Self::from_files(&resolved, &files)
    }

    pub fn module_dir(&self, module: &str) -> Option<&str> {
        self.by_module.get(module).and_then(|&idx| self.targets.get(idx)).and_then(|t| t.dir.as_deref())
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
                SwiftManifestDiagKind::MalformedPackageCall => ("malformed_package_call", format!("SwiftPM manifest {}:{} has a malformed or missing `Package(...)` declaration.", d.manifest_rel, d.line)),
            };
            ProjectFinding {
                rule: rule.to_string(), category: category.to_string(), severity: "error".into(),
                file: Some(d.manifest_rel.clone()), line: Some(d.line), message: msg,
                remediation: "Use literal string names and repo-relative paths inside `Package(targets: [...])` so Birkin can resolve targets deterministically without running `swift`.".into(),
                details: BTreeMap::from([("diagnostic".into(), json!(tag))]),
            }
        }).collect()
    }
}

/// Shared builder for `PROOF_ARCH_NO_EDGES` keeping `deterministic.rs` and `prove/mod.rs` under 600 lines.
pub fn maybe_arch_no_edges_finding(
    spec: &ProjectSpec,
    layered_code_files: usize,
    resolved_layer_edges: usize,
    total_import_edges: usize,
    category: &str,
) -> Option<ProjectFinding> {
    let n_layers = spec.architecture.layers.len();
    if n_layers == 0 {
        return None;
    }
    let vacuous = layered_code_files == 0 || (n_layers >= 2 && resolved_layer_edges == 0);
    if !vacuous {
        return None;
    }
    let langs = if spec.project.languages.is_empty() {
        "none".to_string()
    } else {
        spec.project.languages.join(", ")
    };
    Some(ProjectFinding {
        rule: "PROOF_ARCH_NO_EDGES".into(),
        category: category.into(),
        severity: "error".into(),
        file: None,
        line: None,
        message: format!(
            "Declared architecture.layers ({n_layers} layers) resolved zero dependency edges across {layered_code_files} layered code file(s) ({total_import_edges} total import edges; languages: {langs})."
        ),
        remediation: "Check that architecture.layers[].paths match source files, ensure package manifests (Package.swift, go.mod, Cargo.toml, etc.) are present so imports resolve, or simplify unused multi-layer declarations.".into(),
        details: BTreeMap::from([
            ("layers".into(), json!(n_layers)),
            ("layered_code_files".into(), json!(layered_code_files)),
            ("resolved_layer_edges".into(), json!(resolved_layer_edges)),
            ("total_import_edges".into(), json!(total_import_edges)),
            ("languages".into(), json!(spec.project.languages)),
        ]),
    })
}
