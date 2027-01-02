//! SwiftPM manifest AST/token parsing for `Package.swift` and `Package@swift-*.swift` (Layer 2: `utils`).

use super::types::{
    manifest_dir_of, normalize_manifest_path, DeclaredDep, ParsedManifest, SwiftManifestDiagKind,
    SwiftManifestDiagnostic, SwiftTarget, SwiftTargetKind,
};
use crate::swift_lex::{
    find_matching, is_kw, lex_swift, parse_labeled_args, single_string, split_top_level, step_depth,
    Token, TokenKind,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

fn strip_newlines(tokens: &[Token]) -> Vec<Token> {
    tokens.iter().filter(|t| t.kind != TokenKind::Newline).cloned().collect()
}

fn preview_tokens(tokens: &[Token]) -> String {
    let s: String = tokens
        .iter()
        .take(6)
        .map(|t| match &t.kind {
            TokenKind::Ident { text, .. } => text.as_str(),
            TokenKind::StringLiteral(s) => s.as_str(),
            TokenKind::Dot => ".",
            TokenKind::LParen => "(",
            TokenKind::RParen => ")",
            TokenKind::Colon => ":",
            _ => "…",
        })
        .collect();
    if s.is_empty() { "<expr>".into() } else { s }
}

fn is_target_ctor(name: &str) -> Option<SwiftTargetKind> {
    match name {
        "target" => Some(SwiftTargetKind::Library),
        "executableTarget" => Some(SwiftTargetKind::Executable),
        "testTarget" => Some(SwiftTargetKind::Test),
        "plugin" => Some(SwiftTargetKind::Plugin),
        "macro" => Some(SwiftTargetKind::Macro),
        "systemLibrary" => Some(SwiftTargetKind::SystemLibrary),
        "binaryTarget" => Some(SwiftTargetKind::Binary),
        _ => None,
    }
}

fn parse_target_deps(tokens: &[Token]) -> Vec<DeclaredDep> {
    if tokens.len() < 2 || tokens[0].kind != TokenKind::LBracket || tokens.last().unwrap().kind != TokenKind::RBracket {
        return Vec::new();
    }
    let mut deps = Vec::new();
    for item in split_top_level(&tokens[1..tokens.len() - 1], &TokenKind::Comma) {
        if let Some(s) = single_string(item) {
            deps.push(DeclaredDep { name: s.to_string(), package: None });
            continue;
        }
        if item.len() >= 4 && item[0].kind == TokenKind::Dot && item[2].kind == TokenKind::LParen {
            if let TokenKind::Ident { text: kind, .. } = &item[1].kind {
                if matches!(kind.as_str(), "target" | "byName" | "product") {
                    if let Some(end) = find_matching(item, 2, &TokenKind::LParen, &TokenKind::RParen) {
                        let args = parse_labeled_args(&item[3..end]);
                        let name = args.iter().find(|(l, _)| *l == Some("name")).and_then(|(_, v)| single_string(v));
                        let package = if kind == "product" {
                            args.iter().find(|(l, _)| *l == Some("package")).and_then(|(_, v)| single_string(v)).map(str::to_string)
                        } else {
                            None
                        };
                        if let Some(n) = name {
                            deps.push(DeclaredDep { name: n.to_string(), package });
                        }
                    }
                }
            }
        }
    }
    deps
}

fn parse_package_dependencies(
    manifest_rel: &str,
    manifest_dir: &str,
    tokens: &[Token],
    remote_out: &mut BTreeSet<String>,
    local_out: &mut Vec<(usize, String)>,
    diags: &mut Vec<SwiftManifestDiagnostic>,
) {
    if tokens.len() < 2 || tokens[0].kind != TokenKind::LBracket || tokens.last().unwrap().kind != TokenKind::RBracket {
        return;
    }
    for item in split_top_level(&tokens[1..tokens.len() - 1], &TokenKind::Comma) {
        if item.len() >= 3
            && item[0].kind == TokenKind::Dot
            && item[2].kind == TokenKind::LParen
            && matches!(&item[1].kind, TokenKind::Ident { text, .. } if text == "package")
        {
            if let Some(end) = find_matching(item, 2, &TokenKind::LParen, &TokenKind::RParen) {
                let args = parse_labeled_args(&item[3..end]);
                let name_arg = args.iter().find(|(l, _)| *l == Some("name")).and_then(|(_, v)| single_string(v));
                if let Some((_, path_toks)) = args.iter().find(|(l, _)| *l == Some("path")) {
                    // Local `.package(path: ...)` is NOT a remote package; fail closed if its path escapes repo.
                    if let Some(raw_p) = single_string(path_toks) {
                        if let Some(norm) = normalize_manifest_path(manifest_dir, raw_p) {
                            local_out.push((item[1].line, norm));
                        } else {
                            let label = name_arg.unwrap_or(raw_p).to_string();
                            diags.push(SwiftManifestDiagnostic {
                                manifest_rel: manifest_rel.to_string(),
                                line: item[1].line,
                                kind: SwiftManifestDiagKind::PathEscapesRepo {
                                    target: label,
                                    raw_path: raw_p.to_string(),
                                },
                            });
                        }
                    } else {
                        diags.push(SwiftManifestDiagnostic {
                            manifest_rel: manifest_rel.to_string(),
                            line: item[1].line,
                            kind: SwiftManifestDiagKind::NonLiteralTargetPath {
                                target: name_arg.unwrap_or("<local-package>").to_string(),
                            },
                        });
                    }
                    continue;
                }
                let url_arg = args.iter().find(|(l, _)| *l == Some("url")).and_then(|(_, v)| single_string(v));
                let id_arg = args.iter().find(|(l, _)| *l == Some("id")).and_then(|(_, v)| single_string(v));
                if url_arg.is_none() && id_arg.is_none() {
                    continue;
                }
                if let Some(n) = name_arg {
                    remote_out.insert(n.to_string());
                } else if let Some(u) = url_arg {
                    let tail = u.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                    let pkg = tail.strip_suffix(".git").unwrap_or(tail);
                    if !pkg.is_empty() {
                        remote_out.insert(pkg.to_string());
                    }
                } else if let Some(id) = id_arg {
                    remote_out.insert(id.to_string());
                }
            }
        }
    }
}

fn rhs_end_idx(clean: &[Token], mut start: usize) -> usize {
    while start < clean.len() && clean[start].kind == TokenKind::Newline {
        start += 1;
    }
    let (mut rp, mut rb, mut rc, mut end) = (0usize, 0usize, 0usize, start);
    while end < clean.len() {
        if rp == 0 && rb == 0 && rc == 0 {
            match &clean[end].kind {
                TokenKind::Semi | TokenKind::RBrace => break,
                TokenKind::Newline => {
                    let prev_cont = end > start
                        && matches!(
                            clean[end - 1].kind,
                            TokenKind::Plus | TokenKind::Eq | TokenKind::PlusEq | TokenKind::Dot | TokenKind::Comma
                        );
                    let next_cont = clean[end + 1..]
                        .iter()
                        .find(|t| t.kind != TokenKind::Newline)
                        .is_some_and(|t| matches!(t.kind, TokenKind::Plus | TokenKind::Dot));
                    if !prev_cont && !next_cont {
                        break;
                    }
                }
                _ if end > start
                    && is_kw(&clean[end], &["let", "var", "import", "func", "extension", "struct", "class", "enum"]) =>
                {
                    break
                }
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
    if !entry.is_empty() {
        entry.push(Token { kind: TokenKind::Plus, line });
    }
    entry.extend(strip_newlines(extra));
}

fn wrap_array_elem_expr(inner: &[Token], line: usize, is_insert: bool) -> Vec<Token> {
    let stripped = strip_newlines(inner);
    let args = parse_labeled_args(&stripped);
    if let [(Some("contentsOf"), rhs), ..] = args.as_slice() {
        return rhs.to_vec();
    }
    let elem = if is_insert {
        if let [(None, first), ..] = args.as_slice() { *first } else { stripped.as_slice() }
    } else {
        stripped.as_slice()
    };
    let mut wrapped = vec![Token { kind: TokenKind::LBracket, line }];
    wrapped.extend_from_slice(elem);
    wrapped.push(Token { kind: TokenKind::RBracket, line });
    wrapped
}

fn substitute_self_var(rhs: &[Token], var_name: &str, old: Option<&[Token]>) -> (Vec<Token>, bool) {
    let (mut out, mut self_ref) = (Vec::with_capacity(rhs.len()), false);
    for (idx, tok) in rhs.iter().enumerate() {
        let prev_dot = idx > 0 && rhs[idx - 1].kind == TokenKind::Dot;
        let next_colon = rhs.get(idx + 1).is_some_and(|t| t.kind == TokenKind::Colon);
        if !prev_dot && !next_colon && matches!(&tok.kind, TokenKind::Ident { text, .. } if text == var_name) {
            self_ref = true;
            if let Some(prev) = old { out.extend_from_slice(prev); continue; }
        }
        out.push(tok.clone());
    }
    (out, self_ref)
}

fn parse_target_sources(
    manifest_rel: &str, base_dir: Option<&str>, name: &str, args: &[(Option<&str>, &[Token])],
    diags: &mut Vec<SwiftManifestDiagnostic>,
) -> Vec<String> {
    let Some((_, toks)) = args.iter().find(|(l, _)| *l == Some("sources")) else { return Vec::new(); };
    if toks.len() < 2 || toks[0].kind != TokenKind::LBracket || toks.last().unwrap().kind != TokenKind::RBracket {
        return Vec::new();
    }
    let base = base_dir.filter(|&d| d != ".").unwrap_or("");
    let mut out = Vec::new();
    for item in split_top_level(&toks[1..toks.len() - 1], &TokenKind::Comma) {
        if let Some(raw_s) = single_string(item) {
            if let Some(norm) = normalize_manifest_path(base, raw_s) {
                out.push(norm);
            } else {
                diags.push(SwiftManifestDiagnostic {
                    manifest_rel: manifest_rel.to_string(),
                    line: item[0].line,
                    kind: SwiftManifestDiagKind::PathEscapesRepo { target: name.to_string(), raw_path: raw_s.to_string() },
                });
            }
        }
    }
    out
}

fn parse_target_elem(
    manifest_rel: &str,
    manifest_dir: &str,
    elem: &[Token],
    bindings: &BTreeMap<String, Vec<Token>>,
    visiting: &mut HashSet<String>,
    targets: &mut Vec<SwiftTarget>,
    diags: &mut Vec<SwiftManifestDiagnostic>,
) {
    if elem.is_empty() {
        return;
    }
    if let [Token { kind: TokenKind::Ident { text, .. }, line }] = elem {
        if let Some(bound) = bindings.get(text) {
            if visiting.insert(text.clone()) {
                parse_target_elem(manifest_rel, manifest_dir, bound, bindings, visiting, targets, diags);
                visiting.remove(text);
            }
        } else {
            diags.push(SwiftManifestDiagnostic {
                manifest_rel: manifest_rel.to_string(),
                line: *line,
                kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: text.clone() },
            });
        }
        return;
    }
    let (ctor_idx, open_idx) = if elem.len() >= 3 && elem[0].kind == TokenKind::Dot && elem[2].kind == TokenKind::LParen {
        (1, 2)
    } else if elem.len() >= 4
        && matches!(&elem[0].kind, TokenKind::Ident { text, .. } if text == "Target")
        && elem[1].kind == TokenKind::Dot
        && elem[3].kind == TokenKind::LParen
    {
        (2, 3)
    } else {
        diags.push(SwiftManifestDiagnostic {
            manifest_rel: manifest_rel.to_string(),
            line: elem[0].line,
            kind: SwiftManifestDiagKind::UnrecognizedTargetElement { expr: preview_tokens(elem) },
        });
        return;
    };
    let TokenKind::Ident { text: ctor_name, .. } = &elem[ctor_idx].kind else {
        diags.push(SwiftManifestDiagnostic {
            manifest_rel: manifest_rel.to_string(),
            line: elem[0].line,
            kind: SwiftManifestDiagKind::UnrecognizedTargetElement { expr: preview_tokens(elem) },
        });
        return;
    };
    let Some(kind) = is_target_ctor(ctor_name) else {
        diags.push(SwiftManifestDiagnostic {
            manifest_rel: manifest_rel.to_string(),
            line: elem[ctor_idx].line,
            kind: SwiftManifestDiagKind::UnrecognizedTargetElement { expr: format!(".{ctor_name}(...)") },
        });
        return;
    };
    let line = elem[ctor_idx].line;
    let Some(close_idx) = find_matching(elem, open_idx, &TokenKind::LParen, &TokenKind::RParen) else {
        diags.push(SwiftManifestDiagnostic {
            manifest_rel: manifest_rel.to_string(),
            line,
            kind: SwiftManifestDiagKind::MalformedPackageCall,
        });
        return;
    };
    let args = parse_labeled_args(&elem[open_idx + 1..close_idx]);
    let Some(name) = args.iter().find(|(l, _)| *l == Some("name")).and_then(|(_, v)| single_string(v)).map(str::to_string) else {
        diags.push(SwiftManifestDiagnostic {
            manifest_rel: manifest_rel.to_string(),
            line,
            kind: SwiftManifestDiagKind::NonLiteralTargetName,
        });
        return;
    };
    let has_url = args.iter().any(|(l, _)| *l == Some("url"));
    let path_arg = args.iter().find(|(l, _)| *l == Some("path")).map(|(_, v)| *v);
    let has_explicit_path = path_arg.is_some();
    let is_remote_binary = kind == SwiftTargetKind::Binary && has_url && !has_explicit_path;
    let dir = match path_arg {
        Some(toks) => match single_string(toks) {
            Some(raw_p) => normalize_manifest_path(manifest_dir, raw_p).or_else(|| {
                diags.push(SwiftManifestDiagnostic {
                    manifest_rel: manifest_rel.to_string(),
                    line,
                    kind: SwiftManifestDiagKind::PathEscapesRepo {
                        target: name.clone(),
                        raw_path: raw_p.to_string(),
                    },
                });
                None
            }),
            None => {
                diags.push(SwiftManifestDiagnostic {
                    manifest_rel: manifest_rel.to_string(),
                    line,
                    kind: SwiftManifestDiagKind::NonLiteralTargetPath { target: name.clone() },
                });
                None
            }
        },
        None if is_remote_binary => None,
        None => {
            let prefix = match kind {
                SwiftTargetKind::Test => "Tests",
                SwiftTargetKind::Plugin => "Plugins",
                _ => "Sources",
            };
            normalize_manifest_path(manifest_dir, &format!("{prefix}/{name}"))
        }
    };
    let explicit_sources = parse_target_sources(manifest_rel, dir.as_deref(), &name, &args, diags);
    let declared_deps = args.iter().find(|(l, _)| *l == Some("dependencies")).map(|(_, v)| parse_target_deps(v)).unwrap_or_default();
    targets.push(SwiftTarget {
        name,
        dir,
        kind,
        declared_deps,
        manifest_rel: manifest_rel.to_string(),
        line,
        has_explicit_path,
        is_remote_binary,
        explicit_sources,
        rep_path: None,
    });
}

fn eval_targets_expr(
    manifest_rel: &str,
    manifest_dir: &str,
    expr: &[Token],
    bindings: &BTreeMap<String, Vec<Token>>,
    visiting: &mut HashSet<String>,
    targets: &mut Vec<SwiftTarget>,
    diags: &mut Vec<SwiftManifestDiagnostic>,
) {
    for term in split_top_level(expr, &TokenKind::Plus) {
        if term.is_empty() {
            continue;
        }
        if term.len() >= 2 && term[0].kind == TokenKind::LBracket && term.last().unwrap().kind == TokenKind::RBracket {
            for elem in split_top_level(&term[1..term.len() - 1], &TokenKind::Comma) {
                parse_target_elem(manifest_rel, manifest_dir, elem, bindings, visiting, targets, diags);
            }
        } else if let [Token { kind: TokenKind::Ident { text, .. }, line }] = term {
            if let Some(bound) = bindings.get(text) {
                if visiting.insert(text.clone()) {
                    eval_targets_expr(manifest_rel, manifest_dir, bound, bindings, visiting, targets, diags);
                    visiting.remove(text);
                }
            } else {
                diags.push(SwiftManifestDiagnostic {
                    manifest_rel: manifest_rel.to_string(),
                    line: *line,
                    kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: text.clone() },
                });
            }
        } else {
            diags.push(SwiftManifestDiagnostic {
                manifest_rel: manifest_rel.to_string(),
                line: term[0].line,
                kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: preview_tokens(term) },
            });
        }
    }
}

fn check_nested_target_mutation(
    clean: &[Token],
    k: usize,
    bindings: &BTreeMap<String, Vec<Token>>,
    manifest_rel: &str,
    diags: &mut Vec<SwiftManifestDiagnostic>,
) {
    let hit = match &clean[k].kind {
        TokenKind::Dot => {
            matches!(clean.get(k + 1).map(|t| &t.kind), Some(TokenKind::Ident { text, .. }) if is_target_ctor(text).is_some())
                && clean.get(k + 2).is_some_and(|t| t.kind == TokenKind::LParen)
        }
        TokenKind::Ident { text, .. } if text == "Target" => {
            clean.get(k + 1).is_some_and(|t| t.kind == TokenKind::Dot)
                && matches!(clean.get(k + 2).map(|t| &t.kind), Some(TokenKind::Ident { text: c, .. }) if is_target_ctor(c).is_some())
                && clean.get(k + 3).is_some_and(|t| t.kind == TokenKind::LParen)
        }
        TokenKind::Ident { text, .. } => {
            let is_targets_dot = clean.get(k + 1).is_some_and(|t| t.kind == TokenKind::Dot)
                && matches!(clean.get(k + 2).map(|t| &t.kind), Some(TokenKind::Ident { text: f, .. }) if f == "targets")
                && clean.get(k + 3).is_some_and(|t| {
                    matches!(t.kind, TokenKind::Eq | TokenKind::PlusEq)
                        || (t.kind == TokenKind::Dot
                            && matches!(clean.get(k + 4).map(|x| &x.kind), Some(TokenKind::Ident { text: a, .. }) if matches!(a.as_str(), "append" | "insert")))
                });
            let is_bound_or_targets = text == "targets" || bindings.contains_key(text);
            let not_dot = k == 0 || clean[k - 1].kind != TokenKind::Dot;
            let is_var_mut = is_bound_or_targets
                && not_dot
                && (clean.get(k + 1).is_some_and(|t| matches!(t.kind, TokenKind::Eq | TokenKind::PlusEq))
                    || (clean.get(k + 1).is_some_and(|t| t.kind == TokenKind::Dot)
                        && matches!(clean.get(k + 2).map(|t| &t.kind), Some(TokenKind::Ident { text: a, .. }) if matches!(a.as_str(), "append" | "insert"))
                        && clean.get(k + 3).is_some_and(|t| t.kind == TokenKind::LParen)));
            is_targets_dot || is_var_mut
        }
        _ => false,
    };
    if hit {
        diags.push(SwiftManifestDiagnostic {
            manifest_rel: manifest_rel.to_string(),
            line: clean[k].line,
            kind: SwiftManifestDiagKind::UnresolvedTargetsExpr {
                ident: preview_tokens(&clean[k..]),
            },
        });
    }
}

fn push_diag(diags: &mut Vec<SwiftManifestDiagnostic>, manifest_rel: &str, line: usize, kind: SwiftManifestDiagKind) {
    diags.push(SwiftManifestDiagnostic { manifest_rel: manifest_rel.to_string(), line, kind });
}

fn find_var_decl_eq(clean: &[Token], k: usize) -> Option<(&String, usize)> {
    let TokenKind::Ident { text: var_name, .. } = &clean.get(k + 1)?.kind else { return None; };
    let (mut lp, mut lb, mut lc, mut m) = (0usize, 0usize, 0usize, k + 2);
    while m < clean.len() {
        if lp == 0 && lb == 0 && lc == 0 {
            match &clean[m].kind {
                TokenKind::Eq => return Some((var_name, m)),
                TokenKind::LBrace | TokenKind::Semi => return None,
                TokenKind::Newline if !clean[m + 1..].iter().find(|t| t.kind != TokenKind::Newline).is_some_and(|t| t.kind == TokenKind::Eq) => return None,
                _ if m > k + 2 && is_kw(&clean[m], &["let", "var", "func", "if", "else", "for", "while", "switch", "guard", "do", "struct", "class", "enum", "import", "return"]) => return None,
                _ => {}
            }
        }
        step_depth(&clean[m].kind, &mut lp, &mut lb, &mut lc);
        m += 1;
    }
    None
}

fn malformed_manifest(manifest_rel: &str, line: usize, mut diags: Vec<SwiftManifestDiagnostic>, manifest_dir: String) -> ParsedManifest {
    push_diag(&mut diags, manifest_rel, line, SwiftManifestDiagKind::MalformedPackageCall);
    ParsedManifest { targets: Vec::new(), diagnostics: diags, remote_package_names: BTreeSet::new(), local_package_paths: Vec::new(), manifest_dir }
}

pub(crate) fn parse_manifest_source(manifest_rel: &str, source: &str) -> ParsedManifest {
    let manifest_dir = manifest_dir_of(manifest_rel);
    let raw_tokens = lex_swift(source);
    let (mut clean, mut i) = (Vec::with_capacity(raw_tokens.len()), 0usize);
    while i < raw_tokens.len() {
        if matches!(raw_tokens[i].kind, TokenKind::HashIdent(_)) {
            while i < raw_tokens.len() && raw_tokens[i].kind != TokenKind::Newline { i += 1; }
        } else {
            clean.push(raw_tokens[i].clone());
        }
        i += 1;
    }

    let (mut bindings, mut pkg_args, mut assigned_targets, mut extra_targets) =
        (BTreeMap::<String, Vec<Token>>::new(), None, None::<Vec<Token>>, Vec::<Vec<Token>>::new());
    let mut diags = Vec::new();
    let (mut p, mut b, mut c, mut k) = (0usize, 0usize, 0usize, 0usize);
    while k < clean.len() {
        if p == 0 && b == 0 && c == 0 && is_kw(&clean[k], &["let", "var"]) {
            if let Some((var_name, eq_idx)) = find_var_decl_eq(&clean, k) {
                let rhs_end = rhs_end_idx(&clean, eq_idx + 1);
                bindings.insert(var_name.clone(), strip_newlines(&clean[eq_idx + 1..rhs_end]));
                k = eq_idx + 1;
                continue;
            }
        }

        if c > 0 {
            check_nested_target_mutation(&clean, k, &bindings, manifest_rel, &mut diags);
        } else if p == 0 && b == 0 {
            if let (Some(Token { kind: TokenKind::Ident { text: var_name, .. }, .. }), Some(op)) = (clean.get(k), clean.get(k + 1)) {
                let at_stmt = k == 0 || matches!(clean[k - 1].kind, TokenKind::Newline | TokenKind::Semi | TokenKind::RBrace);
                if at_stmt && op.kind == TokenKind::Eq {
                    let end = rhs_end_idx(&clean, k + 2);
                    let rhs = strip_newlines(&clean[k + 2..end]);
                    let (expanded, self_ref) = substitute_self_var(&rhs, var_name, bindings.get(var_name).map(Vec::as_slice));
                    if self_ref && !bindings.contains_key(var_name) { bindings.remove(var_name); } else { bindings.insert(var_name.clone(), expanded); }
                } else if op.kind == TokenKind::PlusEq {
                    let end = rhs_end_idx(&clean, k + 2);
                    append_binding(&mut bindings, var_name, op.line, &clean[k + 2..end]);
                } else if op.kind == TokenKind::Dot && matches!(clean.get(k + 2).map(|t| &t.kind), Some(TokenKind::Ident { text, .. }) if text == "targets") {
                    if clean.get(k + 3).is_some_and(|t| t.kind == TokenKind::Eq) {
                        let end = rhs_end_idx(&clean, k + 4);
                        assigned_targets = Some(strip_newlines(&clean[k + 4..end]));
                        extra_targets.clear();
                    } else if clean.get(k + 3).is_some_and(|t| t.kind == TokenKind::PlusEq) {
                        let end = rhs_end_idx(&clean, k + 4);
                        extra_targets.push(strip_newlines(&clean[k + 4..end]));
                    } else if clean.get(k + 3).is_some_and(|t| t.kind == TokenKind::Dot) && clean.get(k + 5).is_some_and(|t| t.kind == TokenKind::LParen) {
                        if let Some(TokenKind::Ident { text: m, .. }) = clean.get(k + 4).map(|t| &t.kind) {
                            if matches!(m.as_str(), "append" | "insert") {
                                if let Some(close) = find_matching(&clean, k + 5, &TokenKind::LParen, &TokenKind::RParen) {
                                    extra_targets.push(wrap_array_elem_expr(&clean[k + 6..close], op.line, m == "insert"));
                                }
                            }
                        }
                    }
                } else if op.kind == TokenKind::Dot && clean.get(k + 3).is_some_and(|t| t.kind == TokenKind::LParen) {
                    if let Some(TokenKind::Ident { text: m, .. }) = clean.get(k + 2).map(|t| &t.kind) {
                        if matches!(m.as_str(), "append" | "insert") {
                            if let Some(close) = find_matching(&clean, k + 3, &TokenKind::LParen, &TokenKind::RParen) {
                                let wrapped = wrap_array_elem_expr(&clean[k + 4..close], op.line, m == "insert");
                                append_binding(&mut bindings, var_name, op.line, &wrapped);
                            }
                        }
                    }
                }
            }
        }

        if pkg_args.is_none() && is_kw(&clean[k], &["Package"]) && clean.get(k + 1).is_some_and(|t| t.kind == TokenKind::LParen) {
            if let Some(close) = find_matching(&clean, k + 1, &TokenKind::LParen, &TokenKind::RParen) {
                pkg_args = Some(strip_newlines(&clean[k + 2..close]));
            } else {
                return malformed_manifest(manifest_rel, clean[k].line, diags, manifest_dir);
            }
        }
        step_depth(&clean[k].kind, &mut p, &mut b, &mut c);
        k += 1;
    }

    let Some(args_toks) = pkg_args else { return malformed_manifest(manifest_rel, 1, diags, manifest_dir); };
    let labeled = parse_labeled_args(&args_toks);
    let (mut remote_package_names, mut local_package_paths) = (BTreeSet::new(), Vec::new());
    if let Some((_, deps_expr)) = labeled.iter().find(|(l, _)| *l == Some("dependencies")) {
        parse_package_dependencies(manifest_rel, &manifest_dir, deps_expr, &mut remote_package_names, &mut local_package_paths, &mut diags);
    }
    let mut targets = Vec::new();
    let base_targets = assigned_targets.as_deref().or_else(|| labeled.iter().find(|(l, _)| *l == Some("targets")).map(|(_, v)| *v));
    if let Some(targets_expr) = base_targets {
        eval_targets_expr(manifest_rel, &manifest_dir, targets_expr, &bindings, &mut HashSet::new(), &mut targets, &mut diags);
    }
    for extra in extra_targets {
        eval_targets_expr(manifest_rel, &manifest_dir, &extra, &bindings, &mut HashSet::new(), &mut targets, &mut diags);
    }
    ParsedManifest { targets, diagnostics: diags, remote_package_names, local_package_paths, manifest_dir }
}
