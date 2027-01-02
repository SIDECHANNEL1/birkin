//! Dependency, `sources:`, and `exclude:` expression evaluators for SwiftPM manifests (Layer 2: `utils`).

use super::types::{
    normalize_manifest_path, DeclaredDep, SwiftManifestDiagKind, SwiftManifestDiagnostic,
};
use crate::swift_lex::{
    find_matching, parse_labeled_args, single_string, split_top_level, Token, TokenKind,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub(crate) struct ManifestEvalCtx<'a> {
    pub manifest_rel: &'a str,
    pub manifest_dir: &'a str,
    pub bindings: &'a BTreeMap<String, Vec<Token>>,
    pub visiting: HashSet<String>,
    pub diags: &'a mut Vec<SwiftManifestDiagnostic>,
}

pub(crate) fn preview_tokens(tokens: &[Token]) -> String {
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

fn parse_single_target_dep(
    ctx: &mut ManifestEvalCtx<'_>,
    item: &[Token],
    deps_out: &mut Vec<DeclaredDep>,
) {
    if item.is_empty() {
        return;
    }
    if let Some(s) = single_string(item) {
        deps_out.push(DeclaredDep { name: s.to_string(), package: None });
        return;
    }
    if let [Token { kind: TokenKind::Ident { text, .. }, line }] = item {
        if let Some(bound) = ctx.bindings.get(text) {
            if ctx.visiting.insert(text.clone()) {
                parse_single_target_dep(ctx, bound, deps_out);
                ctx.visiting.remove(text);
            }
        } else {
            ctx.diags.push(SwiftManifestDiagnostic {
                manifest_rel: ctx.manifest_rel.to_string(),
                line: *line,
                kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: text.clone() },
            });
        }
        return;
    }
    let ctor = if item.len() >= 4 && item[0].kind == TokenKind::Dot && item[2].kind == TokenKind::LParen {
        Some((1usize, 2usize))
    } else if item.len() >= 6
        && matches!(&item[0].kind, TokenKind::Ident { text, .. } if text == "Target")
        && item[1].kind == TokenKind::Dot
        && matches!(&item[2].kind, TokenKind::Ident { text, .. } if text == "Dependency")
        && item[3].kind == TokenKind::Dot
        && item[5].kind == TokenKind::LParen
    {
        Some((4usize, 5usize))
    } else {
        None
    };
    if let Some((ci, oi)) = ctor {
        if let TokenKind::Ident { text: kind, .. } = &item[ci].kind {
            if matches!(
                kind.as_str(),
                "target" | "byName" | "product" | "targetItem" | "byNameItem" | "productItem"
            ) {
                if let Some(end) = find_matching(item, oi, &TokenKind::LParen, &TokenKind::RParen) {
                    let args = parse_labeled_args(&item[oi + 1..end]);
                    let name = args.iter().find(|(l, _)| *l == Some("name")).and_then(|(_, v)| single_string(v));
                    let pkg_arg = args.iter().find(|(l, _)| *l == Some("package")).map(|(_, v)| *v);
                    let pkg_ok = pkg_arg.is_none_or(|v| single_string(v).is_some());
                    if let Some(n) = name.filter(|_| pkg_ok) {
                        let package = if kind.starts_with("product") {
                            pkg_arg.and_then(single_string).map(str::to_string)
                        } else {
                            None
                        };
                        deps_out.push(DeclaredDep { name: n.to_string(), package });
                        return;
                    }
                }
            }
        }
    }
    ctx.diags.push(SwiftManifestDiagnostic {
        manifest_rel: ctx.manifest_rel.to_string(),
        line: item[0].line,
        kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: preview_tokens(item) },
    });
}

pub(crate) fn parse_target_deps_expr(
    ctx: &mut ManifestEvalCtx<'_>,
    expr: &[Token],
    deps_out: &mut Vec<DeclaredDep>,
) {
    for term in split_top_level(expr, &TokenKind::Plus) {
        if term.is_empty() {
            continue;
        }
        if term.len() >= 2 && term[0].kind == TokenKind::LBracket && term.last().unwrap().kind == TokenKind::RBracket {
            for item in split_top_level(&term[1..term.len() - 1], &TokenKind::Comma) {
                parse_single_target_dep(ctx, item, deps_out);
            }
        } else if let [Token { kind: TokenKind::Ident { text, .. }, line }] = term {
            if let Some(bound) = ctx.bindings.get(text) {
                if ctx.visiting.insert(text.clone()) {
                    parse_target_deps_expr(ctx, bound, deps_out);
                    ctx.visiting.remove(text);
                }
            } else {
                ctx.diags.push(SwiftManifestDiagnostic {
                    manifest_rel: ctx.manifest_rel.to_string(),
                    line: *line,
                    kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: text.clone() },
                });
            }
        } else {
            ctx.diags.push(SwiftManifestDiagnostic {
                manifest_rel: ctx.manifest_rel.to_string(),
                line: term[0].line,
                kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: preview_tokens(term) },
            });
        }
    }
}

fn parse_single_package_dep(
    ctx: &mut ManifestEvalCtx<'_>,
    item: &[Token],
    remote_out: &mut BTreeSet<String>,
    local_out: &mut Vec<(usize, String)>,
) {
    if item.is_empty() {
        return;
    }
    if let [Token { kind: TokenKind::Ident { text, .. }, line }] = item {
        if let Some(bound) = ctx.bindings.get(text) {
            if ctx.visiting.insert(text.clone()) {
                parse_single_package_dep(ctx, bound, remote_out, local_out);
                ctx.visiting.remove(text);
            }
        } else {
            ctx.diags.push(SwiftManifestDiagnostic {
                manifest_rel: ctx.manifest_rel.to_string(),
                line: *line,
                kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: text.clone() },
            });
        }
        return;
    }
    let ctor_offset = if item.len() >= 3
        && item[0].kind == TokenKind::Dot
        && item[2].kind == TokenKind::LParen
        && matches!(&item[1].kind, TokenKind::Ident { text, .. } if text == "package")
    {
        Some(1usize)
    } else if item.len() >= 5
        && matches!(&item[0].kind, TokenKind::Ident { text, .. } if text == "Package")
        && item[1].kind == TokenKind::Dot
        && matches!(&item[2].kind, TokenKind::Ident { text, .. } if text == "Dependency")
        && item[3].kind == TokenKind::Dot
        && matches!(&item[4].kind, TokenKind::Ident { text, .. } if text == "package")
        && item.get(5).is_some_and(|t| t.kind == TokenKind::LParen)
    {
        Some(4usize)
    } else {
        None
    };
    let Some(ci) = ctor_offset else {
        ctx.diags.push(SwiftManifestDiagnostic {
            manifest_rel: ctx.manifest_rel.to_string(),
            line: item[0].line,
            kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: preview_tokens(item) },
        });
        return;
    };
    let Some(end) = find_matching(item, ci + 1, &TokenKind::LParen, &TokenKind::RParen) else {
        return;
    };
    let args = parse_labeled_args(&item[ci + 2..end]);
    let name_arg = args.iter().find(|(l, _)| *l == Some("name")).and_then(|(_, v)| single_string(v));
    if let Some((_, path_toks)) = args.iter().find(|(l, _)| *l == Some("path")) {
        if let Some(raw_p) = single_string(path_toks) {
            if let Some(norm) = normalize_manifest_path(ctx.manifest_dir, raw_p) {
                local_out.push((item[ci].line, norm));
            } else {
                ctx.diags.push(SwiftManifestDiagnostic {
                    manifest_rel: ctx.manifest_rel.to_string(),
                    line: item[ci].line,
                    kind: SwiftManifestDiagKind::PathEscapesRepo {
                        target: name_arg.unwrap_or(raw_p).to_string(),
                        raw_path: raw_p.to_string(),
                    },
                });
            }
        } else {
            ctx.diags.push(SwiftManifestDiagnostic {
                manifest_rel: ctx.manifest_rel.to_string(),
                line: item[ci].line,
                kind: SwiftManifestDiagKind::NonLiteralTargetPath {
                    target: name_arg.unwrap_or("<local-package>").to_string(),
                },
            });
        }
        return;
    }
    let url_arg = args.iter().find(|(l, _)| *l == Some("url")).and_then(|(_, v)| single_string(v));
    let id_arg = args.iter().find(|(l, _)| *l == Some("id")).and_then(|(_, v)| single_string(v));
    if url_arg.is_none() && id_arg.is_none() {
        return;
    }
    if let Some(n) = name_arg {
        remote_out.insert(n.to_ascii_lowercase());
    } else if let Some(u) = url_arg {
        let tail = u.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let pkg = tail.strip_suffix(".git").unwrap_or(tail);
        if !pkg.is_empty() {
            remote_out.insert(pkg.to_ascii_lowercase());
        }
    } else if let Some(id) = id_arg {
        let low = id.to_ascii_lowercase();
        remote_out.insert(low.clone());
        if let Some((_, pkg)) = low.split_once('.') {
            if !pkg.is_empty() {
                remote_out.insert(pkg.to_string());
            }
        }
    }
}

pub(crate) fn parse_package_dependencies_expr(
    ctx: &mut ManifestEvalCtx<'_>,
    expr: &[Token],
    remote_out: &mut BTreeSet<String>,
    local_out: &mut Vec<(usize, String)>,
) {
    for term in split_top_level(expr, &TokenKind::Plus) {
        if term.is_empty() {
            continue;
        }
        if term.len() >= 2 && term[0].kind == TokenKind::LBracket && term.last().unwrap().kind == TokenKind::RBracket {
            for item in split_top_level(&term[1..term.len() - 1], &TokenKind::Comma) {
                parse_single_package_dep(ctx, item, remote_out, local_out);
            }
        } else if let [Token { kind: TokenKind::Ident { text, .. }, line }] = term {
            if let Some(bound) = ctx.bindings.get(text) {
                if ctx.visiting.insert(text.clone()) {
                    parse_package_dependencies_expr(ctx, bound, remote_out, local_out);
                    ctx.visiting.remove(text);
                }
            } else {
                ctx.diags.push(SwiftManifestDiagnostic {
                    manifest_rel: ctx.manifest_rel.to_string(),
                    line: *line,
                    kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: text.clone() },
                });
            }
        } else {
            ctx.diags.push(SwiftManifestDiagnostic {
                manifest_rel: ctx.manifest_rel.to_string(),
                line: term[0].line,
                kind: SwiftManifestDiagKind::UnresolvedTargetsExpr { ident: preview_tokens(term) },
            });
        }
    }
}

fn eval_path_list_expr(
    ctx: &mut ManifestEvalCtx<'_>,
    target_name: &str,
    expr: &[Token],
    out: &mut Vec<String>,
) {
    for term in split_top_level(expr, &TokenKind::Plus) {
        if term.is_empty() {
            continue;
        }
        if term.len() >= 2 && term[0].kind == TokenKind::LBracket && term.last().unwrap().kind == TokenKind::RBracket {
            for item in split_top_level(&term[1..term.len() - 1], &TokenKind::Comma) {
                if item.is_empty() {
                    continue;
                }
                if let Some(raw_s) = single_string(item) {
                    if let Some(norm) = normalize_manifest_path(ctx.manifest_dir, raw_s) {
                        out.push(norm);
                    } else {
                        ctx.diags.push(SwiftManifestDiagnostic {
                            manifest_rel: ctx.manifest_rel.to_string(),
                            line: item[0].line,
                            kind: SwiftManifestDiagKind::PathEscapesRepo {
                                target: target_name.to_string(),
                                raw_path: raw_s.to_string(),
                            },
                        });
                    }
                } else {
                    ctx.diags.push(SwiftManifestDiagnostic {
                        manifest_rel: ctx.manifest_rel.to_string(),
                        line: item[0].line,
                        kind: SwiftManifestDiagKind::NonLiteralTargetPath { target: target_name.to_string() },
                    });
                }
            }
        } else if let [Token { kind: TokenKind::Ident { text, .. }, line }] = term {
            if let Some(bound) = ctx.bindings.get(text) {
                if ctx.visiting.insert(text.clone()) {
                    eval_path_list_expr(ctx, target_name, bound, out);
                    ctx.visiting.remove(text);
                    continue;
                }
            }
            ctx.diags.push(SwiftManifestDiagnostic {
                manifest_rel: ctx.manifest_rel.to_string(),
                line: *line,
                kind: SwiftManifestDiagKind::NonLiteralTargetPath { target: target_name.to_string() },
            });
        } else {
            ctx.diags.push(SwiftManifestDiagnostic {
                manifest_rel: ctx.manifest_rel.to_string(),
                line: term[0].line,
                kind: SwiftManifestDiagKind::NonLiteralTargetPath { target: target_name.to_string() },
            });
        }
    }
}

pub(crate) fn parse_target_path_list(
    manifest_rel: &str,
    base_dir: Option<&str>,
    name: &str,
    label: &str,
    args: &[(Option<&str>, &[Token])],
    bindings: &BTreeMap<String, Vec<Token>>,
    diags: &mut Vec<SwiftManifestDiagnostic>,
) -> Vec<String> {
    let Some((_, toks)) = args.iter().find(|(l, _)| *l == Some(label)) else {
        return Vec::new();
    };
    let base = base_dir.filter(|&d| d != ".").unwrap_or("");
    let mut out = Vec::new();
    let mut ctx = ManifestEvalCtx {
        manifest_rel,
        manifest_dir: base,
        bindings,
        visiting: HashSet::new(),
        diags,
    };
    eval_path_list_expr(&mut ctx, name, toks, &mut out);
    out
}
