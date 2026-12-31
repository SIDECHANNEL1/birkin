//! Built-in global surface sensors: Web/UI native browser dialogs (F09) and
//! global public-surface forbidden token scanning (F08).

use crate::config_utils::load_policy;
use crate::constants::default_hermes_home;
use crate::glob::CompiledGlobSet;
use crate::models::UiPhilosophyPolicy;
use crate::project_models::{find_spec_file, ProjectFinding, ProjectSpec};
use regex::Regex;
use serde_json::json;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const FRONTEND_SOURCE_EXTENSIONS: &[&str] = &[
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".htm",
];
const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "dist", "build", ".next", ".nuxt", ".svelte-kit",
    "out", "target", "coverage", ".birkin", ".lake", ".build", ".swiftpm",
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

/// Returns true if a normalized path represents a public UI, README, or package metadata surface.
pub fn is_public_surface_path(norm_path: &str) -> bool {
    let low = norm_path.trim_start_matches("./").to_ascii_lowercase();
    let skip_markers = [
        "/.hermes/skills/", "/.hermes/memories/", "/.birkin/", "/tests/",
        "/__tests__/", "/fixtures/", ".test.", ".spec.",
    ];
    if skip_markers.iter().any(|m| low.contains(m))
        || low.starts_with(".birkin/")
        || low.starts_with("tests/")
        || low.starts_with("__tests__/")
        || low.starts_with("fixtures/")
        || low == "birkin.yaml"
        || low.ends_with("/birkin.yaml")
    {
        return false;
    }
    let web_dirs = ["app/", "components/", "pages/", "public/", "views/", "screens/"];
    if web_dirs.iter().any(|d| low.starts_with(d) || low.contains(&format!("/{d}"))) {
        return true;
    }
    let public_exts = [".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm"];
    if public_exts.iter().any(|ext| low.ends_with(ext)) {
        return true;
    }
    let base = low.rsplit('/').next().unwrap_or(low.as_str());
    matches!(
        base,
        "readme.md" | "readme.txt" | "package.json" | "cargo.toml" | "pyproject.toml"
            | "package.swift" | "manifest.json" | "site.webmanifest" | "tauri.conf.json"
            | "robots.txt" | "sitemap.xml"
    )
}

fn is_test_frontend_path(rel: &str) -> bool {
    let low = rel.trim_start_matches("./").to_ascii_lowercase();
    let dir_markers = [
        "tests/", "test/", "__tests__/", "__mocks__/", "e2e/", "playwright/", "fixtures/",
    ];
    if dir_markers.iter().any(|d| low.starts_with(d) || low.contains(&format!("/{d}"))) {
        return true;
    }
    let base = low.rsplit('/').next().unwrap_or(low.as_str());
    [".test.", ".spec.", "_test.", "_spec.", ".stories.", ".story."]
        .iter()
        .any(|m| base.contains(m))
}

fn is_frontend_source_file(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    !low.ends_with(".d.ts") && FRONTEND_SOURCE_EXTENSIONS.iter().any(|ext| low.ends_with(ext))
}

pub(crate) fn walk_repo_files(repo_root: &Path, excludes: &[String]) -> Vec<(PathBuf, String)> {
    let exclude_set = CompiledGlobSet::new(excludes);
    let mut out = Vec::new();
    let walker = WalkDir::new(repo_root).sort_by_file_name().into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        if entry.file_type().is_dir() {
            if let Some(name) = entry.file_name().to_str() {
                if DEFAULT_SKIP_DIRS.contains(&name) {
                    return false;
                }
            }
        }
        let Some(rel) = rel_posix(entry.path(), repo_root) else {
            return false;
        };
        if entry.file_type().is_dir() {
            !exclude_set.is_match(&rel) && !exclude_set.is_match(&format!("{rel}/x"))
        } else {
            !exclude_set.is_match(&rel)
        }
    });
    for entry in walker.filter_map(Result::ok) {
        if entry.file_type().is_file() {
            if let Some(rel) = rel_posix(entry.path(), repo_root) {
                out.push((entry.into_path(), rel));
            }
        }
    }
    out
}

fn sanitize_frontend_line(
    line: &str,
    in_block_comment: &mut bool,
    in_html_comment: &mut bool,
    mask_strings: bool,
) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        if *in_block_comment {
            if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '/' {
                *in_block_comment = false;
                out.push_str("  ");
                i += 2;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if *in_html_comment {
            if i + 2 < chars.len() && chars[i] == '-' && chars[i + 1] == '-' && chars[i + 2] == '>' {
                *in_html_comment = false;
                out.push_str("   ");
                i += 3;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            if chars[i] == '\\' && i + 1 < chars.len() {
                out.push_str("  ");
                i += 2;
                continue;
            }
            if chars[i] == q {
                quote = None;
                out.push(q);
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if !mask_strings
            && i + 3 < chars.len()
            && chars[i] == '<'
            && chars[i + 1] == '!'
            && chars[i + 2] == '-'
            && chars[i + 3] == '-'
        {
            *in_html_comment = true;
            out.push_str("    ");
            i += 4;
            continue;
        }
        if mask_strings && i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '/' {
            break;
        }
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
            *in_block_comment = true;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if mask_strings && (chars[i] == '"' || chars[i] == '\'') {
            quote = Some(chars[i]);
            out.push(chars[i]);
            i += 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn find_native_dialog_call(sanitized: &str, qualified_re: &Regex, bare_re: &Regex) -> Option<String> {
    if let Some(m) = qualified_re.find(sanitized) {
        return Some(m.as_str().trim().to_string());
    }
    for m in bare_re.find_iter(sanitized) {
        let prefix = sanitized[..m.start()].trim_end();
        if prefix.ends_with('.') || prefix.ends_with('$') {
            continue;
        }
        let prev_word = prefix
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        if matches!(prev_word, "function" | "get" | "set") {
            continue;
        }
        return Some(m.as_str().trim().to_string());
    }
    None
}

/// Built-in F09 sensor: forbids `window.confirm/alert/prompt` and bare `confirm/alert/prompt`
/// calls in non-test frontend sources of Web/UI/Tauri/Electron repositories.
pub fn audit_ui_native_dialogs(
    repo_root: &Path,
    spec: &ProjectSpec,
    ui_evidence: &str,
) -> Vec<ProjectFinding> {
    let qualified_re =
        Regex::new(r"\b(?:window|globalThis|self)\s*\.\s*(?:confirm|alert|prompt)\s*\(").unwrap();
    let bare_re = Regex::new(r"\b(?:confirm|alert|prompt)\s*\(").unwrap();
    let mut findings = Vec::new();
    for (path, rel) in walk_repo_files(repo_root, &spec.project.exclude_globs) {
        if !is_frontend_source_file(&rel) || is_test_frontend_path(&rel) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let low = rel.to_ascii_lowercase();
        let mask_strings = !(low.ends_with(".html") || low.ends_with(".htm") || low.ends_with(".vue"));
        let (mut in_block, mut in_html) = (false, false);
        for (idx, line) in raw.lines().enumerate() {
            let sanitized = sanitize_frontend_line(line, &mut in_block, &mut in_html, mask_strings);
            if let Some(call) = find_native_dialog_call(&sanitized, &qualified_re, &bare_re) {
                let mut details = BTreeMap::new();
                details.insert("detected_via".into(), json!(ui_evidence));
                details.insert("call".into(), json!(call));
                findings.push(ProjectFinding {
                    rule: "UI_NATIVE_BROWSER_DIALOG".into(),
                    category: "invariant".into(),
                    severity: "error".into(),
                    file: Some(rel.clone()),
                    line: Some(idx + 1),
                    message: format!(
                        "Forbidden native browser dialog `{call}` in frontend source {rel}:{}.",
                        idx + 1
                    ),
                    remediation: "Replace window.confirm/alert/prompt (and bare confirm/alert/prompt) with an in-app confirmation modal or inline state component.".into(),
                    details,
                });
            }
        }
    }
    findings
}

/// Built-in F08 sensor: forbids configured internal host/infrastructure tokens on public surfaces.
pub fn audit_public_surface_tokens(
    repo_root: &Path,
    spec: &ProjectSpec,
    tokens: &[String],
) -> Vec<ProjectFinding> {
    let clean_tokens: Vec<(String, String)> = tokens
        .iter()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .map(|t| (t.to_string(), t.to_ascii_lowercase()))
        .collect();
    if clean_tokens.is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (path, rel) in walk_repo_files(repo_root, &spec.project.exclude_globs) {
        if !is_public_surface_path(&rel) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        for (idx, line) in raw.lines().enumerate() {
            let low = line.to_ascii_lowercase();
            for (orig, tok_low) in &clean_tokens {
                if low.contains(tok_low) {
                    let mut details = BTreeMap::new();
                    details.insert("token".into(), json!(orig));
                    details.insert("source".into(), json!("runtime_guards.forbid_public_surface_tokens"));
                    findings.push(ProjectFinding {
                        rule: "PUBLIC_SURFACE_FORBIDDEN_TOKEN".into(),
                        category: "invariant".into(),
                        severity: "error".into(),
                        file: Some(rel.clone()),
                        line: Some(idx + 1),
                        message: format!(
                            "Forbidden internal token `{orig}` exposed on public/UI/metadata surface {rel}:{}.",
                            idx + 1
                        ),
                        remediation: "Remove internal host aliases or private identifiers from UI, README, and public metadata; use role-based product naming instead.".into(),
                        details,
                    });
                }
            }
        }
    }
    findings
}

fn discover_visual_entity_routes(
    repo_root: &Path,
    spec: &ProjectSpec,
    keywords: &[String],
) -> Vec<(String, String)> {
    let lower_kw: Vec<String> = keywords
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    if lower_kw.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for (_, rel) in walk_repo_files(repo_root, &spec.project.exclude_globs) {
        let low = rel.to_ascii_lowercase();
        let route_opt = if let Some(rest) = low.strip_prefix("app/").or_else(|| low.strip_prefix("src/app/")) {
            let mut route = None;
            for suffix in ["/page.tsx", "/page.jsx", "/page.ts", "/page.js"] {
                if let Some(dir) = rest.strip_suffix(suffix) {
                    let segs: Vec<&str> = dir
                        .split('/')
                        .filter(|s| !s.is_empty() && !(s.starts_with('(') && s.ends_with(')')))
                        .collect();
                    if !segs.is_empty() {
                        route = Some(format!("/{}", segs.join("/")));
                    }
                }
            }
            route
        } else {
            None
        };
        if let Some(route) = route_opt {
            if route
                .split('/')
                .filter(|s| !s.is_empty())
                .any(|seg| lower_kw.iter().any(|kw| seg.contains(kw.as_str())))
            {
                found.push((route, rel));
            }
        }
    }
    found.sort();
    found.dedup_by(|a, b| a.0 == b.0);
    found
}

/// Built-in global UI philosophy audit enforced across every Web/UI repository.
pub fn audit_ui_philosophy_contract(
    repo_root: &Path,
    spec: &ProjectSpec,
    ui_evidence: &str,
    policy: &UiPhilosophyPolicy,
    has_design_doc: bool,
    has_ui_verify: bool,
) -> Vec<ProjectFinding> {
    if !policy.enforce_global_ui_philosophy || find_spec_file(repo_root).is_none() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if policy.require_design_system_spec && !has_design_doc {
        let mut details = BTreeMap::new();
        details.insert("detected_via".into(), json!(ui_evidence));
        findings.push(ProjectFinding {
            rule: "UI_PHILOSOPHY_DESIGN_DOC_MISSING".into(),
            category: "admission".into(),
            severity: "error".into(),
            file: Some(".birkin/config.yaml".into()),
            line: None,
            message: format!(
                "Global UI philosophy requires a design-system spec doc (e.g. docs/DESIGN_SYSTEM.md) for Web/UI repository ({ui_evidence})."
            ),
            remediation: "Add docs/DESIGN_SYSTEM.md and register it under orientation.required_docs in .birkin/config.yaml.".into(),
            details,
        });
    }
    if policy.require_browser_ui_verify && !policy.headless_host && !has_ui_verify {
        let mut details = BTreeMap::new();
        details.insert("detected_via".into(), json!(ui_evidence));
        findings.push(ProjectFinding {
            rule: "UI_PHILOSOPHY_BROWSER_VERIFY_MISSING".into(),
            category: "admission".into(),
            severity: "error".into(),
            file: Some(".birkin/config.yaml".into()),
            line: None,
            message: format!(
                "Global UI philosophy requires a UI/browser verification command in verify.commands for Web/UI repository ({ui_evidence})."
            ),
            remediation: "Add a real-browser or design verification command (e.g. `npm run verify:ui` / `npm run verify:design`) to verify.commands.".into(),
            details,
        });
    }
    if policy.require_visual_entity_media_declarations {
        let discovered =
            discover_visual_entity_routes(repo_root, spec, &policy.visual_entity_route_keywords);
        if !discovered.is_empty() {
            let mut declared: Vec<String> = Vec::new();
            if let Some(ref ui) = spec.proofs.ui_uniformity {
                declared.extend(ui.visual_entity_routes.iter().cloned());
                if let Some(ref ra) = ui.rendered_audit {
                    declared.extend(ra.visual_entity_routes.iter().cloned());
                }
            }
            for (route, page_rel) in discovered {
                if !declared.iter().any(|d| d == &route) {
                    let mut details = BTreeMap::new();
                    details.insert("route".into(), json!(route));
                    details.insert("page".into(), json!(page_rel));
                    findings.push(ProjectFinding {
                        rule: "UI_VISUAL_ENTITY_UNDECLARED".into(),
                        category: "admission".into(),
                        severity: "error".into(),
                        file: Some(page_rel),
                        line: Some(1),
                        message: format!(
                            "Visual-entity route '{route}' is not declared under proofs.ui_uniformity.visual_entity_routes; visual/commerce surfaces cannot bypass media-fidelity proofs."
                        ),
                        remediation: format!(
                            "Declare '{route}' in proofs.ui_uniformity.visual_entity_routes and prove visual media rendering (>= {}px) via `birkin prove`.",
                            policy.min_visual_media_px
                        ),
                        details,
                    });
                }
            }
        }
    }
    if let Some(ref ui) = spec.proofs.ui_uniformity {
        if let Some(ref ra) = ui.rendered_audit {
            if ra.min_visual_media_px < policy.min_visual_media_px {
                findings.push(ProjectFinding {
                    rule: "UI_VISUAL_MEDIA_FLOOR_WEAKENED".into(),
                    category: "admission".into(),
                    severity: "error".into(),
                    file: Some(".birkin/config.yaml".into()),
                    line: None,
                    message: format!(
                        "rendered_audit.min_visual_media_px ({}) is below global Birkin UI philosophy floor ({}px).",
                        ra.min_visual_media_px, policy.min_visual_media_px
                    ),
                    remediation: format!(
                        "Raise proofs.ui_uniformity.rendered_audit.min_visual_media_px to at least {}px.",
                        policy.min_visual_media_px
                    ),
                    details: BTreeMap::new(),
                });
            }
        }
    }
    findings
}

/// Loads global `birkin-policy.yaml` and runs `audit_ui_philosophy_contract` fail-closed.
pub fn audit_global_ui_philosophy_policy(
    repo_root: &Path,
    spec: &ProjectSpec,
    ui_evidence: &str,
    has_design_doc: bool,
    has_ui_verify: bool,
) -> Vec<ProjectFinding> {
    let policy_path = env::var("BIRKIN_POLICY_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_hermes_home().join("birkin-policy.yaml"));
    if !policy_path.is_file() {
        return Vec::new();
    }
    match load_policy(&policy_path) {
        Ok(policy) => audit_ui_philosophy_contract(
            repo_root,
            spec,
            ui_evidence,
            &policy.ui_philosophy,
            has_design_doc,
            has_ui_verify,
        ),
        Err(err) => vec![ProjectFinding {
            rule: "UI_PHILOSOPHY_POLICY_INVALID".into(),
            category: "admission".into(),
            severity: "error".into(),
            file: Some(policy_path.to_string_lossy().into_owned()),
            line: None,
            message: format!("Fail-closed: could not load global Birkin UI philosophy policy ({err})."),
            remediation: "Fix invalid YAML or schema keys in global birkin-policy.yaml.".into(),
            details: BTreeMap::new(),
        }],
    }
}

/// Loads global `birkin-policy.yaml` and runs `audit_public_surface_tokens` fail-closed.
pub fn audit_global_public_surface_policy(repo_root: &Path, spec: &ProjectSpec) -> Vec<ProjectFinding> {
    let policy_path = env::var("BIRKIN_POLICY_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_hermes_home().join("birkin-policy.yaml"));
    if !policy_path.is_file() {
        return Vec::new();
    }
    match load_policy(&policy_path) {
        Ok(policy) => audit_public_surface_tokens(
            repo_root,
            spec,
            &policy.runtime_guards.forbid_public_surface_tokens,
        ),
        Err(err) => {
            let mut details = BTreeMap::new();
            details.insert("policy_path".into(), json!(policy_path.to_string_lossy()));
            vec![ProjectFinding {
                rule: "PUBLIC_SURFACE_FORBIDDEN_TOKEN".into(),
                category: "invariant".into(),
                severity: "error".into(),
                file: Some(policy_path.to_string_lossy().into_owned()),
                line: None,
                message: format!("Fail-closed: could not load global Birkin policy ({err})."),
                remediation: "Fix invalid YAML or schema keys in global birkin-policy.yaml.".into(),
                details,
            }]
        }
    }
}
