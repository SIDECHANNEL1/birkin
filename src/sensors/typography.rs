//! Built-in global multilingual (EN + JA) self-hosted typography & font sensor.
//!
//! Extracts concrete font-loading facts from a Web/UI repository (package.json, CSS, HTML,
//! TS/TSX entrypoints) and delegates admission to the formally verified Lean 4 decision kernel
//! (`BirkinSpec.TypographyContract`, `op: "typography_admit"`).

use crate::config_utils::load_policy;
use crate::constants::default_hermes_home;
use crate::lean_kernel::{invoke_kernel_raw, parse_verdict, KernelVerdict};
use crate::models::RuntimePolicy;
use crate::project_models::{ProjectFinding, ProjectSpec};
use crate::sensors::surface::walk_repo_files;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelTypographyRequest {
    pub is_web_ui_repo: bool,
    pub require_self_hosted: bool,
    pub require_latin_font: bool,
    pub require_japanese_font: bool,
    pub has_self_hosted_latin: bool,
    pub has_self_hosted_japanese: bool,
    pub has_font_import_in_entry: bool,
    pub external_font_cdn_count: usize,
    pub body_palt_count: usize,
}

/// Evaluate typography admission directly via the Lean 4 decision kernel.
pub fn eval_typography(req: &KernelTypographyRequest) -> Result<KernelVerdict, String> {
    let payload = json!({
        "op": "typography_admit",
        "is_web_ui_repo": req.is_web_ui_repo,
        "require_self_hosted": req.require_self_hosted,
        "require_latin_font": req.require_latin_font,
        "require_japanese_font": req.require_japanese_font,
        "has_self_hosted_latin": req.has_self_hosted_latin,
        "has_self_hosted_japanese": req.has_self_hosted_japanese,
        "has_font_import_in_entry": req.has_font_import_in_entry,
        "external_font_cdn_count": req.external_font_cdn_count,
        "body_palt_count": req.body_palt_count,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

fn load_global_policy() -> Result<Option<RuntimePolicy>, String> {
    if let Some(env_path) = env::var("BIRKIN_POLICY_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return load_policy(Path::new(&env_path)).map(Some);
    }
    let policy_path = default_hermes_home().join("birkin-policy.yaml");
    if !policy_path.is_file() {
        return Ok(None);
    }
    load_policy(&policy_path).map(Some)
}

fn is_source_or_style_file(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    if low.starts_with("tests/")
        || low.starts_with("test/")
        || low.starts_with("scripts/")
        || low.contains(".test.")
        || low.contains(".spec.")
        || low.contains("/__tests__/")
    {
        return false;
    }
    low.ends_with(".css")
        || low.ends_with(".scss")
        || low.ends_with(".ts")
        || low.ends_with(".tsx")
        || low.ends_with(".js")
        || low.ends_with(".jsx")
        || low.ends_with(".html")
        || low.ends_with(".vue")
        || low.ends_with(".svelte")
}

fn is_latin_font_dep(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    if !(low.starts_with("@fontsource/") || low.starts_with("@fontsource-variable/")) {
        return false;
    }
    !is_japanese_font_dep(&low)
        && !low.contains("noto-sans-kr")
        && !low.contains("noto-sans-sc")
        && !low.contains("noto-sans-tc")
        && !low.contains("arabic")
        && !low.contains("devanagari")
        && !low.contains("thai")
}

fn is_japanese_font_dep(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    (low.starts_with("@fontsource/") || low.starts_with("@fontsource-variable/"))
        && (low.contains("-jp")
            || low.contains("biz-udp")
            || low.contains("shippori")
            || low.contains("m-plus")
            || low.contains("zen-kaku")
            || low.contains("zen-maru")
            || low.contains("klee-one")
            || low.contains("kosugi")
            || low.contains("sawarabi")
            || low.contains("line-seed-jp"))
}

fn strip_css_comments_preserving_lines(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            while let Some(inner) = chars.next() {
                if inner == '\n' {
                    out.push('\n');
                } else if inner == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn selector_is_heading_only(selector: &str) -> bool {
    let heading_re = Regex::new(r"(?i)(?:^|[\s>+~:(])(?:h[1-6]|heading|title)\b|\.[a-z0-9_-]*(?:heading|title)").unwrap();
    let parts: Vec<&str> = selector
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    !parts.is_empty() && parts.iter().all(|part| heading_re.is_match(part))
}

fn scan_css_body_palt(raw: &str) -> Vec<usize> {
    let clean = strip_css_comments_preserving_lines(raw);
    let palt_re = Regex::new(r#"(?i)font-feature-settings\s*:[^;]*["']palt["']"#).unwrap();
    let mut hits = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut line_num = 1usize;
    let mut stmt_line = 1usize;

    for ch in clean.chars() {
        if ch == '\n' {
            line_num += 1;
        }
        match ch {
            '{' => {
                let header = buf.trim().to_string();
                buf.clear();
                stack.push(header);
                stmt_line = line_num;
            }
            '}' => {
                let decl = buf.trim();
                if palt_re.is_match(decl) {
                    let owner = stack.iter().rev().find(|s| !s.starts_with('@')).map(String::as_str).unwrap_or("");
                    if !selector_is_heading_only(owner) {
                        hits.push(stmt_line);
                    }
                }
                buf.clear();
                stack.pop();
                stmt_line = line_num;
            }
            ';' => {
                let decl = buf.trim();
                if palt_re.is_match(decl) {
                    let owner = stack.iter().rev().find(|s| !s.starts_with('@')).map(String::as_str).unwrap_or("");
                    if !selector_is_heading_only(owner) {
                        hits.push(stmt_line);
                    }
                }
                buf.clear();
                stmt_line = line_num;
            }
            _ => {
                if buf.trim().is_empty() && !ch.is_whitespace() {
                    stmt_line = line_num;
                }
                buf.push(ch);
            }
        }
    }
    hits
}

fn local_asset_exists(repo_root: &Path, source_file: &Path, raw_ref: &str) -> bool {
    let trimmed = raw_ref.trim().trim_matches(&['"', '\''][..]);
    if trimmed.is_empty() {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") || low.starts_with("//") {
        return false;
    }
    if low.starts_with("data:") {
        return true;
    }
    let clean = trimmed
        .split(&['?', '#'][..])
        .next()
        .unwrap_or(trimmed)
        .trim();
    if clean.is_empty() {
        return false;
    }
    let mut candidates = Vec::new();
    if let Some(stripped) = clean.strip_prefix('/') {
        candidates.push(repo_root.join("public").join(stripped));
        candidates.push(repo_root.join(stripped));
    } else {
        if let Some(parent) = source_file.parent() {
            candidates.push(parent.join(clean));
        }
        candidates.push(repo_root.join(clean));
        candidates.push(repo_root.join("public").join(clean));
    }
    candidates.into_iter().any(|p| p.is_file())
}

fn block_indicates_japanese(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("-jp")
        || low.contains("jp.")
        || low.contains("jp\"")
        || low.contains("jp'")
        || low.contains("japanese")
        || low.contains("biz")
        || low.contains("mincho")
        || low.contains("gothic")
        || low.contains("shippori")
        || low.contains("klee")
        || low.contains("kosugi")
        || low.contains("sawarabi")
}

fn scan_local_font_declarations(repo_root: &Path, path: &Path, rel: &str, raw: &str) -> (bool, bool) {
    let mut found_latin = false;
    let mut found_jp = false;

    if rel.ends_with(".css") || rel.ends_with(".scss") {
        let clean = strip_css_comments_preserving_lines(raw);
        let face_re = Regex::new(r"(?is)@font-face\s*\{([^}]*)\}").unwrap();
        let url_re = Regex::new(r#"(?i)url\(\s*([^)]+)\s*\)"#).unwrap();
        for cap in face_re.captures_iter(&clean) {
            let body = &cap[1];
            let has_valid_asset = url_re
                .captures_iter(body)
                .any(|u| local_asset_exists(repo_root, path, &u[1]));
            if has_valid_asset {
                if block_indicates_japanese(body) {
                    found_jp = true;
                } else {
                    found_latin = true;
                }
            }
        }
    } else if raw.contains("next/font/local") {
        let font_file_re =
            Regex::new(r#"["']([^"']+\.(?:woff2|woff|ttf|otf))(?:\?[^"']*)?["']"#).unwrap();
        for cap in font_file_re.captures_iter(raw) {
            let asset = &cap[1];
            if local_asset_exists(repo_root, path, asset) {
                if block_indicates_japanese(asset) {
                    found_jp = true;
                } else {
                    found_latin = true;
                }
            }
        }
    }

    (found_latin, found_jp)
}

/// Extract concrete typography facts and evaluate them through the Lean 4 decision kernel.
pub fn audit_web_ui_typography(
    repo_root: &Path,
    spec: &ProjectSpec,
    require_self_hosted: bool,
    required_scripts: &[String],
) -> Vec<ProjectFinding> {
    let mut imported_latin = false;
    let mut imported_jp = false;
    let mut cdn_hits: Vec<(String, usize, String)> = Vec::new();
    let mut palt_hits: Vec<(String, usize)> = Vec::new();

    let cdn_re = Regex::new(
        r"(?i)https?://(?:fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|fonts\.bunny\.net|fast\.fonts\.net)",
    )
    .unwrap();
    let fontsource_import_re =
        Regex::new(r#"@fontsource(?:-variable)?/([a-z0-9-]+)"#).unwrap();

    for (path, rel) in walk_repo_files(repo_root, &spec.project.exclude_globs) {
        if !is_source_or_style_file(&rel) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        for (idx, line) in raw.lines().enumerate() {
            if let Some(m) = cdn_re.find(line) {
                cdn_hits.push((rel.clone(), idx + 1, m.as_str().to_string()));
            }
            for cap in fontsource_import_re.captures_iter(line) {
                let pkg = format!("@fontsource/{}", &cap[1]);
                if is_latin_font_dep(&pkg) {
                    imported_latin = true;
                }
                if is_japanese_font_dep(&pkg) {
                    imported_jp = true;
                }
            }
        }
        let (local_latin, local_jp) = scan_local_font_declarations(repo_root, &path, &rel, &raw);
        imported_latin |= local_latin;
        imported_jp |= local_jp;

        if rel.ends_with(".css") || rel.ends_with(".scss") {
            for line_num in scan_css_body_palt(&raw) {
                palt_hits.push((rel.clone(), line_num));
            }
        }
    }

    let req_latin = required_scripts
        .iter()
        .any(|s| matches!(s.to_ascii_lowercase().as_str(), "latin" | "en" | "english"));
    let req_jp = required_scripts
        .iter()
        .any(|s| matches!(s.to_ascii_lowercase().as_str(), "japanese" | "ja" | "jp"));

    let has_font_import = imported_latin || imported_jp;
    let kreq = KernelTypographyRequest {
        is_web_ui_repo: true,
        require_self_hosted,
        require_latin_font: req_latin,
        require_japanese_font: req_jp,
        has_self_hosted_latin: imported_latin,
        has_self_hosted_japanese: imported_jp,
        has_font_import_in_entry: has_font_import,
        external_font_cdn_count: cdn_hits.len(),
        body_palt_count: palt_hits.len(),
    };

    let mut findings = Vec::new();
    match eval_typography(&kreq) {
        Ok(verdict) if verdict.admitted => return findings,
        Ok(verdict) => {
            for (file, line, url) in &cdn_hits {
                let mut details = BTreeMap::new();
                details.insert("url".into(), json!(url));
                findings.push(ProjectFinding {
                    rule: "UI_EXTERNAL_FONT_CDN".into(),
                    category: "invariant".into(),
                    severity: "error".into(),
                    file: Some(file.clone()),
                    line: Some(*line),
                    message: format!("External font CDN '{url}' referenced in {file}:{line}."),
                    remediation: "Self-host fonts via @fontsource* (e.g. @fontsource-variable/inter, @fontsource/ibm-plex-sans-jp) or local @font-face instead of external CDNs.".into(),
                    details,
                });
            }
            for (file, line) in &palt_hits {
                findings.push(ProjectFinding {
                    rule: "UI_BODY_PALT_FORBIDDEN".into(),
                    category: "invariant".into(),
                    severity: "error".into(),
                    file: Some(file.clone()),
                    line: Some(*line),
                    message: format!("Proportional metrics ('palt') applied outside heading selectors in {file}:{line}."),
                    remediation: "Restrict `font-feature-settings: \"palt\" 1` to headings (h1-h3) so Japanese body punctuation rhythm is preserved.".into(),
                    details: BTreeMap::new(),
                });
            }
            for reason in &verdict.reasons {
                if reason.starts_with("[UI_EXTERNAL_FONT_CDN]")
                    || reason.starts_with("[UI_BODY_PALT_FORBIDDEN]")
                {
                    continue;
                }
                let rule = if reason.starts_with("[UI_SELF_HOSTED_JAPANESE_FONT_MISSING]") {
                    "UI_SELF_HOSTED_JAPANESE_FONT_MISSING"
                } else if reason.starts_with("[UI_SELF_HOSTED_LATIN_FONT_MISSING]") {
                    "UI_SELF_HOSTED_LATIN_FONT_MISSING"
                } else {
                    "UI_FONT_IMPORT_MISSING"
                };
                let mut details = BTreeMap::new();
                details.insert("kernel".into(), json!(verdict.kernel_bin));
                findings.push(ProjectFinding {
                    rule: rule.into(),
                    category: "invariant".into(),
                    severity: "error".into(),
                    file: Some("package.json".into()),
                    line: None,
                    message: reason.clone(),
                    remediation: "Install and import self-hosted EN + JA fonts (e.g. `@fontsource-variable/inter` or `@fontsource-variable/ibm-plex-sans`, `@fontsource/ibm-plex-sans-jp` or `@fontsource/biz-udpgothic`, and `@fontsource-variable/jetbrains-mono`) in your CSS/TS entry.".into(),
                    details,
                });
            }
        }
        Err(err) => {
            findings.push(ProjectFinding {
                rule: "UI_TYPOGRAPHY_KERNEL_ERROR".into(),
                category: "invariant".into(),
                severity: "error".into(),
                file: Some(".birkin/config.yaml".into()),
                line: None,
                message: format!("Fail-closed: Lean typography kernel unavailable ({err})."),
                remediation: "Build and install `birkin-kernel` alongside `birkin`.".into(),
                details: BTreeMap::new(),
            });
        }
    }
    findings
}

/// Runs `audit_web_ui_typography` using global `birkin-policy.yaml` settings.
pub fn audit_global_web_ui_typography(repo_root: &Path, spec: &ProjectSpec) -> Vec<ProjectFinding> {
    match load_global_policy() {
        Ok(Some(policy)) => audit_web_ui_typography(
            repo_root,
            spec,
            policy.runtime_guards.require_self_hosted_fonts,
            &policy.runtime_guards.required_font_scripts,
        ),
        Ok(None) => audit_web_ui_typography(repo_root, spec, false, &[]),
        Err(err) => vec![ProjectFinding {
            rule: "UI_TYPOGRAPHY_POLICY_ERROR".into(),
            category: "invariant".into(),
            severity: "error".into(),
            file: None,
            line: None,
            message: format!("Fail-closed: could not load global Birkin policy ({err})."),
            remediation: "Fix invalid YAML or schema keys in global birkin-policy.yaml.".into(),
            details: BTreeMap::new(),
        }],
    }
}
