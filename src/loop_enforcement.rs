//! Fail-closed agent-loop enforcement engine (Layer 2: utils, pure offline).
//!
//! Backed by `lean/BirkinSpec/LoopEnforcementContract.lean`:
//! - Gate A: Block edits in uninitialized Git repos lacking `.birkin/config.yaml`.
//! - Gate B: Block unorchestrated parent edits exceeding inline file/subsystem budgets.
//! - Gate C: Global UI anti-slop (circular status dots, neon gradient buttons, native dialogs).
//! - Gate D: Global backend production floor (prod stubs, zero-timeout HTTP clients).
//! - Gate G: Static policy admission for `loop_enforcement` bounds and Hermes plugin hooks.

use crate::config_utils::load_policy;
use crate::constants::default_hermes_home;
use crate::models::{Finding, LoopEnforcementPolicy, RuntimePolicy, UiPhilosophyPolicy};
use crate::project_models::{find_spec_file, ProjectFinding, ProjectSpec};
use crate::sensors::surface::walk_repo_files;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet, HashSet}, env, fmt::Write as _, fs, path::{Component, Path, PathBuf}};

/// Machine-checked pre-tool block returned to `pre_tool_guard`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopBlock { pub rule: String, pub message: String }

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LoopEditState {
    #[serde(default)] files: BTreeSet<String>,
    #[serde(default)] subsystems: BTreeSet<String>,
}

const FRONTEND_EXTS: &[&str] = &[".tsx", ".jsx", ".svelte", ".vue", ".html", ".htm", ".ts", ".js"];
const BACKEND_EXTS: &[&str] = &[".rs", ".go", ".py", ".ts", ".js", ".mjs", ".cjs", ".swift"];
const SELF_EXEMPT_GUARDS: &[&str] = &[
    "src/sensors/deterministic.rs", "src/sensors/surface.rs", "src/loop_enforcement.rs",
    "src/pre_tool_guard.rs", "src/script_guard.rs", "src/gate_audit.rs",
];
const TINY_W: &[&str] = &["w-1.5", "w-2", "w-2.5", "w-3"];
const TINY_H: &[&str] = &["h-1.5", "h-2", "h-2.5", "h-3"];
const TINY_SIZE: &[&str] = &["size-1.5", "size-2", "size-2.5", "size-3"];
const DOT_BG: &[&str] = &["bg-emerald-", "bg-green-", "bg-lime-", "bg-red-", "bg-amber-", "bg-yellow-", "bg-cyan-", "bg-sky-", "bg-teal-", "bg-rose-", "bg-blue-"];
const NEON_FROM: &[&str] = &["from-purple-", "from-indigo-", "from-pink-", "from-fuchsia-", "from-violet-", "from-cyan-", "from-emerald-", "from-blue-"];

fn block(rule: impl Into<String>, message: String) -> LoopBlock { LoopBlock { rule: rule.into(), message } }

fn proj_finding(rule: String, category: &str, file: Option<String>, line: Option<usize>, message: String, remediation: String) -> ProjectFinding {
    ProjectFinding { rule, category: category.into(), severity: "error".into(), file, line, message, remediation, details: BTreeMap::new() }
}

fn policy_finding(rule: &str, message: String, remediation: String, details: BTreeMap<String, Value>) -> Finding {
    Finding { rule: rule.into(), severity: "error".into(), layer: "policy".into(), message, remediation, details }
}

/// Returns lowercase 16-hex-char SHA-256 prefix matching Python `hexdigest()[:16]`.
pub fn sha256_prefix16(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &digest[..8] { let _ = write!(&mut out, "{b:02x}"); }
    out
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir if matches!(out.components().next_back(), Some(Component::Normal(_))) => { out.pop(); }
            Component::ParentDir if out.has_root() => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_path_step(abs: &Path, depth: u8) -> PathBuf {
    if depth == 0 { return normalize_lexical(abs); }
    if let Ok(c) = fs::canonicalize(abs) { return c; }
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => if let Ok(c) = fs::canonicalize(out.join("..")) { out = c; }
                else if matches!(out.components().next_back(), Some(Component::Normal(_))) { out.pop(); }
                else if !out.has_root() { out.push(comp.as_os_str()); },
            Component::Normal(seg) => {
                out.push(seg);
                if let Ok(c) = fs::canonicalize(&out) { out = c; }
                else if fs::symlink_metadata(&out).is_ok_and(|m| m.file_type().is_symlink()) {
                    if let Ok(t) = fs::read_link(&out) {
                        out = resolve_path_step(&if t.is_absolute() { t } else { out.parent().map(|p| p.join(&t)).unwrap_or(t) }, depth - 1);
                    }
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Walks ancestors from `path` (or its parent if non-existent) looking for `.git`.
pub fn find_git_repo_root(path: &Path) -> Option<PathBuf> {
    let resolved = resolve_path_step(&if path.is_absolute() { path.to_path_buf() } else { env::current_dir().ok()?.join(path) }, 32);
    let mut cur = if resolved.is_dir() { resolved } else { resolved.parent()?.to_path_buf() };
    loop {
        if cur.join(".git").exists() { return Some(fs::canonicalize(&cur).unwrap_or(cur)); }
        if !cur.pop() { return None; }
    }
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    resolve_path_step(&if path.is_absolute() { path.to_path_buf() } else { env::current_dir().map(|c| c.join(path)).unwrap_or_else(|_| path.to_path_buf()) }, 32)
}

fn rel_posix_best_effort(path: &Path, root: &Path) -> String {
    let (norm_p, norm_r, lex_p) = (canonicalize_best_effort(path), canonicalize_best_effort(root), normalize_lexical(path));
    let rel = norm_p.strip_prefix(&norm_r).or_else(|_| lex_p.strip_prefix(root)).unwrap_or(&norm_p);
    rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/").replace('\\', "/")
}

fn edit_rel_and_repo(path: &Path) -> (String, Option<PathBuf>) {
    if let Some(root) = find_git_repo_root(path) { return (rel_posix_best_effort(path, &root), Some(root)); }
    let lex = normalize_lexical(path);
    let rel = if lex.is_absolute() { lex.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default() } else { lex.to_string_lossy().replace('\\', "/") };
    (rel, None)
}

fn is_birkin_repo_root(repo_root: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(repo_root.join("Cargo.toml")) else { return false };
    let mut in_pkg = false;
    raw.lines().map(str::trim).any(|l| if l.starts_with('[') { in_pkg = l == "[package]"; false } else { in_pkg && (l == "name = \"birkin\"" || l == "name = 'birkin'") })
}

/// True for Birkin bootstrap, planning, and Markdown documentation paths.
pub fn is_bootstrap_or_plan_path(rel: &str) -> bool {
    let clean = rel.replace('\\', "/");
    let low = clean.trim_start_matches("./").to_ascii_lowercase();
    low.starts_with(".birkin/") || low == ".birkin" || low.starts_with("plans/") || low.starts_with("docs/") || low.ends_with(".md")
        || matches!(low.as_str(), "birkin.yaml" | "agents.md" | "claude.md" | "readme.md" | "license" | ".gitignore" | "plan.json")
}

/// True for automated test, mock, fixture, or storybook source paths.
pub fn is_test_source_path(rel: &str) -> bool {
    let clean = rel.replace('\\', "/");
    let low = clean.trim_start_matches("./").to_ascii_lowercase();
    let dirs = ["tests/", "test/", "__tests__/", "__mocks__/", "e2e/", "playwright/", "fixtures/"];
    if dirs.iter().any(|d| low.starts_with(d) || low.contains(&format!("/{d}"))) { return true; }
    let base = low.rsplit('/').next().unwrap_or(low.as_str());
    base == "conftest.py" || (base.starts_with("test_") && base.ends_with(".py"))
        || base.ends_with("_test.go") || base.ends_with("_test.rs") || base.ends_with("tests.swift")
        || base.contains(".test.") || base.contains(".spec.") || base.contains("_spec.") || base.contains(".stories.")
}

/// True when running inside a delegated subagent or non-interactive worker session.
pub fn is_subagent_session(session_id: Option<&str>) -> bool {
    if env::var("HERMES_SUBAGENT").ok().is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")) { return true; }
    session_id.is_some_and(|sid| {
        let low = sid.trim().to_ascii_lowercase();
        low.starts_with("subagent") || low.starts_with("sa-") || low.starts_with("deleg_")
            || low.starts_with("cron_") || low.starts_with("kanban_") || low.contains(":subagent:")
    })
}

/// Extracts a normalized production subsystem key, or `None` for bootstrap/plan/doc/test paths.
pub fn production_subsystem(rel: &str) -> Option<String> {
    let clean = rel.replace('\\', "/");
    let clean = clean.trim_start_matches("./");
    if clean.is_empty() || is_bootstrap_or_plan_path(clean) || is_test_source_path(clean) { return None; }
    let segs: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() <= 1 { return Some("root".to_string()); }
    const CONTAINERS: &[&str] = &["src", "sources", "app", "apps", "packages", "services", "crates", "cmd", "internal", "pkg", "lib"];
    let seg0 = segs[0].to_ascii_lowercase();
    if segs.len() >= 3 && CONTAINERS.contains(&seg0.as_str()) { return Some(format!("{seg0}/{}", segs[1].to_ascii_lowercase())); }
    Some(seg0)
}

/// Gate A: Block production edits inside Git repositories lacking a Birkin specification.
pub fn check_uninitialized_repo_edit(path: &Path, policy: &LoopEnforcementPolicy) -> Option<LoopBlock> {
    if !policy.enforce_loop_gates || !policy.require_birkin_spec_on_edit { return None; }
    let git_root = find_git_repo_root(path)?;
    if find_spec_file(&git_root).is_some() { return None; }
    let rel = rel_posix_best_effort(path, &git_root);
    if is_bootstrap_or_plan_path(&rel) { return None; }
    Some(block("PRETOOL_UNINITIALIZED_BIRKIN_REPO",
        format!("[birkin pre-tool] Blocked edit to `{rel}` in uninitialized Git repository `{}`. Run `birkin init` or create `.birkin/config.yaml` before editing production files.", git_root.display())))
}

fn normalized_session_id(session_id: Option<&str>) -> &str {
    session_id.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("default")
}

fn has_orchestration_evidence(git_root: &Path, sid: &str, state_dir: Option<&Path>) -> bool {
    if let Some(dir) = state_dir {
        let marker = dir.join(format!("birkin-loop-orch-{}.json", sha256_prefix16(sid)));
        if fs::read_to_string(&marker).ok().and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.get("delegated").and_then(Value::as_bool)) == Some(true) { return true; }
    }
    if git_root.join("plan.json").is_file() { return true; }
    if let Ok(entries) = fs::read_dir(git_root.join("plans")) {
        if entries.filter_map(Result::ok).any(|e| e.path().is_dir() && e.path().join("plan.json").is_file()) { return true; }
    }
    fs::read_to_string(git_root.join(".birkin").join("ledger").join("receipts.jsonl"))
        .map(|raw| raw.contains("\"plan-verify\"") || raw.contains("\"unit-admit\"")).unwrap_or(false)
}

fn default_loop_state_dir() -> PathBuf {
    let dir = default_hermes_home().join("cache").join("scratch");
    if dir.is_dir() || fs::create_dir_all(&dir).is_ok() { dir } else { env::temp_dir() }
}

fn stage_orchestration_gate(
    path: &Path, session_id: Option<&str>, state_dir: Option<&Path>, policy: &LoopEnforcementPolicy,
    staged: &mut BTreeMap<PathBuf, LoopEditState>,
) -> Option<LoopBlock> {
    if !policy.enforce_loop_gates || !policy.enforce_orchestration_gate || is_subagent_session(session_id) { return None; }
    let git_root = find_git_repo_root(path)?;
    let rel = rel_posix_best_effort(path, &git_root);
    if is_bootstrap_or_plan_path(&rel) || is_test_source_path(&rel) { return None; }
    let resolved_dir = state_dir.map(Path::to_path_buf).unwrap_or_else(default_loop_state_dir);
    let sid = normalized_session_id(session_id);
    if has_orchestration_evidence(&git_root, sid, Some(&resolved_dir)) { return None; }
    let state_path = resolved_dir.join(format!("birkin-loop-state-{}.json", sha256_prefix16(&format!("{sid}\n{}", git_root.to_string_lossy()))));
    let state = staged.get(&state_path).cloned().unwrap_or_else(|| {
        fs::read_to_string(&state_path).ok().and_then(|raw| serde_json::from_str::<LoopEditState>(&raw).ok()).unwrap_or_default()
    });
    let (mut next_files, mut next_subs) = (state.files, state.subsystems);
    next_files.insert(rel.clone());
    if let Some(sub) = production_subsystem(&rel) { next_subs.insert(sub); }
    let (files_after, subs_after) = (next_files.len(), next_subs.len());
    if files_after > policy.max_inline_edit_files as usize || subs_after >= policy.max_inline_subsystems as usize {
        return Some(block("PRETOOL_ORCHESTRATION_REQUIRED", format!("[birkin pre-tool] Blocked unorchestrated parent edit to `{rel}` ({files_after} production file(s), {subs_after} subsystem(s); inline limits: max {} file(s), <{} subsystem(s)). Author a `fly-face` plan (`plans/<slug>/plan.json`) and dispatch bounded workers (`delegate_task` / `two-hand`).", policy.max_inline_edit_files, policy.max_inline_subsystems)));
    }
    staged.insert(state_path, LoopEditState { files: next_files, subsystems: next_subs });
    None
}

fn commit_orchestration_states(staged: &BTreeMap<PathBuf, LoopEditState>) {
    for (p, st) in staged {
        if let Some(parent) = p.parent() { let _ = fs::create_dir_all(parent); }
        if let Ok(s) = serde_json::to_string_pretty(st) { let _ = fs::write(p, s); }
    }
}

/// Gate B: Block unorchestrated parent edits exceeding inline file or subsystem budgets.
pub fn check_orchestration_gate(path: &Path, session_id: Option<&str>, state_dir: Option<&Path>, policy: &LoopEnforcementPolicy) -> Option<LoopBlock> {
    let mut staged = BTreeMap::new();
    let res = stage_orchestration_gate(path, session_id, state_dir, policy, &mut staged);
    if res.is_none() { commit_orchestration_states(&staged); }
    res
}

fn is_frontend_path(rel: &str) -> bool { let l = rel.replace('\\', "/").to_ascii_lowercase(); !l.ends_with(".d.ts") && FRONTEND_EXTS.iter().any(|e| l.ends_with(e)) }
fn is_backend_path(rel: &str, swift_on: bool) -> bool { let l = rel.replace('\\', "/").to_ascii_lowercase(); !l.ends_with(".d.ts") && (swift_on || !l.ends_with(".swift")) && BACKEND_EXTS.iter().any(|e| l.ends_with(e)) }
fn is_self_exempt_guard(rel: &str, is_birkin: bool) -> bool { is_birkin && SELF_EXEMPT_GUARDS.contains(&rel.replace('\\', "/").trim_start_matches("./")) }

fn class_tokens(line: &str) -> Vec<&str> {
    line.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '{' | '}' | '(' | ')' | ',' | ';'))
        .filter(|t| !t.is_empty()).map(|t| t.rsplit(':').next().unwrap_or(t)).collect()
}

fn line_has_circle_status_dot(line: &str) -> bool {
    let toks = class_tokens(line);
    if !toks.contains(&"rounded-full") { return false; }
    let tiny_wh = toks.iter().any(|t| TINY_W.contains(t)) && toks.iter().any(|t| TINY_H.contains(t));
    tiny_wh || toks.iter().any(|t| TINY_SIZE.contains(t))
        || (toks.iter().any(|t| *t == "animate-ping" || *t == "animate-pulse") && toks.iter().any(|t| DOT_BG.iter().any(|p| t.starts_with(p))))
}

fn line_has_neon_gradient_tokens(line: &str) -> bool {
    let toks = class_tokens(line);
    toks.iter().any(|t| t.starts_with("bg-gradient-to-")) && toks.iter().any(|t| NEON_FROM.iter().any(|p| t.starts_with(p))) && toks.iter().any(|t| t.starts_with("to-"))
}

fn sanitize_js_line(line: &str, in_block: &mut bool, in_html: &mut bool, mask_strings: bool) -> String {
    let c: Vec<char> = line.chars().collect();
    let (mut out, mut i, mut quote) = (String::with_capacity(line.len()), 0usize, None::<char>);
    while i < c.len() {
        if *in_block {
            if i + 1 < c.len() && c[i] == '*' && c[i + 1] == '/' { *in_block = false; out.push_str("  "); i += 2; } else { out.push(' '); i += 1; }
        } else if *in_html {
            if i + 2 < c.len() && c[i] == '-' && c[i + 1] == '-' && c[i + 2] == '>' { *in_html = false; out.push_str("   "); i += 3; } else { out.push(' '); i += 1; }
        } else if let Some(q) = quote {
            if c[i] == '\\' && i + 1 < c.len() { out.push_str("  "); i += 2; }
            else if c[i] == q { quote = None; out.push(q); i += 1; } else { out.push(' '); i += 1; }
        } else if !mask_strings && i + 3 < c.len() && c[i] == '<' && c[i + 1] == '!' && c[i + 2] == '-' && c[i + 3] == '-' {
            *in_html = true; out.push_str("    "); i += 4;
        } else if mask_strings && i + 1 < c.len() && c[i] == '/' && c[i + 1] == '/' { break; }
        else if i + 1 < c.len() && c[i] == '/' && c[i + 1] == '*' { *in_block = true; out.push_str("  "); i += 2; }
        else if mask_strings && (c[i] == '"' || c[i] == '\'') { quote = Some(c[i]); out.push(c[i]); i += 1; }
        else { out.push(c[i]); i += 1; }
    }
    out
}

fn find_native_dialog_call(sanitized: &str, qual_re: &Regex, bare_re: &Regex) -> Option<String> {
    if let Some(m) = qual_re.find(sanitized) { return Some(m.as_str().trim().to_string()); }
    for m in bare_re.find_iter(sanitized) {
        let prefix = sanitized[..m.start()].trim_end();
        if prefix.ends_with('.') || prefix.ends_with('$') { continue; }
        let prev = prefix.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("");
        if !matches!(prev, "function" | "get" | "set") { return Some(m.as_str().trim().to_string()); }
    }
    None
}

fn scan_ui_anti_slop_content(
    rel: &str, content: &str, ui_policy: &UiPhilosophyPolicy, include_native: bool, pretool: bool,
) -> Vec<(String, usize, String, String)> {
    let mut hits = Vec::new();
    if !ui_policy.enforce_global_ui_philosophy || !is_frontend_path(rel) || is_test_source_path(rel) { return hits; }
    let btn_re = Regex::new(r#"(?:<button\b|role\s*=\s*["']button["'])"#).unwrap();
    let qual_re = Regex::new(r"\b(?:window|globalThis|self)\s*\.\s*(?:confirm|alert|prompt)\s*\(").unwrap();
    let bare_re = Regex::new(r"\b(?:confirm|alert|prompt)\s*\(").unwrap();
    let low = rel.to_ascii_lowercase();
    let mask_strings = !(low.ends_with(".html") || low.ends_with(".htm") || low.ends_with(".vue"));
    let (mut in_block, mut in_html, mut in_btn) = (false, false, false);

    for (idx, line) in content.lines().enumerate() {
        let (t, ln) = (line.trim(), idx + 1);
        let is_comment = t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') || t.starts_with("<!--");
        if ui_policy.forbid_ai_slop_ui && !is_comment {
            if line_has_circle_status_dot(line) {
                hits.push(((if pretool { "PRETOOL_UI_SLOP_CIRCLE_INDICATOR" } else { "UI_GLOBAL_SLOP_CIRCLE_INDICATOR" }).into(), ln,
                    format!("Circular status indicator dot detected in {rel}:{ln}."), "Replace tiny rounded-full status dots with explicit typography, badges, or structured status labels.".into()));
            }
            if btn_re.is_match(line) { in_btn = true; }
            if in_btn && line_has_neon_gradient_tokens(line) {
                hits.push(((if pretool { "PRETOOL_UI_SLOP_GRADIENT_BUTTON" } else { "UI_GLOBAL_SLOP_GRADIENT_BUTTON" }).into(), ln,
                    format!("Neon gradient button detected in {rel}:{ln}."), "Use flat design-system surface/accent tokens instead of neon bg-gradient-to-* buttons.".into()));
            }
            if in_btn && line.contains('>') { in_btn = false; }
        }
        if include_native && ui_policy.forbid_native_dialogs {
            let san = sanitize_js_line(line, &mut in_block, &mut in_html, mask_strings);
            if let Some(call) = find_native_dialog_call(&san, &qual_re, &bare_re) {
                hits.push(((if pretool { "PRETOOL_UI_NATIVE_DIALOG" } else { "UI_NATIVE_BROWSER_DIALOG" }).into(), ln,
                    format!("Forbidden native browser dialog `{call}` in {rel}:{ln}."), "Replace confirm/alert/prompt with an in-app confirmation modal or inline state component.".into()));
            }
        }
    }
    hits
}

fn first_new_hit(prev: Vec<(String, usize, String, String)>, next: Vec<(String, usize, String, String)>) -> Option<LoopBlock> {
    let (mut pc, mut nc) = (BTreeMap::<String, usize>::new(), BTreeMap::<String, usize>::new());
    for (r, _, _, _) in prev { *pc.entry(r).or_insert(0) += 1; }
    for (r, _, _, _) in &next { *nc.entry(r.clone()).or_insert(0) += 1; }
    next.into_iter().find(|(r, _, _, _)| nc.get(r).copied().unwrap_or(0) > pc.get(r).copied().unwrap_or(0))
        .map(|(r, _, m, rem)| block(r, format!("[birkin pre-tool] {m} {rem}")))
}

fn check_ui_edit_baseline(path: &Path, existing: Option<&str>, resulting: &str, ui_policy: &UiPhilosophyPolicy) -> Option<LoopBlock> {
    let (rel, _) = edit_rel_and_repo(path);
    let next_hits = scan_ui_anti_slop_content(&rel, resulting, ui_policy, true, true);
    if next_hits.is_empty() { return None; }
    first_new_hit(existing.map(|p| scan_ui_anti_slop_content(&rel, p, ui_policy, true, true)).unwrap_or_default(), next_hits)
}

/// Gate C (pre-tool): Check frontend file edit against global UI anti-slop & native dialog rules.
pub fn check_global_ui_anti_slop_edit(path: &Path, content: &str, ui_policy: &UiPhilosophyPolicy) -> Option<LoopBlock> { check_ui_edit_baseline(path, None, content, ui_policy) }

/// Gate C (repo audit): Scan non-test frontend files for global UI anti-slop violations.
pub fn audit_global_ui_anti_slop_repo(repo_root: &Path, spec: &ProjectSpec, ui_policy: &UiPhilosophyPolicy) -> Vec<ProjectFinding> {
    if !ui_policy.enforce_global_ui_philosophy || !ui_policy.forbid_ai_slop_ui { return Vec::new(); }
    let mut findings = Vec::new();
    for (path, rel) in walk_repo_files(repo_root, &spec.project.exclude_globs) {
        if !is_frontend_path(&rel) || is_test_source_path(&rel) { continue; }
        let Ok(raw) = fs::read_to_string(&path) else { continue };
        for (r, ln, m, rem) in scan_ui_anti_slop_content(&rel, &raw, ui_policy, false, false) { findings.push(proj_finding(r, "invariant", Some(rel.clone()), Some(ln), m, rem)); }
    }
    findings
}

fn scan_backend_floor_content(
    rel: &str, content: &str, loop_policy: &LoopEnforcementPolicy, pretool: bool, is_birkin_repo: bool, swift_on: bool,
) -> Vec<(String, usize, String, String)> {
    let mut hits = Vec::new();
    if !loop_policy.enforce_loop_gates || !loop_policy.enforce_global_backend_floor
        || !is_backend_path(rel, swift_on) || is_test_source_path(rel) || is_self_exempt_guard(rel, is_birkin_repo)
    { return hits; }
    let low = rel.to_ascii_lowercase();
    let (is_rs, is_go, is_py, is_sw) = (low.ends_with(".rs"), low.ends_with(".go"), low.ends_with(".py"), low.ends_with(".swift"));
    let is_js = low.ends_with(".ts") || low.ends_with(".js") || low.ends_with(".mjs") || low.ends_with(".cjs");
    static RE: std::sync::OnceLock<[Regex; 9]> = std::sync::OnceLock::new();
    let [rs_stub, py_stub, go_stub, js_stub, sw_stub, go_http, py_req, timeout_kw, cfg_test] = RE.get_or_init(|| [
        Regex::new(r"\b(?:todo|unimplemented)!\s*\(").unwrap(), Regex::new(r"\braise\s+NotImplementedError\b").unwrap(),
        Regex::new(r#"\bpanic\s*\(\s*"(?i:todo|not implemented|unimplemented|stub)"#).unwrap(), Regex::new(r#"\bthrow\s+new\s+Error\s*\(\s*['"](?i:todo|not implemented|unimplemented|stub)"#).unwrap(),
        Regex::new(r#"\bfatalError\s*\(\s*"(?i:todo|not implemented|unimplemented|stub)"#).unwrap(),
        Regex::new(r"(?:\bhttp\.(?:Get|Post|PostForm|Head)\s*\(|&\s*http\.Client\s*\{\s*\})").unwrap(), Regex::new(r"\brequests\.(?:get|post|put|patch|delete|head|request)\s*\([^)]*\)").unwrap(),
        Regex::new(r"\btimeout\s*=").unwrap(), Regex::new(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]").unwrap(),
    ]);

    for (idx, line) in content.lines().enumerate() {
        if is_rs && cfg_test.is_match(line) { break; }
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*") { continue; }
        let ln = idx + 1;
        let stub_count = if is_rs { rs_stub.find_iter(line).count() } else if is_py { py_stub.find_iter(line).count() }
            else if is_go { go_stub.find_iter(line).count() } else if is_js { js_stub.find_iter(line).count() } else if is_sw { sw_stub.find_iter(line).count() } else { 0 };
        for _ in 0..stub_count {
            hits.push(((if pretool { "PRETOOL_BACKEND_PROD_STUB" } else { "BACKEND_PROD_STUB" }).into(), ln,
                format!("Production stub / unimplemented placeholder found in {rel}:{ln}."), "Implement real production behavior or return a typed domain error instead of shipping stubs.".into()));
        }
        let http_count = if is_go { go_http.find_iter(line).count() } else if is_py { py_req.find_iter(line).filter(|m| !timeout_kw.is_match(m.as_str())).count() } else { 0 };
        for _ in 0..http_count {
            hits.push(((if pretool { "PRETOOL_BACKEND_HTTP_NO_TIMEOUT" } else { "BACKEND_HTTP_NO_TIMEOUT" }).into(), ln,
                format!("HTTP client call without explicit timeout in {rel}:{ln}."), "Configure an explicit bounded timeout (e.g. `timeout=...` in Python requests or `&http.Client{Timeout: ...}` in Go).".into()));
        }
    }
    hits
}

fn check_backend_edit_baseline(path: &Path, existing: Option<&str>, resulting: &str, loop_policy: &LoopEnforcementPolicy) -> Option<LoopBlock> {
    let (rel, repo_root) = edit_rel_and_repo(path);
    let is_birkin = repo_root.as_deref().is_some_and(is_birkin_repo_root);
    let spec = repo_root.as_deref().and_then(|r| crate::project_models::load_project_spec(r, None).ok());
    let swift_on = !rel.to_ascii_lowercase().ends_with(".swift") || spec.is_none_or(|(s, _)| s.swift_enabled()
        || (!path.is_absolute() && !s.project.languages.iter().any(|l| l == "swift") && !repo_root.as_deref().is_some_and(|r| r.join(&rel).exists())));
    let next_hits = scan_backend_floor_content(&rel, resulting, loop_policy, true, is_birkin, swift_on);
    if next_hits.is_empty() { return None; }
    first_new_hit(existing.map(|p| scan_backend_floor_content(&rel, p, loop_policy, true, is_birkin, swift_on)).unwrap_or_default(), next_hits)
}

/// Gate D (pre-tool): Check backend file edit against global production-floor guards.
pub fn check_global_backend_floor_edit(path: &Path, content: &str, loop_policy: &LoopEnforcementPolicy) -> Option<LoopBlock> { check_backend_edit_baseline(path, None, content, loop_policy) }

/// Gate D (repo audit): Scan production backend files for stubs and zero-timeout HTTP calls.
pub fn audit_global_backend_floor_repo(repo_root: &Path, spec: &ProjectSpec, loop_policy: &LoopEnforcementPolicy) -> Vec<ProjectFinding> {
    if !loop_policy.enforce_loop_gates || !loop_policy.enforce_global_backend_floor { return Vec::new(); }
    let is_birkin = spec.project.name == "birkin" || is_birkin_repo_root(repo_root);
    let swift_on = spec.swift_enabled();
    let mut findings = Vec::new();
    for (path, rel) in walk_repo_files(repo_root, &spec.project.exclude_globs) {
        if !is_backend_path(&rel, swift_on) || is_test_source_path(&rel) || is_self_exempt_guard(&rel, is_birkin) { continue; }
        let Ok(raw) = fs::read_to_string(&path) else { continue };
        for (r, ln, m, rem) in scan_backend_floor_content(&rel, &raw, loop_policy, false, is_birkin, swift_on) { findings.push(proj_finding(r, "invariant", Some(rel.clone()), Some(ln), m, rem)); }
    }
    findings
}

fn evaluate_file_edit_guards_staged(
    path: &Path, existing_content: Option<&str>, resulting_content: &str, session_id: Option<&str>, state_dir: Option<&Path>, policy: &RuntimePolicy, staged: &mut BTreeMap<PathBuf, LoopEditState>,
) -> Option<LoopBlock> {
    check_uninitialized_repo_edit(path, &policy.loop_enforcement)
        .or_else(|| stage_orchestration_gate(path, session_id, state_dir, &policy.loop_enforcement, staged))
        .or_else(|| check_ui_edit_baseline(path, existing_content, resulting_content, &policy.ui_philosophy))
        .or_else(|| check_backend_edit_baseline(path, existing_content, resulting_content, &policy.loop_enforcement))
}

/// Gate E (baseline-aware): Runs Gates A -> B -> C -> D; partial edits only block newly introduced C/D hits.
pub fn evaluate_loop_file_edit_guards_with_baseline(
    path: &Path, existing_content: Option<&str>, resulting_content: &str, session_id: Option<&str>, state_dir: Option<&Path>, policy: &RuntimePolicy,
) -> Option<LoopBlock> {
    let mut staged = BTreeMap::new();
    let res = evaluate_file_edit_guards_staged(path, existing_content, resulting_content, session_id, state_dir, policy, &mut staged);
    if res.is_none() { commit_orchestration_states(&staged); }
    res
}

/// Gate E: Runs Gates A -> B -> C -> D in order and returns the first pre-tool block.
pub fn evaluate_loop_file_edit_guards(path: &Path, content: &str, session_id: Option<&str>, state_dir: Option<&Path>, policy: &RuntimePolicy) -> Option<LoopBlock> { evaluate_loop_file_edit_guards_with_baseline(path, None, content, session_id, state_dir, policy) }

fn val_str<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    let obj = v.as_object()?;
    keys.iter().find_map(|k| obj.get(*k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()))
}

fn apply_edits_and_eval_staged(
    path: &Path, edits: &[&Value], is_full_write: bool, session_id: Option<&str>, state_dir: Option<&Path>, policy: &RuntimePolicy, staged: &mut BTreeMap<PathBuf, LoopEditState>,
) -> Option<LoopBlock> {
    if is_full_write {
        let content = edits.first().and_then(|e| val_str(e, &["content", "new_string", "patch"])).unwrap_or("");
        return evaluate_file_edit_guards_staged(path, None, content, session_id, state_dir, policy, staged);
    }
    let disk = if path.is_file() { fs::read_to_string(path).ok() } else { None };
    let (mut cur, mut extra) = (disk.clone(), Vec::new());
    for e in edits {
        let new_s = val_str(e, &["new_string", "new_text", "Replacement", "content"]).unwrap_or("");
        let old_s = val_str(e, &["old_string", "old_text", "Target"]).unwrap_or("");
        let rep_all = e.get("replace_all").and_then(Value::as_bool).unwrap_or(false);
        if let Some(ref mut text) = cur {
            if !old_s.is_empty() && text.contains(old_s) { *text = if rep_all { text.replace(old_s, new_s) } else { text.replacen(old_s, new_s, 1) }; continue; }
        }
        let chunk = if !new_s.is_empty() { new_s.to_string() } else if let Some(p) = val_str(e, &["patch"]) {
            let added: Vec<&str> = p.lines().filter(|l| l.starts_with('+') && !l.starts_with("+++")).map(|l| &l[1..]).collect();
            if added.is_empty() { p.to_string() } else { added.join("\n") }
        } else { String::new() };
        extra.push(chunk);
    }
    let (existing, resulting) = match cur {
        Some(mut text) => { if !extra.is_empty() { text.push('\n'); text.push_str(&extra.join("\n")); } (disk.as_deref(), text) }
        None => (None, extra.join("\n")),
    };
    evaluate_file_edit_guards_staged(path, existing, &resulting, session_id, state_dir, policy, staged)
}

/// Evaluates Gates A-D for file-editing tool calls (including `MultiEdit` and partial `patch`/`Edit`).
pub fn evaluate_loop_pre_tool_args(
    tool_name: &str, args: &Value, session_id: Option<&str>, state_dir: Option<&Path>, policy: &RuntimePolicy,
) -> Option<LoopBlock> {
    let tool = tool_name.trim();
    if !matches!(tool, "write_file" | "patch" | "Write" | "Edit" | "MultiEdit") { return None; }
    let top_path = val_str(args, &["path", "file_path"]).map(|s| PathBuf::from(s.trim()));
    let mut staged = BTreeMap::new();
    if tool == "MultiEdit" {
        if let Some(arr) = args.get("edits").and_then(Value::as_array).filter(|a| !a.is_empty()) {
            let mut grouped: Vec<(PathBuf, Vec<&Value>)> = Vec::new();
            for edit in arr {
                let Some(p) = val_str(edit, &["file_path", "path"]).map(|s| PathBuf::from(s.trim())).or_else(|| top_path.clone()) else { continue };
                if let Some((_, list)) = grouped.iter_mut().find(|(k, _)| *k == p) { list.push(edit); } else { grouped.push((p, vec![edit])); }
            }
            for (p, list) in grouped {
                if let Some(b) = apply_edits_and_eval_staged(&p, &list, false, session_id, state_dir, policy, &mut staged) { return Some(b); }
            }
            commit_orchestration_states(&staged);
            return None;
        }
    }
    let path = top_path?;
    let res = apply_edits_and_eval_staged(&path, &[args], matches!(tool, "write_file" | "Write"), session_id, state_dir, policy, &mut staged);
    if res.is_none() { commit_orchestration_states(&staged); }
    res
}

/// Gate F strict loader: fails closed on missing explicit override or malformed YAML policy.
pub fn load_global_policy_strict(policy_override: Option<&Path>) -> Result<RuntimePolicy, String> {
    if let Some(p) = policy_override { return load_policy(p); }
    let policy_path = env::var("BIRKIN_POLICY_PATH").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
        .map(PathBuf::from).unwrap_or_else(|| default_hermes_home().join("birkin-policy.yaml"));
    if !policy_path.exists() { return Ok(RuntimePolicy::default()); }
    load_policy(&policy_path)
}

/// Gate F helper: Loads global `birkin-policy.yaml`; fails closed with strict policy on parse/load error.
pub fn load_global_policy_or_default(policy_override: Option<&Path>) -> RuntimePolicy {
    load_global_policy_strict(policy_override).unwrap_or_else(|err| {
        eprintln!("[birkin] policy load error (failing closed): {err}");
        let mut strict = RuntimePolicy::default();
        strict.loop_enforcement.enforce_loop_gates = true;
        strict.ui_philosophy.enforce_global_ui_philosophy = true;
        strict.autonomy_guard.enforce_autonomy_stop = true;
        strict
    })
}

/// Gate F: Audits unspecced Git repository files against missing-spec, UI, and backend gates.
pub fn audit_unspecced_repo_files(repo_root: &Path, files: Option<&[PathBuf]>, policy: &RuntimePolicy) -> Vec<ProjectFinding> {
    if !policy.loop_enforcement.enforce_loop_gates { return Vec::new(); }
    let root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let is_birkin = is_birkin_repo_root(&root);
    let targets: Vec<(PathBuf, String)> = match files {
        Some(paths) => paths.iter().filter(|p| p.is_file()).map(|p| (p.clone(), rel_posix_best_effort(p, &root))).collect(),
        None => walk_repo_files(&root, &ProjectSpec::default().project.exclude_globs),
    };
    let mut findings = Vec::new();
    let has_non_bootstrap = targets.iter().any(|(_, rel)| !is_bootstrap_or_plan_path(rel));
    if policy.loop_enforcement.require_birkin_spec_on_edit && find_spec_file(&root).is_none() && has_non_bootstrap {
        findings.push(proj_finding("UNINITIALIZED_BIRKIN_REPO".into(), "orientation", Some(".birkin/config.yaml".into()), None,
            format!("Git repository `{}` has no Birkin specification (.birkin/config.yaml or birkin.yaml).", root.display()),
            "Run `birkin init` to create `.birkin/config.yaml` and register repository invariants.".into()));
    }
    for (path, rel) in &targets {
        let Ok(raw) = fs::read_to_string(path) else { continue };
        for (r, ln, m, rem) in scan_ui_anti_slop_content(rel, &raw, &policy.ui_philosophy, true, false) { findings.push(proj_finding(r, "invariant", Some(rel.clone()), Some(ln), m, rem)); }
        for (r, ln, m, rem) in scan_backend_floor_content(rel, &raw, &policy.loop_enforcement, false, is_birkin, false) { findings.push(proj_finding(r, "invariant", Some(rel.clone()), Some(ln), m, rem)); }
    }
    findings
}

fn read_plugin_provides_hooks(plugin_yaml: &Path) -> Option<HashSet<String>> {
    let raw = fs::read_to_string(plugin_yaml).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(&raw).ok()?;
    let seq = doc.as_mapping()?.get(serde_yaml::Value::String("provides_hooks".into()))?.as_sequence()?;
    Some(seq.iter().filter_map(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect())
}

/// Gate G (Layer 1H): Static admission check mirroring `BirkinSpec.loopEnforcementPolicyAdmitted`.
pub fn check_loop_enforcement_static(policy: &LoopEnforcementPolicy, plugins_dir: Option<&Path>) -> Vec<Finding> {
    if !policy.enforce_loop_gates { return Vec::new(); }
    let mut findings = Vec::new();
    if policy.max_inline_edit_files < 1 {
        findings.push(policy_finding("POLICY_LOOP_MAX_FILES_INVALID", format!("`loop_enforcement.max_inline_edit_files` ({}) must be >= 1.", policy.max_inline_edit_files), "Set `loop_enforcement.max_inline_edit_files` to at least 1 (recommended: 3) in birkin-policy.yaml.".into(), BTreeMap::from([("configured".into(), json!(policy.max_inline_edit_files)), ("min".into(), json!(1))])));
    }
    if policy.max_inline_subsystems < 2 {
        findings.push(policy_finding("POLICY_LOOP_MAX_SUBSYSTEMS_INVALID", format!("`loop_enforcement.max_inline_subsystems` ({}) must be >= 2.", policy.max_inline_subsystems), "Set `loop_enforcement.max_inline_subsystems` to at least 2 in birkin-policy.yaml.".into(), BTreeMap::from([("configured".into(), json!(policy.max_inline_subsystems)), ("min".into(), json!(2))])));
    }
    if policy.require_plugin_loop_hooks {
        if let Some(dir) = plugins_dir {
            let plugin_yaml = dir.join("birkin").join("plugin.yaml");
            let mut missing = Vec::new();
            match read_plugin_provides_hooks(&plugin_yaml) {
                None => missing.push("birkin/plugin.yaml missing or unreadable".to_string()),
                Some(hooks) => for req in ["pre_tool_call", "post_tool_call", "pre_verify"] { if !hooks.contains(req) { missing.push(req.to_string()); } },
            }
            if !missing.is_empty() {
                findings.push(policy_finding("POLICY_LOOP_PLUGIN_HOOK_MISSING", format!("Birkin Hermes plugin loop hooks incomplete: {}.", missing.join(", ")), "Use the private Hermes layer in SIDECHANNEL1/birkin-sidechannel (`birkin-hermes`) so plugins/birkin/plugin.yaml declares pre_tool_call, post_tool_call, and pre_verify.".into(), BTreeMap::from([("plugin_yaml".into(), json!(plugin_yaml.to_string_lossy().into_owned())), ("missing_hooks".into(), json!(missing))])));
            }
        }
    }
    findings
}
