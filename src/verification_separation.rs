//! ADR-030 Pillar 3: Generator-Verifier role separation, Lean 4 SemantEq/ShadowBench
//! semantic integrity auditing, and selective test-time parallel search policy bounds.

use crate::models::{Finding, VerificationSeparationPolicy};
use crate::project_models::ProjectFinding;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use walkdir::WalkDir;

pub const MIN_PARALLEL_CANDIDATES: u32 = 2;
pub const MAX_PARALLEL_CANDIDATES: u32 = 4;
pub const MIN_MUTATION_KILL_RATE: f64 = 0.50;
pub const MAX_MUTATION_KILL_RATE: f64 = 1.00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeparationRole {
    Neutral,
    Implementer,
    Verifier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeparationBlock {
    pub rule: &'static str,
    pub message: String,
}

fn policy_finding(
    rule: &str,
    message: String,
    remediation: String,
    details: BTreeMap<String, Value>,
) -> Finding {
    Finding {
        rule: rule.to_string(),
        severity: "error".to_string(),
        layer: "policy".to_string(),
        message,
        remediation,
        details,
    }
}

/// Parse an explicit `BIRKIN_AGENT_ROLE` string into a separation role.
pub fn parse_separation_role(raw: Option<&str>) -> SeparationRole {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("implementer") | Some("generator") | Some("coder") => SeparationRole::Implementer,
        Some("verifier") | Some("auditor") | Some("spec_author") => SeparationRole::Verifier,
        _ => SeparationRole::Neutral,
    }
}

/// Read the active agent role from `BIRKIN_AGENT_ROLE`.
pub fn current_agent_separation_role() -> SeparationRole {
    let raw = std::env::var("BIRKIN_AGENT_ROLE").ok();
    parse_separation_role(raw.as_deref())
}

/// Returns true when `path` belongs to a verification / specification surface
/// (tests, Lean formal specs, or `.birkin/` policy/config files).
pub fn is_verification_surface_path(path: &Path) -> bool {
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    if segments.iter().any(|s| {
        matches!(
            *s,
            "tests" | "test" | "__tests__" | "spec" | "specs" | "lean" | ".birkin" | "e2e"
        )
    }) {
        return true;
    }
    if let Some(fname) = segments.last() {
        if fname.ends_with(".lean")
            || fname.contains(".test.")
            || fname.contains(".spec.")
            || fname.ends_with("_test.rs")
            || fname.ends_with("_test.go")
            || fname.ends_with("_test.py")
            || fname.ends_with("tests.swift")
            || fname.starts_with("test_")
            || *fname == "birkin-policy.yaml"
        {
            return true;
        }
    }
    false
}

/// Static policy validation mirroring `BirkinSpec.separationPolicyAdmitted`.
pub fn check_verification_separation_static(
    policy: &VerificationSeparationPolicy,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if policy.enforce_selective_parallel_search
        && (policy.max_parallel_candidates < MIN_PARALLEL_CANDIDATES
            || policy.max_parallel_candidates > MAX_PARALLEL_CANDIDATES)
    {
        findings.push(policy_finding(
            "POLICY_PARALLEL_CANDIDATES_INVALID",
            format!(
                "`verification_separation.max_parallel_candidates` ({}) must be within {MIN_PARALLEL_CANDIDATES}..={MAX_PARALLEL_CANDIDATES}.",
                policy.max_parallel_candidates
            ),
            format!(
                "Set `verification_separation.max_parallel_candidates` between {MIN_PARALLEL_CANDIDATES} and {MAX_PARALLEL_CANDIDATES} (recommended: 3)."
            ),
            BTreeMap::from([
                ("configured".into(), json!(policy.max_parallel_candidates)),
                ("min".into(), json!(MIN_PARALLEL_CANDIDATES)),
                ("max".into(), json!(MAX_PARALLEL_CANDIDATES)),
            ]),
        ));
    }
    if policy.require_mutation_kill_floor
        && (!policy.min_mutation_kill_rate.is_finite()
            || policy.min_mutation_kill_rate < MIN_MUTATION_KILL_RATE
            || policy.min_mutation_kill_rate > MAX_MUTATION_KILL_RATE)
    {
        findings.push(policy_finding(
            "POLICY_MUTATION_KILL_RATE_INVALID",
            format!(
                "`verification_separation.min_mutation_kill_rate` ({}) must be within {MIN_MUTATION_KILL_RATE:.2}..={MAX_MUTATION_KILL_RATE:.2}.",
                policy.min_mutation_kill_rate
            ),
            "Set `verification_separation.min_mutation_kill_rate` between 0.50 and 1.00 (recommended: 0.80).".into(),
            BTreeMap::from([
                ("configured".into(), json!(policy.min_mutation_kill_rate)),
                ("min".into(), json!(MIN_MUTATION_KILL_RATE)),
                ("max".into(), json!(MAX_MUTATION_KILL_RATE)),
            ]),
        ));
    }
    findings
}

/// Extract all target file paths from a file-editing tool payload (including MultiEdit).
fn extract_edit_paths(args: &Value) -> Vec<String> {
    let Some(obj) = args.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for key in ["path", "file_path", "target_file"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                out.push(s.trim().to_string());
            }
        }
    }
    if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
        for item in edits {
            if let Some(sub) = item.as_object() {
                for key in ["path", "file_path", "target_file"] {
                    if let Some(s) = sub.get(key).and_then(Value::as_str) {
                        if !s.trim().is_empty() {
                            out.push(s.trim().to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

/// Evaluate generator-verifier privilege separation for a file-edit tool call.
///
/// Mirrors `BirkinSpec.separationWriteAdmitted`:
/// - When `enforce_generator_verifier_separation` is true:
///   - `implementer` is blocked from editing verification surfaces (tests, Lean specs, `.birkin/`).
///   - `verifier` is blocked from editing production implementation files.
pub fn evaluate_separation_pre_tool(
    tool_name: &str,
    args: &Value,
    policy: &VerificationSeparationPolicy,
    role: SeparationRole,
) -> Option<SeparationBlock> {
    if !policy.enforce_generator_verifier_separation || role == SeparationRole::Neutral {
        return None;
    }
    if !matches!(
        tool_name.trim(),
        "write_file" | "patch" | "Write" | "Edit" | "MultiEdit"
    ) {
        return None;
    }
    for raw_path in extract_edit_paths(args) {
        let p = Path::new(&raw_path);
        let is_verif = is_verification_surface_path(p);
        match (role, is_verif) {
            (SeparationRole::Implementer, true) => {
                return Some(SeparationBlock {
                    rule: "PRETOOL_VERIFICATION_SEPARATION_VIOLATION",
                    message: format!(
                        "[birkin pre-tool] Generator-Verifier separation blocked `implementer` role from editing verification surface `{raw_path}`. Delegate test/spec/proof authoring to an independent `verifier` session."
                    ),
                });
            }
            (SeparationRole::Verifier, false) => {
                return Some(SeparationBlock {
                    rule: "PRETOOL_VERIFICATION_SEPARATION_VIOLATION",
                    message: format!(
                        "[birkin pre-tool] Generator-Verifier separation blocked `verifier` role from editing production file `{raw_path}`. Keep verification sessions isolated to tests, specs, and proofs."
                    ),
                });
            }
            _ => {}
        }
    }
    None
}

/// Selective test-time parallel search activation helper mirroring
/// `BirkinSpec.selectiveParallelSearchActivated`.
pub fn should_activate_parallel_search(
    policy: &VerificationSeparationPolicy,
    prior_failures: u32,
    is_high_risk: bool,
) -> bool {
    policy.enforce_selective_parallel_search
        && policy.max_parallel_candidates >= MIN_PARALLEL_CANDIDATES
        && policy.max_parallel_candidates <= MAX_PARALLEL_CANDIDATES
        && (is_high_risk || prior_failures >= 1)
}

/// SemantEq / ShadowBench semantic integrity audit over Lean 4 source text (comments stripped).
///
/// Detects:
/// 1. `PROOF_SEMANTIC_TAUTOLOGY_SPEC`: theorems whose goal is a vacuous tautology
///    (`: True :=`, `↔ True`, `True ↔`, `= True := by trivial`).
/// 2. `PROOF_SEMANTIC_TRIVIAL_BYPASS`: theorems proved solely via `by trivial` or `True.intro`
///    without referencing any non-trivial predicate or hypothesis.
/// 3. `PROOF_SHADOW_COUNTEREXAMPLE_MISSING` (when `require_shadow_pairs` is true):
///    Lean modules declaring `def ... : Bool` predicates with only positive (`= true`) theorems
///    and zero negative/boundary (`= false` or `≠`) theorems.
pub fn audit_lean_source_semantics(
    rel_path: &str,
    cleaned_source: &str,
    require_shadow_pairs: bool,
) -> Vec<ProjectFinding> {
    static TAUT_RE: OnceLock<Regex> = OnceLock::new();
    static TRIVIAL_PROOF_RE: OnceLock<Regex> = OnceLock::new();
    static BOOL_DEF_RE: OnceLock<Regex> = OnceLock::new();
    static THM_TRUE_RE: OnceLock<Regex> = OnceLock::new();
    static THM_FALSE_RE: OnceLock<Regex> = OnceLock::new();

    let mut findings = Vec::new();
    let taut_re = TAUT_RE.get_or_init(|| {
        Regex::new(
            r"(?m)^\s*(?:(?:private|protected|local)\s+)*(?:theorem|lemma)\s+([A-Za-z0-9_'.]+)\b[^\n]*?(?::\s*True\s*:=|↔\s*True\b|\bTrue\s*↔)",
        )
        .unwrap()
    });
    let trivial_proof_re = TRIVIAL_PROOF_RE.get_or_init(|| {
        Regex::new(
            r"(?m)^\s*(?:(?:private|protected|local)\s+)*(?:theorem|lemma)\s+([A-Za-z0-9_'.]+)\b[^\n]*?:=\s*(?:by\s+trivial\b|True\.intro\b)",
        )
        .unwrap()
    });
    let bool_def_re = BOOL_DEF_RE
        .get_or_init(|| Regex::new(r"(?m)^\s*def\s+([A-Za-z0-9_'.]+)\b[^\n]*?:\s*Bool\s*:=").unwrap());
    let thm_true_re = THM_TRUE_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*(?:theorem|lemma)\s+([A-Za-z0-9_'.]+)\b[\s\S]{0,400}?=\s*true\b")
            .unwrap()
    });
    let thm_false_re = THM_FALSE_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*(?:theorem|lemma)\s+([A-Za-z0-9_'.]+)\b[\s\S]{0,400}?(?:=\s*false\b|≠|¬)")
            .unwrap()
    });

    for caps in taut_re.captures_iter(cleaned_source) {
        let thm = &caps[1];
        let line = cleaned_source[..caps.get(0).unwrap().start()]
            .bytes()
            .filter(|&b| b == b'\n')
            .count()
            + 1;
        findings.push(ProjectFinding {
            rule: "PROOF_SEMANTIC_TAUTOLOGY_SPEC".into(),
            category: "proof".into(),
            severity: "error".into(),
            file: Some(rel_path.to_string()),
            line: Some(line),
            message: format!(
                "SemantEq audit flagged tautological theorem '{thm}' in {rel_path}:{line} (`: True` or `↔ True`)."
            ),
            remediation: "State a non-trivial semantic invariant rather than proving `True` or `P ↔ True`.".into(),
            details: BTreeMap::from([("theorem".into(), json!(thm))]),
        });
    }

    for caps in trivial_proof_re.captures_iter(cleaned_source) {
        let thm = &caps[1];
        let line = cleaned_source[..caps.get(0).unwrap().start()]
            .bytes()
            .filter(|&b| b == b'\n')
            .count()
            + 1;
        findings.push(ProjectFinding {
            rule: "PROOF_SEMANTIC_TRIVIAL_BYPASS".into(),
            category: "proof".into(),
            severity: "error".into(),
            file: Some(rel_path.to_string()),
            line: Some(line),
            message: format!(
                "SemantEq audit flagged trivial proof bypass (`by trivial` / `True.intro`) on theorem '{thm}' in {rel_path}:{line}."
            ),
            remediation: "Replace trivial vacuous proof terms with substantive kernel proofs over the target predicate.".into(),
            details: BTreeMap::from([("theorem".into(), json!(thm))]),
        });
    }

    if require_shadow_pairs && bool_def_re.is_match(cleaned_source) {
        let has_pos = thm_true_re.is_match(cleaned_source);
        let has_neg = thm_false_re.is_match(cleaned_source);
        if has_pos && !has_neg {
            findings.push(ProjectFinding {
                rule: "PROOF_SHADOW_COUNTEREXAMPLE_MISSING".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(rel_path.to_string()),
                line: Some(1),
                message: format!(
                    "ShadowBench audit flagged {rel_path}: boolean predicate module proves only `= true` cases with zero negative/rejection (`= false` / `≠`) theorems."
                ),
                remediation: "Add explicit negative/fail-closed rejection theorems proving when the predicate returns `false`.".into(),
                details: BTreeMap::new(),
            });
        }
    }

    findings
}

/// Scan an entire Lean project directory with `audit_lean_source_semantics` in parallel.
pub fn scan_lean_project_semantic_integrity(
    repo_root: &Path,
    project_dir: &Path,
    strip_comments: fn(&str) -> String,
    require_shadow_pairs: bool,
) -> Vec<ProjectFinding> {
    let mut files = Vec::new();
    for entry in WalkDir::new(project_dir)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| e.file_name().to_str() != Some(".lake"))
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && entry.path().extension().and_then(|s| s.to_str()) == Some("lean")
        {
            files.push(entry.into_path());
        }
    }
    if files.is_empty() {
        return Vec::new();
    }
    let files_ref = &files;
    let next_idx = AtomicUsize::new(0);
    let n_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(files.len());
    let mut findings = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let idx_ref = &next_idx;
            handles.push(scope.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = files_ref.get(i) else {
                        break;
                    };
                    let Ok(raw) = fs::read_to_string(path) else {
                        continue;
                    };
                    let cleaned = strip_comments(&raw);
                    let rel = path
                        .strip_prefix(repo_root)
                        .ok()
                        .map(|p| {
                            p.components()
                                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                                .collect::<Vec<_>>()
                                .join("/")
                        })
                        .unwrap_or_else(|| path.to_string_lossy().into_owned());
                    local.extend(audit_lean_source_semantics(
                        &rel,
                        &cleaned,
                        require_shadow_pairs,
                    ));
                }
                local
            }));
        }
        for h in handles {
            if let Ok(batch) = h.join() {
                findings.extend(batch);
            }
        }
    });
    findings.sort_by(|a, b| {
        (&a.file, a.line.unwrap_or(0), &a.rule, &a.message).cmp(&(
            &b.file,
            b.line.unwrap_or(0),
            &b.rule,
            &b.message,
        ))
    });
    findings
}
