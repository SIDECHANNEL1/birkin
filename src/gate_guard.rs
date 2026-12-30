//! Protected gate-artefact guard (`workflow.protected_paths`).
//!
//! Prevents implementation tasks and unapproved changes from modifying, deleting,
//! or weakening gate configuration, CI workflows, Lean axiom coverage claims, or
//! expected-output fixtures without an explicit `Gate-Change-Justification:` trailer.

use crate::glob::{glob_intersects_dir_prefix, match_glob};
use crate::project_models::{ProjectFinding, SPEC_REL_PATHS};
use crate::workflow_models::PlanDocument;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

pub use crate::gate_guard_git::check_protected_paths;

pub const GATE_CHANGE_TRAILER_KEY: &str = "Gate-Change-Justification";
pub const MIN_JUSTIFICATION_LEN: usize = 20;
pub const RULE_PROTECTED_PATH_MODIFIED: &str = "PROTECTED_PATH_MODIFIED";
pub const RULE_PROTECTED_PATH_UNCHECKED: &str = "PROTECTED_PATH_UNCHECKED";
pub const RULE_PROTECTED_PATHS_REDUCED: &str = "PROTECTED_PATHS_REDUCED";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrailerStatus {
    Valid(String),
    Missing,
    TooShort { len: usize, min: usize },
}

/// Normalize a repo-relative path to POSIX separators with leading `./` stripped.
pub fn normalize_rel_path(path: &str) -> String {
    let mut normalized = path.trim().replace('\\', "/");
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_string();
    }
    normalized
}

/// Return the first glob in `protected_paths` matching `rel_path`.
pub fn matching_protected_glob<'a>(
    rel_path: &str,
    protected_paths: &'a [String],
) -> Option<&'a str> {
    let normalized = normalize_rel_path(rel_path);
    protected_paths
        .iter()
        .find(|pat| match_glob(&normalized, pat))
        .map(String::as_str)
}

/// Return true if `rel_path` matches any glob in `protected_paths`.
pub fn matches_protected_path(rel_path: &str, protected_paths: &[String]) -> bool {
    matching_protected_glob(rel_path, protected_paths).is_some()
}

/// Return the first protected glob matched or covered by a plan task's `allowed_path`.
pub fn matching_protected_glob_for_allowed_path<'a>(
    allowed_path: &str,
    protected_paths: &'a [String],
) -> Option<&'a str> {
    let norm_ap = normalize_rel_path(allowed_path);
    if norm_ap.is_empty() {
        return None;
    }
    let is_dir = norm_ap.ends_with('/');
    for pat in protected_paths {
        let norm_pat = normalize_rel_path(pat);
        if norm_pat.is_empty() {
            continue;
        }
        if match_glob(&norm_ap, &norm_pat)
            || (is_dir && glob_intersects_dir_prefix(&norm_ap, &norm_pat))
        {
            return Some(pat.as_str());
        }
    }
    None
}

/// Parse a `Gate-Change-Justification: <reason>` trailer line from text.
pub fn parse_gate_change_justification(text: &str) -> TrailerStatus {
    let prefix = format!("{GATE_CHANGE_TRAILER_KEY}:");
    let mut max_short: Option<usize> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end();
        let Some(rest) = line.strip_prefix(&prefix) else {
            continue;
        };
        let reason = rest.trim();
        let len = reason.chars().count();
        if len >= MIN_JUSTIFICATION_LEN {
            return TrailerStatus::Valid(reason.to_string());
        }
        max_short = Some(max_short.map_or(len, |cur| cur.max(len)));
    }
    match max_short {
        Some(len) => TrailerStatus::TooShort {
            len,
            min: MIN_JUSTIFICATION_LEN,
        },
        None => TrailerStatus::Missing,
    }
}

/// Check whether a plan document carries a valid `Gate-Change-Justification:` trailer
/// in its `outcome` or `constraints`.
pub fn plan_gate_change_justification(plan: &PlanDocument) -> TrailerStatus {
    let mut lines = Vec::with_capacity(1 + plan.constraints.len());
    lines.push(plan.outcome.as_str());
    for constraint in &plan.constraints {
        lines.push(constraint.as_str());
    }
    parse_gate_change_justification(&lines.join("\n"))
}

pub(crate) fn git_path(bytes: &[u8]) -> Result<String, String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| "Git reported a path that cannot be represented as UTF-8".into())
}

pub(crate) fn run_git(repo_root: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("git")
        .current_dir(repo_root)
        .args(args)
        .output()
        .map_err(|e| format!("Failed invoking git {}: {e}", args.join(" ")))
}

pub(crate) fn guard_error_finding(message: String) -> ProjectFinding {
    ProjectFinding {
        rule: RULE_PROTECTED_PATH_MODIFIED.into(),
        category: "workflow".into(),
        severity: "error".into(),
        file: None,
        line: None,
        message,
        remediation: "Ensure this check runs inside a valid Git repository with readable history."
            .into(),
        details: BTreeMap::new(),
    }
}

pub(crate) fn guard_warning_finding(
    reason: &str,
    message: String,
    remediation: &str,
) -> ProjectFinding {
    let mut details = BTreeMap::new();
    details.insert("reason".into(), json!(reason));
    ProjectFinding {
        rule: RULE_PROTECTED_PATH_UNCHECKED.into(),
        category: "workflow".into(),
        severity: "warning".into(),
        file: None,
        line: None,
        message,
        remediation: remediation.into(),
        details,
    }
}

pub(crate) fn reduced_finding(
    spec_file: &str,
    source: &str,
    removed_globs: &[String],
) -> ProjectFinding {
    let joined = removed_globs.join(", ");
    let mut details = BTreeMap::new();
    details.insert("source".into(), json!(source));
    details.insert("removed_globs".into(), json!(removed_globs));
    let where_desc = if source == "working_tree" {
        "in the working tree"
    } else {
        "relative to the base revision without a valid trailer on the reducing commit"
    };
    ProjectFinding {
        rule: RULE_PROTECTED_PATHS_REDUCED.into(),
        category: "workflow".into(),
        severity: "error".into(),
        file: Some(spec_file.to_string()),
        line: None,
        message: format!(
            "workflow.protected_paths removed or emptied entries {where_desc}: {joined}."
        ),
        remediation: format!(
            "Restore the removed globs [{joined}] in '{spec_file}', or commit the reduction with a `{GATE_CHANGE_TRAILER_KEY}: <reason>` trailer of at least {MIN_JUSTIFICATION_LEN} characters."
        ),
        details,
    }
}

pub(crate) fn ref_exists(repo_root: &Path, rev: &str) -> bool {
    run_git(repo_root, &["rev-parse", "--verify", "--quiet", rev])
        .is_ok_and(|out| out.status.success())
}

pub(crate) fn is_shallow_repo(repo_root: &Path) -> bool {
    run_git(repo_root, &["rev-parse", "--is-shallow-repository"]).is_ok_and(|out| {
        out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true"
    })
}

pub(crate) fn trailer_detail_and_desc(status: &TrailerStatus) -> (&'static str, String) {
    match status {
        TrailerStatus::Missing => (
            "missing",
            format!("missing `{GATE_CHANGE_TRAILER_KEY}: <reason>` trailer"),
        ),
        TrailerStatus::TooShort { len, min } => (
            "too_short",
            format!(
                "`{GATE_CHANGE_TRAILER_KEY}:` reason is too short ({len} chars; minimum {min})"
            ),
        ),
        TrailerStatus::Valid(_) => ("valid", String::new()),
    }
}

pub(crate) fn normalize_project_prefix(raw: &str) -> String {
    let mut prefix = raw.trim().replace('\\', "/");
    while let Some(rest) = prefix.strip_prefix("./") {
        prefix = rest.to_string();
    }
    let prefix = prefix.trim_start_matches('/').trim_end_matches('/');
    if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix}/")
    }
}

pub(crate) fn strip_project_prefix(git_rel_path: &str, project_prefix: &str) -> Option<String> {
    let norm = normalize_rel_path(git_rel_path);
    if norm.is_empty() {
        return None;
    }
    if project_prefix.is_empty() {
        Some(norm)
    } else {
        norm.strip_prefix(project_prefix)
            .map(normalize_rel_path)
            .filter(|s| !s.is_empty())
    }
}

pub(crate) fn parse_nul_project_paths(
    bytes: &[u8],
    project_prefix: &str,
    findings: &mut Vec<ProjectFinding>,
) -> Vec<String> {
    let mut paths = Vec::new();
    for chunk in bytes.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        match git_path(chunk) {
            Ok(p) => {
                if let Some(rel) = strip_project_prefix(&p, project_prefix) {
                    paths.push(rel);
                }
            }
            Err(err) => findings.push(guard_error_finding(err)),
        }
    }
    paths
}

pub(crate) fn is_spec_rel(rel_path: &str) -> bool {
    SPEC_REL_PATHS.contains(&rel_path)
}

pub(crate) fn dedup_globs(globs: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for g in globs {
        let norm = normalize_rel_path(g);
        if !norm.is_empty() && seen.insert(norm) {
            out.push(g.clone());
        }
    }
    out
}

pub(crate) fn read_protected_paths_at_rev(
    repo_root: &Path,
    project_prefix: &str,
    rev: &str,
) -> Result<Option<(String, Vec<String>)>, String> {
    for spec_rel in SPEC_REL_PATHS {
        let obj = format!("{rev}:{project_prefix}{spec_rel}");
        if !run_git(repo_root, &["cat-file", "-e", &obj])?.status.success() {
            continue;
        }
        let show = run_git(repo_root, &["show", &obj])?;
        if !show.status.success() {
            return Err(format!(
                "Failed reading {obj}: {}",
                String::from_utf8_lossy(&show.stderr).trim()
            ));
        }
        let raw = std::str::from_utf8(&show.stdout)
            .map_err(|_| format!("Spec file {obj} is not valid UTF-8"))?;
        let val: serde_yaml::Value = serde_yaml::from_str(raw)
            .map_err(|e| format!("Failed parsing YAML from {obj}: {e}"))?;
        let globs = val
            .as_mapping()
            .and_then(|m| m.get(serde_yaml::Value::String("workflow".into())))
            .and_then(serde_yaml::Value::as_mapping)
            .and_then(|m| m.get(serde_yaml::Value::String("protected_paths".into())))
            .and_then(serde_yaml::Value::as_sequence)
            .map(|seq| {
                seq.iter()
                    .filter_map(serde_yaml::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        return Ok(Some((spec_rel.to_string(), globs)));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_globs() -> Vec<String> {
        vec![
            ".birkin/config.yaml".into(),
            "lean/spec-coverage.yaml".into(),
            ".github/workflows/**".into(),
            "tests/**/expected*.json".into(),
        ]
    }

    #[test]
    fn glob_matching_handles_protected_paths_and_normalization() {
        let globs = default_globs();
        assert_eq!(
            matching_protected_glob(".birkin/config.yaml", &globs),
            Some(".birkin/config.yaml")
        );
        assert_eq!(
            matching_protected_glob("./.birkin\\config.yaml", &globs),
            Some(".birkin/config.yaml")
        );
        assert!(matches_protected_path("lean/spec-coverage.yaml", &globs));
        assert!(matches_protected_path(".github/workflows/ci.yml", &globs));
        assert!(matches_protected_path(
            ".github/workflows/nested/release.yaml",
            &globs
        ));
        assert!(matches_protected_path("tests/expected.json", &globs));
        assert!(matches_protected_path(
            "tests/sub/deep/expected_output.json",
            &globs
        ));
        assert!(!matches_protected_path("src/lib.rs", &globs));
        assert!(!matches_protected_path("tests/sub/actual.json", &globs));
        assert!(!matches_protected_path(".github/CODEOWNERS", &globs));
    }

    #[test]
    fn allowed_path_overlap_detects_files_and_parent_directories() {
        let globs = default_globs();
        assert_eq!(
            matching_protected_glob_for_allowed_path(".birkin/config.yaml", &globs),
            Some(".birkin/config.yaml")
        );
        assert_eq!(
            matching_protected_glob_for_allowed_path(".birkin/", &globs),
            Some(".birkin/config.yaml")
        );
        assert_eq!(
            matching_protected_glob_for_allowed_path("lean/", &globs),
            Some("lean/spec-coverage.yaml")
        );
        assert_eq!(
            matching_protected_glob_for_allowed_path(".github/", &globs),
            Some(".github/workflows/**")
        );
        assert_eq!(
            matching_protected_glob_for_allowed_path(".github/workflows/", &globs),
            Some(".github/workflows/**")
        );
        assert_eq!(
            matching_protected_glob_for_allowed_path(".github/workflows/sub/", &globs),
            Some(".github/workflows/**")
        );
        assert_eq!(
            matching_protected_glob_for_allowed_path("tests/", &globs),
            Some("tests/**/expected*.json")
        );
        assert_eq!(
            matching_protected_glob_for_allowed_path("tests/sub/", &globs),
            Some("tests/**/expected*.json")
        );
        assert_eq!(
            matching_protected_glob_for_allowed_path("src/", &globs),
            None
        );
        assert_eq!(
            matching_protected_glob_for_allowed_path("src/gate_guard.rs", &globs),
            None
        );
    }

    #[test]
    fn trailer_parsing_distinguishes_valid_absent_and_too_short() {
        // Exact 20 characters
        let exact = "Gate-Change-Justification: 12345678901234567890";
        assert_eq!(
            parse_gate_change_justification(exact),
            TrailerStatus::Valid("12345678901234567890".into())
        );
        // Longer reason inside multi-line commit with CRLF and other trailers
        let multiline = "feat: update CI\r\n\r\nSigned-off-by: Test <t@example.com>\r\nGate-Change-Justification: Add new security check to CI workflow\r\n";
        assert_eq!(
            parse_gate_change_justification(multiline),
            TrailerStatus::Valid("Add new security check to CI workflow".into())
        );
        // Absent cases (including unrelated trailer and mid-line mention)
        assert_eq!(parse_gate_change_justification(""), TrailerStatus::Missing);
        assert_eq!(
            parse_gate_change_justification("fix: adjust config\n\nCo-authored-by: Dev"),
            TrailerStatus::Missing
        );
        assert_eq!(
            parse_gate_change_justification(
                "Note: Gate-Change-Justification: this is mid-line and must not match"
            ),
            TrailerStatus::Missing
        );
        // Too-short cases
        assert_eq!(
            parse_gate_change_justification("Gate-Change-Justification:"),
            TrailerStatus::TooShort { len: 0, min: 20 }
        );
        assert_eq!(
            parse_gate_change_justification("Gate-Change-Justification:    \n"),
            TrailerStatus::TooShort { len: 0, min: 20 }
        );
        assert_eq!(
            parse_gate_change_justification("Gate-Change-Justification: 1234567890123456789"),
            TrailerStatus::TooShort { len: 19, min: 20 }
        );
    }
}
