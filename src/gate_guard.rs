//! Protected gate-artefact guard (`workflow.protected_paths`).
//!
//! Prevents implementation tasks and unapproved changes from modifying or deleting
//! gate configuration, CI workflows, Lean axiom coverage claims, or expected-output
//! fixtures without an explicit `Gate-Change-Justification:` trailer.

use crate::glob::match_glob;
use crate::project_models::{ProjectFinding, ProjectSpec};
use crate::workflow_models::PlanDocument;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

pub const GATE_CHANGE_TRAILER_KEY: &str = "Gate-Change-Justification";
pub const MIN_JUSTIFICATION_LEN: usize = 20;
pub const RULE_PROTECTED_PATH_MODIFIED: &str = "PROTECTED_PATH_MODIFIED";
pub const RULE_PROTECTED_PATH_UNCHECKED: &str = "PROTECTED_PATH_UNCHECKED";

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

fn leaf_witness(norm_pat: &str) -> String {
    let last = norm_pat.rsplit('/').next().unwrap_or("");
    if last.is_empty() || last == "**" {
        return "x".to_string();
    }
    let chars: Vec<char> = last.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' | '?' => {
                out.push('x');
                i += 1;
            }
            '[' => {
                if let Some(end) = chars[i + 1..].iter().position(|&c| c == ']') {
                    out.push('x');
                    i += end + 2;
                } else {
                    out.push('[');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    if out.is_empty() {
        "x".to_string()
    } else {
        out
    }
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
        if match_glob(&norm_ap, &norm_pat) {
            return Some(pat.as_str());
        }
        if is_dir {
            let probe_x = format!("{norm_ap}x");
            let probe_leaf = format!("{norm_ap}{}", leaf_witness(&norm_pat));
            if norm_pat.starts_with(&norm_ap)
                || match_glob(&probe_x, &norm_pat)
                || match_glob(&probe_leaf, &norm_pat)
            {
                return Some(pat.as_str());
            }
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

fn git_path(bytes: &[u8]) -> Result<String, String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| "Git reported a path that cannot be represented as UTF-8".into())
}

fn run_git(repo_root: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("git")
        .current_dir(repo_root)
        .args(args)
        .output()
        .map_err(|e| format!("Failed invoking git {}: {e}", args.join(" ")))
}

fn guard_error_finding(message: String) -> ProjectFinding {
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

fn guard_warning_finding(reason: &str, message: String, remediation: &str) -> ProjectFinding {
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

fn ref_exists(repo_root: &Path, rev: &str) -> bool {
    run_git(repo_root, &["rev-parse", "--verify", "--quiet", rev])
        .is_ok_and(|out| out.status.success())
}

fn is_shallow_repo(repo_root: &Path) -> bool {
    run_git(repo_root, &["rev-parse", "--is-shallow-repository"])
        .is_ok_and(|out| out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true")
}

fn trailer_detail_and_desc(status: &TrailerStatus) -> (&'static str, String) {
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

fn check_commit_range(
    repo_root: &Path,
    base_sha: &str,
    protected_paths: &[String],
    findings: &mut Vec<ProjectFinding>,
) {
    let range = format!("{base_sha}..HEAD");
    let rev_out = match run_git(repo_root, &["rev-list", &range]) {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            findings.push(guard_error_finding(format!(
                "Failed listing commits in {range}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
            return;
        }
        Err(err) => {
            findings.push(guard_error_finding(err));
            return;
        }
    };

    for raw_sha in String::from_utf8_lossy(&rev_out.stdout).lines() {
        let sha = raw_sha.trim();
        if sha.is_empty() {
            continue;
        }
        let diff_out = match run_git(
            repo_root,
            &["diff-tree", "--no-commit-id", "--name-only", "--no-renames", "-r", "-c", "--root", "-z", sha],
        ) {
            Ok(out) if out.status.success() => out,
            Ok(out) => {
                findings.push(guard_error_finding(format!(
                    "Failed inspecting commit {sha}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
                continue;
            }
            Err(err) => {
                findings.push(guard_error_finding(err));
                continue;
            }
        };

        let mut touched = BTreeSet::new();
        for chunk in diff_out.stdout.split(|&b| b == 0) {
            if chunk.is_empty() {
                continue;
            }
            match git_path(chunk) {
                Ok(p) => {
                    if let Some(pat) = matching_protected_glob(&p, protected_paths) {
                        touched.insert((normalize_rel_path(&p), pat.to_string()));
                    }
                }
                Err(err) => findings.push(guard_error_finding(err)),
            }
        }
        if touched.is_empty() {
            continue;
        }

        let msg_out = match run_git(repo_root, &["log", "-1", "--format=%B", sha]) {
            Ok(out) if out.status.success() => out,
            Ok(out) => {
                findings.push(guard_error_finding(format!(
                    "Failed reading commit message for {sha}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
                continue;
            }
            Err(err) => {
                findings.push(guard_error_finding(err));
                continue;
            }
        };
        let msg = String::from_utf8_lossy(&msg_out.stdout);
        let trailer = parse_gate_change_justification(&msg);
        if matches!(trailer, TrailerStatus::Valid(_)) {
            continue;
        }
        let (trailer_state, trailer_desc) = trailer_detail_and_desc(&trailer);
        let short_sha: String = sha.chars().take(10).collect();

        for (path, pat) in touched {
            let mut details = BTreeMap::new();
            details.insert("source".into(), json!("commit"));
            details.insert("commit".into(), json!(sha));
            details.insert("path".into(), json!(path));
            details.insert("pattern".into(), json!(pat));
            details.insert("trailer_status".into(), json!(trailer_state));
            findings.push(ProjectFinding {
                rule: RULE_PROTECTED_PATH_MODIFIED.into(),
                category: "workflow".into(),
                severity: "error".into(),
                file: Some(path.clone()),
                line: None,
                message: format!(
                    "Protected gate path '{path}' (matched '{pat}') was modified or deleted in commit {short_sha} with {trailer_desc}."
                ),
                remediation: format!(
                    "Revert '{path}' or amend commit {short_sha} to add a `{GATE_CHANGE_TRAILER_KEY}: <reason>` trailer of at least {MIN_JUSTIFICATION_LEN} characters."
                ),
                details,
            });
        }
    }
}

fn check_working_tree(
    repo_root: &Path,
    protected_paths: &[String],
    findings: &mut Vec<ProjectFinding>,
) {
    let status_out = match run_git(
        repo_root,
        &["status", "--porcelain=v1", "-z", "--no-renames", "-uall"],
    ) {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            findings.push(guard_error_finding(format!(
                "Failed inspecting working tree via git status: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
            return;
        }
        Err(err) => {
            findings.push(guard_error_finding(err));
            return;
        }
    };

    let mut dirty: BTreeMap<String, String> = BTreeMap::new();
    for rec in status_out.stdout.split(|&b| b == 0) {
        if rec.len() <= 3 {
            continue;
        }
        let xy = String::from_utf8_lossy(&rec[..2]).to_string();
        match git_path(&rec[3..]) {
            Ok(p) => {
                dirty.insert(normalize_rel_path(&p), xy);
            }
            Err(err) => findings.push(guard_error_finding(err)),
        }
    }

    for (path, xy) in dirty {
        let Some(pat) = matching_protected_glob(&path, protected_paths) else {
            continue;
        };
        let mut details = BTreeMap::new();
        details.insert("source".into(), json!("working_tree"));
        details.insert("path".into(), json!(path));
        details.insert("pattern".into(), json!(pat));
        details.insert("git_status".into(), json!(xy));
        findings.push(ProjectFinding {
            rule: RULE_PROTECTED_PATH_MODIFIED.into(),
            category: "workflow".into(),
            severity: "error".into(),
            file: Some(path.clone()),
            line: None,
            message: format!(
                "Protected gate path '{path}' (matched '{pat}') has uncommitted working-tree changes (git status '{xy}')."
            ),
            remediation: format!(
                "Revert '{path}', or commit the change with a `{GATE_CHANGE_TRAILER_KEY}: <reason>` trailer of at least {MIN_JUSTIFICATION_LEN} characters."
            ),
            details,
        });
    }
}

/// Audit commits since merge base with `origin/main` (falling back to `main`) plus
/// the working tree for unapproved modifications or deletions of `workflow.protected_paths`.
pub fn check_protected_paths(repo_root: &Path, spec: &ProjectSpec) -> Vec<ProjectFinding> {
    let protected_paths = &spec.workflow.protected_paths;
    if protected_paths.is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();

    match run_git(repo_root, &["rev-parse", "--is-inside-work-tree"]) {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            findings.push(guard_error_finding(format!(
                "Cannot check workflow.protected_paths outside a Git work tree: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
            return findings;
        }
        Err(err) => {
            findings.push(guard_error_finding(err));
            return findings;
        }
    }

    if ref_exists(repo_root, "HEAD") {
        let base_ref = if ref_exists(repo_root, "origin/main") {
            Some("origin/main")
        } else if ref_exists(repo_root, "main") {
            Some("main")
        } else {
            None
        };
        if let Some(target_ref) = base_ref {
            match run_git(repo_root, &["merge-base", target_ref, "HEAD"]) {
                Ok(out) if out.status.success() => {
                    let base_sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !base_sha.is_empty() {
                        check_commit_range(repo_root, &base_sha, protected_paths, &mut findings);
                    }
                }
                Ok(out) => {
                    if is_shallow_repo(repo_root) {
                        findings.push(guard_warning_finding(
                            "shallow_clone_no_merge_base",
                            format!(
                                "Protected-path commit-range check skipped: shallow clone with no merge base between {target_ref} and HEAD."
                            ),
                            "Fetch full Git history (e.g., `git fetch --unshallow` or CI `fetch-depth: 0`) so protected-path commits can be audited.",
                        ));
                    } else {
                        findings.push(guard_error_finding(format!(
                            "Failed computing merge-base between {target_ref} and HEAD: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        )));
                    }
                }
                Err(err) => findings.push(guard_error_finding(err)),
            }
        } else {
            findings.push(guard_warning_finding(
                "no_base_ref",
                "Protected-path commit-range check skipped: no base ref found (neither `origin/main` nor `main` exists).".into(),
                "Fetch or create `origin/main` or `main` so protected-path commits can be audited.",
            ));
        }
    }

    check_working_tree(repo_root, protected_paths, &mut findings);
    findings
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
