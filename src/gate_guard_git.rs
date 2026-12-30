//! Git-history, net-diff, subdirectory-prefix, and base-list-reduction checks
//! for `workflow.protected_paths`.

use crate::gate_guard::{
    dedup_globs, git_path, guard_error_finding, guard_warning_finding, is_shallow_repo,
    is_spec_rel, matching_protected_glob, normalize_project_prefix, normalize_rel_path,
    parse_gate_change_justification, parse_nul_project_paths, read_protected_paths_at_rev,
    reduced_finding, ref_exists, run_git, strip_project_prefix, trailer_detail_and_desc,
    TrailerStatus, GATE_CHANGE_TRAILER_KEY, MIN_JUSTIFICATION_LEN, RULE_PROTECTED_PATH_MODIFIED,
};
use crate::project_models::{ProjectFinding, ProjectSpec};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

enum MergeBaseState {
    Found(String),
    ShallowNoMergeBase(&'static str),
    Error(String),
    NoBaseRef,
    NoHead,
}

struct CommitChanges {
    sha: String,
    paths: Vec<String>,
}

fn parse_batched_log(
    bytes: &[u8],
    project_prefix: &str,
    trailer_cache: &mut BTreeMap<String, TrailerStatus>,
    findings: &mut Vec<ProjectFinding>,
) -> Vec<CommitChanges> {
    let mut commits = Vec::new();
    let (mut i, n) = (0usize, bytes.len());
    while i < n {
        if bytes[i] != 0 {
            findings.push(guard_error_finding("Unexpected framing in batched git log output.".into()));
            break;
        }
        i += 1;
        let Some(sha_end) = bytes[i..].iter().position(|&b| b == 0).map(|o| i + o) else {
            findings.push(guard_error_finding("Truncated SHA in batched git log output.".into()));
            break;
        };
        let sha = String::from_utf8_lossy(&bytes[i..sha_end]).to_string();
        i = sha_end + 1;
        let Some(body_end) = bytes[i..].iter().position(|&b| b == 0).map(|o| i + o) else {
            findings.push(guard_error_finding("Truncated body in batched git log output.".into()));
            break;
        };
        trailer_cache.insert(sha.clone(), parse_gate_change_justification(&String::from_utf8_lossy(&bytes[i..body_end])));
        i = body_end + 1;
        if i >= n || bytes[i] != 0 {
            findings.push(guard_error_finding("Missing terminator in batched git log output.".into()));
            break;
        }
        i += 1;
        let mut paths = Vec::new();
        if i < n && bytes[i] == b'\n' {
            i += 1;
            while i < n && bytes[i] != 0 {
                let Some(p_end) = bytes[i..].iter().position(|&b| b == 0).map(|o| i + o) else {
                    findings.push(guard_error_finding("Truncated path in batched git log output.".into()));
                    i = n;
                    break;
                };
                match git_path(&bytes[i..p_end]) {
                    Ok(p) => if let Some(rel) = strip_project_prefix(&p, project_prefix) { paths.push(rel); },
                    Err(err) => findings.push(guard_error_finding(err)),
                }
                i = p_end + 1;
            }
        }
        commits.push(CommitChanges { sha, paths });
    }
    commits
}

fn list_non_merge_commits(
    repo_root: &Path,
    base_sha: &str,
    project_prefix: &str,
) -> (Vec<CommitChanges>, BTreeMap<String, TrailerStatus>, Vec<ProjectFinding>) {
    let range = format!("{base_sha}..HEAD");
    let (mut trailer_cache, mut findings) = (BTreeMap::new(), Vec::new());
    let log_out = match run_git(repo_root, &["log", "--no-merges", "--no-renames", "--no-relative", "--name-only", "-z", "--format=tformat:%x00%H%x00%B%x00", &range]) {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            findings.push(guard_error_finding(format!("Failed listing commits in {range}: {}", String::from_utf8_lossy(&out.stderr).trim())));
            return (Vec::new(), trailer_cache, findings);
        }
        Err(err) => {
            findings.push(guard_error_finding(err));
            return (Vec::new(), trailer_cache, findings);
        }
    };
    let commits = parse_batched_log(&log_out.stdout, project_prefix, &mut trailer_cache, &mut findings);
    (commits, trailer_cache, findings)
}

fn read_commit_trailer(
    repo_root: &Path,
    sha: &str,
    cache: &mut BTreeMap<String, TrailerStatus>,
    findings: &mut Vec<ProjectFinding>,
) -> Option<TrailerStatus> {
    if let Some(status) = cache.get(sha) {
        return Some(status.clone());
    }
    let msg_out = match run_git(repo_root, &["log", "-1", "--format=%B", sha]) {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            findings.push(guard_error_finding(format!(
                "Failed reading commit message for {sha}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
            return None;
        }
        Err(err) => {
            findings.push(guard_error_finding(err));
            return None;
        }
    };
    let status = parse_gate_change_justification(&String::from_utf8_lossy(&msg_out.stdout));
    cache.insert(sha.to_string(), status.clone());
    Some(status)
}

#[allow(clippy::too_many_arguments)]
fn check_protected_list_reduction(
    repo_root: &Path,
    project_prefix: &str,
    base_spec_file: &str,
    base_protected: &[String],
    head_protected: &[String],
    current_protected: &[String],
    non_merge_commits: Option<&[CommitChanges]>,
    trailer_cache: &mut BTreeMap<String, TrailerStatus>,
    findings: &mut Vec<ProjectFinding>,
) -> Vec<String> {
    let current_norm: BTreeSet<String> = current_protected.iter().map(|g| normalize_rel_path(g)).collect();
    let head_norm: BTreeSet<String> = head_protected.iter().map(|g| normalize_rel_path(g)).collect();

    let mut wt_removed = Vec::new();
    let mut commit_removed = Vec::new();
    for g in dedup_globs(base_protected) {
        let norm = normalize_rel_path(&g);
        if current_norm.contains(&norm) {
            continue;
        }
        if head_norm.contains(&norm) {
            wt_removed.push(g);
        } else {
            commit_removed.push(g);
        }
    }

    let mut unjustified_commit_removed = Vec::new();
    if !commit_removed.is_empty() {
        let mut justified = BTreeSet::new();
        let mut unjustified = BTreeSet::new();
        if let Some(commits) = non_merge_commits {
            for commit in commits.iter().filter(|c| c.paths.iter().any(|p| is_spec_rel(p))) {
                let after = match read_protected_paths_at_rev(repo_root, project_prefix, &commit.sha) {
                    Ok(Some((_, globs))) => globs,
                    Ok(None) => Vec::new(),
                    Err(err) => {
                        findings.push(guard_error_finding(err));
                        continue;
                    }
                };
                let parent_ref = format!("{}^", commit.sha);
                let before = if ref_exists(repo_root, &parent_ref) {
                    match read_protected_paths_at_rev(repo_root, project_prefix, &parent_ref) {
                        Ok(Some((_, globs))) => globs,
                        Ok(None) => Vec::new(),
                        Err(err) => {
                            findings.push(guard_error_finding(err));
                            continue;
                        }
                    }
                } else {
                    Vec::new()
                };
                let after_norm: BTreeSet<String> = after.iter().map(|g| normalize_rel_path(g)).collect();
                let removed_here: Vec<String> = before
                    .iter()
                    .map(|g| normalize_rel_path(g))
                    .filter(|norm| !norm.is_empty() && !after_norm.contains(norm))
                    .collect();
                if removed_here.is_empty() {
                    continue;
                }
                let ok = read_commit_trailer(repo_root, &commit.sha, trailer_cache, findings)
                    .is_some_and(|s| matches!(s, TrailerStatus::Valid(_)));
                if ok {
                    justified.extend(removed_here);
                } else {
                    unjustified.extend(removed_here);
                }
            }
        }
        for g in commit_removed {
            let norm = normalize_rel_path(&g);
            if !(justified.contains(&norm) && !unjustified.contains(&norm)) {
                unjustified_commit_removed.push(g);
            }
        }
    }

    if !wt_removed.is_empty() {
        findings.push(reduced_finding(base_spec_file, "working_tree", &wt_removed));
    }
    if !unjustified_commit_removed.is_empty() {
        findings.push(reduced_finding(base_spec_file, "commit", &unjustified_commit_removed));
    }

    let mut effective = current_protected.to_vec();
    effective.extend(wt_removed);
    effective.extend(unjustified_commit_removed);
    dedup_globs(&effective)
}

#[allow(clippy::too_many_arguments)]
fn check_commits_and_net_diff(
    repo_root: &Path,
    project_prefix: &str,
    base_sha: &str,
    commits: &[CommitChanges],
    net_diff_res: Result<std::process::Output, String>,
    protected_paths: &[String],
    trailer_cache: &mut BTreeMap<String, TrailerStatus>,
    findings: &mut Vec<ProjectFinding>,
) {
    let mut justified_paths = BTreeSet::new();
    let mut reported_paths = BTreeSet::new();

    for commit in commits {
        let mut touched = BTreeSet::new();
        for rel in &commit.paths {
            if let Some(pat) = matching_protected_glob(rel, protected_paths) {
                touched.insert((rel.clone(), pat.to_string()));
            }
        }
        if touched.is_empty() {
            continue;
        }
        let Some(trailer) = read_commit_trailer(repo_root, &commit.sha, trailer_cache, findings) else {
            continue;
        };
        if matches!(trailer, TrailerStatus::Valid(_)) {
            justified_paths.extend(touched.into_iter().map(|(p, _)| p));
            continue;
        }
        let (trailer_state, trailer_desc) = trailer_detail_and_desc(&trailer);
        let short_sha: String = commit.sha.chars().take(10).collect();
        for (path, pat) in touched {
            reported_paths.insert(path.clone());
            let mut details = BTreeMap::new();
            details.insert("source".into(), json!("commit"));
            details.insert("commit".into(), json!(commit.sha));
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

    let range = format!("{base_sha}..HEAD");
    let net_out = match net_diff_res {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            findings.push(guard_error_finding(format!(
                "Failed computing net diff for {range}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
            return;
        }
        Err(err) => {
            findings.push(guard_error_finding(err));
            return;
        }
    };
    let mut net_touched = BTreeSet::new();
    for rel in parse_nul_project_paths(&net_out.stdout, project_prefix, findings) {
        if let Some(pat) = matching_protected_glob(&rel, protected_paths) {
            net_touched.insert((rel, pat.to_string()));
        }
    }
    let short_base: String = base_sha.chars().take(10).collect();
    for (path, pat) in net_touched {
        if justified_paths.contains(&path) || reported_paths.contains(&path) {
            continue;
        }
        let mut details = BTreeMap::new();
        details.insert("source".into(), json!("net_diff"));
        details.insert("base".into(), json!(base_sha));
        details.insert("path".into(), json!(path));
        details.insert("pattern".into(), json!(pat));
        details.insert("trailer_status".into(), json!("missing"));
        findings.push(ProjectFinding {
            rule: RULE_PROTECTED_PATH_MODIFIED.into(),
            category: "workflow".into(),
            severity: "error".into(),
            file: Some(path.clone()),
            line: None,
            message: format!(
                "Protected gate path '{path}' (matched '{pat}') differs in net diff {short_base}..HEAD with missing `{GATE_CHANGE_TRAILER_KEY}: <reason>` trailer on any non-merge commit."
            ),
            remediation: format!(
                "Revert '{path}' relative to {short_base}, or record the change in a non-merge commit carrying a `{GATE_CHANGE_TRAILER_KEY}: <reason>` trailer of at least {MIN_JUSTIFICATION_LEN} characters."
            ),
            details,
        });
    }
}

fn check_working_tree(
    status_res: Result<std::process::Output, String>,
    project_prefix: &str,
    protected_paths: &[String],
    findings: &mut Vec<ProjectFinding>,
) {
    let status_out = match status_res {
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
    for rec in status_out.stdout.split(|&b| b == 0).filter(|r| r.len() > 3) {
        let xy = String::from_utf8_lossy(&rec[..2]).to_string();
        match git_path(&rec[3..]) {
            Ok(p) => {
                if let Some(rel) = strip_project_prefix(&p, project_prefix) {
                    dirty.insert(rel, xy);
                }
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

fn load_rev_globs(
    repo_root: &Path,
    project_prefix: &str,
    rev: Option<&str>,
    findings: &mut Vec<ProjectFinding>,
) -> (String, Vec<String>) {
    let Some(r) = rev else {
        return (".birkin/config.yaml".to_string(), Vec::new());
    };
    match read_protected_paths_at_rev(repo_root, project_prefix, r) {
        Ok(Some(pair)) => pair,
        Ok(None) => (".birkin/config.yaml".to_string(), Vec::new()),
        Err(err) => {
            findings.push(guard_error_finding(err));
            (".birkin/config.yaml".to_string(), Vec::new())
        }
    }
}

fn resolve_merge_base(repo_root: &Path) -> (bool, Option<&'static str>, MergeBaseState) {
    if let Ok(out) = run_git(repo_root, &["merge-base", "origin/main", "HEAD"]) {
        if out.status.success() {
            let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !sha.is_empty() {
                return (true, Some("origin/main"), MergeBaseState::Found(sha));
            }
        }
    }
    let has_head = ref_exists(repo_root, "HEAD");
    let base_ref = if ref_exists(repo_root, "origin/main") {
        Some("origin/main")
    } else if ref_exists(repo_root, "main") {
        Some("main")
    } else {
        None
    };
    let merge_base = if !has_head {
        MergeBaseState::NoHead
    } else if let Some(target_ref) = base_ref {
        match run_git(repo_root, &["merge-base", target_ref, "HEAD"]) {
            Ok(out) if out.status.success() => {
                let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if sha.is_empty() { MergeBaseState::NoHead } else { MergeBaseState::Found(sha) }
            }
            Ok(_) if is_shallow_repo(repo_root) => MergeBaseState::ShallowNoMergeBase(target_ref),
            Ok(out) => MergeBaseState::Error(format!(
                "Failed computing merge-base between {target_ref} and HEAD: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(err) => MergeBaseState::Error(err),
        }
    } else {
        MergeBaseState::NoBaseRef
    };
    (has_head, base_ref, merge_base)
}

/// Audit non-merge commits since merge base with `origin/main` (falling back to `main`),
/// the two-dot net diff `merge-base..HEAD`, base-list reductions (`PROTECTED_PATHS_REDUCED`),
/// and the working tree for unapproved changes to `workflow.protected_paths`.
pub fn check_protected_paths(repo_root: &Path, spec: &ProjectSpec) -> Vec<ProjectFinding> {
    let mut findings = Vec::new();
    let project_prefix = match run_git(repo_root, &["rev-parse", "--is-inside-work-tree", "--show-prefix"]) {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut lines = stdout.lines();
            if lines.next().map(str::trim) != Some("true") {
                if !spec.workflow.protected_paths.is_empty() {
                    findings.push(guard_error_finding("Cannot check workflow.protected_paths outside a Git work tree.".into()));
                }
                return findings;
            }
            normalize_project_prefix(lines.next().unwrap_or(""))
        }
        Ok(out) => {
            if !spec.workflow.protected_paths.is_empty() {
                findings.push(guard_error_finding(format!("Cannot check workflow.protected_paths outside a Git work tree: {}", String::from_utf8_lossy(&out.stderr).trim())));
            }
            return findings;
        }
        Err(err) => {
            if !spec.workflow.protected_paths.is_empty() { findings.push(guard_error_finding(err)); }
            return findings;
        }
    };

    let (status_res, (has_head, base_ref, merge_base), base_pair, head_pair, log_data, net_diff_res) = std::thread::scope(|scope| {
        let status_handle = scope.spawn(|| run_git(repo_root, &["--no-optional-locks", "status", "--porcelain=v1", "-z", "--no-renames", "-uall"]));
        let (has_head, base_ref, merge_base) = resolve_merge_base(repo_root);
        let base_spec_rev = match &merge_base {
            MergeBaseState::Found(sha) => Some(sha.as_str()),
            MergeBaseState::ShallowNoMergeBase(target_ref) => Some(*target_ref),
            MergeBaseState::Error(_) => base_ref,
            MergeBaseState::NoBaseRef => has_head.then_some("HEAD"),
            MergeBaseState::NoHead => None,
        };
        let head_handle = (has_head && base_spec_rev != Some("HEAD")).then(|| scope.spawn(|| {
            let mut f = Vec::new();
            (load_rev_globs(repo_root, &project_prefix, Some("HEAD"), &mut f), f)
        }));
        let (base_pair, log_data, net_diff_res) = match &merge_base {
            MergeBaseState::Found(base_sha) => {
                let sha_for_log = base_sha.clone();
                let prefix_for_log = project_prefix.as_str();
                let range = format!("{base_sha}..HEAD");
                let log_handle = scope.spawn(move || list_non_merge_commits(repo_root, &sha_for_log, prefix_for_log));
                let diff_handle = scope.spawn(move || run_git(repo_root, &["diff", "--name-only", "--no-renames", "--no-relative", "-z", &range]));
                let mut f = Vec::new();
                let bp = load_rev_globs(repo_root, &project_prefix, base_spec_rev, &mut f);
                ((bp, f), Some(log_handle.join().unwrap()), Some(diff_handle.join().unwrap()))
            }
            _ => {
                let mut f = Vec::new();
                ((load_rev_globs(repo_root, &project_prefix, base_spec_rev, &mut f), f), None, None)
            }
        };
        let head_pair = match head_handle {
            Some(h) => h.join().unwrap(),
            None if base_spec_rev == Some("HEAD") => (base_pair.0.clone(), Vec::new()),
            None => ((".birkin/config.yaml".to_string(), Vec::new()), Vec::new()),
        };
        (status_handle.join().unwrap(), (has_head, base_ref, merge_base), base_pair, head_pair, log_data, net_diff_res)
    });
    let _ = (has_head, base_ref);

    let ((base_spec_file, base_protected), base_findings) = base_pair;
    let ((_, head_protected), head_findings) = head_pair;
    findings.extend(base_findings);
    findings.extend(head_findings);
    if spec.workflow.protected_paths.is_empty() && base_protected.is_empty() && head_protected.is_empty() {
        return findings;
    }

    let (non_merge_commits, mut trailer_cache) = match log_data {
        Some((commits, cache, log_findings)) => {
            findings.extend(log_findings);
            (Some(commits), cache)
        }
        None => (None, BTreeMap::new()),
    };
    let effective_globs = check_protected_list_reduction(
        repo_root,
        &project_prefix,
        &base_spec_file,
        &base_protected,
        &head_protected,
        &spec.workflow.protected_paths,
        non_merge_commits.as_deref(),
        &mut trailer_cache,
        &mut findings,
    );
    if effective_globs.is_empty() {
        return findings;
    }

    match &merge_base {
        MergeBaseState::Found(base_sha) => {
            if let (Some(ref commits), Some(nd)) = (non_merge_commits, net_diff_res) {
                check_commits_and_net_diff(
                    repo_root, &project_prefix, base_sha, commits, nd, &effective_globs, &mut trailer_cache, &mut findings,
                );
            }
        }
        MergeBaseState::ShallowNoMergeBase(target_ref) => findings.push(guard_warning_finding(
            "shallow_clone_no_merge_base",
            format!("Protected-path commit-range check skipped: shallow clone with no merge base between {target_ref} and HEAD."),
            "Fetch full Git history (e.g., `git fetch --unshallow` or CI `fetch-depth: 0`) so protected-path commits can be audited.",
        )),
        MergeBaseState::Error(msg) => findings.push(guard_error_finding(msg.clone())),
        MergeBaseState::NoBaseRef => findings.push(guard_warning_finding(
            "no_base_ref",
            "Protected-path commit-range check skipped: no base ref found (neither `origin/main` nor `main` exists).".into(),
            "Fetch or create `origin/main` or `main` so protected-path commits can be audited.",
        )),
        MergeBaseState::NoHead => {}
    }

    check_working_tree(status_res, &project_prefix, &effective_globs, &mut findings);
    findings
}
