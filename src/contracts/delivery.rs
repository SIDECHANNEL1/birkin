//! Global PR-based Git delivery workflow engine backed by the Lean 4 decision kernel.
//!
//! Observes Git branch/remote/cleanliness state, revision-pinned Birkin receipts, and
//! GitHub Pull Request status (`gh pr list`), then delegates all commit, push, and
//! completion admission verdicts to `BirkinSpec.DeliveryWorkflow` (`op: "delivery_admit"`).

use crate::config_utils::load_policy;
use crate::constants::default_hermes_home;
use crate::lean_kernel::{invoke_kernel_raw, parse_verdict, KernelVerdict};
use crate::ledger::{verify_receipts_for_commit_sha, verify_receipts_for_current_state};
use crate::models::RuntimePolicy;
use crate::project_models::ProjectSpec;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelDeliveryRequest {
    pub action: String,
    pub pr_required: bool,
    pub is_protected_branch: bool,
    pub is_feature_branch: bool,
    pub has_remote: bool,
    pub has_commits: bool,
    pub is_merge_commit: bool,
    pub clean_tree: bool,
    pub receipts_verified: bool,
    pub remote_head_matches: bool,
    pub pr_exists: bool,
    pub pr_head_matches: bool,
    pub merged_via_pr: bool,
}

#[derive(Debug, Clone)]
pub struct DeliveryEvaluation {
    pub request: KernelDeliveryRequest,
    pub verdict: KernelVerdict,
    pub current_branch: Option<String>,
    pub target_branch: Option<String>,
    pub head_sha: Option<String>,
    pub pr_url: Option<String>,
    pub missing_receipts: Vec<String>,
}

/// Evaluate delivery admission directly via the Lean 4 decision kernel.
pub fn eval_delivery(req: &KernelDeliveryRequest) -> Result<KernelVerdict, String> {
    let mut payload = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("op".into(), json!("delivery_admit"));
    }
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn load_effective_global_policy(policy_override: Option<&Path>) -> Result<RuntimePolicy, String> {
    if let Some(p) = policy_override {
        return load_policy(p);
    }
    if let Some(env_path) = env::var("BIRKIN_POLICY_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return load_policy(Path::new(&env_path));
    }
    let default_path = default_hermes_home().join("birkin-policy.yaml");
    if default_path.is_file() {
        load_policy(&default_path)
    } else {
        Ok(RuntimePolicy::default())
    }
}

/// Global policy dominates per-repo opt-out: once global `require_pr_workflow` is true,
/// repositories cannot silently downgrade to `direct_allowed`.
pub fn resolve_delivery_policy(
    spec: &ProjectSpec,
    policy_override: Option<&Path>,
) -> Result<(bool, Vec<String>), String> {
    let policy = load_effective_global_policy(policy_override)?;
    let global_req = policy.runtime_guards.require_pr_workflow;
    let repo_req = spec.workflow.delivery_mode.as_deref() == Some("pr_required")
        || spec.workflow.contract_enabled("delivery");
    let pr_required = global_req || repo_req;

    let mut protected: BTreeSet<String> = policy.runtime_guards.protected_branches.iter()
        .chain(spec.workflow.protected_branches.iter())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if protected.is_empty() {
        protected.insert("main".into());
        protected.insert("master".into());
    }
    Ok((pr_required, protected.into_iter().collect()))
}

fn run_git(repo_root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").current_dir(repo_root).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn current_git_branch(repo_root: &Path) -> Option<String> {
    run_git(repo_root, &["symbolic-ref", "--short", "HEAD"]).filter(|s| !s.is_empty())
}

pub fn is_branch_protected(branch: &str, protected: &[String]) -> bool {
    let b = branch.trim().strip_prefix("refs/heads/").unwrap_or(branch.trim());
    protected.iter().any(|p| p == b)
}

/// Fail-closed probe for whether a Git repository has any configured remotes.
pub fn repo_has_remote_checked(repo_root: &Path) -> Result<bool, String> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["remote"])
        .output()
        .map_err(|e| format!("Failed executing `git remote`: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "`git remote` failed with exit {:?}: {stderr}",
            out.status.code()
        ));
    }
    Ok(!String::from_utf8_lossy(&out.stdout).trim().is_empty())
}

pub fn repo_has_remote(repo_root: &Path) -> bool {
    repo_has_remote_checked(repo_root).unwrap_or(false)
}

/// Returns true only when PR delivery workflow is required AND the Git repo has a remote.
pub fn delivery_gate_applies_to_repo(repo_root: &Path, pr_required: bool) -> bool {
    pr_required && repo_has_remote(repo_root)
}

fn repo_head_sha(repo_root: &Path) -> Option<String> {
    run_git(repo_root, &["rev-parse", "--verify", "HEAD"]).filter(|s| !s.is_empty())
}

fn repo_is_merge_in_progress(repo_root: &Path) -> bool {
    let Some(git_dir) = run_git(repo_root, &["rev-parse", "--git-dir"]) else { return false };
    let dir = PathBuf::from(&git_dir);
    (if dir.is_absolute() { dir } else { repo_root.join(dir) }).join("MERGE_HEAD").is_file()
}

fn repo_is_clean(repo_root: &Path) -> bool {
    run_git(repo_root, &["status", "--porcelain"]).is_some_and(|s| s.trim().is_empty())
}

fn spec_has_declared_proofs(spec: &ProjectSpec) -> bool {
    let has_arch = spec.proofs.prove_architecture
        && (!spec.architecture.layers.is_empty()
            || !spec.architecture.forbidden_imports.is_empty());
    has_arch
        || !spec.proofs.state_machines.is_empty()
        || !spec.proofs.policies.is_empty()
        || !spec.proofs.lean_projects.is_empty()
        || spec.proofs.ui_uniformity.is_some()
        || spec.proofs.data_relations.is_some()
}

fn required_receipt_commands(spec: &ProjectSpec) -> Vec<String> {
    let mut reqs = vec!["check".to_string(), "verify".to_string()];
    if spec_has_declared_proofs(spec) {
        reqs.push("prove".to_string());
    }
    reqs
}

fn extract_missing(res: &Value) -> Vec<String> {
    res["missing"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect())
        .unwrap_or_default()
}

fn check_receipts(repo_root: &Path, spec: &ProjectSpec, require_clean: bool) -> (bool, Vec<String>) {
    let reqs = required_receipt_commands(spec);
    let res = verify_receipts_for_current_state(repo_root, spec, &reqs, require_clean);
    (res["status"] == "PASS", extract_missing(&res))
}

fn peel_to_commit_sha(repo_root: &Path, sha: &str) -> String {
    run_git(repo_root, &["--no-replace-objects", "rev-parse", "--verify", &format!("{sha}^{{commit}}")])
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sha.to_string())
}

fn check_commit_receipts(repo_root: &Path, spec: &ProjectSpec, shas: &[String]) -> (bool, Vec<String>) {
    let reqs = required_receipt_commands(spec);
    let mut missing = BTreeSet::new();
    let mut all_ok = !shas.is_empty();
    for sha in shas {
        let commit_sha = peel_to_commit_sha(repo_root, sha);
        let res = verify_receipts_for_commit_sha(repo_root, spec, &reqs, &commit_sha);
        if res["status"] != "PASS" {
            all_ok = false;
            for m in extract_missing(&res) {
                missing.insert(format!("{m}@{}", &commit_sha[..commit_sha.len().min(10)]));
            }
        }
    }
    (all_ok, missing.into_iter().collect())
}

fn resolve_branch_remote_and_ref(repo_root: &Path, branch: &str) -> (String, String) {
    let remote = run_git(repo_root, &["config", "--get", &format!("branch.{branch}.pushRemote")])
        .filter(|s| !s.is_empty())
        .or_else(|| run_git(repo_root, &["config", "--get", "remote.pushDefault"]).filter(|s| !s.is_empty()))
        .or_else(|| run_git(repo_root, &["config", "--get", &format!("branch.{branch}.remote")]).filter(|s| !s.is_empty()))
        .or_else(|| {
            let remotes: Vec<String> = run_git(repo_root, &["remote"])
                .unwrap_or_default()
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            if remotes.iter().any(|r| r == "origin") {
                Some("origin".to_string())
            } else {
                remotes.into_iter().next()
            }
        })
        .unwrap_or_else(|| "origin".to_string());
    let remote_branch = run_git(repo_root, &["config", "--get", &format!("branch.{branch}.merge")])
        .and_then(|s| s.strip_prefix("refs/heads/").map(ToOwned::to_owned))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| branch.to_string());
    (remote, remote_branch)
}

fn parse_github_repo_slug(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches(".git");
    let rest = trimmed
        .strip_prefix("git@github.com:")
        .or_else(|| trimmed.strip_prefix("https://github.com/"))
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .or_else(|| trimmed.strip_prefix("ssh://git@github.com/"))?;
    let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 2 {
        Some(format!("{}/{}", parts[0], parts[1]))
    } else {
        None
    }
}

fn remote_branch_matches_head(repo_root: &Path, branch: &str, head_sha: &str) -> bool {
    let (remote, remote_branch) = resolve_branch_remote_and_ref(repo_root, branch);
    let ref_spec = format!("refs/heads/{remote_branch}");
    let Some(out) = run_git(repo_root, &["ls-remote", &remote, &ref_spec]) else {
        return false;
    };
    out.lines()
        .filter_map(|line| line.split_whitespace().next())
        .any(|sha| sha == head_sha)
}

fn query_github_pr_status(
    repo_root: &Path,
    branch: &str,
    head_sha: &str,
    is_protected: bool,
) -> (bool, bool, bool, Option<String>) {
    let (remote, remote_branch) = resolve_branch_remote_and_ref(repo_root, branch);
    let repo_slug = run_git(repo_root, &["remote", "get-url", &remote])
        .and_then(|u| parse_github_repo_slug(&u));
    let mut cmd = Command::new("gh");
    cmd.current_dir(repo_root).args(["pr", "list"]);
    if let Some(ref slug) = repo_slug {
        cmd.args(["-R", slug]);
    }
    if !is_protected {
        let out = cmd
            .args([
                "--head", &remote_branch, "--state", "all", "--limit", "20", "--json",
                "number,state,headRefOid,url",
            ])
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                if let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&o.stdout) {
                    let active_or_merged: Vec<&Value> = items
                        .iter()
                        .filter(|it| {
                            let st = it.get("state").and_then(Value::as_str).unwrap_or("");
                            st.eq_ignore_ascii_case("OPEN") || st.eq_ignore_ascii_case("MERGED")
                        })
                        .collect();
                    if let Some(exact) = active_or_merged
                        .iter()
                        .find(|it| it.get("headRefOid").and_then(Value::as_str) == Some(head_sha))
                    {
                        let state = exact.get("state").and_then(Value::as_str).unwrap_or("");
                        let url = exact.get("url").and_then(Value::as_str).map(ToOwned::to_owned);
                        return (true, true, state.eq_ignore_ascii_case("MERGED"), url);
                    }
                    if let Some(first) = active_or_merged.first() {
                        let url = first.get("url").and_then(Value::as_str).map(ToOwned::to_owned);
                        return (true, false, false, url);
                    }
                }
            }
        }
        return (false, false, false, None);
    }

    let out = cmd
        .args([
            "--state", "merged", "--search", head_sha, "--limit", "5", "--json",
            "number,mergeCommit,headRefOid,url",
        ])
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            if let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&o.stdout) {
                for it in &items {
                    let merge_oid = it.get("mergeCommit").and_then(|mc| mc.get("oid")).and_then(Value::as_str);
                    let head_oid = it.get("headRefOid").and_then(Value::as_str);
                    if merge_oid == Some(head_sha) || head_oid == Some(head_sha) {
                        let url = it.get("url").and_then(Value::as_str).map(ToOwned::to_owned);
                        return (true, true, true, url);
                    }
                }
            }
        }
    }
    (false, false, false, None)
}

/// Evaluate Git commit delivery admission (`action = "commit"`).
pub fn evaluate_delivery_commit(
    repo_root: &Path,
    spec: &ProjectSpec,
    policy_override: Option<&Path>,
) -> Result<DeliveryEvaluation, String> {
    let (pr_required, protected) = resolve_delivery_policy(spec, policy_override)?;
    let branch = current_git_branch(repo_root);
    let head = repo_head_sha(repo_root);
    let is_protected = branch
        .as_deref()
        .is_some_and(|b| is_branch_protected(b, &protected));
    let is_feature = branch.is_some() && !is_protected;

    let req = KernelDeliveryRequest {
        action: "commit".into(),
        pr_required,
        is_protected_branch: is_protected,
        is_feature_branch: is_feature,
        has_remote: repo_has_remote(repo_root),
        has_commits: head.is_some(),
        is_merge_commit: repo_is_merge_in_progress(repo_root),
        clean_tree: false,
        receipts_verified: true,
        remote_head_matches: false,
        pr_exists: false,
        pr_head_matches: false,
        merged_via_pr: false,
    };
    let verdict = eval_delivery(&req)?;
    Ok(DeliveryEvaluation {
        request: req,
        verdict,
        current_branch: branch.clone(),
        target_branch: branch,
        head_sha: head,
        pr_url: None,
        missing_receipts: Vec::new(),
    })
}

/// Parse `(local_sha, target_ref)` updates from Git `pre-push` stdin lines.
/// Preserves branch names for `refs/heads/<name>` and full ref names for tags or other namespaces.
pub fn parse_pre_push_updates(stdin_text: &str) -> Vec<(String, String)> {
    stdin_text
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let remote_ref = *cols.get(2)?;
            let target = if let Some(branch) = remote_ref.strip_prefix("refs/heads/") {
                (!branch.is_empty()).then(|| branch.to_string())?
            } else if remote_ref.starts_with("refs/") && !remote_ref.ends_with('/') {
                remote_ref.to_string()
            } else {
                return None;
            };
            Some((cols[1].to_string(), target))
        })
        .collect()
}

/// Parse pushed target branch names from Git `pre-push` stdin lines.
pub fn parse_pre_push_target_branches(stdin_text: &str) -> Vec<String> {
    parse_pre_push_updates(stdin_text).into_iter().map(|(_, b)| b).collect()
}

/// Evaluate Git push delivery admission (`action = "push"`).
pub fn evaluate_delivery_push(
    repo_root: &Path,
    spec: &ProjectSpec,
    target_branches: &[String],
    policy_override: Option<&Path>,
) -> Result<DeliveryEvaluation, String> {
    evaluate_delivery_push_with_commits(repo_root, spec, target_branches, &[], policy_override)
}

/// Evaluate Git push delivery admission binding clean receipts to each pushed commit SHA.
pub fn evaluate_delivery_push_with_commits(
    repo_root: &Path,
    spec: &ProjectSpec,
    target_branches: &[String],
    pushed_shas: &[String],
    policy_override: Option<&Path>,
) -> Result<DeliveryEvaluation, String> {
    let (pr_required, protected) = resolve_delivery_policy(spec, policy_override)?;
    let current = current_git_branch(repo_root);
    let head = repo_head_sha(repo_root);
    let effective_targets: Vec<String> = if target_branches.is_empty() {
        current.clone().into_iter().collect()
    } else {
        target_branches.to_vec()
    };
    let protected_hit = effective_targets.iter().find(|b| is_branch_protected(b, &protected)).cloned();
    let is_protected = protected_hit.is_some();
    let is_feature = !effective_targets.is_empty() && !is_protected;
    let effective_shas: Vec<String> = if !pushed_shas.is_empty() {
        pushed_shas.to_vec()
    } else {
        head.clone().into_iter().collect()
    };
    let (receipts_ok, missing_receipts) = check_commit_receipts(repo_root, spec, &effective_shas);
    let req = KernelDeliveryRequest {
        action: "push".into(),
        pr_required,
        is_protected_branch: is_protected,
        is_feature_branch: is_feature,
        has_remote: repo_has_remote(repo_root),
        has_commits: head.is_some(),
        is_merge_commit: false,
        clean_tree: repo_is_clean(repo_root),
        receipts_verified: receipts_ok,
        remote_head_matches: false,
        pr_exists: false,
        pr_head_matches: false,
        merged_via_pr: false,
    };
    let verdict = eval_delivery(&req)?;
    Ok(DeliveryEvaluation {
        request: req,
        verdict,
        current_branch: current,
        target_branch: protected_hit.or_else(|| effective_targets.first().cloned()),
        head_sha: head,
        pr_url: None,
        missing_receipts,
    })
}

/// Evaluate completion / PR delivery admission (`action = "complete"`).
pub fn evaluate_delivery_complete(
    repo_root: &Path, spec: &ProjectSpec, policy_override: Option<&Path>, check_remote_and_pr: bool,
) -> Result<DeliveryEvaluation, String> {
    evaluate_delivery_complete_with_pr_lookup(repo_root, spec, policy_override, check_remote_and_pr, query_github_pr_status)
}

/// Evaluate completion / PR delivery admission with a caller-supplied GitHub PR lookup function.
pub fn evaluate_delivery_complete_with_pr_lookup<F>(
    repo_root: &Path, spec: &ProjectSpec, policy_override: Option<&Path>, check_remote_and_pr: bool, pr_lookup: F,
) -> Result<DeliveryEvaluation, String>
where
    F: FnOnce(&Path, &str, &str, bool) -> (bool, bool, bool, Option<String>),
{
    let (pr_required, protected) = resolve_delivery_policy(spec, policy_override)?;
    let branch = current_git_branch(repo_root);
    let head = repo_head_sha(repo_root);
    let has_remote = repo_has_remote_checked(repo_root)?;
    let clean_tree = repo_is_clean(repo_root);
    let is_protected = branch.as_deref().is_some_and(|b| is_branch_protected(b, &protected));
    let is_feature = branch.is_some() && !is_protected;
    let (receipts_ok, missing_receipts) = check_receipts(repo_root, spec, true);

    let (mut remote_matches, mut pr_exists, mut pr_head_matches, mut merged_via_pr, mut pr_url) =
        (false, false, false, false, None);
    if pr_required && has_remote && check_remote_and_pr {
        if let (Some(b), Some(sha)) = (branch.as_deref(), head.as_deref()) {
            if !is_protected { remote_matches = remote_branch_matches_head(repo_root, b, sha); }
            let (pe, pm, mv, url) = pr_lookup(repo_root, b, sha, is_protected);
            pr_exists = pe; pr_head_matches = pm; merged_via_pr = mv; pr_url = url;
        }
    }

    let req = KernelDeliveryRequest {
        action: "complete".into(), pr_required, is_protected_branch: is_protected, is_feature_branch: is_feature,
        has_remote, has_commits: head.is_some(), is_merge_commit: false, clean_tree,
        receipts_verified: receipts_ok, remote_head_matches: remote_matches, pr_exists, pr_head_matches, merged_via_pr,
    };
    let verdict = eval_delivery(&req)?;
    Ok(DeliveryEvaluation {
        request: req, verdict, current_branch: branch.clone(), target_branch: branch,
        head_sha: head, pr_url, missing_receipts,
    })
}

const GIT_PRE_PUSH_MARKER: &str = "# birkin-managed-pre-push";

/// Install a managed Git `pre-push` hook invoking `birkin hook pre-push`.
pub fn install_git_pre_push_hook(repo_root: &Path) -> Result<Value, String> {
    let resolve = |args: &[&str]| -> Result<PathBuf, String> {
        let out = Command::new("git")
            .current_dir(repo_root)
            .args(["rev-parse", "--path-format=absolute"])
            .args(args)
            .output()
            .map_err(|e| format!("Failed resolving Git hook directory: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
        }
        let path = String::from_utf8(out.stdout).map_err(|e| e.to_string())?;
        Ok(PathBuf::from(path.trim_end_matches(['\r', '\n']))
            .components()
            .collect())
    };
    let hooks = resolve(&["--git-path", "hooks"])?;
    let standard = resolve(&["--git-common-dir"])?.join("hooks");
    let path = hooks.join("pre-push");
    let invocation = r#"birkin hook pre-push "$(git rev-parse --show-toplevel)" || exit $?"#;
    let manual = format!(
        "Git uses {}. Integrate `{invocation}` into the active pre-push hook.",
        path.display()
    );
    let same_hooks_dir = hooks.components().eq(standard.components());
    if !same_hooks_dir || hooks.is_symlink() || path.is_symlink() {
        return Err(manual);
    }
    std::fs::create_dir_all(&hooks).map_err(|e| format!("{}: {e}", hooks.display()))?;
    let managed = format!("#!/bin/sh\nset -eu\n{GIT_PRE_PUSH_MARKER}\n{invocation}\n");
    let set_exec = |p: &Path| -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(p).map_err(|e| e.to_string())?.permissions();
            perms.set_mode(perms.mode() | 0o111);
            std::fs::set_permissions(p, perms).map_err(|e| e.to_string())?;
        }
        #[cfg(not(unix))]
        let _ = p;
        Ok(())
    };
    let is_intact = |t: &str| {
        t == managed || (t.contains(GIT_PRE_PUSH_MARKER) && t.contains("hook pre-push") && t.contains("birkin"))
    };
    let status = if path.exists() {
        let text = std::fs::read_to_string(&path).map_err(|_| manual.clone())?;
        if !is_intact(&text) {
            return Err(manual);
        }
        set_exec(&path)?;
        "already_installed"
    } else {
        let tmp = hooks.join(format!(".pre-push.birkin.{}.tmp", std::process::id()));
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().create_new(true).write(true).open(&tmp)
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            if let Err(e) = f.write_all(managed.as_bytes()).and_then(|_| f.sync_all()) {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("{}: {e}", path.display()));
            }
        }
        set_exec(&tmp)?;
        let res = std::fs::hard_link(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
        match res {
            Ok(()) => "created",
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let text = std::fs::read_to_string(&path).map_err(|_| manual.clone())?;
                if !is_intact(&text) {
                    return Err(manual);
                }
                "already_installed"
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    };
    Ok(json!({"target": "git-pre-push", "path": path, "status": status}))
}

/// Return pre-commit findings when direct commits to protected branches violate the delivery contract.
pub fn pre_commit_delivery_findings(
    repo_root: &Path,
    spec: &ProjectSpec,
) -> Vec<crate::project_models::ProjectFinding> {
    let mut findings = Vec::new();
    if let Ok(delivery) = evaluate_delivery_commit(repo_root, spec, None) {
        if !delivery.verdict.admitted {
            for reason in delivery.verdict.reasons {
                findings.push(crate::project_models::ProjectFinding {
                    rule: "DELIVERY_PROTECTED_COMMIT".into(),
                    category: "workflow".into(),
                    severity: "error".into(),
                    file: None,
                    line: None,
                    message: reason,
                    remediation: "Create a feature branch (`git checkout -b <type>/<topic>`) before committing, then push and open a Pull Request.".into(),
                    details: std::collections::BTreeMap::new(),
                });
            }
        }
    }
    findings
}
