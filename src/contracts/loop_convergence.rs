//! PR CI & review convergence loop engine backed by the Lean 4 decision kernel.
//!
//! Captures revision-bound local Git cleanliness and Birkin receipts, delegates
//! GitHub PR/CI/review observation to `loop_github`, and computes all convergence
//! and `next_action` verdicts directly via `BirkinSpec.LoopConvergence` (`op: "loop_admit"`).

use crate::lean_kernel::{invoke_kernel_raw, parse_verdict, KernelVerdict};
use crate::ledger::verify_receipts_for_current_state;
pub use crate::loop_github::{
    parse_github_repo_slug, percent_encode_query_component, query_github_pr_status_hybrid,
    resolve_push_remote_and_ref, CheckRunInfo, PrObservation,
};
use crate::loop_github::{observe_pr, resolve_repo_slug, run_git};
use crate::project_models::ProjectSpec;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelLoopRequest {
    pub clean_tree: bool,
    pub receipts_verified: bool,
    pub pr_exists: bool,
    pub pr_open_or_merged: bool,
    pub pr_head_matches: bool,
    pub require_ci: bool,
    pub ci_checks_observed: usize,
    pub ci_pending: usize,
    pub ci_failed: usize,
    pub require_zero_unresolved: bool,
    pub reviews_observed: bool,
    pub unresolved_reviews: usize,
    pub changes_requested: usize,
    pub rate_limited: bool,
    pub allow_rate_limited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopKernelVerdict {
    pub verdict: KernelVerdict,
    pub next_action: String,
}

#[derive(Debug, Clone)]
pub struct LoopOptions {
    pub pr_number: Option<u64>,
    pub wait: bool,
    pub timeout_secs: u64,
    pub interval_secs: u64,
    pub require_ci: bool,
    pub require_reviews: bool,
    pub allow_rate_limited: bool,
    pub ignore_checks: Vec<String>,
    pub required_receipts: Vec<String>,
    pub offline: bool,
}

#[derive(Debug, Clone)]
pub struct LoopEvaluation {
    pub request: KernelLoopRequest,
    pub verdict: KernelVerdict,
    pub next_action: String,
    pub branch: Option<String>,
    pub head_sha: Option<String>,
    pub repo_slug: Option<String>,
    pub pr: PrObservation,
    pub missing_receipts: Vec<String>,
    pub polls: usize,
    pub duration_ms: u128,
}

/// Evaluate PR loop convergence directly via the Lean 4 decision kernel.
pub fn eval_loop(req: &KernelLoopRequest) -> Result<LoopKernelVerdict, String> {
    let mut payload = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("op".into(), json!("loop_admit"));
    }
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    let verdict = parse_verdict(&bin, &resp)?;
    let next_action = resp
        .get("next_action")
        .and_then(Value::as_str)
        .ok_or_else(|| "Lean kernel response missing string 'next_action'".to_string())?
        .to_string();
    Ok(LoopKernelVerdict { verdict, next_action })
}

pub fn current_git_branch(repo_root: &Path) -> Option<String> {
    run_git(repo_root, &["symbolic-ref", "--short", "HEAD"]).filter(|s| !s.is_empty())
}

pub fn repo_head_sha(repo_root: &Path) -> Option<String> {
    run_git(repo_root, &["rev-parse", "HEAD"]).filter(|s| !s.is_empty())
}

pub fn repo_is_clean(repo_root: &Path) -> bool {
    run_git(repo_root, &["status", "--porcelain"]).is_some_and(|s| s.trim().is_empty())
}

fn check_local_receipts(repo_root: &Path, spec: &ProjectSpec, required: &[String]) -> (bool, Vec<String>) {
    if required.is_empty() {
        return (true, Vec::new());
    }
    let res = verify_receipts_for_current_state(repo_root, spec, required, false);
    let ok = res["status"] == "PASS";
    let missing = res["missing"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect())
        .unwrap_or_default();
    (ok, missing)
}

/// Atomically snapshot branch, HEAD SHA, working-tree cleanliness, and revision-pinned receipts.
/// Re-checks HEAD and cleanliness after receipt verification so concurrent checkouts/edits fail closed.
fn snapshot_local_state(
    repo_root: &Path,
    spec: &ProjectSpec,
    required_receipts: &[String],
) -> (Option<String>, Option<String>, bool, bool, Vec<String>) {
    let head_before = repo_head_sha(repo_root);
    let branch = current_git_branch(repo_root);
    let clean_before = repo_is_clean(repo_root);
    let (receipts_ok, mut missing) = check_local_receipts(repo_root, spec, required_receipts);
    let head_after = repo_head_sha(repo_root);
    let clean_after = repo_is_clean(repo_root);
    if head_before != head_after || clean_before != clean_after {
        missing.push("concurrent_repo_change".into());
        return (branch, head_after, false, false, missing);
    }
    (branch, head_before, clean_before, receipts_ok, missing)
}

/// Evaluate PR convergence (optionally polling until CI settles or timeout expires).
/// Revalidates local revision/tree state on every poll and caps all blocking I/O to the deadline.
pub fn evaluate_pr_loop(repo_root: &Path, spec: &ProjectSpec, opts: &LoopOptions) -> Result<LoopEvaluation, String> {
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(opts.timeout_secs.max(1));
    let interval = Duration::from_secs(opts.interval_secs.max(1));

    let mut polls = 0usize;
    let mut cached_pr: Option<(Option<String>, Value, String)> = None;
    loop {
        polls += 1;
        let (branch, head_sha, clean_tree, receipts_ok, missing_receipts) =
            snapshot_local_state(repo_root, spec, &opts.required_receipts);
        let slug_info = resolve_repo_slug(repo_root, branch.as_deref());
        let repo_slug = slug_info.as_ref().map(|(s, _)| s.clone());
        let remote_branch = slug_info.as_ref().and_then(|(_, rb)| rb.clone());

        let can_continue_wait = opts.wait && opts.require_ci && !opts.offline && Instant::now() < deadline;
        let pr = if opts.offline {
            PrObservation::missing("offline")
        } else if let Some(ref slug) = repo_slug {
            observe_pr(
                repo_root, slug, remote_branch.as_deref(), head_sha.as_deref(),
                opts.pr_number, &opts.ignore_checks, can_continue_wait, deadline, &mut cached_pr,
            )?
        } else {
            PrObservation::missing("no_github_remote")
        };

        // Re-validate local revision & cleanliness after network I/O so concurrent checkouts never slip past.
        let (post_branch, post_head, post_clean, post_receipts_ok, post_missing) =
            snapshot_local_state(repo_root, spec, &opts.required_receipts);
        let stable_local = post_head == head_sha && post_clean && clean_tree && post_receipts_ok && receipts_ok;
        let eff_clean = clean_tree && post_clean && post_head == head_sha;
        let eff_receipts = receipts_ok && post_receipts_ok && post_head == head_sha;
        let eff_missing = if stable_local { missing_receipts } else { post_missing };
        let eff_head = post_head;
        let eff_branch = post_branch;

        let pr_open_or_merged = pr.merged || pr.state.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("open"));
        let pr_head_matches = eff_head.is_some() && pr.head_sha == eff_head;
        let req = KernelLoopRequest {
            clean_tree: eff_clean,
            receipts_verified: eff_receipts,
            pr_exists: pr.exists,
            pr_open_or_merged,
            pr_head_matches,
            require_ci: opts.require_ci,
            ci_checks_observed: pr.ci_checks_observed,
            ci_pending: pr.ci_pending,
            ci_failed: pr.ci_failed,
            require_zero_unresolved: opts.require_reviews,
            reviews_observed: pr.reviews_observed,
            unresolved_reviews: pr.unresolved_reviews,
            changes_requested: pr.changes_requested,
            rate_limited: pr.rate_limited,
            allow_rate_limited: opts.allow_rate_limited,
        };
        let kv = eval_loop(&req)?;
        if !(opts.wait && !opts.offline && kv.next_action == "wait_ci") || Instant::now() >= deadline {
            return Ok(LoopEvaluation {
                request: req,
                verdict: kv.verdict,
                next_action: kv.next_action,
                branch: eff_branch,
                head_sha: eff_head,
                repo_slug,
                pr,
                missing_receipts: eff_missing,
                polls,
                duration_ms: t0.elapsed().as_millis(),
            });
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(LoopEvaluation {
                request: req,
                verdict: kv.verdict,
                next_action: kv.next_action,
                branch: eff_branch,
                head_sha: eff_head,
                repo_slug,
                pr,
                missing_receipts: eff_missing,
                polls,
                duration_ms: t0.elapsed().as_millis(),
            });
        }
        thread::sleep(interval.min(rem));
        if Instant::now() >= deadline {
            return Ok(LoopEvaluation {
                request: req,
                verdict: kv.verdict,
                next_action: kv.next_action,
                branch: eff_branch,
                head_sha: eff_head,
                repo_slug,
                pr,
                missing_receipts: eff_missing,
                polls,
                duration_ms: t0.elapsed().as_millis(),
            });
        }
    }
}
