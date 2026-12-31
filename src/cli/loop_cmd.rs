//! CLI subcommand handler for `birkin loop` — PR CI & review convergence gate.

use crate::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::ledger::append_receipt;
use crate::contracts::loop_convergence::{evaluate_pr_loop, repo_head_sha, repo_is_clean, LoopOptions};
use crate::project_init::detect_project_spec;
use crate::project_models::{find_repo_root, find_spec_file, load_project_spec, ProjectSpec};
use clap::Args;
use serde_json::{json, Map};
use std::path::{Path, PathBuf};

#[derive(Args, Debug, Clone)]
pub struct LoopArgs {
    /// Repository path (defaults to current directory)
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Explicit .birkin/config.yaml path
    #[arg(long)]
    pub spec: Option<PathBuf>,
    /// Explicit Pull Request number (auto-discovered from current branch if omitted)
    #[arg(long)]
    pub pr: Option<u64>,
    /// Poll GitHub checks until CI finishes, fails, or times out
    #[arg(long)]
    pub wait: bool,
    /// Maximum seconds to wait when --wait is enabled
    #[arg(long, default_value_t = 600)]
    pub timeout: u64,
    /// Polling interval in seconds when --wait is enabled
    #[arg(long, default_value_t = 20)]
    pub interval: u64,
    /// Do not require CI checks to pass
    #[arg(long = "no-require-ci")]
    pub no_require_ci: bool,
    /// Do not require zero unresolved reviews or changes-requested reviews
    #[arg(long = "no-require-reviews")]
    pub no_require_reviews: bool,
    /// Allow convergence when an automated reviewer is neutral due to rate limiting
    #[arg(long = "allow-rate-limited")]
    pub allow_rate_limited: bool,
    /// Check-run or commit-status name(s) to ignore (repeatable)
    #[arg(long = "ignore-check")]
    pub ignore_checks: Vec<String>,
    /// Comma-separated Birkin receipt commands required on HEAD (empty to skip)
    #[arg(long, default_value = "check,verify")]
    pub require: String,
    /// Automatically include `prove` in required receipts when proofs are declared
    #[arg(long = "auto-proofs", default_value_t = true, action = clap::ArgAction::Set)]
    pub auto_proofs: bool,
    /// Skip live GitHub lookups (fail-closed local evaluation only)
    #[arg(long)]
    pub offline: bool,
    /// Do not append a loop receipt to .birkin/ledger
    #[arg(long = "no-receipt")]
    pub no_receipt: bool,
    /// Invocation surface recorded in receipt metadata
    #[arg(long, default_value = "cli")]
    pub surface: String,
    /// Emit structured JSON output
    #[arg(long = "json")]
    pub as_json: bool,
}

fn load_or_detect(path: &Path, spec: Option<&Path>) -> Result<(PathBuf, ProjectSpec), String> {
    let repo_root = find_repo_root(path);
    if let Some(sp) = spec {
        let (s, _) = load_project_spec(&repo_root, Some(sp))?;
        return Ok((repo_root, s));
    }
    if find_spec_file(&repo_root).is_some() {
        let (s, _) = load_project_spec(&repo_root, None)?;
        return Ok((repo_root, s));
    }
    Ok((repo_root.clone(), detect_project_spec(&repo_root)))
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

fn emit_cli_error(as_json: bool, msg: &str) -> i32 {
    if as_json {
        let payload = json!({
            "command": "loop",
            "status": "FAIL",
            "exit_code": EXIT_TOOL_ERROR,
            "error": msg,
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()));
    } else {
        eprintln!("ERROR: {msg}");
    }
    EXIT_TOOL_ERROR
}

pub fn handle_loop(args: &LoopArgs) -> i32 {
    if args.timeout == 0 {
        return emit_cli_error(args.as_json, "--timeout must be a positive integer");
    }
    if args.interval == 0 {
        return emit_cli_error(args.as_json, "--interval must be a positive integer");
    }
    let (repo_root, spec) = match load_or_detect(&args.path, args.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_cli_error(args.as_json, &e),
    };
    let mut reqs: Vec<String> = args
        .require
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if args.auto_proofs && spec_has_declared_proofs(&spec) && !reqs.is_empty() && !reqs.iter().any(|r| r == "prove") {
        reqs.push("prove".into());
    }

    let opts = LoopOptions {
        pr_number: args.pr,
        wait: args.wait,
        timeout_secs: args.timeout,
        interval_secs: args.interval,
        require_ci: !args.no_require_ci,
        require_reviews: !args.no_require_reviews,
        allow_rate_limited: args.allow_rate_limited,
        ignore_checks: args.ignore_checks.clone(),
        required_receipts: reqs,
        offline: args.offline,
    };

    let mut eval = match evaluate_pr_loop(&repo_root, &spec, &opts) {
        Ok(e) => e,
        Err(e) => return emit_cli_error(args.as_json, &e),
    };

    // Guard against concurrent checkout/edits between evaluation and ledger recording.
    let mut admitted = eval.verdict.admitted;
    if admitted {
        let cur_head = repo_head_sha(&repo_root);
        let cur_clean = repo_is_clean(&repo_root);
        if cur_head != eval.head_sha || !cur_clean {
            admitted = false;
            eval.next_action = "fix_local".into();
            eval.verdict.admitted = false;
            eval.verdict.reasons.push(
                "[LOOP_CONCURRENT_REPO_CHANGE] Repository HEAD or working tree changed before receipt recording; re-run `birkin loop`.".into(),
            );
        }
    }
    let exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };

    let mut receipt_sha: Option<String> = None;
    let mut receipt_error: Option<String> = None;
    if spec.telemetry.enabled && !args.no_receipt {
        let mut meta = Map::new();
        meta.insert("next_action".into(), json!(eval.next_action));
        meta.insert("evaluated_head_sha".into(), json!(eval.head_sha));
        meta.insert("pr_number".into(), json!(eval.pr.number));
        meta.insert("pr_url".into(), json!(eval.pr.url));
        meta.insert("polls".into(), json!(eval.polls));
        meta.insert("admitted".into(), json!(admitted));
        match append_receipt(
            &repo_root,
            &spec,
            "loop",
            &args.surface,
            if admitted { "PASS" } else { "FAIL" },
            exit_code,
            eval.duration_ms,
            &[],
            &[],
            meta,
        ) {
            Ok(entry) => {
                receipt_sha = entry.get("receipt_sha256").and_then(|v| v.as_str()).map(str::to_owned);
                // Re-verify HEAD still matches after append_receipt snapshot; never return PASS on drift.
                let recorded_head = entry.get("git_head").and_then(|v| v.as_str()).map(str::to_owned);
                if admitted && (recorded_head != eval.head_sha || repo_head_sha(&repo_root) != eval.head_sha) {
                    admitted = false;
                    eval.next_action = "fix_local".into();
                    eval.verdict.admitted = false;
                    eval.verdict.reasons.push(
                        "[LOOP_RECEIPT_HEAD_MISMATCH] Ledger receipt recorded a different HEAD than evaluated; refusing PASS.".into(),
                    );
                }
            }
            Err(err) => {
                eprintln!("[birkin] warning: failed recording receipt (loop): {err}");
                receipt_error = Some(err);
            }
        }
    }
    let exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };

    let report = json!({
        "command": "loop",
        "project": spec.project.name,
        "repo": repo_root.to_string_lossy(),
        "repo_slug": eval.repo_slug,
        "branch": eval.branch,
        "head_sha": eval.head_sha,
        "status": if admitted { "PASS" } else { "FAIL" },
        "exit_code": exit_code,
        "admitted": admitted,
        "next_action": eval.next_action,
        "polls": eval.polls,
        "duration_ms": eval.duration_ms as u64,
        "missing_receipts": eval.missing_receipts,
        "pr": eval.pr,
        "reasons": eval.verdict.reasons,
        "kernel_request": eval.request,
        "receipt_sha256": receipt_sha,
        "receipt_error": receipt_error,
    });

    if args.as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into()));
    } else {
        let pr_label = eval.pr.number.map(|n| format!("#{n}")).unwrap_or_else(|| "none".into());
        println!(
            "birkin loop ({}): status={} next_action={} pr={} checks={} (pending={}, failed={}) reviews={} (changes_req={}) polls={} ({}ms)",
            spec.project.name,
            if admitted { "PASS" } else { "FAIL" },
            eval.next_action,
            pr_label,
            eval.pr.ci_checks_observed,
            eval.pr.ci_pending,
            eval.pr.ci_failed,
            eval.pr.unresolved_reviews,
            eval.pr.changes_requested,
            eval.polls,
            eval.duration_ms,
        );
        if let Some(ref url) = eval.pr.url {
            println!("  PR: {url}");
        }
        for c in &eval.pr.checks {
            println!(
                "  [check] {} status={} conclusion={}{}",
                c.name,
                c.status,
                c.conclusion.as_deref().unwrap_or("pending"),
                if c.rate_limited { " (rate-limited)" } else { "" }
            );
        }
        for r in &eval.verdict.reasons {
            println!("  - {r}");
        }
    }
    exit_code
}
