//! Hook CLI subcommand definitions and handlers (`birkin hook ...`).

use crate::autonomy_guard::evaluate_autonomy_stop_guard;
use crate::cli::approval_gate::{handle_hook_pre_send, PreSendArgs};
use crate::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::contracts::delivery::{
    evaluate_delivery_complete_with_pr_lookup, resolve_delivery_policy,
};
use crate::contracts::loop_convergence::{evaluate_pr_loop, query_github_pr_status_hybrid, LoopOptions};
use crate::loop_enforcement::{
    audit_unspecced_repo_files, load_global_policy_or_default, load_global_policy_strict,
};
use crate::hooks::{
    extract_claude_edited_paths, format_llm_feedback, read_claude_stdin_payload,
    run_post_edit_hook, run_pre_commit_hook,
};
use crate::ledger::{append_receipt, git_revision_state, verify_receipts_for_current_state};
use crate::pre_tool_guard::evaluate_pre_tool_call_with_runtime_policy;
use crate::project_init::detect_project_spec;
use crate::project_models::{find_repo_root, find_spec_file, load_project_spec, ProjectSpec};
use clap::Subcommand;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Subcommand, Debug)]
pub enum HookAction {
    #[command(name = "pre-tool")]
    PreTool {
        #[arg(long)] tool: String,
        #[arg(long = "json-stdin")] json_stdin: bool,
        #[arg(long)] args: Option<String>,
        #[arg(long)] session_id: Option<String>,
        #[arg(long)] state_dir: Option<PathBuf>,
        #[arg(long)] policy: Option<PathBuf>,
    },
    #[command(name = "post-edit")]
    PostEdit {
        #[arg(long, num_args = 0..)] files: Vec<PathBuf>,
        #[arg(long)] claude_stdin: bool,
        #[arg(long)] semantic: bool,
        #[arg(long)] block_on_error: bool,
        #[arg(long)] require_spec: bool,
        #[arg(long, default_value = "hook")] surface: String,
    },
    #[command(name = "pre-commit")]
    PreCommit {
        #[arg(default_value = ".")] path: PathBuf,
    },
    #[command(name = "pre-push")]
    PrePush {
        #[arg(default_value = ".")] path: PathBuf,
        #[arg(long = "target-branch")] target_branches: Vec<String>,
        #[arg(long)] policy: Option<PathBuf>,
    },
    #[command(name = "pre-send")]
    PreSend(PreSendArgs),
    #[command(name = "pre-complete")]
    PreComplete {
        #[arg(default_value = ".")] path: PathBuf,
        #[arg(long, default_value = "check,verify")] require: String,
        #[arg(long)] auto_proofs: bool,
        #[arg(long)] require_clean: bool,
        #[arg(long)] response: Option<String>,
        #[arg(long = "response-stdin")] response_stdin: bool,
        #[arg(long, default_value_t = 0)] attempt: u32,
        #[arg(long = "response-only")] response_only: bool,
        #[arg(long = "require-pr-converged")] require_pr_converged: bool,
        #[arg(long = "non-edit")] non_edit: bool,
        #[arg(long)] policy: Option<PathBuf>,
    },
}

/// Mandatory F10 self-contained handoff contract appended to every pre-complete / pre-verify bounce.
pub const SELF_CONTAINED_HANDOFF_CONTRACT: &str = "[birkin self-contained handoff contract] The user NEVER saw your pre-bounce draft. Rewrite your final reply from scratch so it is completely self-contained (root cause/objective, changed files/commits, verification commands with observed results, and next steps); never send a continuation fragment such as 'standalone verification also passed'.";

/// Mechanically detects fragment-only completion replies on turns with file changes.
pub fn detect_fragment_only_handoff(response: &str, attempt: u32) -> Option<String> {
    detect_fragment_only_handoff_for_mode(response, attempt, false)
}

/// Mechanically detects fragment-only completion replies, relaxing file/commit requirements on non-edit retries.
pub fn detect_fragment_only_handoff_for_mode(
    response: &str,
    attempt: u32,
    non_edit: bool,
) -> Option<String> {
    let trimmed = response.trim();
    if trimmed.is_empty() {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    let continuation_markers = [
        "also passed", "passed as well", "standalone verification also", "re-verification passed",
        "re-verification also", "as mentioned above", "see above", "same as above", "per above",
        "checks pass now", "all good now", "verified now", "単独検証も", "再検証も", "も通過",
        "も通りました", "上記の通り", "前述の通り", "先ほどの", "さきほどの",
    ];
    let has_continuation_marker = continuation_markers
        .iter()
        .any(|m| low.contains(m) || trimmed.contains(m));

    let char_len = trimmed.chars().count();
    let non_empty_lines = trimmed.lines().filter(|l| !l.trim().is_empty()).count();

    if non_edit {
        if has_continuation_marker && (char_len < 360 || non_empty_lines < 3) {
            return Some(
                "PRE_COMPLETE_FRAGMENT_HANDOFF: draft reply looks like a continuation fragment referencing an unseen pre-bounce draft."
                    .into(),
            );
        }
        return None;
    }

    let file_or_commit_markers = [
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".lean", ".md", ".yaml", ".yml",
        ".json", ".toml", ".sh", ".css", ".html", ".vue", ".svelte", "src/", "tests/", "commit",
        "changed files", "modified", "変更ファイル", "コミット",
    ];
    let has_file_or_commit = file_or_commit_markers
        .iter()
        .any(|m| low.contains(m) || trimmed.contains(m));

    let verify_markers = [
        "exit", "pass", "cargo", "npm", "pnpm", "pytest", "lake", "birkin", "test", "clippy",
        "検証", "終了コード",
    ];
    let has_verify_evidence = verify_markers
        .iter()
        .any(|m| low.contains(m) || trimmed.contains(m));

    if has_continuation_marker && (char_len < 360 || non_empty_lines < 3 || !has_file_or_commit) {
        return Some(
            "PRE_COMPLETE_FRAGMENT_HANDOFF: draft reply looks like a continuation fragment referencing an unseen pre-bounce draft."
                .into(),
        );
    }
    if char_len < 60 && !has_file_or_commit {
        return Some(
            "PRE_COMPLETE_FRAGMENT_HANDOFF: draft reply on a code-editing turn is too terse and omits changed files/verification details."
                .into(),
        );
    }
    if attempt >= 1 && char_len < 140 && (!has_file_or_commit || !has_verify_evidence) {
        return Some(
            "PRE_COMPLETE_FRAGMENT_HANDOFF: post-bounce reply is incomplete and must restate changed files, verification results, and status from scratch."
                .into(),
        );
    }
    None
}

fn load_or_detect_spec(path: &Path) -> Result<(PathBuf, ProjectSpec), String> {
    let repo_root = find_repo_root(path);
    if find_spec_file(&repo_root).is_some() {
        let (spec, _) = load_project_spec(&repo_root, None)?;
        return Ok((repo_root, spec));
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

pub fn handle_hook_pre_tool(
    tool: &str,
    json_stdin: bool,
    args_json: Option<&str>,
    session_id: Option<&str>,
    state_dir: Option<&Path>,
    policy_path: Option<&Path>,
) -> i32 {
    let raw_args = if let Some(inline) = args_json {
        inline.to_string()
    } else if json_stdin {
        let mut buf = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
            eprintln!("ERROR: failed reading pre-tool stdin: {e}");
            return EXIT_TOOL_ERROR;
        }
        buf
    } else {
        "{}".to_string()
    };

    let parsed: Value = match serde_json::from_str(if raw_args.trim().is_empty() {
        "{}"
    } else {
        &raw_args
    }) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: invalid pre-tool JSON args: {e}");
            return EXIT_TOOL_ERROR;
        }
    };

    let resolved_policy = match load_global_policy_strict(policy_path) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("ERROR: failed loading Birkin policy: {err}");
            return EXIT_TOOL_ERROR;
        }
    };
    let decision = evaluate_pre_tool_call_with_runtime_policy(
        tool,
        &parsed,
        session_id,
        state_dir,
        &resolved_policy,
        cfg!(target_os = "macos"),
    );
    if decision.is_blocked() {
        println!("{}", serde_json::to_string(&decision).unwrap_or_else(|_| "{}".into()));
        return EXIT_STATIC;
    }
    if decision.auth.is_some() {
        println!("{}", serde_json::to_string(&decision).unwrap_or_else(|_| "{}".into()));
    }
    EXIT_PASS
}

pub fn handle_hook_post_edit(
    files: &[PathBuf],
    claude_stdin: bool,
    semantic: bool,
    block_on_error: bool,
    require_spec: bool,
    surface: &str,
) -> i32 {
    if claude_stdin {
        let Ok(payload) = read_claude_stdin_payload() else {
            return EXIT_PASS;
        };
        let paths = extract_claude_edited_paths(&payload);
        if paths.is_empty() {
            return EXIT_PASS;
        }
        let Ok((code, findings, feedback)) =
            run_post_edit_hook(&paths, "claude-hook", semantic, false)
        else {
            return EXIT_PASS;
        };
        if !findings.is_empty() && !feedback.is_empty() {
            println!(
                "{}",
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "additionalContext": feedback,
                    }
                })
            );
        }
        return if block_on_error { code } else { EXIT_PASS };
    }

    match run_post_edit_hook(files, surface, semantic, require_spec) {
        Ok((code, _, feedback)) => {
            if !feedback.is_empty() {
                if code != EXIT_PASS {
                    eprintln!("{feedback}");
                } else {
                    println!("{feedback}");
                }
            }
            if block_on_error { code } else { EXIT_PASS }
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            EXIT_TOOL_ERROR
        }
    }
}

pub fn handle_hook_pre_commit(path: &Path) -> i32 {
    let repo_root = find_repo_root(path);
    match run_pre_commit_hook(&repo_root) {
        Ok((code, _, feedback)) => {
            if !feedback.is_empty() {
                if code != EXIT_PASS {
                    eprintln!("{feedback}");
                } else {
                    println!("{feedback}");
                }
            }
            code
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            EXIT_TOOL_ERROR
        }
    }
}

pub fn handle_hook_pre_push(
    path: &Path,
    target_branches: &[String],
    policy_override: Option<&Path>,
) -> i32 {
    let t0 = std::time::Instant::now();
    let (repo_root, spec) = match load_or_detect_spec(path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return EXIT_TOOL_ERROR;
        }
    };
    let mut targets = target_branches.to_vec();
    let mut pushed_shas: Vec<String> = Vec::new();
    let mut push_updates: Vec<(String, String)> = Vec::new();
    if targets.is_empty() && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let mut buf = String::new();
        if std::io::stdin().read_to_string(&mut buf).is_ok() {
            for (sha, branch) in crate::contracts::delivery::parse_pre_push_updates(&buf) {
                push_updates.push((sha.clone(), branch.clone()));
                if !branch.is_empty() {
                    targets.push(branch);
                }
                if !sha.is_empty() && !sha.chars().all(|c| c == '0') {
                    pushed_shas.push(sha);
                }
            }
        }
    }
    let bypass_findings = if spec.approval_gate.enabled {
        crate::contracts::approval_adapter::audit_pre_push_bypasses(&repo_root, &spec, &push_updates)
    } else {
        Vec::new()
    };
    let eval = match crate::contracts::delivery::evaluate_delivery_push_with_commits(
        &repo_root,
        &spec,
        &targets,
        &pushed_shas,
        policy_override,
    ) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[birkin pre-push] ERROR: {e}");
            return EXIT_TOOL_ERROR;
        }
    };
    let exit_code = if eval.verdict.admitted && bypass_findings.is_empty() {
        EXIT_PASS
    } else {
        EXIT_STATIC
    };
    if !bypass_findings.is_empty() {
        eprintln!("{}", format_llm_feedback(&bypass_findings, 12));
    }
    if spec.telemetry.enabled {
        let mut meta = serde_json::Map::new();
        meta.insert("action".into(), json!("push"));
        meta.insert("target_branch".into(), json!(eval.target_branch));
        meta.insert("admitted".into(), json!(eval.verdict.admitted));
        let _ = append_receipt(
            &repo_root,
            &spec,
            "hook:pre-push",
            "git-hook",
            if eval.verdict.admitted { "PASS" } else { "FAIL" },
            exit_code,
            t0.elapsed().as_millis(),
            &[],
            &[],
            meta,
        );
    }
    if !eval.verdict.admitted {
        eprintln!("[birkin pre-push] Push blocked by Lean delivery contract:");
        for r in &eval.verdict.reasons {
            eprintln!("  - {r}");
        }
        if !eval.missing_receipts.is_empty() {
            eprintln!(
                "  Missing receipts for current revision: {:?}",
                eval.missing_receipts
            );
        }
    }
    exit_code
}

#[allow(clippy::too_many_arguments)]
pub fn handle_hook_pre_complete(
    path: &Path, require: &str, auto_proofs: bool, require_clean: bool,
    response: Option<&str>, response_stdin: bool, attempt: u32,
    response_only: bool, require_pr_converged: bool, non_edit: bool, policy_override: Option<&Path>,
) -> i32 {
    let global_policy = if policy_override.is_some() {
        match load_global_policy_strict(policy_override) {
            Ok(p) => p,
            Err(err) => { eprintln!("[birkin] Fail-closed: invalid policy: {err}"); return EXIT_TOOL_ERROR; }
        }
    } else { load_global_policy_or_default(None) };
    let draft_response = if let Some(inline) = response {
        Some(inline.to_string())
    } else if response_stdin {
        let mut buf = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
            eprintln!("ERROR: failed reading pre-complete response stdin: {e}");
            return EXIT_TOOL_ERROR;
        }
        Some(buf)
    } else {
        None
    };

    let hook_started = std::time::Instant::now();
    let hook_budget = std::time::Duration::from_secs(20);
    if !response_only {
        let (repo_root, spec) = match load_or_detect_spec(path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return EXIT_TOOL_ERROR;
            }
        };
        let mut skip_default_receipts = false;
        if find_spec_file(&repo_root).is_none() {
            if global_policy.loop_enforcement.enforce_loop_gates {
                let loop_findings = audit_unspecced_repo_files(&repo_root, None, &global_policy);
                if loop_findings.iter().any(|f| f.severity == "error") {
                    let fb = format_llm_feedback(&loop_findings, 12);
                    eprintln!("{fb}\n{SELF_CONTAINED_HANDOFF_CONTRACT}");
                    return EXIT_STATIC;
                }
            } else {
                skip_default_receipts = true;
            }
        }
        let mut reqs: Vec<String> = if skip_default_receipts {
            Vec::new()
        } else {
            require
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        if !skip_default_receipts
            && auto_proofs
            && spec_has_declared_proofs(&spec)
            && !reqs.iter().any(|r| r == "prove")
        {
            reqs.push("prove".to_string());
        }
        if !skip_default_receipts {
            let res = verify_receipts_for_current_state(&repo_root, &spec, &reqs, require_clean);
            if res["status"] != "PASS" {
                eprintln!(
                    "[birkin] Missing passing receipts for exact current revision: missing={}\n{}",
                    res["missing"], SELF_CONTAINED_HANDOFF_CONTRACT
                );
                return EXIT_STATIC;
            }
        } else if require_clean {
            let rev = git_revision_state(&repo_root, None);
            if rev.tree_digest.is_none() || rev.git_dirty {
                let reason = if rev.tree_digest.is_none() {
                    "Cannot snapshot working tree"
                } else {
                    "Working tree is dirty while --require-clean is set"
                };
                eprintln!("[birkin] {reason}\n{SELF_CONTAINED_HANDOFF_CONTRACT}");
                return EXIT_STATIC;
            }
        }
        let delivery_required = match resolve_delivery_policy(&spec, policy_override) {
            Ok((required, _)) => required,
            Err(err) => {
                eprintln!(
                    "[birkin] Fail-closed: delivery policy resolution error: {err}\n{SELF_CONTAINED_HANDOFF_CONTRACT}"
                );
                return EXIT_STATIC;
            }
        };
        if delivery_required {
            match evaluate_delivery_complete_with_pr_lookup(
                &repo_root,
                &spec,
                policy_override,
                true,
                query_github_pr_status_hybrid,
            ) {
                Ok(eval) if !eval.verdict.admitted => {
                    let reasons = eval.verdict.reasons.join("; ");
                    let guidance = if eval.request.has_remote {
                        "Create a feature branch, commit signed verified changes, push the branch, and open a Pull Request (`gh pr create`)."
                    } else {
                        "Commit verified changes cleanly on this local repository (clean tree and passing receipts required)."
                    };
                    eprintln!(
                        "[birkin] Delivery workflow gate blocked completion: {reasons}\n{guidance}\n{SELF_CONTAINED_HANDOFF_CONTRACT}"
                    );
                    return EXIT_STATIC;
                }
                Err(err) => {
                    eprintln!(
                        "[birkin] Fail-closed: delivery workflow kernel error: {err}\n{SELF_CONTAINED_HANDOFF_CONTRACT}"
                    );
                    return EXIT_STATIC;
                }
                _ => {}
            }
        }
        let env_loop = std::env::var("BIRKIN_REQUIRE_PR_LOOP")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        if require_pr_converged || env_loop {
            let rem_secs = hook_budget.saturating_sub(hook_started.elapsed()).as_secs();
            if rem_secs == 0 {
                eprintln!(
                    "[birkin] Fail-closed: pre-complete budget exhausted before PR convergence check.\n{SELF_CONTAINED_HANDOFF_CONTRACT}"
                );
                return EXIT_STATIC;
            }
            let loop_opts = LoopOptions {
                pr_number: None,
                wait: false,
                timeout_secs: rem_secs.min(12),
                interval_secs: 5,
                require_ci: true,
                require_reviews: true,
                allow_rate_limited: false,
                ignore_checks: Vec::new(),
                required_receipts: reqs.clone(),
                offline: false,
            };
            match evaluate_pr_loop(&repo_root, &spec, &loop_opts) {
                Ok(eval) if !eval.verdict.admitted => {
                    let reasons = eval.verdict.reasons.join("; ");
                    eprintln!(
                        "[birkin] PR convergence gate blocked completion (next_action={}): {reasons}\nRun `birkin loop --wait` and resolve CI/review findings before reporting done.\n{SELF_CONTAINED_HANDOFF_CONTRACT}",
                        eval.next_action
                    );
                    return EXIT_STATIC;
                }
                Err(err) => {
                    eprintln!(
                        "[birkin] Fail-closed: PR loop convergence error: {err}\n{SELF_CONTAINED_HANDOFF_CONTRACT}"
                    );
                    return EXIT_STATIC;
                }
                _ => {}
            }
        }
    }

    if let Some(ref draft) = draft_response {
        if let Some(v) = evaluate_autonomy_stop_guard(draft, attempt, &global_policy.autonomy_guard) {
            eprintln!("[birkin] {}\n{SELF_CONTAINED_HANDOFF_CONTRACT}", v.message);
            return EXIT_STATIC;
        }
        if !non_edit || attempt >= 1 {
            if let Some(reason) = detect_fragment_only_handoff_for_mode(draft, attempt, non_edit) {
                eprintln!("[birkin] {reason}\n{SELF_CONTAINED_HANDOFF_CONTRACT}");
                return EXIT_STATIC;
            }
        }
    }

    EXIT_PASS
}

pub fn dispatch_hook(action: HookAction) -> i32 {
    match action {
        HookAction::PreTool { tool, json_stdin, args, session_id, state_dir, policy } => {
            handle_hook_pre_tool(&tool, json_stdin, args.as_deref(), session_id.as_deref(), state_dir.as_deref(), policy.as_deref())
        }
        HookAction::PostEdit { files, claude_stdin, semantic, block_on_error, require_spec, surface } => {
            handle_hook_post_edit(&files, claude_stdin, semantic, block_on_error, require_spec, &surface)
        }
        HookAction::PreCommit { path } => handle_hook_pre_commit(&path),
        HookAction::PrePush { path, target_branches, policy } => {
            handle_hook_pre_push(&path, &target_branches, policy.as_deref())
        }
        HookAction::PreSend(args) => handle_hook_pre_send(&args),
        HookAction::PreComplete { path, require, auto_proofs, require_clean, response, response_stdin, attempt, response_only, require_pr_converged, non_edit, policy } => {
            handle_hook_pre_complete(&path, &require, auto_proofs, require_clean, response.as_deref(), response_stdin, attempt, response_only, require_pr_converged, non_edit, policy.as_deref())
        }
    }
}
