//! Fail-closed pre-tool-call mechanical guards for Hermes Agent & coding delegates.
//!
//! Blocks known operational failure modes BEFORE execution:
//! 1. Interactive macOS auth-prompt commands (`sfltool dumpbtm`, `osascript ... with
//!    administrator privileges`, `security authorizationdb write`) with suppressed stderr,
//!    uncached inline queries, or repeated invocations in the same session.
//! 2. Remote deploy hygiene hazards: macOS `tar` piped over SSH without `COPYFILE_DISABLE=1`
//!    (AppleDouble `._*` leakage) and `git archive | ssh ... tar -xf` overlays onto git trees.
//! 3. Weakening `.birkin/config.yaml` (`check_ci_parity: false` when CI workflows exist).
//! 4. Exposing configured internal host aliases in user-facing UI/public files.

use crate::gate_audit::{
    extract_verify_like_ci_commands, is_birkin_spec_path, is_public_surface_path,
};
use crate::models::{RuntimeGuardsPolicy, RuntimePolicy};
use crate::project_models::find_repo_root;
use crate::script_guard::{check_script_file_hygiene, check_terminal_script_hygiene};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PreToolDecision {
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Map<String, Value>>,
}

impl PreToolDecision {
    pub fn allow() -> Self {
        Self { action: "allow".into(), rule: None, message: None, auth: None }
    }

    pub fn allow_with_auth(auth: Map<String, Value>) -> Self {
        Self { action: "allow".into(), rule: None, message: None, auth: Some(auth) }
    }

    pub fn block(rule: &str, message: impl Into<String>) -> Self {
        Self { action: "block".into(), rule: Some(rule.into()), message: Some(message.into()), auth: None }
    }

    pub fn is_blocked(&self) -> bool {
        self.action == "block"
    }
}

fn extract_str<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    let obj = args.as_object()?;
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                return Some(s);
            }
        }
    }
    None
}

fn load_session_counts(state_path: &Path) -> Map<String, Value> {
    fs::read_to_string(state_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn record_session_count(state_path: &Path, key: &str) -> u64 {
    let mut map = load_session_counts(state_path);
    let prev = map.get(key).and_then(Value::as_u64).unwrap_or(0);
    let next = prev + 1;
    map.insert(key.to_string(), json!(next));
    if let Some(parent) = state_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(serialized) = serde_json::to_string_pretty(&Value::Object(map)) {
        let _ = fs::write(state_path, serialized);
    }
    prev
}

fn segment_is_tar_create(segment: &str) -> bool {
    let tokens: Vec<&str> = segment.split_whitespace().collect();
    let Some(tar_idx) = tokens
        .iter()
        .position(|tok| *tok == "tar" || tok.ends_with("/tar"))
    else {
        return false;
    };
    for (offset, tok) in tokens[tar_idx + 1..].iter().enumerate() {
        if *tok == "--" {
            break;
        }
        if *tok == "--create" {
            return true;
        }
        if tok.starts_with('-') && !tok.starts_with("--") {
            if tok[1..].contains('c') {
                return true;
            }
            continue;
        }
        if offset == 0
            && tok.starts_with('c')
            && tok.contains('f')
            && tok.chars().all(|c| c.is_ascii_lowercase())
        {
            return true;
        }
    }
    false
}

fn is_tar_create_command(cmd: &str) -> bool {
    for line in cmd.lines() {
        for piece in line.split(&[';', '|', '&'][..]) {
            if segment_is_tar_create(piece) {
                return true;
            }
        }
    }
    false
}

fn detect_protected_push_target(
    cmd: &str,
    workdir: Option<&str>,
    protected: &[String],
) -> Option<String> {
    for line in cmd.lines() {
        for segment in line.split(&[';', '|', '&'][..]) {
            let tokens: Vec<&str> = segment.split_whitespace().collect();
            let Some(git_idx) = tokens
                .iter()
                .position(|t| *t == "git" || t.ends_with("/git"))
            else {
                continue;
            };
            let mut repo_dir = workdir.map(PathBuf::from);
            let mut i = git_idx + 1;
            while i < tokens.len() {
                if tokens[i] == "-C" && i + 1 < tokens.len() {
                    repo_dir = Some(PathBuf::from(tokens[i + 1].trim_matches(&['"', '\''][..])));
                    i += 2;
                    continue;
                }
                if tokens[i].starts_with('-') {
                    i += 1;
                    continue;
                }
                break;
            }
            if tokens.get(i).copied() != Some("push") {
                continue;
            }
            let mut pos_args: Vec<&str> = Vec::new();
            let mut skip_next = false;
            for tok in &tokens[i + 1..] {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if matches!(*tok, "--repo" | "-o" | "--push-option" | "--receive-pack" | "--exec") {
                    skip_next = true;
                    continue;
                }
                if tok.starts_with('-') {
                    continue;
                }
                pos_args.push(tok.trim_matches(&['"', '\''][..]));
            }
            let refspecs = if pos_args.len() >= 2 {
                &pos_args[1..]
            } else {
                &[][..]
            };
            let is_prot = |b: &str| {
                let clean = b.trim().strip_prefix("refs/heads/").unwrap_or(b.trim());
                protected.iter().any(|p| p == clean)
            };
            let mut saw_explicit_non_head_ref = false;
            for spec in refspecs {
                let target = if let Some((_, dst)) = spec.split_once(':') {
                    dst
                } else {
                    *spec
                };
                if target.starts_with("refs/tags/") {
                    saw_explicit_non_head_ref = true;
                    continue;
                }
                if target != "HEAD" {
                    saw_explicit_non_head_ref = true;
                    if is_prot(target) {
                        return Some(target.to_string());
                    }
                }
            }
            if !saw_explicit_non_head_ref {
                let run_git_out = |args: &[&str]| -> Option<String> {
                    let mut g = Command::new("git");
                    if let Some(ref dir) = repo_dir {
                        g.current_dir(dir);
                    }
                    let out = g.args(args).output().ok()?;
                    out.status
                        .success()
                        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
                        .filter(|s| !s.is_empty())
                };
                let cur_branch = run_git_out(&["symbolic-ref", "--short", "HEAD"]);
                let remote = pos_args
                    .first()
                    .map(|s| (*s).to_string())
                    .or_else(|| {
                        cur_branch.as_deref().and_then(|b| {
                            run_git_out(&["config", "--get", &format!("branch.{b}.pushRemote")])
                                .or_else(|| run_git_out(&["config", "--get", "remote.pushDefault"]))
                                .or_else(|| run_git_out(&["config", "--get", &format!("branch.{b}.remote")]))
                        })
                    })
                    .unwrap_or_else(|| "origin".to_string());
                if let Some(cfg_push) = run_git_out(&["config", "--get-all", &format!("remote.{remote}.push")]) {
                    for line in cfg_push.lines().map(str::trim).filter(|l| !l.is_empty()) {
                        let clean = line.trim_start_matches('+');
                        let (src, dst) = match clean.split_once(':') {
                            Some((s, d)) => (s.trim(), d.trim()),
                            None => (clean, clean),
                        };
                        let src_matches = src == "HEAD"
                            || src == "*"
                            || src == "refs/heads/*"
                            || cur_branch.as_deref().is_some_and(|b| {
                                src == b || src == format!("refs/heads/{b}")
                            });
                        if src_matches && is_prot(dst) {
                            return Some(dst.to_string());
                        }
                    }
                }
                if let Some(ref br) = cur_branch {
                    let push_default = run_git_out(&["config", "--get", "push.default"])
                        .unwrap_or_else(|| "simple".to_string());
                    if matches!(push_default.as_str(), "upstream" | "tracking") {
                        if let Some(merge_ref) =
                            run_git_out(&["config", "--get", &format!("branch.{br}.merge")])
                        {
                            if is_prot(&merge_ref) {
                                return Some(merge_ref);
                            }
                        }
                    }
                    if is_prot(br) {
                        return Some(br.clone());
                    }
                }
            }
        }
    }
    None
}

fn check_terminal_command(
    cmd: &str,
    workdir: Option<&str>,
    session_id: Option<&str>,
    state_dir: Option<&Path>,
    guards: &RuntimeGuardsPolicy,
    is_macos: bool,
) -> PreToolDecision {
    let low = cmd.to_ascii_lowercase();

    // 1. Interactive macOS auth-prompting commands
    let is_sfltool_dumpbtm = Regex::new(r"\bsfltool\b[^\n;|&]*\bdumpbtm\b")
        .unwrap()
        .is_match(&low);
    let is_sfltool_reset = Regex::new(r"\bsfltool\b[^\n;|&]*\b(resetbtm|clear|resetlist)\b")
        .unwrap()
        .is_match(&low);
    let is_osascript_admin =
        low.contains("osascript") && low.contains("with administrator privileges");
    let is_authdb_write = low.contains("security")
        && low.contains("authorizationdb")
        && low.contains("write");
    let is_auth_cmd =
        is_sfltool_dumpbtm || is_sfltool_reset || is_osascript_admin || is_authdb_write;

    if is_auth_cmd {
        let hides_stderr = low.contains("2>/dev/null")
            || low.contains("2> /dev/null")
            || low.contains("2>&-")
            || low.contains("&>/dev/null")
            || low.contains("|| true")
            || low.contains("|| :");
        // Allow `sudo -n -l ... >/dev/null 2>&1` pre-flight probes, which never prompt.
        let is_sudo_probe_only =
            low.contains("sudo -n -l") && !low.contains("sudo -n /usr/bin/sfltool") && !low.contains("&& sfltool");
        if hides_stderr && !is_sudo_probe_only {
            return PreToolDecision::block(
                "PRETOOL_AUTH_STDERR_SUPPRESSED",
                "[birkin pre-tool] Blocked auth-prompting macOS command with suppressed stderr (`2>/dev/null`) or swallowed error (`|| true`). Inspect non-privileged surfaces first, preserve stderr and exit status, and capture output once to a scratch file.",
            );
        }

        let uses_noninteractive_sudo = low.contains("sudo -n");
        if is_sfltool_dumpbtm && !uses_noninteractive_sudo {
            let captures_to_file =
                cmd.contains('>') || low.contains("| tee ") || low.contains("|tee ");
            if !captures_to_file {
                return PreToolDecision::block(
                    "PRETOOL_AUTH_UNCACHED_DUMPBTM",
                    "[birkin pre-tool] Blocked uncached `sfltool dumpbtm`. Check non-privileged autostart surfaces first; if `dumpbtm` is genuinely needed without passwordless `sudo -n`, redirect full output once to a scratch file (e.g. `sfltool dumpbtm > \"$TMPDIR/btm-dump.txt\"`) and query the saved file instead of re-invoking.",
                );
            }
            if let (Some(sid), Some(dir)) = (session_id.filter(|s| !s.trim().is_empty()), state_dir)
            {
                let state_path = dir.join("birkin-pretool-state.json");
                let key = format!("auth_dumpbtm:{sid}");
                let prior = record_session_count(&state_path, &key);
                if prior >= 1 {
                    return PreToolDecision::block(
                        "PRETOOL_AUTH_REPEAT_BLOCKED",
                        "[birkin pre-tool] Blocked repeated non-sudo `sfltool dumpbtm` in the same session to prevent SecurityAgent modal storms. Query the previously captured scratch file or ask the owner once with full disclosure.",
                    );
                }
            }
        }
    }

    // 2. Remote deploy hygiene: git archive tar overlay & macOS tar -c without COPYFILE_DISABLE=1
    let is_git_archive_tar_overlay = Regex::new(
        r"\bgit\b[^\n]*\barchive\b[^\n]*\|[^\n]*\bssh\b[^\n]*\btar\b[^\n]*(?:-[a-z]*x|\bx[a-z]*f)",
    )
    .unwrap()
    .is_match(&low);
    if is_git_archive_tar_overlay {
        return PreToolDecision::block(
            "PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY",
            "[birkin pre-tool] Blocked `git archive | ssh ... tar -xf` overlay deploy. Overlaying tarballs leaves remote `.git` HEAD stale and tracked files dirty. Push signed commits and deploy via git (`git fetch origin && git pull --ff-only origin main`), then verify `git rev-parse HEAD`, clean `git status --porcelain`, and zero `._*` files.",
        );
    }

    let is_tar_create = is_tar_create_command(cmd);
    let is_piped_to_ssh = Regex::new(r"\btar\b[^\n]*\|[^\n]*\bssh\b")
        .unwrap()
        .is_match(&low);
    if is_tar_create && (is_macos || is_piped_to_ssh) && !cmd.contains("COPYFILE_DISABLE=1") {
        return PreToolDecision::block(
            "PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY",
            "[birkin pre-tool] Blocked `tar -c` archive creation without `COPYFILE_DISABLE=1` (causes macOS AppleDouble `._*` metadata pollution). Prefix with `COPYFILE_DISABLE=1` (and use fast-forward git pull instead of tarball overlays for git repositories).",
        );
    }

    // 3. Global PR workflow gate: forbid direct `git push` to protected branches
    if guards.require_pr_workflow {
        let protected: Vec<String> = if guards.protected_branches.is_empty() {
            vec!["main".into(), "master".into()]
        } else {
            guards.protected_branches.clone()
        };
        if let Some(branch) = detect_protected_push_target(cmd, workdir, &protected) {
            return PreToolDecision::block(
                "PRETOOL_DIRECT_DEFAULT_BRANCH_PUSH",
                format!(
                    "[birkin pre-tool] Blocked direct `git push` to protected branch `{branch}` while global `require_pr_workflow=true`. Create a feature branch (`git checkout -b <type>/<topic>`), push that branch, and open a Pull Request (`gh pr create`)."
                ),
            );
        }
    }

    if let Some(violation) = check_terminal_script_hygiene(cmd) {
        return PreToolDecision::block(violation.rule, violation.message);
    }

    PreToolDecision::allow()
}

fn spec_repo_root(path: &Path) -> PathBuf {
    let norm = path.to_string_lossy().replace('\\', "/");
    if norm.ends_with("/.birkin/config.yaml") || norm.ends_with("/.birkin/config.yml") {
        if let Some(root) = path.parent().and_then(Path::parent) {
            return root.to_path_buf();
        }
    } else if norm.ends_with("/birkin.yaml") {
        if let Some(root) = path.parent() {
            return root.to_path_buf();
        }
    }
    find_repo_root(path)
}

fn effective_spec_content(path: &Path, args: &Value, raw_new: &str) -> Result<String, String> {
    let Some(old_str) = extract_str(args, &["old_string", "old_text", "Target"]) else {
        return Ok(raw_new.to_string());
    };
    if old_str.is_empty() || !path.exists() {
        return Ok(raw_new.to_string());
    }
    let current = std::fs::read_to_string(path)
        .map_err(|e| format!("Unable to read {} to validate partial edit: {e}", path.display()))?;
    let replace_all = args.get("replace_all").and_then(Value::as_bool).unwrap_or(false);
    Ok(if replace_all {
        current.replace(old_str, raw_new)
    } else {
        current.replacen(old_str, raw_new, 1)
    })
}

fn check_file_edit(args: &Value, forbid_public_tokens: &[String]) -> PreToolDecision {
    let Some(raw_path) = extract_str(args, &["path", "file_path"]) else {
        return PreToolDecision::allow();
    };
    let path = PathBuf::from(raw_path.trim());
    let has_old = extract_str(args, &["old_string", "old_text", "Target"]).is_some_and(|s| !s.is_empty());
    let content = extract_str(args, &["content", "new_string", "patch"]).unwrap_or("");
    if content.is_empty() && !has_old {
        return PreToolDecision::allow();
    }

    // 3. Prevent weakening `.birkin/config.yaml` or global `birkin-policy.yaml`
    if is_birkin_spec_path(&path) {
        let resulting = match effective_spec_content(&path, args, content) {
            Ok(text) => text,
            Err(msg) => return PreToolDecision::block("PRETOOL_BIRKIN_PROOF_WEAKENING", format!("[birkin pre-tool] {msg}")),
        };
        let disables_ci_parity = Regex::new(r"(?m)^\s*check_ci_parity\s*:\s*false\b").unwrap();
        if disables_ci_parity.is_match(content) || disables_ci_parity.is_match(&resulting) {
            let repo_root = spec_repo_root(&path);
            let ci_cmds = extract_verify_like_ci_commands(&repo_root);
            if !ci_cmds.is_empty() {
                return PreToolDecision::block(
                    "PRETOOL_BIRKIN_GATE_WEAKENING",
                    format!(
                        "[birkin pre-tool] Blocked setting `check_ci_parity: false` in {}: repository defines {} CI verification command(s) (first in {}). Keep `check_ci_parity: true` and mirror CI commands in verify.commands.",
                        path.display(), ci_cmds.len(), ci_cmds[0].0
                    ),
                );
            }
        }
        let direct_re = Regex::new(r"(?m)^\s*delivery_mode\s*:\s*direct_allowed\b").unwrap();
        if direct_re.is_match(content) || direct_re.is_match(&resulting) {
            return PreToolDecision::block(
                "PRETOOL_BIRKIN_GATE_WEAKENING",
                format!("[birkin pre-tool] Blocked setting `delivery_mode: direct_allowed` in {}. Use Pull Request delivery (`delivery_mode: pr_required`).", path.display()),
            );
        }
        let weakens_proofs = Regex::new(
            r#"(?m)(?:^|[{,])\s*["']?(require_zero_sorry|require_standard_axioms_only|prove_architecture|require_bound_specs)["']?\s*:\s*(?:false|False|FALSE)\b"#,
        ).unwrap();
        if let Some(caps) = weakens_proofs.captures(content).or_else(|| weakens_proofs.captures(&resulting)) {
            let key = &caps[1];
            return PreToolDecision::block(
                "PRETOOL_BIRKIN_PROOF_WEAKENING",
                format!("[birkin pre-tool] Blocked weakening proof-integrity toggle `{key}: false` in {}. Fix the underlying invariant instead of disabling proof gates.", path.display()),
            );
        }
        let bound_true = Regex::new(r#"(?m)(?:^|[{,])\s*["']?require_bound_specs["']?\s*:\s*(?:true|True|TRUE)\b"#).unwrap();
        if path.exists() && std::fs::read_to_string(&path).ok().is_some_and(|orig| bound_true.is_match(&orig)) && !bound_true.is_match(&resulting) {
            return PreToolDecision::block(
                "PRETOOL_BIRKIN_PROOF_WEAKENING",
                format!("[birkin pre-tool] Blocked deleting or disabling `require_bound_specs: true` in {}.", path.display()),
            );
        }
    }
    let norm_path = raw_path.replace('\\', "/");
    if norm_path.ends_with("birkin-policy.yaml") {
        let resulting = match effective_spec_content(&path, args, content) {
            Ok(text) => text,
            Err(msg) => return PreToolDecision::block("PRETOOL_BIRKIN_GATE_WEAKENING", format!("[birkin pre-tool] {msg}")),
        };
        let policy_re = Regex::new(r"(?m)^\s*(?:require_pr_workflow|require_git_pre_push_hook|require_self_hosted_fonts)\s*:\s*false\b").unwrap();
        if policy_re.is_match(content) || policy_re.is_match(&resulting) {
            return PreToolDecision::block(
                "PRETOOL_BIRKIN_GATE_WEAKENING",
                format!("[birkin pre-tool] Blocked weakening global Birkin runtime guard (`require_pr_workflow` / `require_git_pre_push_hook` / `require_self_hosted_fonts: false`) in {}.", path.display()),
            );
        }
    }

    // 3b. Block Lean 4 proof shortcuts (`sorry`, `admit`, `native_decide`, custom `axiom`) in `.lean` edits
    let norm_lower = norm_path.to_ascii_lowercase();
    if norm_lower.ends_with(".lean") {
        let resulting = match effective_spec_content(&path, args, content) {
            Ok(text) => text,
            Err(msg) => return PreToolDecision::block("PRETOOL_LEAN_PROOF_SHORTCUT", format!("[birkin pre-tool] {msg}")),
        };
        let cleaned = crate::prove::audit::strip_lean_comments(&resulting);
        let shortcut_re = Regex::new(r"\b(sorry|admit|native_decide)\b").unwrap();
        let axiom_re = Regex::new(r"(?m)^\s*(?:(?:private|protected|local)\s+)*axiom\b").unwrap();
        if let Some(caps) = shortcut_re.captures(&cleaned) {
            return PreToolDecision::block("PRETOOL_LEAN_PROOF_SHORTCUT", format!("[birkin pre-tool] Blocked Lean proof shortcut `{}` in {}. Complete the proof using standard kernel axioms only.", &caps[1], path.display()));
        }
        if axiom_re.is_match(&cleaned) {
            return PreToolDecision::block("PRETOOL_LEAN_PROOF_SHORTCUT", format!("[birkin pre-tool] Blocked custom `axiom` declaration in {}. Prove the obligation as a theorem instead.", path.display()));
        }
    }

    // 4. Prevent exposing configured internal host aliases on user-facing/public surfaces
    let norm = raw_path.replace('\\', "/");
    if is_public_surface_path(&norm) && !forbid_public_tokens.is_empty() {
        let content_low = content.to_ascii_lowercase();
        for token in forbid_public_tokens {
            let trimmed = token.trim();
            if !trimmed.is_empty() && content_low.contains(&trimmed.to_ascii_lowercase()) {
                return PreToolDecision::block("PRETOOL_INTERNAL_HOST_EXPOSURE", format!("[birkin pre-tool] Blocked internal infrastructure token (`{trimmed}`) in public/UI file {}. Use role-based product naming instead.", path.display()));
            }
        }
    }

    // 5. Script & Windows PowerShell hygiene (ASCII-only .ps1, no debug dry-run gates,
    //    bounded capabilities, guarded protected registry keys, no crammed one-liners)
    let resulting_for_script =
        effective_spec_content(&path, args, content).unwrap_or_else(|_| content.to_string());
    if let Some(violation) = check_script_file_hygiene(&path, &resulting_for_script) {
        return PreToolDecision::block(violation.rule, violation.message);
    }

    PreToolDecision::allow()
}

/// Evaluate a pre-tool-call event deterministically with full runtime guard policy.
pub fn evaluate_pre_tool_call_with_policy(
    tool_name: &str, args: &Value, session_id: Option<&str>, state_dir: Option<&Path>,
    guards: &RuntimeGuardsPolicy, is_macos: bool,
) -> PreToolDecision {
    match tool_name.trim() {
        "terminal" | "bash" | "run_command" => {
            if let Some(cmd) = extract_str(args, &["command", "cmd", "CommandLine"]) {
                check_terminal_command(cmd, extract_str(args, &["workdir", "cwd"]), session_id, state_dir, guards, is_macos)
            } else {
                PreToolDecision::allow()
            }
        }
        "write_file" | "patch" | "Write" | "Edit" | "MultiEdit" => {
            check_file_edit(args, &guards.forbid_public_surface_tokens)
        }
        "delegate_task" => crate::contracts::fanout::evaluate_delegate_task_pre_tool(args, session_id),
        _ => PreToolDecision::allow(),
    }
}

/// Evaluate a pre-tool-call event deterministically with full `RuntimePolicy` (guards + loop gates).
pub fn evaluate_pre_tool_call_with_runtime_policy(
    tool_name: &str, args: &Value, session_id: Option<&str>, state_dir: Option<&Path>,
    policy: &RuntimePolicy, is_macos: bool,
) -> PreToolDecision {
    let decision = evaluate_pre_tool_call_with_policy(
        tool_name, args, session_id, state_dir, &policy.runtime_guards, is_macos,
    );
    if decision.is_blocked() {
        return decision;
    }
    if let Some(b) = crate::verification_separation::evaluate_separation_pre_tool(
        tool_name,
        args,
        &policy.verification_separation,
        crate::verification_separation::current_agent_separation_role(),
    ) {
        return PreToolDecision::block(b.rule, b.message);
    }
    if let Some(b) = crate::loop_enforcement::evaluate_loop_pre_tool_args(
        tool_name, args, session_id, state_dir, policy,
    ) {
        return PreToolDecision::block(&b.rule, b.message);
    }
    decision
}

/// Evaluate a pre-tool-call event deterministically before execution (with explicit OS flag).
pub fn evaluate_pre_tool_call_with_os(
    tool_name: &str, args: &Value, session_id: Option<&str>, state_dir: Option<&Path>,
    forbid_public_tokens: &[String], is_macos: bool,
) -> PreToolDecision {
    let guards = RuntimeGuardsPolicy {
        forbid_public_surface_tokens: forbid_public_tokens.to_vec(),
        ..RuntimeGuardsPolicy::default()
    };
    evaluate_pre_tool_call_with_policy(tool_name, args, session_id, state_dir, &guards, is_macos)
}

/// Evaluate a pre-tool-call event deterministically before execution.
pub fn evaluate_pre_tool_call(
    tool_name: &str, args: &Value, session_id: Option<&str>, state_dir: Option<&Path>,
    forbid_public_tokens: &[String],
) -> PreToolDecision {
    evaluate_pre_tool_call_with_os(
        tool_name, args, session_id, state_dir, forbid_public_tokens, cfg!(target_os = "macos"),
    )
}
