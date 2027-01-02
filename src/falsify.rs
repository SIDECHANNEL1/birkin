//! Native Rust mutation-testing (falsification) engine (`birkin falsify`).
//!
//! Proves that declared verification commands and proofs are non-vacuous by injecting
//! concrete single-point mutations into an isolated temporary workspace copy (never touching
//! the live repository tree) and asserting that verification fails (kills every mutant).

use crate::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::project_models::{ProjectFinding, ProjectSpec};
use crate::proof_models::FalsifyTargetSpec;
use crate::prove::audit::{run_lean_process_with_env, ProcResult};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;
use tempfile::TempDir;

const SKIP_EPHEMERAL_DIRS: &[&str] = &[".git", "target", ".next", "__pycache__", ".build"];
const MAX_COPY_DEPTH: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct MutantResult {
    pub id: String,
    pub file: String,
    pub find: String,
    pub replace: String,
    pub verify_cmd: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct FalsifyOutcome {
    pub exit_code: i32,
    pub baseline_passed: bool,
    pub baseline_cmd: String,
    pub total: usize,
    pub killed: usize,
    pub survived: usize,
    pub kill_rate_pct: u32,
    pub min_kill_rate_pct: u32,
    pub mutants: Vec<MutantResult>,
    pub findings: Vec<ProjectFinding>,
    pub duration_ms: u128,
}

#[cfg(unix)]
fn relative_symlink_stays_in_root(repo_root: &Path, link_parent: &Path, link_target: &Path) -> bool {
    let Ok(rel_parent) = link_parent.strip_prefix(repo_root) else {
        return false;
    };
    let mut depth: usize = rel_parent
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    for comp in link_target.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => return false,
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
        }
    }
    true
}

fn copy_workspace_isolated(src_root: &Path, dst_root: &Path) -> Result<(), String> {
    fn walk(_repo_root: &Path, src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
        if depth > MAX_COPY_DEPTH {
            return Err(format!(
                "Workspace directory nesting exceeds limit ({MAX_COPY_DEPTH}) at {}",
                src.display()
            ));
        }
        fs::create_dir_all(dst)
            .map_err(|e| format!("Failed creating {}: {e}", dst.display()))?;
        let entries = fs::read_dir(src)
            .map_err(|e| format!("Failed reading {}: {e}", src.display()))?;
        for entry in entries {
            let entry = entry
                .map_err(|e| format!("Failed reading entry in {}: {e}", src.display()))?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if SKIP_EPHEMERAL_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            let src_path = entry.path();
            let dst_path = dst.join(&name);
            let meta = fs::symlink_metadata(&src_path)
                .map_err(|e| format!("Failed stating {}: {e}", src_path.display()))?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                #[cfg(unix)]
                {
                    let link_target = fs::read_link(&src_path)
                        .map_err(|e| format!("Failed read_link {}: {e}", src_path.display()))?;
                    let lex_ok = !link_target.is_absolute()
                        && relative_symlink_stays_in_root(_repo_root, src, &link_target);
                    let canon_ok = fs::canonicalize(&src_path)
                        .is_ok_and(|c| c.starts_with(_repo_root));
                    if !lex_ok || !canon_ok {
                        return Err(format!(
                            "Symlink '{}' escapes repository root and cannot be safely isolated.",
                            src_path.display()
                        ));
                    }
                    std::os::unix::fs::symlink(&link_target, &dst_path)
                        .map_err(|e| format!("Failed recreating symlink {}: {e}", dst_path.display()))?;
                }
                continue;
            }
            if ft.is_dir() {
                walk(_repo_root, &src_path, &dst_path, depth + 1)?;
            } else if ft.is_file() {
                fs::copy(&src_path, &dst_path)
                    .map_err(|e| format!("Failed copying {}: {e}", src_path.display()))?;
            }
        }
        Ok(())
    }
    walk(src_root, src_root, dst_root, 0)
}

fn resolve_cli_file_in_repo(resolved_root: &Path, raw: &Path) -> Result<String, String> {
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        resolved_root.join(raw)
    };
    let canon = fs::canonicalize(&candidate).map_err(|e| {
        format!("CLI mutation target '{}' could not be resolved: {e}", raw.display())
    })?;
    let rel = canon.strip_prefix(resolved_root).map_err(|_| {
        format!(
            "CLI mutation target '{}' escapes repository root '{}'.",
            raw.display(),
            resolved_root.display()
        )
    })?;
    if !canon.is_file() {
        return Err(format!("CLI mutation target '{}' is not a regular file.", raw.display()));
    }
    rel.to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("CLI mutation target '{}' is not valid UTF-8.", raw.display()))
}

fn resolve_sandbox_target(
    sandbox_root: &Path,
    canon_sandbox: &Path,
    rel: &str,
) -> Result<PathBuf, &'static str> {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return Err("outside");
    }
    let rel_path = Path::new(trimmed);
    if rel_path.is_absolute()
        || rel_path.components().any(|c| {
            matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_))
        })
    {
        return Err("outside");
    }
    let candidate = sandbox_root.join(rel_path);
    let meta = fs::symlink_metadata(&candidate).map_err(|_| "missing")?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("outside");
    }
    let canon = fs::canonicalize(&candidate).map_err(|_| "missing")?;
    if !canon.starts_with(canon_sandbox) {
        return Err("outside");
    }
    Ok(canon)
}

fn run_shell_cmd(cmd: &str, cwd: &Path, timeout_secs: u64) -> ProcResult {
    let env = [("PYTHONDONTWRITEBYTECODE", "1")];
    #[cfg(unix)]
    {
        run_lean_process_with_env("sh", &["-c", cmd], cwd, None, timeout_secs, &env)
    }
    #[cfg(windows)]
    {
        run_lean_process_with_env("cmd", &["/C", cmd], cwd, None, timeout_secs, &env)
    }
}

fn default_verify_command(spec: &ProjectSpec, cli_cmd: Option<&str>) -> Option<String> {
    if let Some(c) = cli_cmd.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(c.to_string());
    }
    if let Some(ref f) = spec.proofs.falsify {
        if let Some(c) = f.verify_cmd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(c.to_string());
        }
    }
    for lp in &spec.proofs.lean_projects {
        if let Some(c) = lp.parity_cmd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(c.to_string());
        }
    }
    if !spec.verify.commands.is_empty() {
        let joined: Vec<&str> = spec
            .verify
            .commands
            .iter()
            .map(|c| c.cmd.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if !joined.is_empty() {
            return Some(joined.join(" && "));
        }
    }
    None
}

fn auto_discover_mutants(
    repo_root: &Path,
    files: &[String],
    max_mutants: usize,
) -> Vec<FalsifyTargetSpec> {
    const OPS: &[(&str, &str, &str)] = &[
        ("eq-flip", " === ", " !== "),
        ("neq-flip", " !== ", " === "),
        ("and-or", " && ", " || "),
        ("or-and", " || ", " && "),
        ("ge-lt", " >= ", " < "),
        ("le-gt", " <= ", " > "),
        ("ret-false", "return false;", "return true;"),
        ("ret-true", "return true;", "return false;"),
    ];
    let mut out = Vec::new();
    let mut seen_files: BTreeSet<String> = BTreeSet::new();
    for rel in files {
        if out.len() >= max_mutants {
            break;
        }
        let clean = if cfg!(windows) {
            rel.trim().replace('\\', "/")
        } else {
            rel.trim().to_string()
        };
        if clean.is_empty() || !seen_files.insert(clean.clone()) {
            continue;
        }
        let abs = repo_root.join(&clean);
        let Ok(raw) = fs::read_to_string(&abs) else {
            continue;
        };
        for (line_idx, line) in raw.lines().enumerate() {
            if out.len() >= max_mutants {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with('*')
                || trimmed.starts_with("import ")
            {
                continue;
            }
            for (tag, pat, rep) in OPS {
                if line.contains(pat) {
                    let mutated_line = line.replacen(pat, rep, 1);
                    if mutated_line != line && raw.matches(line).count() == 1 {
                        out.push(FalsifyTargetSpec {
                            id: format!("auto:{}:{}:{}", clean, line_idx + 1, tag),
                            file: clean.clone(),
                            find: line.to_string(),
                            replace: mutated_line,
                            verify_cmd: None,
                        });
                        break;
                    }
                }
            }
        }
    }
    out
}

fn falsify_finding(rule: &str, severity: &str, file: &str, message: String, remediation: &str) -> ProjectFinding {
    ProjectFinding {
        rule: rule.into(), category: "proof".into(), severity: severity.into(),
        file: Some(file.into()), line: None, message, remediation: remediation.into(),
        details: BTreeMap::new(),
    }
}

fn mutant_result(
    target: &FalsifyTargetSpec, verify_cmd: String, status: &str, exit_code: Option<i32>, duration_ms: u64,
) -> MutantResult {
    MutantResult {
        id: target.id.clone(), file: target.file.clone(), find: target.find.clone(),
        replace: target.replace.clone(), verify_cmd, status: status.into(), exit_code, duration_ms,
    }
}

fn error_outcome(
    exit_code: i32, baseline_cmd: String, min_kill_rate_pct: u32, rule: &str,
    message: String, remediation: &str, started: Instant,
) -> FalsifyOutcome {
    FalsifyOutcome {
        exit_code, baseline_passed: false, baseline_cmd, total: 0, killed: 0, survived: 0,
        kill_rate_pct: 0, min_kill_rate_pct, mutants: Vec::new(),
        findings: vec![ProjectFinding {
            rule: rule.into(), category: "proof".into(), severity: "error".into(),
            file: None, line: None, message, remediation: remediation.into(), details: BTreeMap::new(),
        }],
        duration_ms: started.elapsed().as_millis(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_falsify(
    repo_root: &Path,
    spec: &ProjectSpec,
    cli_cmd: Option<&str>,
    cli_files: &[PathBuf],
    max_mutants: usize,
    min_kill_rate_override: Option<u32>,
    timeout_override: Option<u64>,
) -> FalsifyOutcome {
    let t0 = Instant::now();
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let min_kill_rate_pct = min_kill_rate_override
        .or_else(|| spec.proofs.falsify.as_ref().map(|f| f.min_kill_rate_pct))
        .unwrap_or(100);
    let timeout_secs = timeout_override
        .or_else(|| spec.proofs.falsify.as_ref().map(|f| f.timeout_seconds))
        .unwrap_or(120);

    if min_kill_rate_pct > 100 || timeout_secs == 0 || max_mutants == 0 {
        return error_outcome(
            EXIT_TOOL_ERROR, String::new(), min_kill_rate_pct, "FALSIFY_INVALID_CONFIG",
            format!(
                "Invalid falsify settings: max_mutants={max_mutants} (must be > 0), min_kill_rate_pct={min_kill_rate_pct} (must be 0..=100), timeout_seconds={timeout_secs} (must be > 0)."
            ),
            "Set max_mutants >= 1, min_kill_rate_pct to 0..=100, and timeout_seconds >= 1.",
            t0,
        );
    }

    let Some(base_cmd) = default_verify_command(spec, cli_cmd) else {
        return error_outcome(
            EXIT_TOOL_ERROR, String::new(), min_kill_rate_pct, "FALSIFY_NO_VERIFY_CMD",
            "No verification command configured for `birkin falsify`.".into(),
            "Pass `--cmd <command>` or declare `proofs.falsify.verify_cmd` or `verify.commands`.",
            t0,
        );
    };

    let mut targets: Vec<FalsifyTargetSpec> = Vec::new();
    if cli_files.is_empty() {
        if let Some(ref fspec) = spec.proofs.falsify {
            targets.extend(fspec.targets.iter().cloned());
        }
    }
    if targets.is_empty() {
        let mut candidate_files: Vec<String> = Vec::new();
        for p in cli_files {
            match resolve_cli_file_in_repo(&resolved_root, p) {
                Ok(rel) => candidate_files.push(rel),
                Err(msg) => {
                    return error_outcome(
                        EXIT_STATIC, base_cmd, min_kill_rate_pct, "FALSIFY_TARGET_OUTSIDE_WORKSPACE",
                        msg, "Pass only repository-relative file paths inside the target workspace.", t0,
                    );
                }
            }
        }
        if candidate_files.is_empty() {
            for lp in &spec.proofs.lean_projects {
                candidate_files.extend(lp.bindings.iter().map(|b| b.trim().replace('\\', "/")));
            }
        }
        targets = auto_discover_mutants(&resolved_root, &candidate_files, max_mutants);
    }
    if targets.len() > max_mutants {
        targets.truncate(max_mutants);
    }

    if targets.is_empty() {
        return error_outcome(
            EXIT_STATIC,
            base_cmd,
            min_kill_rate_pct,
            "FALSIFY_NO_MUTANTS",
            "No mutation targets found for `birkin falsify` (fail-closed).".into(),
            "Declare `proofs.falsify.targets`, declare `proofs.lean_projects[].bindings`, or pass `--file <path>`.",
            t0,
        );
    }

    let tmp = match TempDir::new() {
        Ok(t) => t,
        Err(e) => {
            return error_outcome(
                EXIT_TOOL_ERROR,
                base_cmd,
                min_kill_rate_pct,
                "FALSIFY_WORKSPACE_IO_ERROR",
                format!("Failed creating isolated falsify workspace: {e}"),
                "Check temporary directory permissions.",
                t0,
            );
        }
    };
    let sandbox_root = tmp.path();
    if let Err(err) = copy_workspace_isolated(&resolved_root, sandbox_root) {
        return error_outcome(
            EXIT_TOOL_ERROR,
            base_cmd,
            min_kill_rate_pct,
            "FALSIFY_WORKSPACE_IO_ERROR",
            err,
            "Verify repository files are readable.",
            t0,
        );
    }

    let canon_sandbox = fs::canonicalize(sandbox_root).unwrap_or_else(|_| sandbox_root.to_path_buf());
    let mut baseline_cmds: Vec<String> = vec![base_cmd.clone()];
    for target in &targets {
        if let Some(c) = target.verify_cmd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !baseline_cmds.iter().any(|existing| existing == c) {
                baseline_cmds.push(c.to_string());
            }
        }
    }
    for bcmd in &baseline_cmds {
        let ok = matches!(
            run_shell_cmd(bcmd, sandbox_root, timeout_secs),
            ProcResult::Finished { ok: true, .. }
        );
        if !ok {
            return error_outcome(
                EXIT_STATIC,
                bcmd.clone(),
                min_kill_rate_pct,
                "FALSIFY_BASELINE_FAILED",
                format!("Baseline verification `{bcmd}` failed on unmodified repository."),
                "Fix baseline tests/proofs before running falsification.",
                t0,
            );
        }
    }

    let mut results = Vec::new();
    let mut findings = Vec::new();
    let mut killed = 0usize;
    let mut survived = 0usize;

    for target in &targets {
        let mt0 = Instant::now();
        let cmd = target
            .verify_cmd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&base_cmd)
            .to_string();
        let file_path = match resolve_sandbox_target(sandbox_root, &canon_sandbox, &target.file) {
            Ok(p) => p,
            Err(kind) => {
                let (rule, msg) = if kind == "outside" {
                    (
                        "FALSIFY_TARGET_OUTSIDE_WORKSPACE",
                        format!("Mutation target '{}' path '{}' escapes sandbox or is not a regular file.", target.id, target.file),
                    )
                } else {
                    (
                        "FALSIFY_TARGET_MISSING",
                        format!("Mutation target '{}' file '{}' not found.", target.id, target.file),
                    )
                };
                findings.push(falsify_finding(
                    rule,
                    "error",
                    &target.file,
                    msg,
                    "Use an existing regular file inside the repository for proofs.falsify.targets[].file.",
                ));
                results.push(mutant_result(target, cmd, "ERROR", None, mt0.elapsed().as_millis() as u64));
                continue;
            }
        };
        let Ok(original) = fs::read_to_string(&file_path) else {
            findings.push(falsify_finding(
                "FALSIFY_TARGET_MISSING",
                "error",
                &target.file,
                format!("Mutation target '{}' file '{}' could not be read.", target.id, target.file),
                "Ensure proofs.falsify.targets[].file is readable UTF-8 text.",
            ));
            results.push(mutant_result(target, cmd, "ERROR", None, mt0.elapsed().as_millis() as u64));
            continue;
        };

        if !original.contains(&target.find) {
            findings.push(falsify_finding(
                "FALSIFY_PATTERN_NOT_FOUND",
                "error",
                &target.file,
                format!("Mutation target '{}' pattern not found in '{}'.", target.id, target.file),
                "Update proofs.falsify.targets[].find to match current source.",
            ));
            results.push(mutant_result(target, cmd, "ERROR", None, mt0.elapsed().as_millis() as u64));
            continue;
        }

        let mutated = original.replacen(&target.find, &target.replace, 1);
        let outcome = if fs::write(&file_path, &mutated).is_ok() {
            run_shell_cmd(&cmd, sandbox_root, timeout_secs)
        } else {
            ProcResult::SpawnError("failed writing mutant".into())
        };
        let _ = fs::write(&file_path, &original);

        let dur = mt0.elapsed().as_millis() as u64;
        match outcome {
            ProcResult::Finished { ok: false, code, .. } => {
                killed += 1;
                results.push(mutant_result(target, cmd, "KILLED", Some(code), dur));
            }
            ProcResult::Finished { ok: true, code, .. } => {
                survived += 1;
                findings.push(falsify_finding(
                    "FALSIFY_MUTANT_SURVIVED",
                    "warning",
                    &target.file,
                    format!(
                        "Mutant '{}' survived verification (`{cmd}` passed despite replacing `{}` -> `{}`). Proof/test suite is vacuous for this invariant.",
                        target.id, target.find.trim(), target.replace.trim()
                    ),
                    "Bind the formal spec to real code with differential parity tests or strengthen assertions so this mutation fails verification.",
                ));
                results.push(mutant_result(target, cmd, "SURVIVED", Some(code), dur));
            }
            ProcResult::TimedOut { .. } => {
                killed += 1;
                results.push(mutant_result(target, cmd, "TIMEOUT", None, dur));
            }
            ProcResult::NotFound(m) | ProcResult::SpawnError(m) => {
                findings.push(falsify_finding(
                    "FALSIFY_EXEC_ERROR",
                    "error",
                    &target.file,
                    format!("Mutant '{}' failed to execute `{cmd}`: {m}", target.id),
                    "Verify command executable is available on PATH.",
                ));
                results.push(mutant_result(target, cmd, "ERROR", None, dur));
            }
        }
    }

    let total = results.len();
    let kill_rate_pct = if total == 0 {
        0
    } else {
        ((killed as u64 * 100) / (total as u64)) as u32
    };
    let rate_met = total > 0 && (killed as u128 * 100) >= (min_kill_rate_pct as u128 * total as u128);
    if !rate_met {
        for f in &mut findings {
            if f.rule == "FALSIFY_MUTANT_SURVIVED" {
                f.severity = "error".into();
            }
        }
    }
    let has_errors = findings.iter().any(|f| f.severity == "error");
    let exit_code = if has_errors || !rate_met {
        EXIT_STATIC
    } else {
        EXIT_PASS
    };

    FalsifyOutcome {
        exit_code,
        baseline_passed: true,
        baseline_cmd: base_cmd,
        total,
        killed,
        survived,
        kill_rate_pct,
        min_kill_rate_pct,
        mutants: results,
        findings,
        duration_ms: t0.elapsed().as_millis(),
    }
}
