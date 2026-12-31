//! CLI handler for `birkin falsify` — mutation-testing proof-of-life gate.

use crate::constants::{EXIT_PASS, EXIT_TOOL_ERROR};
use crate::falsify::run_falsify;
use crate::ledger::append_receipt;
use crate::project_init::detect_project_spec;
use crate::project_models::{find_repo_root, find_spec_file, load_project_spec, ProjectSpec};
use clap::Args;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

#[derive(Args, Debug, Clone)]
pub struct FalsifyArgs {
    #[arg(default_value = ".")]
    pub path: PathBuf,
    #[arg(long)]
    pub spec: Option<PathBuf>,
    /// Override verification command to run against each mutant
    #[arg(long)]
    pub cmd: Option<String>,
    /// Target file(s) for automatic mutation discovery
    #[arg(long = "file", num_args = 0..)]
    pub files: Vec<PathBuf>,
    /// Maximum number of mutants to execute (default: 20)
    #[arg(long, default_value_t = 20)]
    pub max_mutants: usize,
    /// Minimum required kill rate percentage (0-100)
    #[arg(long)]
    pub min_kill_rate: Option<u32>,
    /// Timeout per mutant verification run in seconds
    #[arg(long)]
    pub timeout: Option<u64>,
    /// Skip appending a receipt to the ledger
    #[arg(long)]
    pub no_receipt: bool,
    /// Execution surface recorded in receipts
    #[arg(long, default_value = "cli")]
    pub surface: String,
    /// Emit machine-readable JSON output
    #[arg(long = "json")]
    pub as_json: bool,
}

fn load_or_detect(
    path: &Path,
    explicit_spec: Option<&Path>,
) -> Result<(PathBuf, ProjectSpec, Option<PathBuf>), String> {
    let repo_root = find_repo_root(path);
    if explicit_spec.is_some() || find_spec_file(&repo_root).is_some() {
        let (spec, spec_path) = load_project_spec(&repo_root, explicit_spec)?;
        return Ok((repo_root, spec, spec_path));
    }
    Ok((repo_root.clone(), detect_project_spec(&repo_root), None))
}

fn emit_cli_error(as_json: bool, msg: &str) -> i32 {
    if as_json {
        let payload = json!({
            "command": "falsify",
            "status": "FAIL",
            "exit_code": EXIT_TOOL_ERROR,
            "error": msg,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
        );
    } else {
        eprintln!("ERROR: {msg}");
    }
    EXIT_TOOL_ERROR
}

pub fn handle_falsify(args: &FalsifyArgs) -> i32 {
    if let Some(rate) = args.min_kill_rate {
        if rate > 100 {
            return emit_cli_error(
                args.as_json,
                &format!("--min-kill-rate must be between 0 and 100 (got {rate})"),
            );
        }
    }
    if let Some(0) = args.timeout {
        return emit_cli_error(args.as_json, "--timeout must be a positive integer");
    }
    if args.max_mutants == 0 {
        return emit_cli_error(args.as_json, "--max-mutants must be a positive integer");
    }

    let (repo_root, spec, spec_path) = match load_or_detect(&args.path, args.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_cli_error(args.as_json, &e),
    };

    let outcome = run_falsify(
        &repo_root,
        &spec,
        args.cmd.as_deref(),
        &args.files,
        args.max_mutants,
        args.min_kill_rate,
        args.timeout,
    );
    let passed = outcome.exit_code == EXIT_PASS;

    let mut receipt: Option<Map<String, Value>> = None;
    if spec.telemetry.enabled && !args.no_receipt {
        let fvals: Vec<Value> = outcome
            .findings
            .iter()
            .filter_map(|f| serde_json::to_value(f).ok())
            .collect();
        let mut meta = Map::new();
        meta.insert("total".into(), json!(outcome.total));
        meta.insert("killed".into(), json!(outcome.killed));
        meta.insert("survived".into(), json!(outcome.survived));
        meta.insert("kill_rate_pct".into(), json!(outcome.kill_rate_pct));
        meta.insert("min_kill_rate_pct".into(), json!(outcome.min_kill_rate_pct));
        let files: Vec<String> = outcome.mutants.iter().map(|m| m.file.clone()).collect();
        if let Ok(rcpt) = append_receipt(
            &repo_root,
            &spec,
            "falsify",
            &args.surface,
            if passed { "PASS" } else { "FAIL" },
            outcome.exit_code,
            outcome.duration_ms,
            &fvals,
            &files,
            meta,
        ) {
            receipt = Some(rcpt);
        }
    }

    let report = json!({
        "command": "falsify",
        "project": spec.project.name,
        "repo": repo_root.to_string_lossy(),
        "spec_path": spec_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "status": if passed { "PASS" } else { "FAIL" },
        "exit_code": outcome.exit_code,
        "duration_ms": outcome.duration_ms as u64,
        "baseline_passed": outcome.baseline_passed,
        "baseline_cmd": outcome.baseline_cmd,
        "total": outcome.total,
        "killed": outcome.killed,
        "survived": outcome.survived,
        "kill_rate_pct": outcome.kill_rate_pct,
        "min_kill_rate_pct": outcome.min_kill_rate_pct,
        "mutants": outcome.mutants,
        "findings": outcome.findings,
        "receipt": receipt,
    });

    if args.as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "birkin falsify ({}): status={} killed={}/{} ({}% >= {}%) ({}ms)",
            spec.project.name,
            if passed { "PASS" } else { "FAIL" },
            outcome.killed,
            outcome.total,
            outcome.kill_rate_pct,
            outcome.min_kill_rate_pct,
            outcome.duration_ms as u64,
        );
        for m in &outcome.mutants {
            println!("  [{}] {} ({}, {}ms)", m.status, m.id, m.file, m.duration_ms);
        }
        for f in &outcome.findings {
            println!("  - [{}] {}: {}", f.severity.to_uppercase(), f.rule, f.message);
        }
    }
    outcome.exit_code
}
