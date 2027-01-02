//! CLI parser and dispatcher for Birkin — native Rust engine with a Lean 4 verified decision kernel.

pub mod approval_gate;
pub mod approval_rules;
pub mod approval_surface;
pub mod falsify;
pub mod hook;
pub mod loop_cmd;
pub mod ops;
pub mod project;
pub mod workflow;
pub mod workflow_ops;
pub mod workflow_stage;
pub mod workflow_unit;
pub mod workflow_unit_eval;

use crate::cli::approval_gate::{handle_approval_gate, ApprovalGateArgs};
use crate::cli::falsify::{handle_falsify, FalsifyArgs};
use crate::cli::hook::{dispatch_hook, HookAction};
use crate::cli::loop_cmd::{handle_loop, LoopArgs};
use crate::cli::ops::{
    handle_gc, handle_install_hooks, handle_prove, handle_receipt_verify, handle_steer,
    handle_sync, SyncArgs,
};
use crate::cli::project::{
    handle_audit, handle_check, handle_eval_rules, handle_guide, handle_init, handle_rev,
    handle_review,
};
use crate::cli::workflow::{dispatch_workflow, WorkflowCommand};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "birkin",
    version,
    about = "Birkin — Native Rust Verification Engine with a Lean 4 Verified Decision Kernel"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Args, Debug, Clone)]
pub struct ProjectCommonArgs {
    #[arg(default_value = ".")]
    pub path: PathBuf,
    #[arg(long)]
    pub spec: Option<PathBuf>,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Auto-detect stack and scaffold .birkin/config.yaml
    Init {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        write: bool,
        #[arg(long)]
        force: bool,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Emit compact feedforward guide for coding agents
    Guide(ProjectCommonArgs),
    /// Run 6-axis repository readiness audit
    Audit(ProjectCommonArgs),
    /// Print the current git head and working-tree digest (the value a handoff claims)
    Rev(ProjectCommonArgs),
    /// Run deterministic sensors and optional canonical verify commands
    Check {
        #[command(flatten)]
        common: ProjectCommonArgs,
        #[arg(long, num_args = 0..)]
        files: Option<Vec<PathBuf>>,
        #[arg(long)]
        run_verify: bool,
        #[arg(long)]
        no_guides: bool,
        #[arg(long)]
        no_receipt: bool,
        #[arg(long, default_value = "cli")]
        surface: String,
    },
    /// Compile repository invariants into Lean 4 and verify them with Lean's kernel
    Prove {
        #[command(flatten)]
        common: ProjectCommonArgs,
        #[arg(long)]
        emit: Option<PathBuf>,
        #[arg(long)]
        no_receipt: bool,
        #[arg(long)]
        skip_lean_projects: bool,
        #[arg(long = "no-cache")]
        no_cache: bool,
        #[arg(long, default_value = "cli")]
        surface: String,
    },
    /// Inject isolated code mutants and verify that tests/proofs kill them
    Falsify(FalsifyArgs),
    /// Verify PR CI & review convergence via Lean 4 kernel (optionally polling until CI settles)
    Loop(LoopArgs),
    /// Run narrow semantic rules against diffs or files
    Review {
        #[command(flatten)]
        common: ProjectCommonArgs,
        #[arg(long)]
        staged: bool,
        #[arg(long)]
        diff: Option<String>,
        #[arg(long, num_args = 0..)]
        files: Option<Vec<PathBuf>>,
        #[arg(long)]
        no_receipt: bool,
    },
    /// Calibrate custom regex and semantic rules against pass/fail fixtures
    #[command(name = "eval-rules")]
    EvalRules {
        #[command(flatten)]
        common: ProjectCommonArgs,
        #[arg(long)]
        live: bool,
    },
    /// Real-time agent and git hook adapter
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    /// Idempotently wire Birkin into git and Claude Code
    #[command(name = "install-hooks")]
    InstallHooks {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, value_parser = ["git", "claude", "hermes", "all"])]
        target: String,
        #[arg(long = "global")]
        global_install: bool,
        #[arg(long)]
        hermes_home: Option<PathBuf>,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Deterministically sync or audit cross-client thin adapters under --target-root
    Sync(SyncArgs),
    /// Verify hash-chained revision-pinned receipts
    Receipt {
        #[command(subcommand)]
        action: ReceiptAction,
    },
    /// Experience & decision observability steering report
    Steer(ProjectCommonArgs),
    /// Alias for steer
    Telemetry(ProjectCommonArgs),
    /// Entropy and garbage-collection sweep
    Gc(ProjectCommonArgs),
    /// Evaluate pre-send claim citations and external-action approval on a turn
    #[command(name = "approval-gate")]
    ApprovalGate(ApprovalGateArgs),
    /// Workflow-contract commands (plan, unit, stage, sawyer, review-closure)
    #[command(flatten)]
    Workflow(WorkflowCommand),
}

#[derive(Subcommand, Debug)]
pub enum ReceiptAction {
    Verify {
        #[command(flatten)]
        common: ProjectCommonArgs,
        #[arg(long, default_value = "check")]
        require: String,
        #[arg(long)]
        require_clean: bool,
    },
}

pub fn dispatch(cli: Cli) -> i32 {
    match cli.command {
        Commands::Init {
            path,
            write,
            force,
            as_json,
        } => handle_init(&path, write, force, as_json),
        Commands::Guide(c) => handle_guide(&c.path, c.spec.as_deref(), c.as_json),
        Commands::Audit(c) => handle_audit(&c.path, c.spec.as_deref(), c.as_json),
        Commands::Rev(c) => handle_rev(&c.path, c.as_json),
        Commands::Check {
            common,
            files,
            run_verify,
            no_guides,
            no_receipt,
            surface,
        } => handle_check(
            &common.path,
            common.spec.as_deref(),
            files.as_deref(),
            run_verify,
            no_guides,
            no_receipt,
            &surface,
            common.as_json,
        ),
        Commands::Prove {
            common,
            emit,
            no_receipt,
            skip_lean_projects,
            no_cache,
            surface,
        } => handle_prove(
            &common.path,
            common.spec.as_deref(),
            emit.as_deref(),
            no_receipt,
            skip_lean_projects,
            no_cache,
            &surface,
            common.as_json,
        ),
        Commands::Falsify(args) => handle_falsify(&args),
        Commands::Loop(args) => handle_loop(&args),
        Commands::Review {
            common,
            staged,
            diff,
            files,
            no_receipt,
        } => handle_review(
            &common.path,
            common.spec.as_deref(),
            staged,
            diff.as_deref(),
            files.as_deref(),
            no_receipt,
            common.as_json,
        ),
        Commands::EvalRules { common, live } => {
            handle_eval_rules(&common.path, common.spec.as_deref(), live, common.as_json)
        }
        Commands::Hook { action } => dispatch_hook(action),
        Commands::InstallHooks {
            path,
            target,
            global_install,
            hermes_home,
            as_json,
        } => handle_install_hooks(
            &path,
            &target,
            global_install,
            hermes_home.as_deref(),
            as_json,
        ),
        Commands::Sync(args) => handle_sync(&args),
        Commands::Receipt { action } => match action {
            ReceiptAction::Verify {
                common,
                require,
                require_clean,
            } => handle_receipt_verify(
                &common.path,
                common.spec.as_deref(),
                &require,
                require_clean,
                common.as_json,
            ),
        },
        Commands::Steer(c) | Commands::Telemetry(c) => {
            handle_steer(&c.path, c.spec.as_deref(), c.as_json)
        }
        Commands::Gc(c) => handle_gc(&c.path, c.spec.as_deref(), c.as_json),
        Commands::ApprovalGate(args) => handle_approval_gate(&args),
        Commands::Workflow(cmd) => dispatch_workflow(cmd),
    }
}
