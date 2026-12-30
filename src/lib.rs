//! Birkin — Native Rust Verification Engine & Hermes Runtime Verifier.
//!
//! Enforced 6-layer architecture DAG:
//!   0. core: constants, glob
//!   1. models: models, project_models, proof_models, workflow_models
//!   2. utils: config_utils, imports_parser, ledger
//!   3. engines: static_check, live, model_sync, drift, guides, project_init, prove, prove_audit, prove_lean, sensors, semantic, verify,
//!      plan_contract, scope_contract, authority_contract, stage_contract, review_closure
//!   4. orchestration: client_sync, gc, steer, hooks, report
//!   5. cli: project_cli, ops_cli, workflow_cli, workflow_stage_cli, cli, lib, main

pub mod authority_contract;
pub mod autonomy_guard;
pub mod cadence_contract;
pub mod cli;
pub mod client_sync;
pub mod config_utils;
pub mod constants;
pub mod context_hygiene;
pub mod delivery_contract;
pub mod drift;
pub mod falsify;
pub mod falsify_cli;
pub mod fanout_cancel;
pub mod fanout_certificate;
pub mod fanout_contract;
pub mod fanout_delegate_gate;
pub mod fanout_io;
pub mod fanout_journal;
pub mod fanout_kanban;
pub mod fanout_state;
pub mod fanout_state_lock;
pub mod gate_audit;
pub mod gate_guard;
pub mod gate_guard_git;
pub mod gc;
pub mod glob;
pub mod guides;
pub mod hermes_context_guard;
pub mod hermes_delegate_guard;
pub mod hermes_delegate_reconcile;
pub mod hermes_plugin;
pub mod hermes_skill_router;
pub mod hermes_stagnation;
pub mod hook_cli;
pub mod hooks;
pub mod imports_parser;
pub mod lean_certify;
pub mod lean_kernel;
pub mod lean_kernel_probe;
pub mod ledger;
pub mod live;
pub mod loop_cli;
pub mod loop_contract;
pub mod loop_enforcement;
pub mod loop_github;
pub mod model_sync;
pub mod models;
pub mod ops_cli;
pub mod ops_contract;
pub mod plan_contract;
pub mod pre_tool_guard;
pub mod project_cli;
pub mod project_init;
pub mod project_models;
pub mod proof_models;
pub mod prove;
pub mod prove_audit;
pub mod prove_cache;
pub mod prove_data;
pub mod prove_lean;
pub mod prove_scan;
pub mod prove_scan_cache;
pub mod prove_ui;
pub mod prove_ui_audit;
pub mod prove_ui_slop;
pub mod report;
pub mod review_closure;
pub mod rust_ast_imports;
pub mod scope_contract;
pub mod script_guard;
pub mod semantic;
pub mod sensors;
pub mod skill_routing_contract;
pub mod spec_coverage;
pub mod stage_contract;
pub mod static_check;
pub mod steer;
pub mod surface_audit;
pub mod typography_audit;
pub mod unit_convergence;
pub mod unit_models;
pub mod unit_runner;
pub mod verification_separation;
pub mod verify;
pub mod workflow_cli;
pub mod workflow_models;
pub mod workflow_ops_cli;
pub mod workflow_stage_cli;
pub mod workflow_unit_cli;
pub mod workflow_unit_eval_cli;
