//! Declarative contract layer governing admission, workflow, scope, delivery, and runtime policies.
//!
//! Each submodule corresponds 1-to-1 with its formal specification in `lean/BirkinSpec/` and is
//! re-exported here with its existing public item names so callers can import via
//! `crate::contracts::<name>` or `crate::contracts::<item>`.
//! Note: `current_git_branch` is defined in both `delivery` and `loop_convergence`; this module
//! re-exports `delivery::current_git_branch` at the top level while keeping
//! `loop_convergence::current_git_branch` available via its submodule path.

pub mod approval;
pub mod approval_adapter;
pub mod approval_codec;
pub mod approval_state;
pub mod authority;
pub mod cadence;
pub mod delivery;
pub mod fanout;
pub mod loop_convergence;
pub mod ops;
pub mod plan;
pub mod scope;
pub mod skill_routing;
pub mod stage;

pub use approval::{
    apply_guarded, apply_guarded_batch, build_signed_intent, compute_intent_digest,
    compute_payload_digest, decide, decide_batch, decode_gate_request_bytes, decode_intent_bytes,
    evaluate_decoded_request, evaluate_pre_dispatch_if_enabled, intent_well_formed,
    parse_rfc3339_ms, DecodedGateRequest, GateEvalOutcome,
};
pub use approval_adapter::{
    audit_pre_push_bypasses, audit_repo_observable_bypasses, detect_bypassed_effects,
    detect_bypasses_from_bytes, execute_guarded_effect, execute_guarded_if_enabled,
    observe_git_file_deletions, observe_git_push_updates, payload_from_json_bytes,
    payload_from_raw_bytes, AdapterError, AdapterExecutionArgs, AdapterOutcome,
};
pub use authority::{build_authority_kernel_request, verify_dispatch, verify_dispatch_checked};
pub use cadence::check_live_cadence;
pub use delivery::{
    current_git_branch, delivery_gate_applies_to_repo, eval_delivery, evaluate_delivery_commit,
    evaluate_delivery_complete, evaluate_delivery_complete_with_pr_lookup, evaluate_delivery_push,
    evaluate_delivery_push_with_commits, install_git_pre_push_hook, is_branch_protected,
    load_effective_global_policy, parse_pre_push_target_branches, parse_pre_push_updates,
    pre_commit_delivery_findings, repo_has_remote, repo_has_remote_checked,
    resolve_delivery_policy, DeliveryEvaluation, KernelDeliveryRequest,
};
pub use fanout::{
    canonical_repo_key, canonical_repo_plan_keys, canonicalize_model_slug,
    canonicalize_runtime_slug, certify_fanout, certify_unit_admit_triple,
    check_review_no_substitution, check_review_no_substitution_with_gen, eval_fanout,
    evaluate_delegate_task_pre_tool, evaluate_plan_fanout_admission,
    evaluate_plan_fanout_admission_for_keys, identities_match_canonical,
    is_live_kanban_worker_status, is_safe_kanban_card_id, lookup_fanout_review_obligation,
    lookup_scoped_review_receipt, merge_obligation_with_durable, DelegateRuntimeEnvelope,
    FanoutKernelVerdict, FanoutReviewObligation, KernelFanoutRequest, KernelFanoutWorkerLink,
    KernelVerifierGroup, PlanFanoutEvalInput, PlanFanoutOutcome, ScopedReviewReceipt,
    DELEGATE_RUNTIME_ENV,
};
pub use loop_convergence::{
    eval_loop, evaluate_pr_loop, parse_github_repo_slug, percent_encode_query_component,
    query_github_pr_status_hybrid, repo_head_sha, repo_is_clean, resolve_push_remote_and_ref,
    CheckRunInfo, KernelLoopRequest, LoopEvaluation, LoopKernelVerdict, LoopOptions, PrObservation,
};
pub use ops::{
    build_blocker_kernel_request, build_cutover_kernel_request, certify_blocker, certify_cutover,
    is_auto_restart_policy, is_edge_auth_redirect, parse_http_head, parse_systemd_kv,
    verify_blocker_admission, verify_cutover_admission,
};
pub use plan::{
    build_plan_dispatch_kernel_request, build_plan_kernel_request, can_dispatch_mutating,
    is_valid_scoped_path, load_plan_document, load_plan_document_with_cards, load_plan_for_admit,
    parse_plan_document_str, parse_plan_for_admit_str, plan_outcome_to_json,
    validate_plan_document, validate_plan_document_with_protected_paths,
    verify_plan_dispatch_checked, verify_plan_dispatch_checked_with_protected_paths,
    CardPlanMetadata, PlanValidationOutcome,
};
pub use scope::{
    check_declared_checkout_root, collect_git_changed_paths, resolve_under_root,
    scoped_entry_matches, verify_task_scope, verify_task_scope_checked, PathAuthority,
    PathDecision, ScopeOutcome,
};
pub use skill_routing::{check_skill_routing, DEFAULT_HERMES_INDEX_DESC_LIMIT};
pub use stage::{
    build_stage_kernel_request, parse_test_counts, stage_admitted, verify_sawyer,
    verify_stage_admission, verify_toolchain_pins, SawyerPhase, TestCounts,
};
