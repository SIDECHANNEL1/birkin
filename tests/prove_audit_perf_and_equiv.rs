//! Golden theorem-set equivalence, deterministic parallel audit, and timing guard tests
//! for `birkin prove`.

use birkin::constants::EXIT_PASS;
use birkin::project_models::load_project_spec;
use birkin::prove::run_prove_with_options;
use birkin::prove::audit::{scan_lean_project_shortcuts, strip_lean_comments};
use birkin::prove::scan::{
    audit_lean_project_sources_with_cache, extract_codebase_facts_with_cache_mode,
    LeanSourceAuditOptions,
};
use birkin::prove::scan_cache::ProveCacheMode;
use birkin::verification_separation::scan_lean_project_semantic_integrity;
use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tempfile::TempDir;

static ENV_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

struct EnvGuard {
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    fn set(vars: &[(&'static str, Option<OsString>)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for (k, v) in vars {
            saved.push((*k, env::var_os(k)));
            match v {
                Some(val) => env::set_var(k, val),
                None => env::remove_var(k),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..) {
            match prev {
                Some(v) => env::set_var(k, v),
                None => env::remove_var(k),
            }
        }
    }
}

const GOLDEN_GENERATED_THEOREMS: &[&str] = &[
    "BirkinProof.repo_dag_acyclic", "BirkinProof.repo_imports_respect_layers",
    "BirkinProof.repo_no_forbidden_imports", "BirkinProof.sm_admission_gate_well_formed",
    "BirkinProof.sm_admission_gate_no_forbidden_transitions", "BirkinProof.sm_admission_gate_terminal_sink",
    "BirkinProof.sm_admission_gate_all_states_reachable", "BirkinProof.pol_hermes_model_access_deny_dominates",
    "BirkinProof.pol_hermes_model_access_unlisted_denied", "BirkinProof.pol_hermes_model_access_must_deny",
    "BirkinProof.pol_hermes_model_access_must_allow",
];

const GOLDEN_BIRKIN_SPEC_THEOREMS: &[&str] = &[
    "BirkinSpec.ExitCode.combineAll_eq_pass_iff", "BirkinSpec.birkin_six_layer_dag_acyclic",
    "BirkinSpec.verifyAdmission_implies_all_matched", "BirkinSpec.fallbackAllowed_forbidden_rejected",
    "BirkinSpec.canDispatchMutating_planOnly_false", "BirkinSpec.planValid_blocked_propagates",
    "BirkinSpec.depsOrdered_acyclic", "BirkinSpec.pathAdmitted_forbidden_dominates",
    "BirkinSpec.pathAdmitted_verifyOutput_no_source_edit", "BirkinSpec.scopeAdmitted_implies_all_in_scope",
    "BirkinSpec.disjointWriteSets_conflict_false", "BirkinSpec.dispatchAdmitted_F_requires_explicit",
    "BirkinSpec.dispatchAdmitted_readonly_role_requires_R", "BirkinSpec.dispatchAdmitted_review_requires_independence",
    "BirkinSpec.dispatchAdmitted_refusal_no_escalation", "BirkinSpec.stageAdmitted_zero_discovered_tests_false",
    "BirkinSpec.stageAdmitted_committed_requires_reviewed", "BirkinSpec.stageAdmitted_committed_requires_sawyer",
    "BirkinSpec.stageAdmitted_released_requires_all", "BirkinSpec.reviewClosureValid_resolved_without_reply_false",
    "BirkinSpec.canRequestReReview_clarification_blocks", "BirkinSpec.evalPlan_admitted_eq",
    "BirkinSpec.evalPlan_rejected_nonempty", "BirkinSpec.evalPlanDispatch_admitted_eq",
    "BirkinSpec.evalScope_admitted_eq", "BirkinSpec.evalAuthority_admitted_eq",
    "BirkinSpec.evalStage_admitted_eq", "BirkinSpec.evalReviewClosure_admitted_eq",
    "BirkinSpec.blockerAdmitted_unverified_assumption_false", "BirkinSpec.blockerAdmitted_zero_observed_premises_false",
    "BirkinSpec.blockerAdmitted_remaining_paths_false", "BirkinSpec.blockerAdmitted_service_uninspected_false",
    "BirkinSpec.blockerAdmitted_self_reloadable_false", "BirkinSpec.blockerAdmitted_implies_verified_exhaustion",
    "BirkinSpec.cutoverAdmitted_invalid_config_false", "BirkinSpec.cutoverAdmitted_inactive_service_false",
    "BirkinSpec.cutoverAdmitted_stale_config_false", "BirkinSpec.cutoverAdmitted_unhealthy_origin_false",
    "BirkinSpec.cutoverAdmitted_edge_redirect_alone_insufficient", "BirkinSpec.cutoverAdmitted_implies_live_parity",
    "BirkinSpec.evalBlocker_admitted_eq", "BirkinSpec.evalBlocker_rejected_nonempty",
    "BirkinSpec.evalCutover_admitted_eq", "BirkinSpec.evalCutover_rejected_nonempty",
    "BirkinSpec.visualEntityAdmitted_rejects_unbound_source", "BirkinSpec.visualEntityAdmitted_rejects_text_only_lock",
    "BirkinSpec.visualEntityAdmitted_rejects_broken_images", "BirkinSpec.visualEntityAdmitted_rejects_undersized_media",
    "BirkinSpec.visualEntityAdmitted_sound", "BirkinSpec.uiPhilosophyAdmitted_rejects_missing_design_system",
    "BirkinSpec.uiPhilosophyAdmitted_rejects_missing_browser_verify", "BirkinSpec.uiPhilosophyAdmitted_rejects_missing_rendered_audit",
    "BirkinSpec.uiPhilosophyAdmitted_rejects_native_dialogs", "BirkinSpec.uiPhilosophyAdmitted_rejects_manual_refresh",
    "BirkinSpec.uiPhilosophyAdmitted_rejects_undeclared_visual_routes", "BirkinSpec.uiPhilosophyAdmitted_rejects_failed_visual_routes",
    "BirkinSpec.uiPhilosophyAdmitted_sound", "BirkinSpec.deliveryAdmitted_commit_protected_false",
    "BirkinSpec.deliveryAdmitted_push_protected_false", "BirkinSpec.deliveryAdmitted_push_requires_feature_branch",
    "BirkinSpec.deliveryAdmitted_push_requires_receipts", "BirkinSpec.deliveryAdmitted_complete_dirty_tree_false",
    "BirkinSpec.deliveryAdmitted_complete_unverified_receipts_false", "BirkinSpec.deliveryAdmitted_complete_direct_protected_unmerged_false",
    "BirkinSpec.deliveryAdmitted_complete_requires_pr_when_unmerged", "BirkinSpec.deliveryAdmitted_complete_merged_via_pr_ok",
    "BirkinSpec.evalDelivery_admitted_eq", "BirkinSpec.evalDelivery_rejected_nonempty",
    "BirkinSpec.typographyAdmitted_external_cdn_false", "BirkinSpec.typographyAdmitted_body_palt_false",
    "BirkinSpec.typographyAdmitted_missing_latin_false", "BirkinSpec.typographyAdmitted_missing_japanese_false",
    "BirkinSpec.typographyAdmitted_missing_import_false", "BirkinSpec.typographyAdmitted_sound",
    "BirkinSpec.evalTypography_admitted_eq", "BirkinSpec.evalTypography_rejected_nonempty",
    "BirkinSpec.loopConverged_dirty_tree_false", "BirkinSpec.loopConverged_unverified_receipts_false",
    "BirkinSpec.loopConverged_missing_pr_false", "BirkinSpec.loopConverged_head_mismatch_false",
    "BirkinSpec.loopConverged_ci_failed_false", "BirkinSpec.loopConverged_ci_pending_false",
    "BirkinSpec.loopConverged_ci_zero_observed_false", "BirkinSpec.loopConverged_reviews_unobserved_false",
    "BirkinSpec.loopConverged_unresolved_reviews_false", "BirkinSpec.loopConverged_changes_requested_false",
    "BirkinSpec.loopConverged_rate_limited_false", "BirkinSpec.loopNextAction_done_iff",
    "BirkinSpec.evalLoop_admitted_eq", "BirkinSpec.evalLoop_rejected_nonempty",
    "BirkinSpec.liveCadenceAdmitted_streaming_false", "BirkinSpec.liveCadenceAdmitted_display_streaming_false",
    "BirkinSpec.liveCadenceAdmitted_interim_false", "BirkinSpec.liveCadenceAdmitted_commentary_false",
    "BirkinSpec.liveCadenceAdmitted_tool_progress_false", "BirkinSpec.liveCadenceAdmitted_notify_zero_false",
    "BirkinSpec.liveCadenceAdmitted_notify_exceeds_max_false", "BirkinSpec.liveCadenceAdmitted_sound",
    "BirkinSpec.silentStreakNeedsNudge_noninteractive_false", "BirkinSpec.silentStreakNeedsNudge_below_rounds_false",
    "BirkinSpec.silentStreakNeedsNudge_below_elapsed_false", "BirkinSpec.silentStreakNeedsNudge_triggers_iff",
    "BirkinSpec.scriptHygieneAdmitted_non_ascii_false", "BirkinSpec.scriptHygieneAdmitted_debug_dryrun_false",
    "BirkinSpec.scriptHygieneAdmitted_unbounded_capability_false", "BirkinSpec.scriptHygieneAdmitted_unguarded_protected_reg_false",
    "BirkinSpec.scriptHygieneAdmitted_crammed_oneliner_false", "BirkinSpec.scriptHygieneAdmitted_sound",
    "BirkinSpec.skillRoutingAdmitted_desc_too_low_false", "BirkinSpec.skillRoutingAdmitted_desc_too_high_false",
    "BirkinSpec.skillRoutingAdmitted_auto_load_excessive_false", "BirkinSpec.skillRoutingAdmitted_pre_llm_hook_missing_false",
    "BirkinSpec.skillRoutingAdmitted_post_tool_hook_missing_false", "BirkinSpec.skillRoutingAdmitted_sound",
    "BirkinSpec.skillHintEmitted_trivial_false", "BirkinSpec.skillHintEmitted_loaded_false",
    "BirkinSpec.skillHintEmitted_budget_full_false", "BirkinSpec.skillHintEmitted_sound",
    "BirkinSpec.skillHintBudgetAdmitted_trivial_nonzero_false", "BirkinSpec.skillHintBudgetAdmitted_contains_loaded_false",
    "BirkinSpec.skillHintBudgetAdmitted_exceeds_max_false", "BirkinSpec.skillHintBudgetAdmitted_sound",
    "BirkinSpec.skillToolGateBlocks_uninstalled_false", "BirkinSpec.skillToolGateBlocks_loaded_false",
    "BirkinSpec.skillToolGateBlocks_second_time_false", "BirkinSpec.skillToolGateBlocks_iff",
    "BirkinSpec.loopEnforcementPolicyAdmitted_files_zero_false", "BirkinSpec.loopEnforcementPolicyAdmitted_subsystems_lt_two_false",
    "BirkinSpec.loopEnforcementPolicyAdmitted_pre_tool_missing_false", "BirkinSpec.loopEnforcementPolicyAdmitted_post_tool_missing_false",
    "BirkinSpec.loopEnforcementPolicyAdmitted_pre_verify_missing_false", "BirkinSpec.loopEnforcementPolicyAdmitted_sound",
    "BirkinSpec.uninitializedRepoEditBlocked_has_spec_false", "BirkinSpec.uninitializedRepoEditBlocked_bootstrap_false",
    "BirkinSpec.uninitializedRepoEditBlocked_outside_git_false", "BirkinSpec.uninitializedRepoEditBlocked_iff",
    "BirkinSpec.orchestrationGateBlocked_subagent_false", "BirkinSpec.orchestrationGateBlocked_plan_or_doc_false",
    "BirkinSpec.orchestrationGateBlocked_orchestrated_false", "BirkinSpec.orchestrationGateBlocked_within_budget_false",
    "BirkinSpec.orchestrationGateBlocked_exceeds_files_true", "BirkinSpec.orchestrationGateBlocked_exceeds_subsystems_true",
    "BirkinSpec.autonomyPolicyAdmitted_bounce_zero_false", "BirkinSpec.autonomyPolicyAdmitted_bounce_gt_eight_false",
    "BirkinSpec.autonomyPolicyAdmitted_exact_lt_two_false", "BirkinSpec.autonomyPolicyAdmitted_target_lt_exact_false",
    "BirkinSpec.autonomyPolicyAdmitted_sound", "BirkinSpec.autonomyPolicyAdmitted_hooks_opt_out",
    "BirkinSpec.autonomyStopRejected_disabled_false", "BirkinSpec.autonomyStopRejected_hard_stop_exempt",
    "BirkinSpec.autonomyStopRejected_decision_needed_exempt", "BirkinSpec.autonomyStopRejected_bounded_termination",
    "BirkinSpec.autonomyStopRejected_hard_cap_eight", "BirkinSpec.autonomyStopRejected_sound",
    "BirkinSpec.stagnationTriggered_below_thresholds_false", "BirkinSpec.stagnationTriggered_exact_repeat_true",
    "BirkinSpec.stagnationTriggered_same_target_true", "BirkinSpec.rewindDirectiveAdmitted_bare_reset_false",
    "BirkinSpec.rewindDirectiveAdmitted_missing_pivot_false", "BirkinSpec.rewindDirectiveAdmitted_sound",
    "BirkinSpec.localOnlyPreCompleteAdmitted_missing_receipts_false", "BirkinSpec.localOnlyPreCompleteAdmitted_verified_ok",
    "BirkinSpec.separationPolicyAdmitted_candidates_lt_two_false", "BirkinSpec.separationPolicyAdmitted_candidates_gt_four_false",
    "BirkinSpec.separationPolicyAdmitted_mutation_lt_fifty_false", "BirkinSpec.separationPolicyAdmitted_mutation_gt_hundred_false",
    "BirkinSpec.separationPolicyAdmitted_sound", "BirkinSpec.separationWriteAdmitted_implementer_blocked_on_verification",
    "BirkinSpec.separationWriteAdmitted_verifier_blocked_on_production", "BirkinSpec.separationWriteAdmitted_implementer_allowed_on_production",
    "BirkinSpec.separationWriteAdmitted_verifier_allowed_on_verification", "BirkinSpec.leanSemanticAuditAdmitted_tautology_false",
    "BirkinSpec.leanSemanticAuditAdmitted_trivial_bypass_false", "BirkinSpec.leanSemanticAuditAdmitted_missing_shadow_false",
    "BirkinSpec.leanSemanticAuditAdmitted_sound", "BirkinSpec.selectiveParallelSearchActivated_routine_first_pass_false",
    "BirkinSpec.selectiveParallelSearchActivated_sound", "BirkinSpec.contextHygienePolicyAdmitted_disabled_true",
    "BirkinSpec.contextHygienePolicyAdmitted_memory_too_small_false", "BirkinSpec.contextHygienePolicyAdmitted_memory_too_large_false",
    "BirkinSpec.contextHygienePolicyAdmitted_compression_threshold_too_high_false", "BirkinSpec.contextHygienePolicyAdmitted_msg_limit_too_low_false",
    "BirkinSpec.contextHygienePolicyAdmitted_msg_limit_too_high_false", "BirkinSpec.contextHygienePolicyAdmitted_sound",
    "BirkinSpec.contextWritePoisonBlocked_non_persistent_false", "BirkinSpec.contextWritePoisonBlocked_clean_false",
    "BirkinSpec.contextWritePoisonBlocked_prompt_injection_true", "BirkinSpec.contextWritePoisonBlocked_raw_secret_true",
    "BirkinSpec.contextWritePoisonBlocked_forged_approval_true", "BirkinSpec.contextWritePoisonBlocked_iff",
    "BirkinSpec.contextRuntimeConfigAdmitted_threshold_exceeded_false", "BirkinSpec.contextRuntimeConfigAdmitted_msg_limit_zero_false",
    "BirkinSpec.contextRuntimeConfigAdmitted_msg_limit_exceeded_false", "BirkinSpec.contextRuntimeConfigAdmitted_aux_unseparated_false",
    "BirkinSpec.contextRuntimeConfigAdmitted_poison_guard_missing_false", "BirkinSpec.contextRuntimeConfigAdmitted_sound",
    "BirkinSpec.fanoutAdmitted_malformed_false", "BirkinSpec.fanoutAdmitted_direct_control_ok",
    "BirkinSpec.fanoutAdmitted_direct_control_with_spawn_false", "BirkinSpec.fanoutAdmitted_direct_peer_dep_false",
    "BirkinSpec.fanoutAdmitted_direct_child_spawn_false", "BirkinSpec.fanoutAdmitted_direct_unobserved_runtime_false",
    "BirkinSpec.fanoutAdmitted_direct_exceeds_limit_false", "BirkinSpec.fanoutAdmitted_direct_within_limit_ok",
    "BirkinSpec.fanoutAdmitted_direct_unlimited_ok", "BirkinSpec.fanoutAdmitted_direct_unlimited_wide_ok",
    "BirkinSpec.fanoutAdmitted_direct_finite_limit_two_rejects_wide", "BirkinSpec.fanoutAdmitted_direct_finite_limit_twelve_admits_wide",
    "BirkinSpec.verifierGroupAdmitted_below_floor_false", "BirkinSpec.verifierGroupAdmitted_threshold_override_below_false",
    "BirkinSpec.effectiveMinWorkersPerVerifier_ge_floor", "BirkinSpec.effectiveMinWorkersPerVerifier_override",
    "BirkinSpec.verifierGroupAdmitted_too_many_workers_false", "BirkinSpec.verifierGroupAdmitted_unpinned_model_false",
    "BirkinSpec.verifierGroupAdmitted_unindependent_worker_false", "BirkinSpec.fanoutAdmitted_plan_below_three_ok",
    "BirkinSpec.fanoutAdmitted_plan_three_without_kanban_false", "BirkinSpec.fanoutAdmitted_plan_no_receipt_bypass_false",
    "BirkinSpec.fanoutAdmitted_plan_three_verified_ok", "BirkinSpec.fanoutAdmitted_plan_raised_threshold_false",
    "BirkinSpec.fanoutAdmitted_plan_threshold_below_floor_clamped_false", "BirkinSpec.fanoutAdmitted_plan_verifier_card_matches_logical_task_ok",
    "BirkinSpec.fanoutAdmitted_plan_shared_card_within_group_false", "BirkinSpec.fanoutAdmitted_plan_shared_card_across_groups_false",
    "BirkinSpec.fanoutAdmitted_plan_multi_group_distinct_cards_ok", "BirkinSpec.initialAdmissionProvesReview_always_false",
    "BirkinSpec.evalFanout_admitted_eq", "BirkinSpec.evalFanout_rejected_nonempty",
    "BirkinSpec.unitAccepted_unbound_tree_false", "BirkinSpec.unitAccepted_undisclosed_def_false",
    "BirkinSpec.unitAccepted_unreplayed_false", "BirkinSpec.unitAccepted_claim_mismatch_false",
    "BirkinSpec.unitAccepted_scope_violation_false", "BirkinSpec.unitAccepted_dirty_mutation_false",
    "BirkinSpec.unitAccepted_infra_failure_false", "BirkinSpec.unitAccepted_zero_checks_false",
    "BirkinSpec.unitAccepted_failed_checks_false", "BirkinSpec.unitAccepted_budget_exceeded_false",
    "BirkinSpec.unitAccepted_missing_review_false", "BirkinSpec.unitNextAction_accept_iff",
    "BirkinSpec.unitNextAction_budget_exhausted_stops", "BirkinSpec.unitNextAction_repeated_sig_no_blind_retry",
    "BirkinSpec.unitNextAction_stall_no_blind_retry", "BirkinSpec.unitAccepted_check_set_changed_false",
    "BirkinSpec.unitNextAction_check_set_changed_no_blind_retry", "BirkinSpec.unitNextAction_claim_mismatch_no_blind_retry",

    "BirkinSpec.ClaimGate.gate_admit_no_uncited",
    "BirkinSpec.ClaimGate.gate_admit_means_checked",
    "BirkinSpec.ClaimGate.gate_state_report_needs_action",
    "BirkinSpec.ClaimGate.gate_append_uncited_rejected",
    "BirkinSpec.ClaimGate.gate_prepend_uncited_rejected",
    "BirkinSpec.ClaimGate.gate_prose_prefix_neutral",
    "BirkinSpec.ClaimGate.gate_clarify_only_rejected",
    "BirkinSpec.ClaimGate.gate_hypothesis_needs_settle",
    "BirkinSpec.ClaimGate.postaudit_cannot_send",
    "BirkinSpec.ClaimGate.rejected_never_sent",
    "BirkinSpec.ClaimGate.postaudit_clean",
    "BirkinSpec.ClaimGate.postaudit_records_violation",
    "BirkinSpec.ClaimGate.evidence_is_external",
    "BirkinSpec.ClaimGate.gate_accepts_cited",
    "BirkinSpec.ClaimGate.gate_accepts_labelled_hypothesis",
    "BirkinSpec.ClaimGate.gate_rejects_uncited_zmk",
    "BirkinSpec.ClaimGate.gate_rejects_uncited_manual",
    "BirkinSpec.ClaimGate.gate_rejects_clarify_only",
    "BirkinSpec.ApprovalGate.admit_implies_matching_unconsumed_approval",
    "BirkinSpec.ApprovalGate.no_admit_without_valid_intent",
    "BirkinSpec.ApprovalGate.consumption_is_linear_single_approval",
    "BirkinSpec.ApprovalGate.consumption_decrements_supply_and_bounds_batch",
    "BirkinSpec.ApprovalGate.intent_nonce_single_use",
    "BirkinSpec.ApprovalGate.rejected_intent_preserves_prior_work",
    "BirkinSpec.ApprovalGate.rejected_batch_preserves_prior_work",
    "BirkinSpec.ApprovalGate.digest_mismatch_never_admits",
    "BirkinSpec.ApprovalGate.non_user_source_never_admits",
    "BirkinSpec.ApprovalGate.expired_or_unordered_never_admits",
    "BirkinSpec.ApprovalGate.revoked_approval_never_admits",
    "BirkinSpec.ApprovalGate.witness_valid_intent_and_approval_admits",
    "BirkinSpec.ApprovalGate.witness_missing_and_malformed_reject",
    "BirkinSpec.ApprovalGate.witness_linear_second_use_rejects",
    "BirkinSpec.ApprovalGate.witness_rejection_keeps_nonempty_prior_work",
    "BirkinSpec.ApprovalGate.witness_ttl_revocation_and_source_reject",
];

fn timing_budget_scale() -> Option<f64> {
    if let Ok(skip) = env::var("BIRKIN_SKIP_TIMING_GUARD") {
        let low = skip.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes") {
            return None;
        }
    }
    if let Ok(raw) = env::var("BIRKIN_TIMING_BUDGET_SCALE") {
        let low = raw.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "0" | "skip" | "off") {
            return None;
        }
        if let Ok(val) = raw.trim().parse::<f64>() {
            if val.is_finite() && val > 0.0 {
                return Some(val);
            }
        }
    }
    Some(1.0)
}

#[test]
fn fast_prove_matches_golden_theorem_set_and_timing_guard() {
    let _lock = ENV_MUTEX.get_or_init(|| Mutex::new(())).lock().unwrap();
    let cache_dir = TempDir::new().unwrap();
    let _env = EnvGuard::set(&[
        ("BIRKIN_CACHE_DIR", Some(cache_dir.path().as_os_str().to_owned())),
        ("BIRKIN_NO_CACHE", None),
    ]);

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (spec, _) = load_project_spec(repo_root, None).unwrap();

    // Populate external cache with a cold run, then time the warm run.
    let cold = run_prove_with_options(repo_root, &spec, None, false, true);
    assert_eq!(cold.exit_code, EXIT_PASS, "cold findings: {:?}", cold.findings);
    assert!(cold.findings.is_empty(), "cold findings: {:?}", cold.findings);

    let t0 = Instant::now();
    let warm = run_prove_with_options(repo_root, &spec, None, false, true);
    let warm_elapsed = t0.elapsed();
    assert_eq!(warm.exit_code, EXIT_PASS, "warm findings: {:?}", warm.findings);
    assert!(warm.findings.is_empty(), "warm findings: {:?}", warm.findings);

    // Unconditional golden theorem-set and equivalence assertions.
    let expected_spec: BTreeSet<&str> = GOLDEN_BIRKIN_SPEC_THEOREMS.iter().copied().collect();
    // Chunk theorem names are derived from the obligation count so that adding imports does
    // not fail this test for an innocuous reason; the chunk size mirrors src/prove/lean.rs.
    const FORBIDDEN_IMPORT_CHUNK_SIZE: usize = 256;
    let chunk_count = warm.forbidden_imports_proved.div_ceil(FORBIDDEN_IMPORT_CHUNK_SIZE);
    let mut expected_gen_owned: BTreeSet<String> =
        GOLDEN_GENERATED_THEOREMS.iter().map(|s| (*s).to_string()).collect();
    for i in 0..chunk_count {
        expected_gen_owned.insert(format!("BirkinProof.repo_no_forbidden_imports_chunk_{i}"));
    }
    assert_eq!(expected_spec.len(), 280);
    assert_eq!(GOLDEN_GENERATED_THEOREMS.len(), 11);
    assert_eq!(expected_gen_owned.len(), 11 + chunk_count);

    let warm_spec_proved: BTreeSet<&str> = warm
        .theorems_proved
        .iter()
        .map(String::as_str)
        .filter(|t| t.starts_with("BirkinSpec."))
        .collect();
    let warm_gen_proved: BTreeSet<String> = warm
        .theorems_proved
        .iter()
        .filter(|t| t.starts_with("BirkinProof."))
        .cloned()
        .collect();
    let warm_spec_audited: BTreeSet<&str> = warm
        .axioms_audited
        .keys()
        .map(String::as_str)
        .filter(|t| t.starts_with("BirkinSpec."))
        .collect();
    let warm_gen_audited: BTreeSet<String> = warm
        .axioms_audited
        .keys()
        .filter(|t| t.starts_with("BirkinProof."))
        .cloned()
        .collect();

    assert_eq!(warm_spec_proved, expected_spec);
    assert_eq!(warm_spec_audited, expected_spec);
    assert_eq!(warm_gen_proved, expected_gen_owned);
    assert_eq!(warm_gen_audited, expected_gen_owned);
    assert_eq!(cold.custom_projects[0]["theorems_audited"], 280);
    assert_eq!(warm.custom_projects[0]["theorems_audited"], 280);
    assert_eq!(cold.axioms_audited, warm.axioms_audited);
    assert_eq!(cold.files_checked, warm.files_checked);
    assert_eq!(cold.total_import_edges, warm.total_import_edges);
    assert_eq!(cold.layer_edges_proved, warm.layer_edges_proved);
    assert_eq!(cold.forbidden_imports_proved, warm.forbidden_imports_proved);
    assert_eq!(warm.cache_hits, 2);
    assert!(warm.prelude_cached);

    // Optional generous timing guard (equivalence checks above always run).
    let Some(scale) = timing_budget_scale() else {
        return;
    };
    let base_secs = if cfg!(debug_assertions) { 3.0 } else { 0.5 };
    let budget = Duration::from_secs_f64(base_secs * scale);
    assert!(
        warm_elapsed < budget,
        "warm birkin prove regressed: took {:.3}s (budget: {:.3}s; set BIRKIN_TIMING_BUDGET_SCALE or BIRKIN_SKIP_TIMING_GUARD=1 on loaded runners)",
        warm_elapsed.as_secs_f64(),
        budget.as_secs_f64()
    );
}

#[test]
fn extract_codebase_facts_fast_matches_disabled_cache_on_repo() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (spec, _) = load_project_spec(repo_root, None).unwrap();
    let cache_dir = TempDir::new().unwrap();

    let uncached = extract_codebase_facts_with_cache_mode(repo_root, &spec, ProveCacheMode::Disabled);
    let cold = extract_codebase_facts_with_cache_mode(repo_root, &spec, ProveCacheMode::Dir(cache_dir.path()));
    let warm = extract_codebase_facts_with_cache_mode(repo_root, &spec, ProveCacheMode::Dir(cache_dir.path()));

    assert_eq!(uncached, cold);
    assert_eq!(uncached, warm);
    assert!(uncached.3 > 1000, "expected real import edges extracted");
}

#[test]
fn parallel_lean_source_audit_is_deterministic_and_complete() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let lean_dir = root.join("lean");
    let nested = lean_dir.join("Sub");
    let lake_ignored = lean_dir.join(".lake");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(&lake_ignored).unwrap();

    // Ignored .lake file with sorry/axiom must never be reported.
    fs::write(lake_ignored.join("ignored.lean"), "axiom ignoredAx : False\ntheorem ig : True := by sorry\n").unwrap();

    for i in 0..12 {
        let dir = if i % 2 == 0 { &lean_dir } else { &nested };
        let body = match i {
            1 => "-- sorry in line comment\n/- admit in block comment -/\ntheorem ok1 : 1 = 1 := rfl\n",
            2 => "theorem bad_sorry : 1 = 1 := by sorry\n",
            3 => "theorem bad_admit : 1 = 1 := by admit\n",
            4 => "private axiom rogue_ax : False\n",
            5 => "theorem taut : True := by trivial\n",
            6 => "theorem triv_intro : True := True.intro\n",
            _ => "theorem clean : 2 = 2 := rfl\n",
        };
        fs::write(dir.join(format!("Mod{i:02}.lean")), body).unwrap();
    }

    let shortcuts_a = scan_lean_project_shortcuts(root, &lean_dir, true, true);
    let shortcuts_b = scan_lean_project_shortcuts(root, &lean_dir, true, true);
    assert_eq!(shortcuts_a, shortcuts_b);
    let shortcut_rules: Vec<(&str, &str)> = shortcuts_a
        .iter()
        .map(|f| (f.file.as_deref().unwrap_or(""), f.rule.as_str()))
        .collect();
    assert_eq!(
        shortcut_rules,
        vec![
            ("lean/Mod02.lean", "PROOF_LEAN_SORRY"),
            ("lean/Mod04.lean", "PROOF_CUSTOM_AXIOM_DECL"),
            ("lean/Sub/Mod03.lean", "PROOF_LEAN_SORRY"),
        ]
    );

    let sem_a = scan_lean_project_semantic_integrity(root, &lean_dir, strip_lean_comments, false);
    let sem_b = scan_lean_project_semantic_integrity(root, &lean_dir, strip_lean_comments, false);
    assert_eq!(sem_a, sem_b);
    assert!(sem_a.iter().any(|f| f.file.as_deref() == Some("lean/Sub/Mod05.lean") && f.rule == "PROOF_SEMANTIC_TAUTOLOGY_SPEC"));
    assert!(sem_a.iter().any(|f| f.file.as_deref() == Some("lean/Sub/Mod05.lean") && f.rule == "PROOF_SEMANTIC_TRIVIAL_BYPASS"));
    assert!(sem_a.iter().any(|f| f.file.as_deref() == Some("lean/Mod06.lean") && f.rule == "PROOF_SEMANTIC_TRIVIAL_BYPASS"));

    let cache_dir = TempDir::new().unwrap();
    let opts = LeanSourceAuditOptions {
        require_zero_sorry: true,
        require_standard_axioms_only: true,
        check_semantic_integrity: true,
        require_shadow_pairs: false,
    };
    let combined_cold = audit_lean_project_sources_with_cache(root, &lean_dir, opts, ProveCacheMode::Dir(cache_dir.path()));
    let combined_warm = audit_lean_project_sources_with_cache(root, &lean_dir, opts, ProveCacheMode::Dir(cache_dir.path()));
    assert_eq!(combined_cold, combined_warm);
    assert_eq!(combined_cold.len(), shortcuts_a.len() + sem_a.len());
}
