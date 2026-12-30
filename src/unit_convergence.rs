//! Zero-trust worker evidence verification and bounded convergence loop engine.
//!
//! Orchestrators never trust worker self-reports: Rust independently snapshots the live
//! working tree digest (before and after replay), verifies declared checkout_root and
//! full live-tree file-scope containment, replays timeout-bounded checks with strictly
//! enforced pass conditions (or verifies tree-bound per-check Birkin receipts), compares
//! worker claims against observed outcomes, serializes attempt-budget allocation with an
//! exclusive lock, detects unauthorized check-set changes, and delegates all admission and
//! next-action verdicts to the Lean 4 decision kernel (`BirkinSpec.UnitConvergence`).

use crate::fanout_io::AcquiredCanonicalPlan;
use crate::fanout_state::{canonical_repo_key, FanoutPlanLock};
use crate::lean_certify::{lean_bool, run_and_audit_certificate, CertificationOutcome};
use crate::lean_kernel::{invoke_kernel_raw, parse_verdict, KernelVerdict};
use crate::ledger::{default_unit_history_path, git_revision_state, VerifiedLedgerSnapshot};
use crate::project_models::ProjectSpec;
use crate::contracts::scope::{
    check_declared_checkout_root, collect_git_changed_paths, verify_task_scope_checked,
    PathAuthority,
};
pub use crate::unit_models::{
    build_proof_definition, definitions_are_disclosed, derive_checks_from_task,
    parse_pass_condition, AttemptRecord, CheckDefinition, ChecksManifest,
    KernelUnitConvergenceRequest, ReplayedCheckResult, SupportedPassCondition, WorkerClaimedCheck,
    WorkerHandoffDocument, DEFAULT_CHECK_TIMEOUT_SECS,
};
pub use crate::unit_runner::PendingHistoryCommit;
use crate::unit_runner::{
    compare_claimed_check, compute_check_set_sha256, compute_failure_signature,
    find_unstaged_or_untracked_paths, load_attempt_history, lookup_latest_receipt_in_snapshot,
    lookup_latest_task_admit_worker_identity_for_keys, normalize_rel_path,
    run_shell_check_with_timeout, HistoryLockGuard,
};
use crate::workflow_models::{ActiveUnitRecord, PlanTaskSpec};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitConvergenceKernelVerdict {
    pub verdict: KernelVerdict,
    pub next_action: String,
    pub stalled: bool,
}

#[derive(Debug, Clone)]
pub struct UnitEvaluateOptions {
    pub staged: bool,
    pub explicit_paths: Vec<String>,
    pub replay: bool,
    pub required_receipts: Vec<String>,
    pub max_attempts: usize,
    pub require_review: bool,
    pub review_receipt_command: String,
    pub worker_identity: Option<String>,
    pub plan_path: Option<PathBuf>,
    pub allow_check_set_change: bool,
    pub record_history: bool,
}

#[derive(Debug)]
pub struct UnitEvaluateOutcome {
    pub kernel_request: KernelUnitConvergenceRequest,
    pub kernel_verdict: UnitConvergenceKernelVerdict,
    pub live_tree_digest: Option<String>,
    pub post_replay_tree_digest: Option<String>,
    pub observed_changed_files: Vec<String>,
    pub check_definitions: Vec<CheckDefinition>,
    pub check_set_sha256: String,
    pub replayed_checks: Vec<ReplayedCheckResult>,
    pub claim_mismatches: Vec<String>,
    pub scope_findings: Vec<String>,
    pub failure_signature: Option<String>,
    pub proof_definition: Value,
    pub trusted_worker_identity: Option<String>,
    pub trusted_reviewer_identity: Option<String>,
    pub history_commit: PendingHistoryCommit,
}

pub fn resolve_certified_verdict(
    kernel_admitted: bool,
    kernel_next_action: &str,
    attempt: usize,
    max_attempts: usize,
    cert: Option<&CertificationOutcome>,
) -> (bool, String, Option<String>) {
    crate::unit_models::resolve_certified_verdict(
        kernel_admitted,
        kernel_next_action,
        attempt,
        max_attempts,
        cert.map(|c| c.certified),
        cert.and_then(|c| c.detail.as_deref()),
    )
}

pub fn eval_unit_convergence(
    req: &KernelUnitConvergenceRequest,
) -> Result<UnitConvergenceKernelVerdict, String> {
    let mut payload = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("op".into(), json!("unit_convergence_admit"));
    }
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    let verdict = parse_verdict(&bin, &resp)?;
    let next_action = resp
        .get("next_action")
        .and_then(Value::as_str)
        .ok_or_else(|| "Lean kernel response missing string 'next_action'".to_string())?
        .to_string();
    let stalled = resp
        .get("stalled")
        .and_then(Value::as_bool)
        .ok_or_else(|| "Lean kernel response missing boolean 'stalled'".to_string())?;
    Ok(UnitConvergenceKernelVerdict {
        verdict,
        next_action,
        stalled,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_unit_convergence(
    repo_root: &Path,
    spec: &ProjectSpec,
    task: &PlanTaskSpec,
    handoff: &WorkerHandoffDocument,
    explicit_checks: Option<&ChecksManifest>,
    active_units: &[ActiveUnitRecord],
    history_path: Option<&Path>,
    opts: &UnitEvaluateOptions,
) -> Result<UnitEvaluateOutcome, String> {
    if handoff.task_id.trim() != task.id.trim() {
        return Err(format!(
            "Handoff task_id '{}' does not match requested task '{}'",
            handoff.task_id, task.id
        ));
    }

    let effective_history = history_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_unit_history_path(repo_root));
    let lock_guard = HistoryLockGuard::acquire(&effective_history)?;
    let prior = load_attempt_history(&effective_history, &task.id)?;
    let attempt = prior.len() + 1;
    let has_prev_attempt = !prior.is_empty();
    let prev_failed_check_count = prior.last().map_or(0, |r| r.failed_check_count);
    let budget_exhausted = opts.max_attempts == 0 || attempt > opts.max_attempts;

    let rev = git_revision_state(repo_root, None);
    let live_tree_digest = rev.tree_digest.clone();
    let mut evidence_bound_to_tree = live_tree_digest
        .as_deref()
        .is_some_and(|live| !live.is_empty() && live == handoff.claimed_tree_digest.trim());

    let pre_acquired_plan = match opts.plan_path.as_deref() {
        Some(p) => Some(AcquiredCanonicalPlan::capture_optional_existing(repo_root, p)?),
        None => None,
    };
    let mut full_git_changed = collect_git_changed_paths(repo_root, false)?;
    let mut scope_candidates: BTreeSet<String> = full_git_changed.iter().cloned().collect();
    for p in &opts.explicit_paths {
        scope_candidates.insert(p.clone());
    }
    let scope_candidate_vec: Vec<String> = scope_candidates.into_iter().collect();

    let (scope_outcome, _) = verify_task_scope_checked(repo_root, task, &scope_candidate_vec, PathAuthority::SourceEdit, active_units)?;
    if let Some(kerr) = scope_outcome.kernel_error {
        return Err(kerr);
    }
    let mut scope_verified = scope_outcome.admitted;
    let mut scope_findings: Vec<String> = scope_outcome.findings.iter().map(|f| format!("[{}] {}", f.rule, f.message)).collect();

    if let Some(checkout_finding) = check_declared_checkout_root(repo_root, task) {
        scope_verified = false;
        scope_findings.push(format!("[{}] {}", checkout_finding.rule, checkout_finding.message));
    }

    if opts.staged {
        let unstaged = find_unstaged_or_untracked_paths(repo_root)?;
        if !unstaged.is_empty() {
            scope_verified = false;
            scope_findings.push(format!(
                "[SCOPE_UNSTAGED_MUTATIONS_PRESENT] --staged cannot authorize a live tree with unstaged or untracked changes (including partially staged files): {:?}",
                unstaged
            ));
        }
    }

    let check_definitions = match explicit_checks {
        Some(manifest) => manifest.checks.clone(),
        None => derive_checks_from_task(task),
    };
    let definitions_disclosed = definitions_are_disclosed(&check_definitions);
    let check_set_sha256 = compute_check_set_sha256(&check_definitions);
    let prior_baseline = prior.last().and_then(|prev| {
        prev.authorized_check_set_sha256
            .as_deref()
            .or(prev.check_set_sha256.as_deref())
    });
    let raw_check_set_changed = prior_baseline.is_some_and(|b| b != check_set_sha256.as_str());
    let check_set_changed = raw_check_set_changed && !opts.allow_check_set_change;
    let authorized_check_set_sha256 = if check_set_changed {
        prior_baseline
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| check_set_sha256.clone())
    } else {
        check_set_sha256.clone()
    };

    let claimed_by_id: BTreeMap<&str, &WorkerClaimedCheck> = handoff
        .claimed_checks
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    let mut replayed_checks = Vec::new();
    let mut claim_mismatches = Vec::new();
    let mut checks_replayed_by_orchestrator = false;
    let mut observed_check_count = 0usize;
    let mut failed_check_count = 0usize;
    let mut post_replay_tree_digest = live_tree_digest.clone();
    let mut mutation_clean = handoff.failed_edits == 0 && handoff.baseline_regressions == 0;

    if !budget_exhausted && definitions_disclosed && opts.replay {
        checks_replayed_by_orchestrator = true;
        for def in &check_definitions {
            let cond = parse_pass_condition(&def.pass_condition)?;
            let timeout_secs = def.timeout_seconds.unwrap_or(DEFAULT_CHECK_TIMEOUT_SECS);
            let run = run_shell_check_with_timeout(repo_root, &def.command, timeout_secs)?;
            let passed = !run.timed_out && cond.evaluate(run.exit_code);
            observed_check_count += 1;
            if !passed {
                failed_check_count += 1;
            }
            let claimed = claimed_by_id.get(def.id.as_str()).copied();
            let claim_matched = compare_claimed_check(
                &def.id, run.exit_code, &run.output_sha256, run.timed_out, claimed, &mut claim_mismatches,
            );
            replayed_checks.push(ReplayedCheckResult {
                id: def.id.clone(), kind: def.kind.clone(), command: def.command.clone(),
                pass_condition: def.pass_condition.clone(), boundary: def.boundary.clone(),
                observed_exit_code: run.exit_code, worker_claimed_exit_code: claimed.map(|c| c.exit_code),
                passed, claim_matched, timed_out: run.timed_out, output_sha256: run.output_sha256, duration_ms: run.duration_ms,
            });
        }
        let post_rev = git_revision_state(repo_root, None);
        post_replay_tree_digest = post_rev.tree_digest.clone();
        if live_tree_digest.is_none() || post_replay_tree_digest != live_tree_digest {
            evidence_bound_to_tree = false;
            mutation_clean = false;
            scope_findings.push(
                "[UNIT_REPLAY_TREE_MUTATED] Replay check mutated the working tree (post-replay tree digest differs from pre-replay digest).".to_string(),
            );
        }
        let post_changed = collect_git_changed_paths(repo_root, false)?;
        let (post_scope, _) = verify_task_scope_checked(
            repo_root, task, &post_changed, PathAuthority::SourceEdit, active_units,
        )?;
        if let Some(kerr) = post_scope.kernel_error {
            return Err(kerr);
        }
        if !post_scope.admitted {
            scope_verified = false;
            for f in &post_scope.findings {
                scope_findings.push(format!("[POST_REPLAY:{}] {}", f.rule, f.message));
            }
        }
    }

    let (repo_key, opt_plan_key) = match &pre_acquired_plan {
        Some(acq) => (acq.repo_key.clone(), Some(acq.plan_key.clone())),
        None => (canonical_repo_key(repo_root), None),
    };
    let (durable_state, ledger_snapshot) = {
        let opt_lock = match &opt_plan_key {
            Some(pk) => Some(FanoutPlanLock::acquire(repo_root, &repo_key, pk)?),
            None => None,
        };
        if let (Some(acq), Some(raw_p)) = (&pre_acquired_plan, opts.plan_path.as_deref()) {
            acq.verify_unchanged_and_read(repo_root, raw_p, false)?;
        }
        let ds = match &opt_lock {
            Some(lk) => Some(lk.load_state()?),
            None => None,
        };
        let snap = VerifiedLedgerSnapshot::capture_strict(repo_root, spec)?;
        (ds, snap)
    };
    // N11: Recheck live tree digest AFTER acquiring FanoutPlanLock and capturing the evidence
    // snapshot so check replays performed before waiting on the lock can never be attributed to
    // a working tree mutated during lock contention.
    let post_snap_rev = git_revision_state(repo_root, None);
    if live_tree_digest.is_none()
        || post_snap_rev.tree_digest != live_tree_digest
        || post_snap_rev.git_head != rev.git_head
    {
        post_replay_tree_digest = post_snap_rev.tree_digest;
        evidence_bound_to_tree = false;
        checks_replayed_by_orchestrator = false;
        full_git_changed = collect_git_changed_paths(repo_root, false)?;
        scope_findings.push(
            "[UNIT_POST_SNAPSHOT_TREE_MUTATED] Working tree changed while acquiring plan/ledger evidence snapshot; pre-lock check evidence is invalidated for the current tree.".to_string(),
        );
    }

    if !budget_exhausted && definitions_disclosed && !opts.replay {
        let mut all_backed = true;
        let mut covered_commands = BTreeSet::new();
        for def in &check_definitions {
            let cond = parse_pass_condition(&def.pass_condition)?;
            let Some(receipt_cmd) = def.receipt_command.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                all_backed = false;
                failed_check_count += 1;
                claim_mismatches.push(format!(
                    "check '{}': --no-replay requires explicit receipt_command mapping to substantiate this disclosed check",
                    def.id
                ));
                continue;
            };
            covered_commands.insert(receipt_cmd.to_string());
            let (chain_ok, matched) = lookup_latest_receipt_in_snapshot(
                &ledger_snapshot, spec, receipt_cmd, live_tree_digest.as_deref(), rev.git_head.as_deref(), false,
            );
            if !chain_ok {
                all_backed = false;
                failed_check_count += 1;
                claim_mismatches.push(format!("check '{}': Birkin receipt ledger hash chain is corrupt", def.id));
                continue;
            }
            let Some(rec) = matched else {
                all_backed = false;
                failed_check_count += 1;
                claim_mismatches.push(format!("check '{}': missing tree-bound Birkin receipt for command '{receipt_cmd}'", def.id));
                continue;
            };
            observed_check_count += 1;
            let passed = cond.evaluate(rec.exit_code)
                && (cond != SupportedPassCondition::ExitCodeEq(0) || rec.outcome == "PASS");
            if !passed {
                failed_check_count += 1;
            }
            let claimed = claimed_by_id.get(def.id.as_str()).copied();
            let claim_matched = compare_claimed_check(
                &def.id, rec.exit_code, &rec.receipt_sha256, false, claimed, &mut claim_mismatches,
            );
            replayed_checks.push(ReplayedCheckResult {
                id: def.id.clone(), kind: def.kind.clone(), command: def.command.clone(),
                pass_condition: def.pass_condition.clone(), boundary: def.boundary.clone(),
                observed_exit_code: rec.exit_code, worker_claimed_exit_code: claimed.map(|c| c.exit_code),
                passed, claim_matched, timed_out: false, output_sha256: rec.receipt_sha256, duration_ms: rec.duration_ms,
            });
        }
        for extra_cmd in &opts.required_receipts {
            let cmd = extra_cmd.trim();
            if cmd.is_empty() || covered_commands.contains(cmd) {
                continue;
            }
            let (chain_ok, matched) = lookup_latest_receipt_in_snapshot(
                &ledger_snapshot, spec, cmd, live_tree_digest.as_deref(), rev.git_head.as_deref(), true,
            );
            if !chain_ok || matched.is_none() {
                all_backed = false;
                failed_check_count += 1;
            }
        }
        let post_rev = git_revision_state(repo_root, None);
        post_replay_tree_digest = post_rev.tree_digest.clone();
        if live_tree_digest.is_none() || post_replay_tree_digest != live_tree_digest {
            evidence_bound_to_tree = false;
            all_backed = false;
        }
        checks_replayed_by_orchestrator =
            all_backed && observed_check_count == check_definitions.len() && observed_check_count > 0;
    }

    let claimed_file_set: BTreeSet<String> = handoff
        .claimed_changed_files
        .iter()
        .map(|s| normalize_rel_path(s))
        .filter(|s| !s.is_empty())
        .collect();
    let observed_file_set: BTreeSet<String> = full_git_changed
        .iter()
        .map(|s| normalize_rel_path(s))
        .filter(|s| !s.is_empty())
        .collect();
    for missing in observed_file_set.difference(&claimed_file_set) {
        claim_mismatches.push(format!(
            "changed file '{missing}' observed on disk but omitted from worker claimed_changed_files"
        ));
    }
    for extra in claimed_file_set.difference(&observed_file_set) {
        claim_mismatches.push(format!(
            "changed file '{extra}' declared in worker claimed_changed_files but not observed on disk"
        ));
    }

    if handoff.claimed_status.eq_ignore_ascii_case("pass")
        && (failed_check_count > 0 || !scope_verified || !mutation_clean)
    {
        claim_mismatches.push(
            "worker claimed_status='pass' contradicts observed check failures, scope violation, or dirty mutation".to_string(),
        );
    }

    let (fanout_obligation, required_gen) = match (&opt_plan_key, durable_state.as_ref()) {
        (Some(pk), Some(ds)) => crate::fanout_kanban::merge_obligation_with_durable(
            &ledger_snapshot, ds, repo_root, &repo_key, pk, &task.id,
        ),
        _ => (crate::workflow_models::FanoutReviewObligation::default(), None),
    };
    let effective_require_review = opts.require_review || fanout_obligation.latched;
    let mut trusted_worker_identity: Option<String> = None;
    let mut trusted_reviewer_identity: Option<String> = None;
    let independent_review_passed = if effective_require_review {
        let (chain_ok, rev_entry) = crate::fanout_kanban::lookup_scoped_review_receipt_in_snapshot(
            &ledger_snapshot, repo_root, spec, &opts.review_receipt_command,
            live_tree_digest.as_deref(), rev.git_head.as_deref(),
            &repo_key, opt_plan_key.as_deref(), &task.id, fanout_obligation.latched,
        );
        trusted_reviewer_identity = rev_entry.as_ref().and_then(|rec| {
            rec.meta.get("reviewer_identity").and_then(Value::as_str)
                .map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned)
        });
        let admitted_wid = lookup_latest_task_admit_worker_identity_for_keys(
            &ledger_snapshot, durable_state.as_ref(), repo_root, &repo_key, opt_plan_key.as_deref(), &task.id,
        );
        let cli_wid = opts.worker_identity.as_deref().map(str::trim).filter(|s| !s.is_empty());
        trusted_worker_identity = if fanout_obligation.latched {
            fanout_obligation.worker_identity.clone().or_else(|| admitted_wid.clone())
        } else {
            admitted_wid.clone().or_else(|| fanout_obligation.worker_identity.clone())
        }
        .or_else(|| cli_wid.map(ToOwned::to_owned));
        let sub_issues = crate::fanout_kanban::check_review_no_substitution_with_gen(
            repo_root, &repo_key, opt_plan_key.as_deref(), &task.id,
            &fanout_obligation, required_gen, &opts.review_receipt_command,
            rev_entry.as_ref(),
            admitted_wid.as_deref(), cli_wid, trusted_reviewer_identity.as_deref(),
        );
        claim_mismatches.extend(sub_issues.iter().cloned());
        if let (Some(tw), Some(hw)) = (&trusted_worker_identity, &handoff.worker_identity) {
            if !hw.trim().is_empty() && !crate::fanout_kanban::identities_match_canonical(hw.trim(), tw) {
                claim_mismatches.push(format!("handoff worker_identity '{}' contradicts trusted worker identity '{tw}'", hw.trim()));
            }
        }
        if let (Some(tr), Some(hr)) = (&trusted_reviewer_identity, &handoff.reviewer_identity) {
            if !hr.trim().is_empty() && !crate::fanout_kanban::identities_match_canonical(hr.trim(), tr) {
                claim_mismatches.push(format!("handoff reviewer_identity '{}' contradicts trusted ledger reviewer identity '{tr}'", hr.trim()));
            }
        }
        chain_ok && rev_entry.is_some() && sub_issues.is_empty()
            && matches!((&trusted_worker_identity, &trusted_reviewer_identity), (Some(tw), Some(tr)) if !crate::fanout_kanban::identities_match_canonical(tw, tr))
    } else {
        true
    };

    let worker_claims_match_observed = claim_mismatches.is_empty();
    let failure_signature = compute_failure_signature(
        &replayed_checks,
        scope_verified,
        mutation_clean,
        &claim_mismatches,
        evidence_bound_to_tree,
        definitions_disclosed,
        checks_replayed_by_orchestrator,
        independent_review_passed,
        check_set_changed,
    );
    let repeated_failure_signature = failure_signature.as_deref().is_some_and(|sig| {
        prior
            .iter()
            .any(|rec| rec.failure_signature.as_deref() == Some(sig))
    });

    let kernel_request = KernelUnitConvergenceRequest {
        evidence_bound_to_tree,
        definitions_disclosed,
        checks_replayed_by_orchestrator,
        worker_claims_match_observed,
        scope_verified,
        mutation_clean,
        infra_failure: handoff.infra_failure,
        observed_check_count,
        failed_check_count,
        attempt,
        max_attempts: opts.max_attempts,
        has_prev_attempt,
        prev_failed_check_count,
        check_set_changed,
        repeated_failure_signature,
        strategy_pivoted: handoff.strategy_pivoted,
        independent_review_required: effective_require_review,
        independent_review_passed,
    };

    let kernel_verdict = eval_unit_convergence(&kernel_request)?;
    let proof_definition = build_proof_definition(&check_definitions);

    let history_commit = PendingHistoryCommit {
        _lock: lock_guard,
        enabled: opts.record_history,
        path: effective_history,
        task_id: task.id.clone(),
        attempt,
        tree_digest: live_tree_digest.clone(),
        check_set_sha256: check_set_sha256.clone(),
        authorized_check_set_sha256,
        observed_check_count,
        failed_check_count,
        failure_signature: failure_signature.clone(),
    };

    Ok(UnitEvaluateOutcome {
        kernel_request,
        kernel_verdict,
        live_tree_digest,
        post_replay_tree_digest,
        observed_changed_files: full_git_changed,
        check_definitions,
        check_set_sha256,
        replayed_checks,
        claim_mismatches,
        scope_findings,
        failure_signature,
        proof_definition,
        trusted_worker_identity,
        trusted_reviewer_identity,
        history_commit,
    })
}

pub fn certify_unit_convergence(
    req: &KernelUnitConvergenceRequest,
    emit_proof: Option<&Path>,
) -> Result<CertificationOutcome, String> {
    let src = format!(
        "import BirkinSpec.UnitConvergence\nopen BirkinSpec\n\n\
         private def ev : UnitEvalEvidence := {{\n\
           evidenceBoundToTree := {}, definitionsDisclosed := {}, checksReplayedByOrchestrator := {},\n\
           workerClaimsMatchObserved := {}, scopeVerified := {}, mutationClean := {},\n\
           infraFailure := {}, observedCheckCount := {}, failedCheckCount := {},\n\
           attempt := {}, maxAttempts := {}, hasPrevAttempt := {}, prevFailedCheckCount := {},\n\
           checkSetChanged := {}, repeatedFailureSignature := {}, strategyPivoted := {},\n\
           independentReviewRequired := {}, independentReviewPassed := {}\n\
         }}\n\n\
         theorem certified : unitAccepted ev = true := by decide\n#print axioms certified\n",
        lean_bool(req.evidence_bound_to_tree),
        lean_bool(req.definitions_disclosed),
        lean_bool(req.checks_replayed_by_orchestrator),
        lean_bool(req.worker_claims_match_observed),
        lean_bool(req.scope_verified),
        lean_bool(req.mutation_clean),
        lean_bool(req.infra_failure),
        req.observed_check_count,
        req.failed_check_count,
        req.attempt,
        req.max_attempts,
        lean_bool(req.has_prev_attempt),
        req.prev_failed_check_count,
        lean_bool(req.check_set_changed),
        lean_bool(req.repeated_failure_signature),
        lean_bool(req.strategy_pivoted),
        lean_bool(req.independent_review_required),
        lean_bool(req.independent_review_passed),
    );
    run_and_audit_certificate(
        "unit-convergence".into(),
        "certified".into(),
        &["certified".to_string()],
        &src,
        emit_proof,
    )
}
