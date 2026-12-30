use crate::common::{direct_req, vgroup, with_direct_limit, worker_link, worker_link_card};
use birkin::contracts::fanout::{
    canonical_repo_plan_keys, certify_fanout, certify_unit_admit_triple, check_review_no_substitution,
    eval_fanout, identities_match_canonical, is_live_kanban_worker_status, FanoutReviewObligation,
    KernelFanoutRequest, KernelVerifierGroup, ScopedReviewReceipt,
};
use birkin::fanout_state::parse_json_no_duplicate_keys;
use birkin::lean_kernel::{
    KernelAuthorityRequest, KernelPlanDispatchRequest, KernelPlanTask,
};
use serde_json::{json, Map};
use std::fs;
use tempfile::TempDir;

#[test]
fn kernel_fanout_admit_and_certify_positive_and_negative_matrix() {
    let v_ctrl = eval_fanout(&direct_req(true, true, false, false, false, false, 4, 2, 0)).expect("ctrl");
    assert!(v_ctrl.verdict.admitted && !v_ctrl.require_review_on_evaluate && !v_ctrl.initial_admission_proves_review);
    assert!(!eval_fanout(&direct_req(true, true, true, false, true, false, 0, 0, 1)).unwrap().verdict.admitted);

    for (a, p, c) in [(0, 0, 1), (0, 0, 2), (1, 0, 1), (0, 1, 1)] {
        let res = eval_fanout(&direct_req(true, false, true, false, true, false, a, p, c)).unwrap();
        assert!(res.verdict.admitted && !res.initial_admission_proves_review);
    }
    assert!(certify_fanout(&direct_req(true, false, true, false, true, false, 1, 0, 1), None).unwrap().certified);

    for bad in [
        with_direct_limit(direct_req(true, false, true, false, true, false, 0, 0, 3), Some(2)),
        with_direct_limit(direct_req(true, false, true, false, true, false, 2, 0, 1), Some(2)),
        with_direct_limit(direct_req(true, false, true, false, true, false, 1, 1, 1), Some(2)),
        with_direct_limit(direct_req(true, false, true, false, true, false, 0, 2, 1), Some(2)),
        direct_req(true, false, true, true, true, false, 0, 0, 1),
        direct_req(true, false, true, false, true, true, 0, 0, 1),
        direct_req(true, false, true, false, false, false, 0, 0, 1),
        direct_req(false, false, true, false, true, false, 0, 0, 1),
    ] {
        let res = eval_fanout(&bad).unwrap();
        assert!(!res.verdict.admitted && !res.verdict.reasons.is_empty());
    }
    assert!(!certify_fanout(
        &with_direct_limit(direct_req(true, false, true, false, true, false, 2, 0, 1), Some(2)),
        None
    )
    .unwrap()
    .certified);

    // Owner default (unset limit) admits wide direct fan-out; a finite limit still caps it,
    // and the per-request limit round-trips through the certificate.
    for (a, p, c) in [(0, 0, 5), (3, 2, 4), (4, 3, 5)] {
        let unlimited = eval_fanout(&direct_req(true, false, true, false, true, false, a, p, c)).unwrap();
        assert!(unlimited.verdict.admitted, "unlimited must admit {a}+{p}+{c}");
        assert!(!unlimited.verdict.reasons.iter().any(|r| r.contains("[FANOUT_DIRECT_CAP_EXCEEDED]")));
        let capped = eval_fanout(&with_direct_limit(
            direct_req(true, false, true, false, true, false, a, p, c),
            Some(2),
        ))
        .unwrap();
        assert!(!capped.verdict.admitted, "limit 2 must reject {a}+{p}+{c}");
        assert!(capped.verdict.reasons.iter().any(|r| r.contains("[FANOUT_DIRECT_CAP_EXCEEDED]")));
    }
    let finite_ok = with_direct_limit(direct_req(true, false, true, false, true, false, 2, 0, 1), Some(3));
    assert!(eval_fanout(&finite_ok).unwrap().verdict.admitted);
    assert!(certify_fanout(&finite_ok, None).unwrap().certified);
    assert!(certify_fanout(&direct_req(true, false, true, false, true, false, 4, 0, 5), None)
        .unwrap()
        .certified);

    let plan_two = KernelFanoutRequest {
        surface: "structured_plan".into(),
        payload_well_formed: true,
        is_control_action: false,
        has_spawn_payload: true,
        has_peer_dependency: false,
        runtime_state_observed: true,
        is_child_or_worker: false,
        active_count: 1,
        pending_count: 0,
        candidate_count: 1,
        no_receipt_bypass: false,
        kanban_observed: false,
        wave_worker_ids: vec!["w1".into(), "w2".into()],
        verifier_groups: Vec::new(),
        direct_delegation_limit: None,
        plan_verifier_threshold: None,
    };
    let v_p2 = eval_fanout(&plan_two).unwrap();
    assert!(v_p2.verdict.admitted && !v_p2.require_review_on_evaluate);

    let mut plan_three = KernelFanoutRequest {
        wave_worker_ids: vec!["w1".into(), "w2".into(), "w3".into()],
        kanban_observed: true,
        verifier_groups: vec![vgroup("v1", "model-verifier", &["w1", "w2", "w3"], "model-worker")],
        ..plan_two
    };
    let v_p3 = eval_fanout(&plan_three).unwrap();
    assert!(v_p3.verdict.admitted && v_p3.require_review_on_evaluate && !v_p3.initial_admission_proves_review);
    assert!(certify_fanout(&plan_three, None).unwrap().certified);

    // A1: Verifier Kanban card ID matching logical plan task ID ("w1") succeeds in Mode A & Mode B
    // when worker Kanban card IDs ("card_w1".."card_w3") are distinct in the Kanban card namespace.
    let card_ns_distinct = KernelFanoutRequest {
        verifier_groups: vec![KernelVerifierGroup {
            verifier_id: "w1".into(),
            card_observed: true,
            status_pending: true,
            verifier_model: "model-verifier".into(),
            verifier_runtime: String::new(),
            workers: vec![
                worker_link_card("w1", "card_w1", "model-worker", "", true, true),
                worker_link_card("w2", "card_w2", "model-worker", "", true, true),
                worker_link_card("w3", "card_w3", "model-worker", "", true, true),
            ],
        }],
        ..plan_three.clone()
    };
    assert!(eval_fanout(&card_ns_distinct).unwrap().verdict.admitted);
    assert!(certify_fanout(&card_ns_distinct, None).unwrap().certified);

    let mut card_ns_collision = card_ns_distinct.clone();
    card_ns_collision.verifier_groups[0].workers[0].worker_card_id = "w1".into();
    assert!(!eval_fanout(&card_ns_collision).unwrap().verdict.admitted);
    assert!(!certify_fanout(&card_ns_collision, None).unwrap().certified);

    // A2: Distinct logical worker IDs sharing one Kanban card ID within a group (fails both local
    // verifierGroupAdmitted and global planVerifierCoverageExact) vs across groups (passes local
    // verifierGroupAdmitted per group, fails global planVerifierCoverageExact), plus positive
    // multi-group distinct cards in both Mode A and Mode B (--certify).
    let shared_card_within_group = KernelFanoutRequest {
        verifier_groups: vec![KernelVerifierGroup {
            verifier_id: "v1".into(),
            card_observed: true,
            status_pending: true,
            verifier_model: "model-verifier".into(),
            verifier_runtime: String::new(),
            workers: vec![
                worker_link_card("w1", "card_shared", "model-worker", "", true, true),
                worker_link_card("w2", "card_shared", "model-worker", "", true, true),
                worker_link_card("w3", "card_w3", "model-worker", "", true, true),
            ],
        }],
        ..plan_three.clone()
    };
    let v_within = eval_fanout(&shared_card_within_group).unwrap();
    assert!(!v_within.verdict.admitted);
    assert!(v_within.verdict.reasons.iter().any(|r| r.contains("[FANOUT_VERIFIER_GROUP_IDS]")));
    assert!(v_within.verdict.reasons.iter().any(|r| r.contains("[FANOUT_VERIFIER_COVERAGE_INVALID]")));
    assert!(!certify_fanout(&shared_card_within_group, None).unwrap().certified);

    let shared_card_across_groups = KernelFanoutRequest {
        wave_worker_ids: vec!["w1".into(), "w2".into(), "w3".into(), "w4".into()],
        verifier_groups: vec![
            KernelVerifierGroup {
                verifier_id: "v1".into(),
                card_observed: true,
                status_pending: true,
                verifier_model: "model-v1".into(),
                verifier_runtime: String::new(),
                workers: vec![
                    worker_link_card("w1", "card_shared", "model-worker", "", true, true),
                    worker_link_card("w2", "card_w2", "model-worker", "", true, true),
                ],
            },
            KernelVerifierGroup {
                verifier_id: "v2".into(),
                card_observed: true,
                status_pending: true,
                verifier_model: "model-v2".into(),
                verifier_runtime: String::new(),
                workers: vec![
                    worker_link_card("w3", "card_shared", "model-worker", "", true, true),
                    worker_link_card("w4", "card_w4", "model-worker", "", true, true),
                ],
            },
        ],
        ..plan_three.clone()
    };
    let v_across = eval_fanout(&shared_card_across_groups).unwrap();
    assert!(!v_across.verdict.admitted);
    assert!(
        !v_across.verdict.reasons.iter().any(|r| r.contains("[FANOUT_VERIFIER_GROUP_IDS]")),
        "each group locally has unique cards; got {:?}",
        v_across.verdict.reasons
    );
    assert!(v_across.verdict.reasons.iter().any(|r| r.contains("[FANOUT_VERIFIER_COVERAGE_INVALID]")));
    assert!(!certify_fanout(&shared_card_across_groups, None).unwrap().certified);

    let mut multi_group_distinct_cards = shared_card_across_groups.clone();
    multi_group_distinct_cards.verifier_groups[0].workers[0].worker_card_id = "card_w1".into();
    multi_group_distinct_cards.verifier_groups[1].workers[0].worker_card_id = "card_w3".into();
    let v_multi_ok = eval_fanout(&multi_group_distinct_cards).unwrap();
    assert!(v_multi_ok.verdict.admitted && v_multi_ok.require_review_on_evaluate);
    assert!(certify_fanout(&multi_group_distinct_cards, None).unwrap().certified);

    let plan_six = KernelFanoutRequest {
        wave_worker_ids: vec!["w1".into(), "w2".into(), "w3".into(), "w4".into(), "w5".into(), "w6".into()],
        verifier_groups: vec![
            vgroup("v1", "model-v1", &["w1", "w2", "w3"], "model-w"),
            vgroup("v2", "model-v2", &["w4", "w5", "w6"], "model-w"),
        ],
        ..plan_three.clone()
    };
    assert!(eval_fanout(&plan_six).unwrap().verdict.admitted);

    // Owner-configurable verifier floor: a raised threshold rejects an under-sized group,
    // while anything below the kernel floor is clamped up and cannot weaken admission.
    let mut raised_floor = plan_three.clone();
    raised_floor.plan_verifier_threshold = Some(4);
    assert!(!eval_fanout(&raised_floor).unwrap().verdict.admitted);
    let mut clamped_floor = plan_three.clone();
    clamped_floor.plan_verifier_threshold = Some(1);
    assert!(eval_fanout(&clamped_floor).unwrap().verdict.admitted);

    let mut same_model_no_rt = plan_three.clone();
    same_model_no_rt.verifier_groups[0].verifier_model = "model-worker".into();
    assert!(!eval_fanout(&same_model_no_rt).unwrap().verdict.admitted);

    let mut rt_distinct = plan_three.clone();
    rt_distinct.verifier_groups[0].verifier_model = "model-shared".into();
    rt_distinct.verifier_groups[0].verifier_runtime = "runtime-b".into();
    for w in &mut rt_distinct.verifier_groups[0].workers {
        w.worker_model = "model-shared".into();
        w.worker_runtime = "runtime-a".into();
    }
    assert!(eval_fanout(&rt_distinct).unwrap().verdict.admitted);

    let mut five_group = plan_three.clone();
    five_group.wave_worker_ids = vec!["w1".into(), "w2".into(), "w3".into(), "w4".into(), "w5".into()];
    five_group.verifier_groups[0].workers.extend([
        worker_link("w4", "model-worker", "", true, true),
        worker_link("w5", "model-worker", "", true, true),
    ]);
    assert!(!eval_fanout(&five_group).unwrap().verdict.admitted);
    plan_three.no_receipt_bypass = true;
    assert!(!eval_fanout(&plan_three).unwrap().verdict.admitted);
    for ok_st in ["ready", "running", "in_progress"] {
        assert!(is_live_kanban_worker_status(ok_st));
    }
    for bad_st in ["blocked", "done", "archived", "todo", ""] {
        assert!(!is_live_kanban_worker_status(bad_st));
    }
}

#[test]
fn certify_bundle_preserves_quoted_theorem_literals_and_axiom_audit() {
    let tmp = TempDir::new().unwrap();
    let proof_out = tmp.path().join("CertBundle.lean");
    let mk_task = |id: &str, status: &str| KernelPlanTask {
        id: id.into(),
        status: status.into(),
        depends_on: Vec::new(),
        has_completion_evidence: false,
        allowed_paths_nonempty: true,
        verification_nonempty: true,
    };
    let plan_req = KernelPlanDispatchRequest {
        intent: "implement".into(),
        task_id: "w1".into(),
        tasks: vec![mk_task("w1", "ready"), mk_task("w2", "in_progress"), mk_task("w3", "in_progress")],
        questions: Vec::new(),
    };
    let auth_req = KernelAuthorityRequest {
        role: "implement".into(),
        requested_tier: "W".into(),
        explicit_f_auth: false,
        is_refusal_retry: false,
        prev_tier: "R".into(),
        retries_after_first: 0,
        forbidden_model: false,
        same_impl_runtime: false,
        same_impl_model: false,
    };
    let (lit_w, lit_v) = ("worker-v1 theorem certified literal", "verifier-v1 theorem certified other");
    let fanout_req = KernelFanoutRequest {
        surface: "structured_plan".into(),
        payload_well_formed: true,
        is_control_action: false,
        has_spawn_payload: true,
        has_peer_dependency: false,
        runtime_state_observed: true,
        is_child_or_worker: false,
        active_count: 2,
        pending_count: 0,
        candidate_count: 1,
        no_receipt_bypass: false,
        kanban_observed: true,
        wave_worker_ids: vec!["w1".into(), "w2".into(), "w3".into()],
        verifier_groups: vec![vgroup("v1", lit_v, &["w1", "w2", "w3"], lit_w)],
        direct_delegation_limit: None,
        plan_verifier_threshold: None,
    };
    let cert = certify_unit_admit_triple(&plan_req, &auth_req, &fanout_req, Some(&proof_out)).expect("certify triple");
    assert!(cert.certified);
    assert_eq!(cert.theorem, "First.certified_1+Second.certified_2+Third.certified_3");
    let emitted = fs::read_to_string(&proof_out).unwrap();
    for ns_thm in ["First.certified_1", "Second.certified_2", "Third.certified_3"] {
        let expected_line = format!("#print axioms {ns_thm}");
        assert!(
            emitted.lines().any(|line| line == expected_line),
            "missing `{expected_line}` in:\n{emitted}"
        );
    }
    assert!(emitted.contains(lit_w) && emitted.contains(lit_v), "mutated literal:\n{emitted}");
}

#[test]
fn path_key_normalization_tagged_model_matching_and_strict_duplicate_keys() {
    let tmp = TempDir::new().unwrap();
    #[cfg(not(windows))]
    {
        let repo_bs = tmp.path().join(r"repo\literal");
        let ext_plan_bs = tmp.path().join(r"outside\dir\plan\wave.json");
        fs::create_dir_all(&repo_bs).unwrap();
        fs::create_dir_all(ext_plan_bs.parent().unwrap()).unwrap();
        fs::write(&ext_plan_bs, "{}").unwrap();
        let (rk, pk) = canonical_repo_plan_keys(&repo_bs, &ext_plan_bs);
        assert!(rk.contains(r"repo\literal") && pk.contains(r"outside\dir\plan\wave.json"));
        let (_, pk_slash) = canonical_repo_plan_keys(&repo_bs, &tmp.path().join("outside/dir/plan/wave.json"));
        assert_ne!(pk, pk_slash);
    }
    #[cfg(windows)]
    {
        let repo_win = tmp.path().join("repo_win");
        let plan_win = repo_win.join("plans\\sub\\wave.json");
        fs::create_dir_all(plan_win.parent().unwrap()).unwrap();
        fs::write(&plan_win, "{}").unwrap();
        let (rk, pk) = canonical_repo_plan_keys(&repo_win, &plan_win);
        assert!(!rk.contains('\\') && pk == "plans/sub/wave.json");
    }

    assert!(identities_match_canonical("provider/verifier:v2", "verifier:v2"));
    assert!(identities_match_canonical("verifier:v2", "provider/verifier:v2"));
    assert!(!identities_match_canonical("provider/verifier:v2", "verifier:v1"));
    assert!(!identities_match_canonical("hermes:test-worker", "test-worker"));

    let ob = FanoutReviewObligation {
        latched: true,
        admit_entry_index: Some(1),
        worker_identity: Some("provider/worker:v1".into()),
        worker_model: Some("worker:v1".into()),
        assigned_verifier_id: Some("v_group1".into()),
        assigned_verifier_model: Some("verifier:v2".into()),
        conflict_error: None,
    };
    let mut meta = Map::new();
    meta.insert("closed".into(), json!(true));
    meta.insert("request_re_review".into(), json!(false));
    meta.insert("repo_key".into(), json!("rk"));
    meta.insert("plan_key".into(), json!("pk"));
    meta.insert("task".into(), json!("w1"));
    let rev_rec = ScopedReviewReceipt { entry_index: 2, meta };

    for ok_rev in ["verifier:v2", "provider/verifier:v2", "hermes:verifier:v2", "hermes:provider/verifier:v2"] {
        let issues = check_review_no_substitution(
            tmp.path(), "rk", Some("pk"), "w1", &ob, "review-closure-verify",
            Some(&rev_rec), Some("provider/worker:v1"), None, Some(ok_rev),
        );
        assert!(issues.is_empty(), "expected {ok_rev} to match verifier:v2, got {issues:?}");
    }
    for bad_rev in ["verifier:v1", "provider/verifier:v1", "worker:v1", "provider/worker:v1"] {
        let issues = check_review_no_substitution(
            tmp.path(), "rk", Some("pk"), "w1", &ob, "review-closure-verify",
            Some(&rev_rec), Some("provider/worker:v1"), None, Some(bad_rev),
        );
        assert!(!issues.is_empty(), "expected {bad_rev} to be rejected");
    }

    let mut self_ob = ob.clone();
    self_ob.worker_identity = Some("provider/verifier:v2".into());
    self_ob.worker_model = Some("verifier:v2".into());
    let self_issues = check_review_no_substitution(
        tmp.path(), "rk", Some("pk"), "w1", &self_ob, "review-closure-verify",
        Some(&rev_rec), Some("provider/verifier:v2"), None, Some("verifier:v2"),
    );
    assert!(!self_issues.is_empty(), "self-review with bare tagged model must fail");

    // N2: Latched worker model "v2" and assigned verifier "judge:v2" must accept exact tagged
    // reviewer "judge:v2" (and provider/runtime-qualified forms), while rejecting same-model,
    // wrong-tag, and runtime-prefixed self-reviews across both latched and unlatched paths.
    for w_id in ["v2", "openai/v2", "hermes:v2"] {
        let ob_n2 = FanoutReviewObligation {
            latched: true,
            admit_entry_index: Some(1),
            worker_identity: Some(w_id.into()),
            worker_model: Some("v2".into()),
            assigned_verifier_id: Some("v_group1".into()),
            assigned_verifier_model: Some("judge:v2".into()),
            conflict_error: None,
        };
        for ok_rev in ["judge:v2", "provider/judge:v2", "hermes:judge:v2", "hermes:provider/judge:v2"] {
            let issues = check_review_no_substitution(
                tmp.path(), "rk", Some("pk"), "w1", &ob_n2, "review-closure-verify",
                Some(&rev_rec), Some(w_id), None, Some(ok_rev),
            );
            assert!(issues.is_empty(), "N2 expected {ok_rev} to pass for worker {w_id}, got {issues:?}");
        }
        for bad_rev in ["v2", "openai/v2", "hermes:v2", "codex:v2", "judge:v1", "provider/judge:v1", "hermes:judge:v1"] {
            let issues = check_review_no_substitution(
                tmp.path(), "rk", Some("pk"), "w1", &ob_n2, "review-closure-verify",
                Some(&rev_rec), Some(w_id), None, Some(bad_rev),
            );
            assert!(!issues.is_empty(), "N2 expected {bad_rev} to fail for worker {w_id}");
        }
    }
    for rt_masked_self in ["hermes:verifier:v2", "codex:provider/verifier:v2"] {
        let issues = check_review_no_substitution(
            tmp.path(), "rk", Some("pk"), "w1", &self_ob, "review-closure-verify",
            Some(&rev_rec), Some("verifier:v2"), None, Some(rt_masked_self),
        );
        assert!(!issues.is_empty(), "N2 latched runtime prefix must never mask self-review: {rt_masked_self}");
    }
    let unlatched = FanoutReviewObligation::default();
    for (w_raw, r_raw) in [
        ("worker:v1", "hermes:worker:v1"),
        ("provider/worker:v1", "hermes:worker:v1"),
        ("hermes:worker:v1", "worker:v1"),
        ("v2", "hermes:v2"),
        ("hermes:worker:v1", "hermes:worker:v1"),
    ] {
        let issues = check_review_no_substitution(
            tmp.path(), "rk", Some("pk"), "w1", &unlatched, "review-closure-verify",
            Some(&rev_rec), Some(w_raw), None, Some(r_raw),
        );
        assert!(!issues.is_empty(), "N2 unlatched runtime prefix must never mask self-review: {w_raw} vs {r_raw}");
    }
    let distinct_rt_ok = check_review_no_substitution(
        tmp.path(), "rk", Some("pk"), "w1", &unlatched, "review-closure-verify",
        Some(&rev_rec), Some("codex:worker:v1"), None, Some("hermes:worker:v1"),
    );
    assert!(distinct_rt_ok.is_empty(), "unlatched distinct explicit runtimes must pass: {distinct_rt_ok:?}");

    assert!(parse_json_no_duplicate_keys(r#"{"a":1,"b":[{"x":true}]}"#).is_ok());
    for dup in [
        r#"{"reviewer_identity":"a","reviewer_identity":"b"}"#,
        r#"{"plan":"p1","plan":"p2"}"#,
        r#"{"task":"w1","task":"w2"}"#,
        r#"{"canonical_review_items":[{"item_key":"k","resolved":false,"resolved":true}]}"#,
    ] {
        assert!(parse_json_no_duplicate_keys(dup).is_err(), "expected dup rejection: {dup}");
    }
}
