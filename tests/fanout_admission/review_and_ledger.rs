use crate::common::{
    init_hermetic_repo, kanban_card, plan_cards_with_verifiers, run_birkin_with_policy,
    setup_fake_hermes_paths, write_json, write_test_policy,
};
use birkin::fanout_state::plan_state_file_path;
use birkin::ledger::{git_revision_state, read_receipts};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn durable_obligations_survive_ledger_moves_sibling_admissions_and_reject_duplicate_json_keys() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let meta = tmp.path().join("meta");
    fs::create_dir_all(&meta).unwrap();
    let (_, _, path_with_hermes) = setup_fake_hermes_paths(tmp.path());

    let repo = tmp.path().join("repo_r8");
    init_hermetic_repo(&repo);
    fs::write(repo.join("src/work.txt"), "v1\n").unwrap();

    // A10 + A1 + A15 end-to-end: plan path outside repo containing literal Unix backslashes,
    // verifier Kanban card ID "w1" matching logical plan task ID "w1" (mapped to "card_w1"),
    // and tagged model slugs "provider/worker:v1" + "provider/verifier:v2".
    let bs_dir = meta.join(r"ext\with\backslash");
    fs::create_dir_all(&bs_dir).unwrap();
    let plan_p = bs_dir.join(r"plan\wave.json");
    write_json(
        &plan_p,
        &plan_cards_with_verifiers(
            &[
                ("w1", "in_progress", &[], Some("card_w1")),
                ("w2", "in_progress", &[], Some("card_w2")),
                ("w3", "ready", &[], Some("card_w3")),
                ("w4", "ready", &[], Some("card_w4")),
                ("w_clean", "ready", &[], Some("card_clean")),
            ],
            &["w1"],
        ),
    );
    let board_p = meta.join("board_r8.json");
    let board_3 = json!({
        "card_w1": kanban_card("card_w1", "running", Some("default"), Some("provider/worker:v1"), &[], &["w1"]),
        "card_w2": kanban_card("card_w2", "running", Some("default"), Some("provider/worker:v1"), &[], &["w1"]),
        "card_w3": kanban_card("card_w3", "ready", Some("default"), Some("provider/worker:v1"), &[], &["w1"]),
        "card_w4": kanban_card("card_w4", "ready", Some("default"), Some("provider/worker:v1"), &[], &["w1"]),
        "w1": kanban_card("w1", "todo", Some("reviewer"), Some("provider/verifier:v2"), &["card_w1", "card_w2", "card_w3"], &[])
    });
    write_json(&board_p, &board_3);

    let ledger_1 = meta.join("ledger_1");
    let ledger_2 = meta.join("ledger_2");
    let env_l1 = [
        ("BIRKIN_LEDGER_DIR", ledger_1.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_p.to_str().unwrap()),
    ];
    let env_l2 = [
        ("BIRKIN_LEDGER_DIR", ledger_2.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_p.to_str().unwrap()),
    ];

    // Pre-obligation review recorded in ledger_2 BEFORE 3+ admission must never satisfy a later moved ledger!
    let rev_file = meta.join("rev_w1.json");
    write_json(
        &rev_file,
        &json!({
            "canonical_review_items": [],
            "plan": plan_p.to_str().unwrap(),
            "task": "w1",
            "reviewer_identity": "verifier:v2"
        }),
    );
    assert_eq!(
        run_birkin_with_policy(
            &repo,
            &hermes_home,
            &policy_path,
            &["review-closure", "verify", rev_file.to_str().unwrap()],
            None,
            &env_l2,
        )
        .status
        .code(),
        Some(0)
    );

    // Admit w3 in 3-worker wave with --certify in ledger_1.
    let adm_w3 = run_birkin_with_policy(
        &repo,
        &hermes_home,
        &policy_path,
        &[
            "unit",
            "admit",
            "--plan",
            plan_p.to_str().unwrap(),
            "--task",
            "w3",
            "--role",
            "implement",
            "--tier",
            "W",
            "--certify",
            "--json",
        ],
        None,
        &env_l1,
    );
    assert_eq!(
        adm_w3.status.code(),
        Some(0),
        "A1/A10/A15 admit failed: {}",
        String::from_utf8_lossy(&adm_w3.stdout)
    );

    // Durable state lives under .git/birkin/fanout, keeping tracked/untracked source snapshot unchanged.
    let td = git_revision_state(&repo, None).tree_digest.unwrap();
    let checks_p = meta.join("checks.json");
    fs::write(
        &checks_p,
        r#"{"checks":[{"id":"verify-v1","kind":"measured_command","command":"grep -q v1 src/work.txt","pass_condition":"exit_code == 0","boundary":"src/work.txt"}]}"#,
    )
    .unwrap();
    let write_handoff = |name: &str, tid: &str| {
        let p = meta.join(name);
        write_json(
            &p,
            &json!({
                "task_id": tid,
                "claimed_status": "pass",
                "claimed_tree_digest": td,
                "claimed_changed_files": ["src/work.txt"],
                "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]
            }),
        );
        p
    };
    let h_w1 = write_handoff("h_w1.json", "w1");
    let h_clean = write_handoff("h_clean.json", "w_clean");

    let eval_with = |tid: &str, hp: &Path, env_v: &[(&str, &str)]| {
        run_birkin_with_policy(
            &repo,
            &hermes_home,
            &policy_path,
            &[
                "unit",
                "evaluate",
                "--plan",
                plan_p.to_str().unwrap(),
                "--task",
                tid,
                "--handoff",
                hp.to_str().unwrap(),
                "--checks",
                checks_p.to_str().unwrap(),
                "--no-record-history",
                "--json",
            ],
            None,
            env_v,
        )
    };

    // R8: Original ledger_1 rejects unreviewed w1, AND switched ledger_2 (even containing a pre-admission review!)
    // AND fresh ledger_3 via telemetry.ledger_path ALSO reject unreviewed w1, while unrelated w_clean PASSES!
    assert_eq!(eval_with("w1", &h_w1, &env_l1).status.code(), Some(1));
    assert_eq!(eval_with("w1", &h_w1, &env_l2).status.code(), Some(1));
    assert_eq!(eval_with("w_clean", &h_clean, &env_l2).status.code(), Some(0));

    let custom_spec = meta.join("custom_ledger_spec.yaml");
    let ledger_3_file = meta.join("custom_dir/moved_receipts.jsonl");
    fs::write(
        &custom_spec,
        format!(
            "version: 1\nproject:\n  name: fanout-fixture\n  languages: [rust]\ntelemetry:\n  enabled: true\n  ledger_path: '{}'\nworkflow:\n  enabled_contracts: [plan, scope, authority, review_closure]\n",
            ledger_3_file.display()
        ),
    )
    .unwrap();
    let eval_custom = || {
        run_birkin_with_policy(
            &repo,
            &hermes_home,
            &policy_path,
            &[
                "unit",
                "evaluate",
                "--spec",
                custom_spec.to_str().unwrap(),
                "--plan",
                plan_p.to_str().unwrap(),
                "--task",
                "w1",
                "--handoff",
                h_w1.to_str().unwrap(),
                "--checks",
                checks_p.to_str().unwrap(),
                "--no-record-history",
            ],
            None,
            &env_l1,
        )
    };
    let count_l1_entries = || -> usize {
        fs::read_dir(&ledger_1)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("jsonl"))
            .map(|e| read_receipts(&e.path()).len())
            .sum()
    };
    let l1_before_custom = count_l1_entries();
    assert!(!ledger_3_file.exists());
    assert_eq!(
        eval_custom().status.code(),
        Some(1),
        "R8 telemetry.ledger_path move must preserve latched review obligation"
    );
    // A11: Custom telemetry.ledger_path receives the new unit-evaluate receipt entry while
    // the prior BIRKIN_LEDGER_DIR ledger receives zero additions.
    assert_eq!(
        count_l1_entries(),
        l1_before_custom,
        "A11 prior BIRKIN_LEDGER_DIR ledger must not receive custom ledger_path entries"
    );
    let custom_entries = birkin::ledger::read_receipts_strict(&ledger_3_file).unwrap();
    assert_eq!(custom_entries.len(), 1);
    assert!(birkin::ledger::verify_chain(&custom_entries).0);
    assert_eq!(custom_entries[0].get("command").and_then(|v| v.as_str()), Some("unit-evaluate"));
    assert_eq!(
        custom_entries[0].get("meta").and_then(|m| m.get("task")).and_then(|v| v.as_str()),
        Some("w1")
    );

    // Recording a genuine post-admission review in moved ledger_2 with bare tagged model "verifier:v2" satisfies w1!
    // First test wrong tag "verifier:v1" and self-review "worker:v1" in ledger_2 (A15).
    for bad_tag in ["verifier:v1", "worker:v1"] {
        let bad_rev_p = meta.join(format!("rev_{}.json", bad_tag.replace(':', "_")));
        write_json(
            &bad_rev_p,
            &json!({"canonical_review_items": [], "plan": plan_p.to_str().unwrap(), "task": "w1", "reviewer_identity": bad_tag}),
        );
        assert_eq!(
            run_birkin_with_policy(
                &repo,
                &hermes_home,
                &policy_path,
                &["review-closure", "verify", bad_rev_p.to_str().unwrap()],
                None,
                &env_l2,
            )
            .status
            .code(),
            Some(0)
        );
        assert_eq!(eval_with("w1", &h_w1, &env_l2).status.code(), Some(1));
    }

    // A11 & A14: Matching CLI/JSON plan passes; conflicting CLI/JSON plan and duplicate JSON keys exit 5 with ZERO receipt!
    let count_l1_receipts = || -> usize {
        fs::read_dir(&ledger_1)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("jsonl"))
            .map(|e| read_receipts(&e.path()).len())
            .sum()
    };
    let before_bad_revs = count_l1_receipts();
    let other_plan = meta.join("other_plan.json");
    write_json(
        &other_plan,
        &plan_cards_with_verifiers(&[("w1", "ready", &[], None)], &[]),
    );
    let conflict_plan_out = run_birkin_with_policy(
        &repo,
        &hermes_home,
        &policy_path,
        &[
            "review-closure",
            "verify",
            rev_file.to_str().unwrap(),
            "--plan",
            other_plan.to_str().unwrap(),
            "--task",
            "w1",
        ],
        None,
        &env_l1,
    );
    assert_eq!(conflict_plan_out.status.code(), Some(5));
    assert_eq!(
        count_l1_receipts(),
        before_bad_revs,
        "A11 conflicting CLI/JSON plan must write no receipt"
    );

    for (idx, dup_raw) in [
        format!(
            r#"{{"canonical_review_items":[],"plan":{p},"task":"w1","reviewer_identity":"worker:v1","reviewer_identity":"verifier:v2"}}"#,
            p = serde_json::to_string(plan_p.to_str().unwrap()).unwrap()
        ),
        format!(
            r#"{{"canonical_review_items":[],"plan":{bad},"plan":{good},"task":"w1","reviewer_identity":"verifier:v2"}}"#,
            bad = serde_json::to_string(other_plan.to_str().unwrap()).unwrap(),
            good = serde_json::to_string(plan_p.to_str().unwrap()).unwrap()
        ),
        format!(
            r#"{{"canonical_review_items":[],"plan":{p},"task":"w2","task":"w1","reviewer_identity":"verifier:v2"}}"#,
            p = serde_json::to_string(plan_p.to_str().unwrap()).unwrap()
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let dup_p = meta.join(format!("dup_{idx}.json"));
        fs::write(&dup_p, dup_raw).unwrap();
        let dup_out = run_birkin_with_policy(
            &repo,
            &hermes_home,
            &policy_path,
            &["review-closure", "verify", dup_p.to_str().unwrap()],
            None,
            &env_l1,
        );
        assert_eq!(dup_out.status.code(), Some(5), "A14 duplicate key {idx} must exit 5");
        assert_eq!(
            count_l1_receipts(),
            before_bad_revs,
            "A14 duplicate key {idx} must record zero receipt"
        );
    }

    // Matching CLI --plan and JSON "plan" succeeds in both ledger_1 and moved ledger_2!
    for env_target in [&env_l1, &env_l2] {
        let ok_rev = run_birkin_with_policy(
            &repo,
            &hermes_home,
            &policy_path,
            &[
                "review-closure",
                "verify",
                rev_file.to_str().unwrap(),
                "--plan",
                plan_p.to_str().unwrap(),
                "--task",
                "w1",
            ],
            None,
            env_target,
        );
        assert_eq!(ok_rev.status.code(), Some(0));
    }
    assert_eq!(eval_with("w1", &h_w1, &env_l1).status.code(), Some(0));
    assert_eq!(
        eval_with("w1", &h_w1, &env_l2).status.code(),
        Some(0),
        "R8 genuine post-admission review in moved ledger_2 must pass"
    );

    // A13: Later admission of sibling w4 (wave [w1, w2, w3, w4]) MUST NOT invalidate w1's unchanged review!
    let mut board_4 = board_3.clone();
    board_4["card_w3"]["task"]["status"] = json!("running");
    board_4["w1"]["parents"] = json!(["card_w1", "card_w2", "card_w3", "card_w4"]);
    write_json(&board_p, &board_4);
    write_json(
        &plan_p,
        &plan_cards_with_verifiers(
            &[
                ("w1", "in_progress", &[], Some("card_w1")),
                ("w2", "in_progress", &[], Some("card_w2")),
                ("w3", "in_progress", &[], Some("card_w3")),
                ("w4", "ready", &[], Some("card_w4")),
                ("w_clean", "ready", &[], Some("card_clean")),
            ],
            &["w1"],
        ),
    );
    assert_eq!(
        run_birkin_with_policy(
            &repo,
            &hermes_home,
            &policy_path,
            &[
                "unit",
                "admit",
                "--plan",
                plan_p.to_str().unwrap(),
                "--task",
                "w4",
                "--role",
                "implement",
                "--tier",
                "W",
            ],
            None,
            &env_l1,
        )
        .status
        .code(),
        Some(0)
    );
    let ev_after_sib = eval_with("w1", &h_w1, &env_l1);
    assert_eq!(
        ev_after_sib.status.code(),
        Some(0),
        "A13 sibling w4 admission must not invalidate w1's unchanged review: {}",
        String::from_utf8_lossy(&ev_after_sib.stdout)
    );

    // Whereas w1's OWN new re-admission DOES advance w1's review cutoff and rejects the prior review!
    write_json(
        &plan_p,
        &plan_cards_with_verifiers(
            &[
                ("w1", "ready", &[], Some("card_w1")),
                ("w2", "done", &["ok"], Some("card_w2")),
                ("w3", "done", &["ok"], Some("card_w3")),
                ("w4", "done", &["ok"], Some("card_w4")),
                ("w_clean", "ready", &[], Some("card_clean")),
            ],
            &["w1"],
        ),
    );
    assert_eq!(
        run_birkin_with_policy(
            &repo,
            &hermes_home,
            &policy_path,
            &[
                "unit",
                "admit",
                "--plan",
                plan_p.to_str().unwrap(),
                "--task",
                "w1",
                "--role",
                "implement",
                "--tier",
                "W",
            ],
            None,
            &env_l1,
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        eval_with("w1", &h_w1, &env_l1).status.code(),
        Some(1),
        "A13 w1's own re-admission must require a new review"
    );
    assert_eq!(
        eval_with("w1", &h_w1, &env_l2).status.code(),
        Some(1),
        "R8/A13 moved ledger must also reject review from prior generation after w1 re-admission"
    );

    // Linked git worktree stores durable state outside working tree and fails closed on corrupt durable state!
    let wt_dir = tmp.path().join("linked_wt");
    let wt_out = Command::new("git")
        .current_dir(&repo)
        .args(["worktree", "add", "-b", "wt-branch", wt_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(wt_out.status.success());
    let wt_plan = meta.join("wt_plan.json");
    write_json(
        &wt_plan,
        &plan_cards_with_verifiers(&[("w1", "ready", &[], None)], &[]),
    );
    assert_eq!(
        run_birkin_with_policy(
            &wt_dir,
            &hermes_home,
            &policy_path,
            &[
                "unit",
                "admit",
                "--plan",
                wt_plan.to_str().unwrap(),
                "--task",
                "w1",
                "--role",
                "implement",
                "--tier",
                "W",
            ],
            None,
            &env_l1,
        )
        .status
        .code(),
        Some(0)
    );
    let wt_status = Command::new("git")
        .current_dir(&wt_dir)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        wt_status.stdout.is_empty(),
        "durable state must stay outside linked worktree working copy"
    );

    // Corrupting the durable repo-scoped state file fails closed (exit 5) on evaluate!
    let (rk, pk) = birkin::contracts::fanout::canonical_repo_plan_keys(&repo, &plan_p);
    let state_file = plan_state_file_path(&repo, &rk, &pk).unwrap();
    assert!(state_file.is_file());
    fs::write(&state_file, "{corrupt_durable_state").unwrap();
    assert_eq!(eval_with("w1", &h_w1, &env_l1).status.code(), Some(5));

    // Receipt write failure and state write failure on unit admit cannot return PASS (R2/R6/R8).
    let repo_io_fail = tmp.path().join("repo_io_fail");
    init_hermetic_repo(&repo_io_fail);
    let plan_io = meta.join("plan_io.json");
    write_json(
        &plan_io,
        &plan_cards_with_verifiers(
            &[
                ("w1", "in_progress", &[], Some("card_w1")),
                ("w2", "in_progress", &[], Some("card_w2")),
                ("w3", "ready", &[], Some("card_w3")),
            ],
            &["w1"],
        ),
    );
    let ledger_blocker_file = meta.join("not_a_dir.file");
    fs::write(&ledger_blocker_file, "blocker").unwrap();
    let bad_receipt_admit = run_birkin_with_policy(
        &repo_io_fail,
        &hermes_home,
        &policy_path,
        &[
            "unit",
            "admit",
            "--plan",
            plan_io.to_str().unwrap(),
            "--task",
            "w3",
            "--role",
            "implement",
            "--tier",
            "W",
        ],
        None,
        &[
            ("BIRKIN_LEDGER_DIR", ledger_blocker_file.to_str().unwrap()),
            ("PATH", path_with_hermes.as_str()),
            ("TEST_KANBAN_BOARD_FILE", board_p.to_str().unwrap()),
        ],
    );
    assert_ne!(bad_receipt_admit.status.code(), Some(0));

    let repo_state_fail = tmp.path().join("repo_state_fail");
    init_hermetic_repo(&repo_state_fail);
    fs::create_dir_all(repo_state_fail.join(".git/birkin")).unwrap();
    fs::write(repo_state_fail.join(".git/birkin/fanout"), "not_a_directory").unwrap();
    let bad_state_admit = run_birkin_with_policy(
        &repo_state_fail,
        &hermes_home,
        &policy_path,
        &[
            "unit",
            "admit",
            "--plan",
            plan_io.to_str().unwrap(),
            "--task",
            "w3",
            "--role",
            "implement",
            "--tier",
            "W",
        ],
        None,
        &env_l1,
    );
    assert_ne!(bad_state_admit.status.code(), Some(0));
}
