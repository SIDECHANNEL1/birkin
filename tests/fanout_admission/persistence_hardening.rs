use crate::common::{
    init_hermetic_repo, kanban_card, plan_cards, plan_cards_with_verifiers,
    run_birkin_with_policy, setup_fake_hermes_paths, write_json, write_test_policy,
};
use birkin::contracts::fanout::{canonical_repo_key, canonical_repo_plan_keys};
use birkin::fanout_state::{obligation_journal_path, plan_state_file_path};
use birkin::ledger::{
    canonical_spec_sha256, git_revision_state, read_receipts_strict, receipt_hash, repo_slug,
    verify_chain,
};
use birkin::project_models::load_project_spec;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::Path;
use std::sync::Barrier;
use std::thread;
use tempfile::TempDir;

#[test]
fn missing_state_json_combined_ledger_move_legacy_receipts_and_new_plans() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let meta = tmp.path().join("meta_p");
    fs::create_dir_all(&meta).unwrap();
    let (_, _, path_with_hermes) = setup_fake_hermes_paths(tmp.path());

    let repo = tmp.path().join("repo_comb");
    init_hermetic_repo(&repo);
    fs::write(repo.join("src/work.txt"), "v1\n").unwrap();

    let plan_comb = meta.join("plan_comb.json");
    write_json(&plan_comb, &plan_cards_with_verifiers(&[
        ("w1", "in_progress", &[], None),
        ("w2", "in_progress", &[], None),
        ("w3", "ready", &[], None),
        ("w_clean", "ready", &[], None),
    ], &["v1"]));
    let board_p = meta.join("board_comb.json");
    write_json(&board_p, &json!({
        "w1": kanban_card("w1", "running", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w2": kanban_card("w2", "running", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w3": kanban_card("w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w4": kanban_card("w4", "ready", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "v1": kanban_card("v1", "todo", Some("reviewer"), Some("anthropic/model-verifier"), &["w1", "w2", "w3"], &[])
    }));

    let ledger_orig = meta.join("ledger_orig");
    let ledger_moved = meta.join("ledger_moved");
    let env_orig = [
        ("BIRKIN_LEDGER_DIR", ledger_orig.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_p.to_str().unwrap()),
    ];
    let env_moved = [
        ("BIRKIN_LEDGER_DIR", ledger_moved.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_p.to_str().unwrap()),
    ];

    assert_eq!(
        run_birkin_with_policy(&repo, &hermes_home, &policy_path, &[
            "unit", "admit", "--plan", plan_comb.to_str().unwrap(),
            "--task", "w3", "--role", "implement", "--tier", "W",
        ], None, &env_orig).status.code(),
        Some(0)
    );

    // Combined deletion of <plan_hash>.json AND receipt path move to ledger_moved!
    let (rk, pk) = canonical_repo_plan_keys(&repo, &plan_comb);
    let state_file = plan_state_file_path(&repo, &rk, &pk).unwrap();
    assert!(state_file.is_file());
    fs::remove_file(&state_file).unwrap();
    assert!(!state_file.exists());

    let td = git_revision_state(&repo, None).tree_digest.unwrap();
    let checks_p = meta.join("checks_p.json");
    fs::write(&checks_p, r#"{"checks":[{"id":"verify-v1","kind":"measured_command","command":"grep -q v1 src/work.txt","pass_condition":"exit_code == 0","boundary":"src/work.txt"}]}"#).unwrap();
    let mk_handoff = |name: &str, tid: &str, digest: &str| {
        let p = meta.join(name);
        write_json(&p, &json!({
            "task_id": tid, "claimed_status": "pass", "claimed_tree_digest": digest,
            "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]
        }));
        p
    };
    let h_w1 = mk_handoff("h_w1.json", "w1", &td);
    let h_clean = mk_handoff("h_clean.json", "w_clean", &td);

    let eval = |r: &Path, pp: &Path, tid: &str, hp: &Path, env_v: &[(&str, &str)]| {
        run_birkin_with_policy(r, &hermes_home, &policy_path, &[
            "unit", "evaluate", "--plan", pp.to_str().unwrap(), "--task", tid,
            "--handoff", hp.to_str().unwrap(), "--checks", checks_p.to_str().unwrap(),
            "--no-record-history",
        ], None, env_v)
    };

    // Affected task w1 preserves its review obligation despite missing state JSON + moved ledger!
    assert_eq!(eval(&repo, &plan_comb, "w1", &h_w1, &env_moved).status.code(), Some(1));
    // Unrelated clean task w_clean and demonstrably new plan evaluate normally!
    assert_eq!(eval(&repo, &plan_comb, "w_clean", &h_clean, &env_moved).status.code(), Some(0));
    let new_plan = meta.join("brand_new_plan.json");
    write_json(&new_plan, &plan_cards(&[("w1", "ready", &[], None)]));
    assert_eq!(eval(&repo, &new_plan, "w1", &h_w1, &env_moved).status.code(), Some(0));

    // Wrong reviewer fails; assigned verifier model stamps recovered gen and passes in moved ledger!
    let rev_p = meta.join("rev_comb.json");
    write_json(&rev_p, &json!({"canonical_review_items": [], "plan": plan_comb.to_str().unwrap(), "task": "w1"}));
    assert_eq!(
        run_birkin_with_policy(&repo, &hermes_home, &policy_path, &[
            "review-closure", "verify", rev_p.to_str().unwrap(), "--reviewer-identity", "openai/model-worker",
        ], None, &env_moved).status.code(),
        Some(0)
    );
    assert_eq!(eval(&repo, &plan_comb, "w1", &h_w1, &env_moved).status.code(), Some(1));
    assert_eq!(
        run_birkin_with_policy(&repo, &hermes_home, &policy_path, &[
            "review-closure", "verify", rev_p.to_str().unwrap(), "--reviewer-identity", "anthropic/model-verifier",
        ], None, &env_moved).status.code(),
        Some(0)
    );
    assert_eq!(eval(&repo, &plan_comb, "w1", &h_w1, &env_moved).status.code(), Some(0));

    // Corrupting the obligation journal fails closed (exit 5); wiping BOTH state JSON and journal fails closed for latched plan while new_plan still passes!
    let jpath = obligation_journal_path(&repo).unwrap();
    fs::write(&jpath, "{corrupt_journal_line\n").unwrap();
    assert_eq!(eval(&repo, &plan_comb, "w1", &h_w1, &env_moved).status.code(), Some(5));
    fs::remove_file(&jpath).unwrap();
    assert_eq!(eval(&repo, &plan_comb, "w1", &h_w1, &env_moved).status.code(), Some(5));
    assert_eq!(eval(&repo, &new_plan, "w1", &h_w1, &env_moved).status.code(), Some(0));

    // Legacy latched receipts (ledger evidence exists with NO durable state JSON, NO journal, and NO fanout_admission_gen):
    let repo_leg = tmp.path().join("repo_leg");
    init_hermetic_repo(&repo_leg);
    fs::write(repo_leg.join("src/work.txt"), "v1\n").unwrap();
    let td_leg = git_revision_state(&repo_leg, None).tree_digest.unwrap();
    let plan_leg = meta.join("plan_leg.json");
    write_json(&plan_leg, &plan_cards_with_verifiers(&[
        ("w1", "in_progress", &[], None),
        ("w2", "in_progress", &[], None),
        ("w3", "in_progress", &[], None),
        ("w4", "ready", &[], None),
    ], &["v1"]));
    let ledger_leg = meta.join("ledger_leg");
    fs::create_dir_all(&ledger_leg).unwrap();
    let (spec_leg, _) = load_project_spec(&repo_leg, None).unwrap();
    let rev_leg_state = git_revision_state(&repo_leg, None);
    let (rk_leg, pk_leg) = canonical_repo_plan_keys(&repo_leg, &plan_leg);
    let mut leg_meta = Map::new();
    leg_meta.insert("plan".into(), json!(plan_leg.to_string_lossy()));
    leg_meta.insert("repo_key".into(), json!(rk_leg));
    leg_meta.insert("plan_key".into(), json!(pk_leg));
    leg_meta.insert("task".into(), json!("w3"));
    leg_meta.insert("role".into(), json!("implement"));
    leg_meta.insert("admitted".into(), json!(true));
    leg_meta.insert("require_review_on_evaluate".into(), json!(true));
    leg_meta.insert("wave_worker_ids".into(), json!(["w1", "w2", "w3"]));
    leg_meta.insert("wave_worker_identities".into(), json!({"w1": "model-worker", "w2": "model-worker", "w3": "model-worker"}));
    leg_meta.insert("wave_worker_models".into(), json!({"w1": "model-worker", "w2": "model-worker", "w3": "model-worker"}));
    leg_meta.insert("wave_verifier_ids".into(), json!({"w1": "v1", "w2": "v1", "w3": "v1"}));
    leg_meta.insert("wave_verifier_models".into(), json!({"w1": "model-verifier", "w2": "model-verifier", "w3": "model-verifier"}));
    let mut leg_entry = Map::new();
    leg_entry.insert("schema_version".into(), json!(1));
    leg_entry.insert("recorded_at".into(), json!("2026-12-14T00:00:00Z"));
    leg_entry.insert("repo".into(), json!(fs::canonicalize(&repo_leg).unwrap().to_string_lossy()));
    leg_entry.insert("project".into(), json!(spec_leg.project.name));
    leg_entry.insert("command".into(), json!("unit-admit"));
    leg_entry.insert("surface".into(), json!("cli"));
    leg_entry.insert("outcome".into(), json!("PASS"));
    leg_entry.insert("exit_code".into(), json!(0));
    leg_entry.insert("duration_ms".into(), json!(1));
    leg_entry.insert("git_head".into(), json!(rev_leg_state.git_head));
    leg_entry.insert("git_dirty".into(), json!(rev_leg_state.git_dirty));
    leg_entry.insert("tree_digest".into(), json!(rev_leg_state.tree_digest));
    leg_entry.insert("spec_sha256".into(), json!(canonical_spec_sha256(&spec_leg)));
    leg_entry.insert("finding_count".into(), json!(0));
    leg_entry.insert("error_count".into(), json!(0));
    leg_entry.insert("rule_counts".into(), json!({}));
    leg_entry.insert("files_checked".into(), json!([]));
    leg_entry.insert("affected_files".into(), json!([]));
    leg_entry.insert("meta".into(), Value::Object(leg_meta));
    leg_entry.insert("prev_receipt_sha256".into(), json!("GENESIS"));
    let leg_sha = receipt_hash(&leg_entry);
    leg_entry.insert("receipt_sha256".into(), json!(leg_sha));
    let lp_leg = ledger_leg.join(format!("{}.jsonl", repo_slug(&repo_leg)));
    fs::write(&lp_leg, format!("{}\n", serde_json::to_string(&leg_entry).unwrap())).unwrap();

    let env_leg = [
        ("BIRKIN_LEDGER_DIR", ledger_leg.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_p.to_str().unwrap()),
    ];
    let h_leg_w1 = mk_handoff("h_leg_w1.json", "w1", &td_leg);
    let h_leg_w4 = mk_handoff("h_leg_w4.json", "w4", &td_leg);
    assert!(!plan_state_file_path(&repo_leg, &canonical_repo_key(&repo_leg), &canonical_repo_plan_keys(&repo_leg, &plan_leg).1).unwrap().exists());
    assert_eq!(eval(&repo_leg, &plan_leg, "w1", &h_leg_w1, &env_leg).status.code(), Some(1));

    let rev_leg = meta.join("rev_leg.json");
    write_json(&rev_leg, &json!({"canonical_review_items": [], "plan": plan_leg.to_str().unwrap(), "task": "w1", "reviewer_identity": "anthropic/model-verifier"}));
    assert_eq!(
        run_birkin_with_policy(&repo_leg, &hermes_home, &policy_path, &[
            "review-closure", "verify", rev_leg.to_str().unwrap(),
        ], None, &env_leg).status.code(),
        Some(0)
    );
    assert_eq!(eval(&repo_leg, &plan_leg, "w1", &h_leg_w1, &env_leg).status.code(), Some(0));

    // Hydrating legacy w1 on sibling w4 admission preserves w1's legacy review while latching w4!
    let mut board_leg4: Value = serde_json::from_str(&fs::read_to_string(&board_p).unwrap()).unwrap();
    board_leg4["w3"]["task"]["status"] = json!("running");
    board_leg4["v1"]["parents"] = json!(["w1", "w2", "w3", "w4"]);
    let board_leg4_p = meta.join("board_leg4.json");
    write_json(&board_leg4_p, &board_leg4);
    let env_leg4 = [
        ("BIRKIN_LEDGER_DIR", ledger_leg.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_leg4_p.to_str().unwrap()),
    ];
    assert_eq!(
        run_birkin_with_policy(&repo_leg, &hermes_home, &policy_path, &[
            "unit", "admit", "--plan", plan_leg.to_str().unwrap(),
            "--task", "w4", "--role", "implement", "--tier", "W",
        ], None, &env_leg4).status.code(),
        Some(0)
    );
    assert_eq!(eval(&repo_leg, &plan_leg, "w1", &h_leg_w1, &env_leg4).status.code(), Some(0));
    assert_eq!(eval(&repo_leg, &plan_leg, "w4", &h_leg_w4, &env_leg4).status.code(), Some(1));
}

#[test]
fn failed_persistence_leaves_no_pass_receipt_worktree_admin_and_competing_writes() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let meta = tmp.path().join("meta_fp");
    fs::create_dir_all(&meta).unwrap();
    let (_, no_hermes_path, path_with_hermes) = setup_fake_hermes_paths(tmp.path());

    // 1. Small 1-2 worker admit requesting receipt propagates write failure & rolls back reservation;
    //    authorized --no-receipt continues to succeed without writing receipts.
    let repo_small = tmp.path().join("repo_small");
    init_hermetic_repo(&repo_small);
    let plan_small = meta.join("plan_small.json");
    write_json(&plan_small, &plan_cards(&[
        ("w1", "in_progress", &[], None),
        ("w2", "ready", &[], None),
        ("w3", "ready", &[], None),
    ]));
    let blocker_file = meta.join("blocker_not_dir");
    fs::write(&blocker_file, "file").unwrap();
    let fail_small = run_birkin_with_policy(&repo_small, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_small.to_str().unwrap(),
        "--task", "w2", "--role", "implement", "--tier", "W",
    ], None, &[
        ("BIRKIN_LEDGER_DIR", blocker_file.to_str().unwrap()),
        ("PATH", no_hermes_path.as_str()),
    ]);
    assert_ne!(fail_small.status.code(), Some(0), "small admit requesting receipt must fail on unwritable ledger");

    let valid_small_ledger = meta.join("valid_small_ledger");
    let env_small_ok = [
        ("BIRKIN_LEDGER_DIR", valid_small_ledger.to_str().unwrap()),
        ("PATH", no_hermes_path.as_str()),
    ];
    // Authorized --no-receipt succeeds with 0 ledger receipts; w2 failed earlier so w1 + w3 (= 2) succeeds!
    assert_eq!(
        run_birkin_with_policy(&repo_small, &hermes_home, &policy_path, &[
            "unit", "admit", "--plan", plan_small.to_str().unwrap(),
            "--task", "w3", "--role", "implement", "--tier", "W", "--no-receipt",
        ], None, &env_small_ok).status.code(),
        Some(0)
    );
    assert!(!valid_small_ledger.exists());

    // 2. State/journal commit failure on 3+ unit admit NEVER leaves a PASS receipt in a writable ledger!
    let repo_unb = tmp.path().join("repo_unbacked");
    init_hermetic_repo(&repo_unb);
    let plan_3 = meta.join("plan_unb.json");
    write_json(&plan_3, &plan_cards_with_verifiers(&[
        ("w1", "in_progress", &[], None),
        ("w2", "in_progress", &[], None),
        ("w3", "ready", &[], None),
    ], &["v1"]));
    let board_3 = meta.join("board_unb.json");
    write_json(&board_3, &json!({
        "w1": kanban_card("w1", "running", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w2": kanban_card("w2", "running", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w3": kanban_card("w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "v1": kanban_card("v1", "todo", Some("reviewer"), Some("anthropic/model-verifier"), &["w1", "w2", "w3"], &[])
    }));
    let ledger_unb = meta.join("ledger_unb");
    let env_unb = [
        ("BIRKIN_LEDGER_DIR", ledger_unb.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_3.to_str().unwrap()),
    ];
    let jpath_unb = obligation_journal_path(&repo_unb).unwrap();
    fs::create_dir_all(&jpath_unb).unwrap(); // deterministic EISDIR on journal commit even as root
    let unb_out = run_birkin_with_policy(&repo_unb, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_3.to_str().unwrap(),
        "--task", "w3", "--role", "implement", "--tier", "W", "--json",
    ], None, &env_unb);
    assert_ne!(unb_out.status.code(), Some(0));
    let lp_unb = ledger_unb.join(format!("{}.jsonl", repo_slug(&repo_unb)));
    let entries_unb = read_receipts_strict(&lp_unb).unwrap();
    assert!(
        !entries_unb.iter().any(|e| e.get("command").and_then(Value::as_str) == Some("unit-admit")
            && e.get("outcome").and_then(Value::as_str) == Some("PASS")),
        "failed state commit must never leave an authoritative PASS receipt: {entries_unb:?}"
    );
    fs::remove_dir_all(&jpath_unb).unwrap();
    assert_eq!(
        run_birkin_with_policy(&repo_unb, &hermes_home, &policy_path, &[
            "unit", "admit", "--plan", plan_3.to_str().unwrap(),
            "--task", "w3", "--role", "implement", "--tier", "W",
        ], None, &env_unb).status.code(),
        Some(0)
    );

    // 3. Recognized linked worktrees with missing or in-tree gitdir fail closed and never write into source tree!
    for bad_gitdir in ["gitdir: /nonexistent/worktree/admin\n", "gitdir: ./src\n"] {
        let broken_wt = tmp.path().join(if bad_gitdir.contains("src") { "wt_in_tree" } else { "wt_missing" });
        fs::create_dir_all(broken_wt.join(".birkin")).unwrap();
        fs::create_dir_all(broken_wt.join("src")).unwrap();
        fs::write(broken_wt.join(".birkin/config.yaml"), "version: 1\nproject:\n  name: wt-broken\n  languages: [rust]\ntelemetry:\n  enabled: false\n").unwrap();
        fs::write(broken_wt.join(".git"), bad_gitdir).unwrap();
        let wt_res = run_birkin_with_policy(&broken_wt, &hermes_home, &policy_path, &[
            "unit", "admit", "--plan", plan_small.to_str().unwrap(),
            "--task", "w2", "--role", "implement", "--tier", "W", "--no-receipt",
        ], None, &env_small_ok);
        assert_eq!(wt_res.status.code(), Some(5));
        assert!(!broken_wt.join(".birkin/state").exists(), "must never fall back to source-tree state dir");
    }

    // 4. Competing concurrent first-write admit, review-closure, and evaluate preserve strict chains & no torn reads.
    let repo_conc = tmp.path().join("repo_conc");
    init_hermetic_repo(&repo_conc);
    fs::write(repo_conc.join("src/work.txt"), "v1\n").unwrap();
    let td_c = git_revision_state(&repo_conc, None).tree_digest.unwrap();
    let plan_conc = meta.join("plan_conc.json");
    write_json(&plan_conc, &plan_cards_with_verifiers(&[
        ("w1", "in_progress", &[], None),
        ("w2", "in_progress", &[], None),
        ("w3", "ready", &[], None),
    ], &["v1"]));
    let checks_c = meta.join("checks_c.json");
    fs::write(&checks_c, r#"{"checks":[{"id":"verify-v1","kind":"measured_command","command":"grep -q v1 src/work.txt","pass_condition":"exit_code == 0","boundary":"src/work.txt"}]}"#).unwrap();
    let h_c = meta.join("h_c.json");
    write_json(&h_c, &json!({
        "task_id": "w1", "claimed_status": "pass", "claimed_tree_digest": td_c,
        "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]
    }));
    let rev_c = meta.join("rev_c.json");
    write_json(&rev_c, &json!({"canonical_review_items": [], "plan": plan_conc.to_str().unwrap(), "task": "w1", "reviewer_identity": "anthropic/model-verifier"}));
    let ledger_c = meta.join("ledger_c");
    let env_c = [
        ("BIRKIN_LEDGER_DIR", ledger_c.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_3.to_str().unwrap()),
    ];
    let bar = Barrier::new(3);
    let (o_adm, o_rev, o_ev) = thread::scope(|s| {
        let t1 = s.spawn(|| {
            bar.wait();
            run_birkin_with_policy(&repo_conc, &hermes_home, &policy_path, &[
                "unit", "admit", "--plan", plan_conc.to_str().unwrap(),
                "--task", "w3", "--role", "implement", "--tier", "W",
            ], None, &env_c)
        });
        let t2 = s.spawn(|| {
            bar.wait();
            run_birkin_with_policy(&repo_conc, &hermes_home, &policy_path, &[
                "review-closure", "verify", rev_c.to_str().unwrap(),
            ], None, &env_c)
        });
        let t3 = s.spawn(|| {
            bar.wait();
            run_birkin_with_policy(&repo_conc, &hermes_home, &policy_path, &[
                "unit", "evaluate", "--plan", plan_conc.to_str().unwrap(), "--task", "w1",
                "--handoff", h_c.to_str().unwrap(), "--checks", checks_c.to_str().unwrap(),
                "--no-record-history",
            ], None, &env_c)
        });
        (t1.join().unwrap(), t2.join().unwrap(), t3.join().unwrap())
    });
    assert_eq!(o_adm.status.code(), Some(0));
    assert_eq!(o_rev.status.code(), Some(0));
    assert!(matches!(o_ev.status.code(), Some(0) | Some(1)), "concurrent evaluate must not fail with exit 5: {}", String::from_utf8_lossy(&o_ev.stderr));
    let lp_c = ledger_c.join(format!("{}.jsonl", repo_slug(&repo_conc)));
    let entries_c = read_receipts_strict(&lp_c).unwrap();
    assert!(verify_chain(&entries_c).0);
    // A10: Assert exact concurrent unit-admit and review-closure-verify receipts and their (repo, plan, task) binding.
    let (exp_rk_c, exp_pk_c) = canonical_repo_plan_keys(&repo_conc, &plan_conc);
    let adm_rec = entries_c.iter().find(|e| e.get("command").and_then(Value::as_str) == Some("unit-admit")).expect("unit-admit receipt");
    assert_eq!(adm_rec.get("outcome").and_then(Value::as_str), Some("PASS"));
    let adm_m = adm_rec.get("meta").and_then(Value::as_object).unwrap();
    assert_eq!(adm_m.get("repo_key").and_then(Value::as_str), Some(exp_rk_c.as_str()));
    assert_eq!(adm_m.get("plan_key").and_then(Value::as_str), Some(exp_pk_c.as_str()));
    assert_eq!(adm_m.get("task").and_then(Value::as_str), Some("w3"));
    assert_eq!(adm_m.get("admitted").and_then(Value::as_bool), Some(true));
    assert_eq!(adm_m.get("require_review_on_evaluate").and_then(Value::as_bool), Some(true));
    let rev_rec = entries_c.iter().find(|e| e.get("command").and_then(Value::as_str) == Some("review-closure-verify")).expect("review receipt");
    assert_eq!(rev_rec.get("outcome").and_then(Value::as_str), Some("PASS"));
    let rev_m = rev_rec.get("meta").and_then(Value::as_object).unwrap();
    assert_eq!(rev_m.get("repo_key").and_then(Value::as_str), Some(exp_rk_c.as_str()));
    assert_eq!(rev_m.get("plan_key").and_then(Value::as_str), Some(exp_pk_c.as_str()));
    assert_eq!(rev_m.get("task").and_then(Value::as_str), Some("w1"));
    assert_eq!(rev_m.get("closed").and_then(Value::as_bool), Some(true));
    assert_eq!(rev_m.get("request_re_review").and_then(Value::as_bool), Some(false));
    assert_eq!(rev_m.get("reviewer_identity").and_then(Value::as_str), Some("anthropic/model-verifier"));
}
