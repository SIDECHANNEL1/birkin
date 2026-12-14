use crate::common::{
    init_hermetic_repo, kanban_card, mutate_json, plan_cards, plan_cards_with_verifiers,
    run_birkin_with_policy, setup_fake_hermes_paths, write_json, write_test_policy,
};
use birkin::ledger::git_revision_state;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Output;
use tempfile::TempDir;

#[test]
fn plan_unit_admit_live_hermes_path_and_post_admission_review_binding() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let meta_dir = tmp.path().join("meta");
    fs::create_dir_all(&meta_dir).unwrap();
    let (_, no_hermes_path, path_with_hermes) = setup_fake_hermes_paths(tmp.path());

    let (ledger_dir, history_path) = (meta_dir.join("ledgers"), meta_dir.join("history.jsonl"));
    let (repo_a, repo_b) = (tmp.path().join("repo_a"), tmp.path().join("repo_b"));
    for r in [&repo_a, &repo_b] {
        init_hermetic_repo(r);
    }
    let base_env = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", no_hermes_path.as_str()),
    ];

    let plan_a = meta_dir.join("plan_a.json");
    let run_a = |repo: &Path, args: &[&str], env_vars: &[(&str, &str)]| -> Output {
        run_birkin_with_policy(repo, &hermes_home, &policy_path, args, None, env_vars)
    };
    let admit_a = |task: &str, extra: &[&str], env_vars: &[(&str, &str)]| -> Output {
        let mut args = vec![
            "unit", "admit", "--plan", plan_a.to_str().unwrap(),
            "--task", task, "--role", "implement", "--tier", "W",
        ];
        args.extend_from_slice(extra);
        run_a(&repo_a, &args, env_vars)
    };

    write_json(&plan_a, &plan_cards(&[
        ("w1", "ready", &[], None), ("w2", "ready", &[], None),
        ("w3", "ready", &[], Some("card_w3")), ("w4", "ready", &[], None), ("w5", "ready", &[], None),
    ]));
    let adm_w1 = admit_a("w1", &["--json"], &base_env);
    assert_eq!(adm_w1.status.code(), Some(0));
    let w1_rep: Value = serde_json::from_slice(&adm_w1.stdout).unwrap();
    assert!(
        w1_rep["require_review_on_evaluate"] == false
            && w1_rep["initial_admission_proves_review"] == false
            && w1_rep["reservation_id"].as_str().is_some()
    );

    write_json(&plan_a, &plan_cards(&[
        ("w1", "in_progress", &[], None), ("w2", "ready", &[], None),
        ("w3", "ready", &[], Some("card_w3")), ("w4", "ready", &[], None),
    ]));
    assert_eq!(admit_a("w2", &[], &base_env).status.code(), Some(0));

    write_json(&plan_a, &plan_cards_with_verifiers(&[
        ("w1", "in_progress", &[], None), ("w2", "in_progress", &[], None),
        ("w3", "ready", &[], Some("card_w3")), ("w4", "ready", &[], None),
    ], &["v_group1"]));
    assert_eq!(admit_a("w3", &[], &base_env).status.code(), Some(1));

    let valid_board_val = json!({
        "w1": kanban_card("w1", "running", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "w2": kanban_card("w2", "running", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "card_w3": kanban_card("card_w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "v_group1": kanban_card("v_group1", "todo", Some("reviewer-profile"), Some("anthropic/model-verifier"), &["w1", "w2", "card_w3"], &[])
    });
    let write_meta = |name: &str, val: Value| {
        let p = meta_dir.join(name);
        write_json(&p, &val);
        p
    };
    let valid_board = write_meta("board_valid.json", valid_board_val.clone());
    let hermes_env = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", valid_board.to_str().unwrap()),
    ];
    assert_eq!(admit_a("w3", &["--no-receipt"], &hermes_env).status.code(), Some(1));

    for (idx, bad_board) in [
        mutate_json(&valid_board_val, |b| b["v_group1"]["task"]["model_override"] = json!("default")),
        mutate_json(&valid_board_val, |b| {
            b["w1"]["task"]["assignee"] = json!("profile-alpha");
            b["v_group1"]["task"]["assignee"] = json!("profile-beta");
            b["v_group1"]["task"]["model_override"] = json!("provider-x/model-worker");
        }),
        mutate_json(&valid_board_val, |b| b["w1"]["task"]["assignee"] = Value::Null),
        mutate_json(&valid_board_val, |b| b["w1"]["task"]["status"] = json!("blocked")),
        mutate_json(&valid_board_val, |b| b["w1"]["task"]["status"] = json!("done")),
        mutate_json(&valid_board_val, |b| b["w2"]["task"]["status"] = json!("archived")),
        mutate_json(&valid_board_val, |b| { b.as_object_mut().unwrap().remove("w2"); }),
        mutate_json(&valid_board_val, |b| b["v_group1"]["task"]["status"] = json!("done")),
        mutate_json(&valid_board_val, |b| b["v_group1"]["parents"] = json!(["w1", "w2", "card_w3", "extra_card"])),
        mutate_json(&valid_board_val, |b| b["v_group1"]["parents"] = json!(["w1", "w2"])),
    ]
    .into_iter()
    .enumerate()
    {
        let bf = write_meta(&format!("bad_{idx}.json"), bad_board);
        let res = admit_a("w3", &[], &[
            ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
            ("PATH", path_with_hermes.as_str()),
            ("TEST_KANBAN_BOARD_FILE", bf.to_str().unwrap()),
        ]);
        assert!(
            res.status.code() == Some(1)
                && !String::from_utf8_lossy(&res.stdout).contains("CARD_BODY_DO_NOT_LEAK"),
            "bad board {idx} should fail"
        );
    }

    fs::write(repo_a.join("src/work.txt"), "v1\n").unwrap();
    let rev_w1_scoped = write_meta(
        "review_w1.json",
        json!({"canonical_review_items": [], "plan": plan_a.to_str().unwrap(), "task": "w1"}),
    );
    let verify_rev = |rev_path: &Path, extra: &[&str]| -> Output {
        let mut args = vec!["review-closure", "verify", rev_path.to_str().unwrap()];
        args.extend_from_slice(extra);
        run_a(&repo_a, &args, &hermes_env)
    };
    assert_eq!(verify_rev(&rev_w1_scoped, &["--reviewer-identity", "anthropic/model-verifier"]).status.code(), Some(0));

    let adm_w3 = admit_a("w3", &["--certify", "--json"], &hermes_env);
    assert_eq!(adm_w3.status.code(), Some(0), "w3 admit failed: {}", String::from_utf8_lossy(&adm_w3.stdout));
    let w3_rep: Value = serde_json::from_slice(&adm_w3.stdout).unwrap();
    assert!(
        w3_rep["verification_mode"] == "lean_certified"
            && w3_rep["require_review_on_evaluate"] == true
            && w3_rep["initial_admission_proves_review"] == false
    );

    let td_a = git_revision_state(&repo_a, None).tree_digest.unwrap();
    let checks_file = meta_dir.join("checks.json");
    fs::write(
        &checks_file,
        r#"{"checks":[{"id":"verify-v1","kind":"measured_command","command":"grep -q v1 src/work.txt","pass_condition":"exit_code == 0","boundary":"Measured source content in src/work.txt"}]}"#,
    )
    .unwrap();
    let make_handoff = |name: &str, tid: &str, td: &str| {
        write_meta(name, json!({
            "task_id": tid, "claimed_status": "pass", "claimed_tree_digest": td,
            "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]
        }))
    };
    let (h_w1, h_w4) = (make_handoff("h_w1.json", "w1", &td_a), make_handoff("h_w4.json", "w4", &td_a));
    let eval_unit = |repo: &Path, plan_p: &Path, tid: &str, handoff_p: &Path, extra: &[&str]| -> Output {
        let mut args = vec![
            "unit", "evaluate", "--plan", plan_p.to_str().unwrap(), "--task", tid,
            "--handoff", handoff_p.to_str().unwrap(), "--checks", checks_file.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        run_a(repo, &args, &hermes_env)
    };
    let eval_w1 = |extra: &[&str]| eval_unit(&repo_a, &plan_a, "w1", &h_w1, extra);

    let ev_preadm = eval_w1(&["--no-record-history", "--json"]);
    assert!(ev_preadm.status.code() == Some(1) && String::from_utf8_lossy(&ev_preadm.stdout).contains("predates unit admission"));

    write_json(&plan_a, &plan_cards_with_verifiers(&[
        ("w1", "ready", &[], None), ("w2", "done", &["c2"], None),
        ("w3", "done", &["c3"], Some("card_w3")), ("w4", "ready", &[], None),
    ], &["v_group1"]));
    assert_eq!(admit_a("w1", &["--model", "wrong-worker-model"], &hermes_env).status.code(), Some(1));
    let readm_ok = admit_a("w1", &["--model", "openai/model-worker", "--json"], &hermes_env);
    assert!(readm_ok.status.code() == Some(0) && serde_json::from_slice::<Value>(&readm_ok.stdout).unwrap()["require_review_on_evaluate"] == true);

    assert_eq!(eval_unit(&repo_a, &plan_a, "w4", &h_w4, &["--no-record-history"]).status.code(), Some(0));
    let other_plan = write_meta("other_plan.json", plan_cards(&[("w1", "ready", &[], None)]));
    assert_eq!(eval_unit(&repo_a, &other_plan, "w1", &h_w1, &["--no-record-history"]).status.code(), Some(0));
    fs::write(repo_b.join("src/work.txt"), "v1\n").unwrap();
    let (plan_b, h_b) = (
        write_meta("plan_b.json", plan_cards(&[("w1", "ready", &[], None)])),
        make_handoff("h_b.json", "w1", &git_revision_state(&repo_b, None).tree_digest.unwrap()),
    );
    assert_eq!(eval_unit(&repo_b, &plan_b, "w1", &h_b, &["--no-record-history"]).status.code(), Some(0));

    assert_eq!(run_a(&repo_a, &["plan", "verify", plan_a.to_str().unwrap()], &hermes_env).status.code(), Some(0));
    assert_eq!(eval_w1(&["--review-receipt", "plan-verify", "--no-record-history"]).status.code(), Some(1));

    let rev_unscoped = write_meta("rev_unscoped.json", json!({"canonical_review_items": []}));
    assert_eq!(verify_rev(&rev_unscoped, &["--reviewer-identity", "model-verifier"]).status.code(), Some(0));
    assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(1));
    assert_eq!(verify_rev(&rev_unscoped, &["--plan", plan_a.to_str().unwrap(), "--task", "w2", "--reviewer-identity", "model-verifier"]).status.code(), Some(0));
    assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(1));
    for bad_rev in ["other-unassigned-verifier", "provider-z/model-worker"] {
        assert_eq!(verify_rev(&rev_w1_scoped, &["--reviewer-identity", bad_rev]).status.code(), Some(0));
        assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(1));
    }

    let rev_contradict = write_meta(
        "rev_contradict.json",
        json!({"canonical_review_items": [], "plan": plan_a.to_str().unwrap(), "task": "w1", "reviewer_identity": "openai/model-worker"}),
    );
    let contradict_res = verify_rev(&rev_contradict, &["--reviewer-identity", "anthropic/model-verifier"]);
    assert!(
        contradict_res.status.code() == Some(5)
            && format!("{}{}", String::from_utf8_lossy(&contradict_res.stdout), String::from_utf8_lossy(&contradict_res.stderr))
                .contains("contradicts review state JSON")
    );
    assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(1));

    let rev_json_only = write_meta(
        "rev_json_only.json",
        json!({"canonical_review_items": [], "plan": plan_a.to_str().unwrap(), "task": "w1", "reviewer_identity": "anthropic/model-verifier"}),
    );
    assert_eq!(verify_rev(&rev_json_only, &[]).status.code(), Some(0));
    assert_eq!(eval_w1(&["--worker-identity", "spoofed-worker", "--no-record-history"]).status.code(), Some(1));
    let ev_pass = eval_w1(&["--history", history_path.to_str().unwrap(), "--certify", "--json"]);
    assert_eq!(ev_pass.status.code(), Some(0), "expected genuine review pass: {}", String::from_utf8_lossy(&ev_pass.stdout));
    let ev_json: Value = serde_json::from_slice(&ev_pass.stdout).unwrap();
    assert!(ev_json["admitted"] == true && ev_json["certification"]["certified"] == true);

    for entry in fs::read_dir(&ledger_dir).unwrap().flatten() {
        if entry.path().extension().and_then(|s| s.to_str()) == Some("jsonl") {
            writeln!(fs::OpenOptions::new().append(true).open(entry.path()).unwrap(), "{{corrupt").unwrap();
        }
    }
    assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(5));
}
