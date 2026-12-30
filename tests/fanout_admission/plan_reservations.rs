use crate::common::{
    init_hermetic_repo, kanban_card, mutate_json, plan_cards, plan_cards_with_verifiers,
    run_birkin_with_policy, setup_fake_hermes_paths, write_json, write_test_policy,
};
use birkin::contracts::fanout::canonical_repo_plan_keys;
use birkin::fanout_kanban::{lookup_prior_admit_models, query_kanban_card};
use birkin::ledger::{git_revision_state, read_receipts_strict, repo_slug};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn concurrent_cli_admissions_cancellation_verifiers_model_mutations_and_path_bounds() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let meta = tmp.path().join("meta");
    fs::create_dir_all(&meta).unwrap();
    let (_, no_hermes_path, path_with_hermes) = setup_fake_hermes_paths(tmp.path());
    let ledger_dir = meta.join("ledgers");

    let run = |repo: &Path, args: &[&str], env_v: &[(&str, &str)]| {
        run_birkin_with_policy(repo, &hermes_home, &policy_path, args, None, env_v)
    };
    let admit = |repo: &Path, plan_p: &Path, tid: &str, extra: &[&str], env_v: &[(&str, &str)]| {
        let mut a = vec![
            "unit", "admit", "--plan", plan_p.to_str().unwrap(),
            "--task", tid, "--role", "implement", "--tier", "W",
        ];
        a.extend_from_slice(extra);
        run(repo, &a, env_v)
    };
    let cancel = |repo: &Path, plan_p: &Path, tid: &str, rid: &str, env_v: &[(&str, &str)]| {
        run(repo, &["unit", "cancel", "--plan", plan_p.to_str().unwrap(), "--task", tid, "--reservation-id", rid, "--json"], env_v)
    };

    // R2-1: Concurrent 1 in_progress + 4 ready without Kanban verifier -> one PASS (wave=2), one FAIL (wave=3).
    let repo_race = tmp.path().join("repo_race");
    init_hermetic_repo(&repo_race);
    let plan_race = meta.join("plan_race.json");
    write_json(&plan_race, &plan_cards(&[
        ("w1", "in_progress", &[], None), ("w2", "ready", &[], None),
        ("w3", "ready", &[], None), ("w4", "ready", &[], None), ("w5", "ready", &[], None),
    ]));
    let env_no_h = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", no_hermes_path.as_str()),
    ];

    // Read-only role does not reserve a mutating worker slot.
    assert_eq!(
        run(&repo_race, &["unit", "admit", "--plan", plan_race.to_str().unwrap(), "--task", "w5", "--role", "research", "--tier", "R"], &env_no_h).status.code(),
        Some(0)
    );

    let barrier = Barrier::new(2);
    let (out_w2, out_w3) = thread::scope(|s| {
        let h2 = s.spawn(|| { barrier.wait(); admit(&repo_race, &plan_race, "w2", &["--json"], &env_no_h) });
        let h3 = s.spawn(|| { barrier.wait(); admit(&repo_race, &plan_race, "w3", &["--json"], &env_no_h) });
        (h2.join().unwrap(), h3.join().unwrap())
    });
    let codes = [out_w2.status.code(), out_w3.status.code()];
    assert!(codes.contains(&Some(0)) && codes.contains(&Some(1)), "expected 1 PASS and 1 FAIL, got {codes:?}");
    let (winner_task, winner_rep, loser_task) = if out_w2.status.code() == Some(0) {
        ("w2", serde_json::from_slice::<Value>(&out_w2.stdout).unwrap(), "w3")
    } else {
        ("w3", serde_json::from_slice::<Value>(&out_w3.stdout).unwrap(), "w2")
    };
    let res_id = winner_rep["reservation_id"].as_str().expect("reservation_id").to_string();
    assert_eq!(winner_rep["wave_worker_ids"].as_array().unwrap().len(), 2);

    // Same-plan path alias sees the existing reservation and rejects wave 3.
    let plan_alias = meta.join("././plan_race.json");
    assert_eq!(admit(&repo_race, &plan_alias, loser_task, &[], &env_no_h).status.code(), Some(1));

    // Cancellation: stale reservation_id and in_progress tasks are rejected; valid token frees slot.
    assert_ne!(cancel(&repo_race, &plan_race, winner_task, "res-stale-000", &env_no_h).status.code(), Some(0));
    assert_ne!(cancel(&repo_race, &plan_race, "w1", &res_id, &env_no_h).status.code(), Some(0));
    assert_eq!(cancel(&repo_race, &plan_race, winner_task, &res_id, &env_no_h).status.code(), Some(0));

    let readm_winner = admit(&repo_race, &plan_race, winner_task, &["--json"], &env_no_h);
    assert_eq!(readm_winner.status.code(), Some(0));
    let new_rid = serde_json::from_slice::<Value>(&readm_winner.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();
    assert_ne!(new_rid, res_id);
    assert_ne!(cancel(&repo_race, &plan_race, winner_task, &res_id, &env_no_h).status.code(), Some(0));
    assert_eq!(admit(&repo_race, &plan_race, loser_task, &[], &env_no_h).status.code(), Some(1));

    // R2-2 + R3 + R4 + R5 + A2 + A7: 0 in_progress + 3 ready reservations, explicit verifier_cards ignoring
    // unrelated 1-parent follow-up child, R4/R5 board model mutations, A2 runtime-only retry, and cancellation
    // never erasing latched obligations.
    let repo_wave = tmp.path().join("repo_wave");
    init_hermetic_repo(&repo_wave);
    fs::write(repo_wave.join("src/work.txt"), "v1\n").unwrap();
    let plan_wave = meta.join("plan_wave.json");
    let board_wave = meta.join("board_wave.json");
    write_json(&plan_wave, &plan_cards_with_verifiers(&[
        ("w1", "ready", &[], None), ("w2", "ready", &[], None),
        ("w3", "ready", &[], None), ("w4", "ready", &[], None),
    ], &["v_group1"]));
    let board_three_plus_followup = json!({
        "w1": kanban_card("w1", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1", "followup_note"]),
        "w2": kanban_card("w2", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "w3": kanban_card("w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "w4": kanban_card("w4", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "followup_note": kanban_card("followup_note", "todo", Some("default"), Some("openai/model-worker"), &["w1"], &[]),
        "v_group1": kanban_card("v_group1", "todo", Some("reviewer"), Some("anthropic/model-verifier"), &["w1", "w2", "w3"], &[])
    });
    write_json(&board_wave, &board_three_plus_followup);
    let env_wave = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_wave.to_str().unwrap()),
    ];

    assert_eq!(admit(&repo_wave, &plan_wave, "w1", &["--runtime", "hermes", "--no-receipt", "--json"], &env_wave).status.code(), Some(0));
    assert_eq!(admit(&repo_wave, &plan_wave, "w2", &["--json"], &env_wave).status.code(), Some(0));
    let a3 = admit(&repo_wave, &plan_wave, "w3", &["--json"], &env_wave);
    assert_eq!(a3.status.code(), Some(0), "0+3 wave failed: {}", String::from_utf8_lossy(&a3.stdout));
    let a3_rep: Value = serde_json::from_slice(&a3.stdout).unwrap();
    assert_eq!(a3_rep["wave_worker_ids"].as_array().unwrap().len(), 3);
    assert_eq!(a3_rep["require_review_on_evaluate"], true);
    let w3_rid = a3_rep["reservation_id"].as_str().unwrap().to_string();

    // A2: Matching --runtime hermes with no --model succeeds on retry against hermes:model-worker; contradicting runtime fails!
    let retry_rt_ok = admit(&repo_wave, &plan_wave, "w1", &["--runtime", "hermes", "--json"], &env_wave);
    assert_eq!(retry_rt_ok.status.code(), Some(0), "A2 retry failed: {}", String::from_utf8_lossy(&retry_rt_ok.stdout));
    assert_eq!(admit(&repo_wave, &plan_wave, "w1", &["--runtime", "codex"], &env_wave).status.code(), Some(1));

    // R4: Mutate candidate w1's Kanban card model_override while omitting BOTH --model and --runtime -> FAILS!
    let board_r4 = meta.join("board_r4.json");
    write_json(&board_r4, &mutate_json(&board_three_plus_followup, |b| {
        b["w1"]["task"]["model_override"] = json!("openai/mutated-worker");
    }));
    let env_r4 = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_r4.to_str().unwrap()),
    ];
    assert_eq!(admit(&repo_wave, &plan_wave, "w1", &[], &env_r4).status.code(), Some(1));

    // R5: Add 4th worker w4 while changing existing verifier v_group1's model_override -> FAILS!
    let board_r5 = meta.join("board_r5.json");
    write_json(&board_r5, &mutate_json(&board_three_plus_followup, |b| {
        b["v_group1"]["parents"] = json!(["w1", "w2", "w3", "w4"]);
        b["v_group1"]["task"]["model_override"] = json!("anthropic/mutated-verifier");
    }));
    let env_r5 = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_r5.to_str().unwrap()),
    ];
    assert_eq!(admit(&repo_wave, &plan_wave, "w4", &[], &env_r5).status.code(), Some(1));

    // R3 negative: Undesignated child card cannot serve as verifier; designated broken verifier fails.
    let plan_no_desig = meta.join("plan_no_desig.json");
    write_json(&plan_no_desig, &plan_cards(&[("w1", "in_progress", &[], None), ("w2", "in_progress", &[], None), ("w3", "ready", &[], None)]));
    assert_eq!(admit(&repo_wave, &plan_no_desig, "w3", &[], &env_wave).status.code(), Some(1));

    let plan_broken_desig = meta.join("plan_broken_desig.json");
    write_json(&plan_broken_desig, &plan_cards_with_verifiers(&[
        ("w1", "in_progress", &[], None), ("w2", "in_progress", &[], None), ("w3", "ready", &[], None),
    ], &["v_group1", "followup_note"]));
    assert_eq!(admit(&repo_wave, &plan_broken_desig, "w3", &[], &env_wave).status.code(), Some(1));

    // Cancelling w3 frees its pending slot, allows shrunk-wave unchanged retry of w1, and NEVER erases w3's latched obligation!
    assert_eq!(cancel(&repo_wave, &plan_wave, "w3", &w3_rid, &env_wave).status.code(), Some(0));
    let shrunk_retry = admit(&repo_wave, &plan_wave, "w1", &["--json"], &env_wave);
    assert_eq!(shrunk_retry.status.code(), Some(0));
    assert_eq!(serde_json::from_slice::<Value>(&shrunk_retry.stdout).unwrap()["require_review_on_evaluate"], true);
    assert_eq!(admit(&repo_wave, &plan_wave, "w1", &[], &env_r4).status.code(), Some(1));

    let td_wave = git_revision_state(&repo_wave, None).tree_digest.unwrap();
    let checks_p = meta.join("checks_wave.json");
    fs::write(&checks_p, r#"{"checks":[{"id":"verify-v1","kind":"measured_command","command":"grep -q v1 src/work.txt","pass_condition":"exit_code == 0","boundary":"src/work.txt"}]}"#).unwrap();
    let h_w3 = meta.join("h_w3.json");
    write_json(&h_w3, &json!({
        "task_id": "w3", "claimed_status": "pass", "claimed_tree_digest": td_wave,
        "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]
    }));
    let ev_cancelled_w3 = run(&repo_wave, &[
        "unit", "evaluate", "--plan", plan_wave.to_str().unwrap(), "--task", "w3",
        "--handoff", h_w3.to_str().unwrap(), "--checks", checks_p.to_str().unwrap(), "--no-record-history",
    ], &env_wave);
    assert_eq!(ev_cancelled_w3.status.code(), Some(1), "R2 cancellation must never erase latched review obligation");

    // A7: General plan verify and unit verify-scope keep prior behavior for unused board fields.
    let plan_unused_board = meta.join("plan_unused_board.json");
    let mut unused_doc = plan_cards(&[("w1", "ready", &[], None)]);
    unused_doc["tasks"][0]["kanban_card_id"] = json!("bad spaces not checked here");
    unused_doc["verifier_cards"] = json!([123]);
    write_json(&plan_unused_board, &unused_doc);
    assert_eq!(run(&repo_wave, &["plan", "verify", plan_unused_board.to_str().unwrap()], &env_no_h).status.code(), Some(0));
    assert_eq!(run(&repo_wave, &["unit", "verify-scope", "--plan", plan_unused_board.to_str().unwrap(), "--task", "w1"], &env_no_h).status.code(), Some(0));
    assert_eq!(admit(&repo_wave, &plan_unused_board, "w1", &[], &env_no_h).status.code(), Some(5));

    // A9: Non-executable hermes earlier in PATH is skipped in favor of executable hermes later in PATH.
    let nonexec_dir = tmp.path().join("nonexec_bin");
    fs::create_dir_all(&nonexec_dir).unwrap();
    let nonexec_hermes = nonexec_dir.join("hermes");
    fs::write(&nonexec_hermes, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&nonexec_hermes, fs::Permissions::from_mode(0o644)).unwrap();
    let path_nonexec_first = format!("{}:{path_with_hermes}", nonexec_dir.display());
    assert_eq!(
        admit(&repo_wave, &plan_wave, "w1", &[], &[
            ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
            ("PATH", path_nonexec_first.as_str()),
            ("TEST_KANBAN_BOARD_FILE", board_wave.to_str().unwrap()),
        ]).status.code(),
        Some(0)
    );
    let path_only_nonexec = format!("{}:{no_hermes_path}", nonexec_dir.display());
    let plan_need_h = meta.join("plan_need_h.json");
    write_json(&plan_need_h, &plan_cards_with_verifiers(&[
        ("w1", "in_progress", &[], None), ("w2", "in_progress", &[], None), ("w3", "ready", &[], None),
    ], &["v_group1"]));
    assert_eq!(
        admit(&repo_wave, &plan_need_h, "w3", &[], &[
            ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
            ("PATH", path_only_nonexec.as_str()),
            ("TEST_KANBAN_BOARD_FILE", board_wave.to_str().unwrap()),
        ]).status.code(),
        Some(1)
    );

    // A8: Exact sub-second remaining Kanban deadline honored without rounding up to 1s.
    let slow_script = tmp.path().join("slow_hermes");
    fs::write(&slow_script, "#!/bin/sh\nsleep 2\n").unwrap();
    fs::set_permissions(&slow_script, fs::Permissions::from_mode(0o755)).unwrap();
    let t0 = Instant::now();
    assert!(query_kanban_card("w1", &slow_script, tmp.path(), t0 + Duration::from_millis(120)).is_err());
    assert!(t0.elapsed() < Duration::from_millis(850), "A8 sub-second deadline rounded up: {:?}", t0.elapsed());
}

#[test]
fn omitted_reserved_tasks_readonly_in_progress_exclusion_and_sequential_plans() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let meta = tmp.path().join("meta_item2");
    fs::create_dir_all(&meta).unwrap();
    let (_, no_hermes_path, path_with_hermes) = setup_fake_hermes_paths(tmp.path());
    let ledger_dir = meta.join("ledgers");
    let env_no_h = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", no_hermes_path.as_str()),
    ];

    let run = |repo: &Path, args: &[&str], env_v: &[(&str, &str)]| {
        run_birkin_with_policy(repo, &hermes_home, &policy_path, args, None, env_v)
    };

    // 1. Omitted pending reserved task stays counted and fails closed at 3+ until token-matched cancellation.
    let repo_omit = tmp.path().join("repo_omit");
    init_hermetic_repo(&repo_omit);
    let plan_omit = meta.join("plan_omit.json");
    write_json(&plan_omit, &plan_cards(&[
        ("w1", "in_progress", &[], None),
        ("w2", "ready", &[], Some("card_w2")),
        ("w3", "ready", &[], None),
        ("w4", "ready", &[], None),
    ]));
    let adm_w2 = run(&repo_omit, &[
        "unit", "admit", "--plan", plan_omit.to_str().unwrap(),
        "--task", "w2", "--role", "implement", "--tier", "W", "--json",
    ], &env_no_h);
    assert_eq!(adm_w2.status.code(), Some(0));
    let w2_rid = serde_json::from_slice::<Value>(&adm_w2.stdout).unwrap()["reservation_id"]
        .as_str().unwrap().to_string();

    // Omit w2 from plan.json without marking it done/superseded or cancelling it!
    write_json(&plan_omit, &plan_cards_with_verifiers(&[
        ("w1", "in_progress", &[], None),
        ("w3", "ready", &[], None),
        ("w4", "ready", &[], None),
    ], &["v_group1"]));
    let board_omit = meta.join("board_omit.json");
    write_json(&board_omit, &json!({
        "w1": kanban_card("w1", "running", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "card_w2": kanban_card("card_w2", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "w3": kanban_card("w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "v_group1": kanban_card("v_group1", "todo", Some("reviewer"), Some("anthropic/model-verifier"), &["w1", "card_w2", "w3"], &[])
    }));
    let env_with_h = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_omit.to_str().unwrap()),
    ];
    // Fails closed both without Hermes and with a Kanban board because omitted w2 is still reserved!
    assert_eq!(run(&repo_omit, &[
        "unit", "admit", "--plan", plan_omit.to_str().unwrap(),
        "--task", "w3", "--role", "implement", "--tier", "W",
    ], &env_no_h).status.code(), Some(1));
    let omit_board_try = run(&repo_omit, &[
        "unit", "admit", "--plan", plan_omit.to_str().unwrap(),
        "--task", "w3", "--role", "implement", "--tier", "W", "--json",
    ], &env_with_h);
    assert_eq!(omit_board_try.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&omit_board_try.stdout).contains("omitted from plan.json"));

    // Unknown unreserved task and stale token fail; live running card blocks cancel; genuine token releases omitted w2!
    assert_ne!(run(&repo_omit, &[
        "unit", "cancel", "--plan", plan_omit.to_str().unwrap(),
        "--task", "never_existed", "--reservation-id", &w2_rid,
    ], &env_no_h).status.code(), Some(0));
    assert_ne!(run(&repo_omit, &[
        "unit", "cancel", "--plan", plan_omit.to_str().unwrap(),
        "--task", "w2", "--reservation-id", "res-wrong-token",
    ], &env_no_h).status.code(), Some(0));
    let board_w2_running = meta.join("board_w2_running.json");
    write_json(&board_w2_running, &mutate_json(&serde_json::from_str::<Value>(&fs::read_to_string(&board_omit).unwrap()).unwrap(), |b| {
        b["card_w2"]["task"]["status"] = json!("running");
    }));
    assert_ne!(run(&repo_omit, &[
        "unit", "cancel", "--plan", plan_omit.to_str().unwrap(),
        "--task", "w2", "--reservation-id", &w2_rid,
    ], &[
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_w2_running.to_str().unwrap()),
    ]).status.code(), Some(0));

    assert_eq!(run(&repo_omit, &[
        "unit", "cancel", "--plan", plan_omit.to_str().unwrap(),
        "--task", "w2", "--reservation-id", &w2_rid,
    ], &env_with_h).status.code(), Some(0));

    write_json(&plan_omit, &plan_cards(&[
        ("w1", "in_progress", &[], None),
        ("w3", "ready", &[], None),
    ]));
    assert_eq!(run(&repo_omit, &[
        "unit", "admit", "--plan", plan_omit.to_str().unwrap(),
        "--task", "w3", "--role", "implement", "--tier", "W",
    ], &env_no_h).status.code(), Some(0));

    // 2. Admitted read-only units marked in_progress are not counted as implementers,
    //    while active implementers cannot be downgraded via a read-only admit.
    let repo_ro = tmp.path().join("repo_ro");
    init_hermetic_repo(&repo_ro);
    let plan_ro = meta.join("plan_ro.json");
    write_json(&plan_ro, &plan_cards(&[
        ("r1", "ready", &[], None),
        ("r2", "ready", &[], None),
        ("w1", "in_progress", &[], None),
        ("w2", "ready", &[], None),
        ("w3", "ready", &[], None),
    ]));
    assert_eq!(run(&repo_ro, &[
        "unit", "admit", "--plan", plan_ro.to_str().unwrap(),
        "--task", "r1", "--role", "research", "--tier", "R",
    ], &env_no_h).status.code(), Some(0));
    assert_eq!(run(&repo_ro, &[
        "unit", "admit", "--plan", plan_ro.to_str().unwrap(),
        "--task", "r2", "--role", "docs", "--tier", "R", "--no-receipt",
    ], &env_no_h).status.code(), Some(0));

    write_json(&plan_ro, &plan_cards(&[
        ("r1", "in_progress", &[], None),
        ("r2", "in_progress", &[], None),
        ("w1", "in_progress", &[], None),
        ("w2", "ready", &[], None),
        ("w3", "ready", &[], None),
    ]));
    let adm_impl_w2 = run(&repo_ro, &[
        "unit", "admit", "--plan", plan_ro.to_str().unwrap(),
        "--task", "w2", "--role", "implement", "--tier", "W", "--json",
    ], &env_no_h);
    assert_eq!(adm_impl_w2.status.code(), Some(0), "read-only in_progress units must not inflate implementer wave: {}", String::from_utf8_lossy(&adm_impl_w2.stdout));
    let w2_json: Value = serde_json::from_slice(&adm_impl_w2.stdout).unwrap();
    assert_eq!(w2_json["wave_worker_ids"], json!(["w1", "w2"]));
    assert_eq!(w2_json["require_review_on_evaluate"], false);

    // Attempting to downgrade ready-but-reserved implementer w2 via valid read-only admissions must NOT
    // overwrite its mutating role; once w2 becomes in_progress, re-admitting w2 is denied by PlanContract
    // and a 3rd implementer w3 remains blocked!
    assert_eq!(run(&repo_ro, &[
        "unit", "admit", "--plan", plan_ro.to_str().unwrap(),
        "--task", "w2", "--role", "review", "--tier", "R",
        "--model", "anthropic/model-verifier", "--implementer-model", "openai/model-worker",
    ], &env_no_h).status.code(), Some(0));
    assert_eq!(run(&repo_ro, &[
        "unit", "admit", "--plan", plan_ro.to_str().unwrap(),
        "--task", "w2", "--role", "research", "--tier", "R",
    ], &env_no_h).status.code(), Some(0));
    write_json(&plan_ro, &plan_cards(&[
        ("r1", "in_progress", &[], None),
        ("r2", "in_progress", &[], None),
        ("w1", "in_progress", &[], None),
        ("w2", "in_progress", &[], None),
        ("w3", "ready", &[], None),
    ]));
    assert_eq!(run(&repo_ro, &[
        "unit", "admit", "--plan", plan_ro.to_str().unwrap(),
        "--task", "w2", "--role", "research", "--tier", "R",
    ], &env_no_h).status.code(), Some(1));
    assert_eq!(run(&repo_ro, &[
        "unit", "admit", "--plan", plan_ro.to_str().unwrap(),
        "--task", "w3", "--role", "implement", "--tier", "W",
    ], &env_no_h).status.code(), Some(1));

    // Ordinary unlatched <3 reassignment + read-only non-overwrite + later 0+3 wave consistency & latched immutability:
    let repo_rt_led = tmp.path().join("repo_rt_led");
    init_hermetic_repo(&repo_rt_led);
    let plan_rt_led = meta.join("plan_rt_led.json");
    write_json(&plan_rt_led, &plan_cards_with_verifiers(&[
        ("w1", "ready", &[], None), ("w2", "ready", &[], None), ("w3", "ready", &[], None),
    ], &["v_group1"]));
    assert_eq!(run(&repo_rt_led, &[
        "unit", "admit", "--plan", plan_rt_led.to_str().unwrap(),
        "--task", "w1", "--role", "implement", "--tier", "W", "--runtime", "hermes",
    ], &env_with_h).status.code(), Some(0));
    let w2_first = run(&repo_rt_led, &[
        "unit", "admit", "--plan", plan_rt_led.to_str().unwrap(),
        "--task", "w2", "--role", "implement", "--tier", "W",
        "--model", "openai/old-worker", "--runtime", "codex", "--json",
    ], &env_with_h);
    assert_eq!(w2_first.status.code(), Some(0));
    let w2_rid1 = serde_json::from_slice::<Value>(&w2_first.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();

    // Legitimate reassignment on unlatched <3 wave replaces w2's model/runtime and keeps one reservation for w2.
    let w2_reasgn = run(&repo_rt_led, &[
        "unit", "admit", "--plan", plan_rt_led.to_str().unwrap(),
        "--task", "w2", "--role", "implement", "--tier", "W", "--model", "openai/model-worker", "--json",
    ], &env_with_h);
    assert_eq!(w2_reasgn.status.code(), Some(0));
    let w2_rep2: Value = serde_json::from_slice(&w2_reasgn.stdout).unwrap();
    assert_eq!(w2_rep2["wave_worker_ids"], json!(["w1", "w2"]));
    assert_ne!(w2_rep2["reservation_id"].as_str().unwrap(), w2_rid1);

    // Read-only review admission on w2 must not overwrite w2's active mutating assignment.
    assert_eq!(run(&repo_rt_led, &[
        "unit", "admit", "--plan", plan_rt_led.to_str().unwrap(),
        "--task", "w2", "--role", "review", "--tier", "R",
        "--model", "anthropic/model-verifier", "--implementer-model", "openai/model-worker",
    ], &env_with_h).status.code(), Some(0));

    let (rk_rt, pk_rt) = canonical_repo_plan_keys(&repo_rt_led, &plan_rt_led);
    let lp_rt = ledger_dir.join(format!("{}.jsonl", repo_slug(&repo_rt_led)));
    let pre_wave_models = lookup_prior_admit_models(&read_receipts_strict(&lp_rt).unwrap(), &repo_rt_led, &rk_rt, &pk_rt);
    assert_eq!(pre_wave_models.get("w1"), Some(&(Some("hermes".into()), None)));
    assert_eq!(pre_wave_models.get("w2"), Some(&(Some("model-worker".into()), Some("model-worker".into()))));

    let hist_entries = vec![
        serde_json::from_value(json!({
            "command": "unit-admit", "exit_code": 0, "outcome": "PASS",
            "meta": {"repo_key": rk_rt, "plan_key": pk_rt, "task": "h_bare", "worker_identity": "legacy-model"}
        })).unwrap(),
        serde_json::from_value(json!({
            "command": "unit-admit", "exit_code": 0, "outcome": "PASS",
            "meta": {"repo_key": rk_rt, "plan_key": pk_rt, "task": "h_tag", "worker_identity": "provider/worker:v1"}
        })).unwrap(),
    ];
    let hist_models = lookup_prior_admit_models(&hist_entries, &repo_rt_led, &rk_rt, &pk_rt);
    assert_eq!(hist_models.get("h_bare"), Some(&(Some("legacy-model".into()), Some("legacy-model".into()))));
    assert_eq!(hist_models.get("h_tag"), Some(&(Some("worker:v1".into()), Some("worker:v1".into()))));

    // Forming 0+3 wave enforces consistency against w2's latest reassigned model ("model-worker", rejecting stale "old-worker").
    let board_stale_w2 = meta.join("board_stale_w2.json");
    write_json(&board_stale_w2, &json!({
        "w1": kanban_card("w1", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "w2": kanban_card("w2", "ready", Some("default"), Some("openai/old-worker"), &[], &["v_group1"]),
        "w3": kanban_card("w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "v_group1": kanban_card("v_group1", "todo", Some("reviewer"), Some("anthropic/model-verifier"), &["w1", "w2", "w3"], &[])
    }));
    assert_eq!(run(&repo_rt_led, &[
        "unit", "admit", "--plan", plan_rt_led.to_str().unwrap(),
        "--task", "w3", "--role", "implement", "--tier", "W",
    ], &[
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_stale_w2.to_str().unwrap()),
    ]).status.code(), Some(1));

    let board_rt_led = meta.join("board_rt_led.json");
    write_json(&board_rt_led, &json!({
        "w1": kanban_card("w1", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "w2": kanban_card("w2", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "w3": kanban_card("w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "v_group1": kanban_card("v_group1", "todo", Some("reviewer"), Some("anthropic/model-verifier"), &["w1", "w2", "w3"], &[])
    }));
    let env_rt_board = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_rt_led.to_str().unwrap()),
    ];
    let adm_rt_w3 = run(&repo_rt_led, &[
        "unit", "admit", "--plan", plan_rt_led.to_str().unwrap(),
        "--task", "w3", "--role", "implement", "--tier", "W", "--runtime", "codex", "--json",
    ], &env_rt_board);
    assert_eq!(adm_rt_w3.status.code(), Some(0), "ledger runtime-only w1 & candidate w3 must bind board model: {}", String::from_utf8_lossy(&adm_rt_w3.stdout));
    let post_wave_models = lookup_prior_admit_models(&read_receipts_strict(&lp_rt).unwrap(), &repo_rt_led, &rk_rt, &pk_rt);
    assert_eq!(post_wave_models.get("w1"), Some(&(Some("hermes:model-worker".into()), Some("model-worker".into()))));
    assert_eq!(post_wave_models.get("w2"), Some(&(Some("model-worker".into()), Some("model-worker".into()))));
    assert_eq!(post_wave_models.get("w3"), Some(&(Some("codex:model-worker".into()), Some("model-worker".into()))));

    // Once latched in the 0+3 wave, adding --runtime to model-only w2 or mutating w2/w3 model/runtime is denied.
    assert_eq!(run(&repo_rt_led, &[
        "unit", "admit", "--plan", plan_rt_led.to_str().unwrap(),
        "--task", "w2", "--role", "implement", "--tier", "W", "--runtime", "hermes",
    ], &env_rt_board).status.code(), Some(1));
    assert_eq!(run(&repo_rt_led, &[
        "unit", "admit", "--plan", plan_rt_led.to_str().unwrap(),
        "--task", "w2", "--role", "implement", "--tier", "W", "--model", "openai/other-worker",
    ], &env_rt_board).status.code(), Some(1));
    assert_eq!(run(&repo_rt_led, &[
        "unit", "admit", "--plan", plan_rt_led.to_str().unwrap(),
        "--task", "w3", "--role", "implement", "--tier", "W", "--runtime", "hermes",
    ], &env_rt_board).status.code(), Some(1));

    // 3. Ordinary sequential plan across 4 sequential tasks never triggers 3+ fan-out or review obligations.
    let repo_seq = tmp.path().join("repo_seq");
    init_hermetic_repo(&repo_seq);
    let plan_seq = meta.join("plan_seq.json");
    for step in 0..4usize {
        let mut specs_vec = Vec::new();
        for idx in 0..4usize {
            let tid = match idx { 0 => "s1", 1 => "s2", 2 => "s3", _ => "s4" };
            if idx < step {
                specs_vec.push((tid, "done", &["ok"][..], None));
            } else {
                specs_vec.push((tid, "ready", &[][..], None));
            }
        }
        write_json(&plan_seq, &plan_cards(&specs_vec));
        let cur_tid = specs_vec[step].0;
        let seq_out = run(&repo_seq, &[
            "unit", "admit", "--plan", plan_seq.to_str().unwrap(),
            "--task", cur_tid, "--role", "implement", "--tier", "W", "--json",
        ], &env_no_h);
        assert_eq!(seq_out.status.code(), Some(0));
        let seq_rep: Value = serde_json::from_slice(&seq_out.stdout).unwrap();
        assert_eq!(seq_rep["wave_worker_ids"], json!([cur_tid]));
        assert_eq!(seq_rep["require_review_on_evaluate"], false);
    }
}
