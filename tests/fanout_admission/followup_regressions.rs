use crate::common::{
    birkin_bin, find_python3_abs, init_hermetic_repo, kanban_card, mutate_json, plan_cards,
    plan_cards_with_verifiers, run_birkin_with_policy, setup_fake_hermes_paths,
    setup_fake_hermes_paths_with_python, write_json, write_test_policy,
};
use birkin::contracts::fanout::canonical_repo_plan_keys;
use birkin::fanout_kanban::query_kanban_card;
use birkin::fanout_state::{plan_state_file_path, resolve_fanout_state_dir, FanoutPlanLock};
use birkin::ledger::{git_revision_state, read_receipts};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn cancellation_provenance_observation_failure_remapping_and_board_task_ids() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let meta = tmp.path().join("meta_cancel");
    fs::create_dir_all(&meta).unwrap();
    let (_, no_hermes_path, path_with_hermes) = setup_fake_hermes_paths(tmp.path());
    let ledger_dir = meta.join("ledgers");

    let run = |repo: &Path, args: &[&str], env_v: &[(&str, &str)]| {
        run_birkin_with_policy(repo, &hermes_home, &policy_path, args, None, env_v)
    };

    // N13 & N14 Case 1: Active A + explicitly mapped B ("card_b"), B transitions to "running":
    // observation failure (missing hermes, missing card, broken board) AND plan remapping to a
    // decoy ready card or mutated model_override MUST reject cancellation and block uncovered C!
    let repo_exp = tmp.path().join("repo_exp");
    init_hermetic_repo(&repo_exp);
    let plan_exp = meta.join("plan_exp.json");
    write_json(&plan_exp, &plan_cards(&[
        ("a", "in_progress", &[], Some("card_a")),
        ("b", "ready", &[], Some("card_b")),
        ("c", "ready", &[], Some("card_c")),
    ]));
    let board_exp = meta.join("board_exp.json");
    let board_init = json!({
        "card_a": kanban_card("card_a", "running", Some("default"), Some("openai/model-worker"), &[], &[]),
        "card_b": kanban_card("card_b", "ready", Some("default"), Some("openai/model-worker"), &[], &[]),
        "card_c": kanban_card("card_c", "ready", Some("default"), Some("openai/model-worker"), &[], &[]),
        "decoy_ready": kanban_card("decoy_ready", "ready", Some("default"), Some("openai/model-worker"), &[], &[])
    });
    write_json(&board_exp, &board_init);
    let env_h = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_exp.to_str().unwrap()),
    ];
    let env_nh = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", no_hermes_path.as_str()),
    ];
    let adm_b = run(&repo_exp, &[
        "unit", "admit", "--plan", plan_exp.to_str().unwrap(),
        "--task", "b", "--role", "implement", "--tier", "W", "--json",
    ], &env_h);
    assert_eq!(adm_b.status.code(), Some(0));
    let b_rid = serde_json::from_slice::<Value>(&adm_b.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();

    // B's card is now running; missing Hermes, missing card_b, and corrupt board file must ALL reject cancel!
    let board_b_running = meta.join("board_b_running.json");
    write_json(&board_b_running, &mutate_json(&board_init, |b| b["card_b"]["task"]["status"] = json!("running")));
    let board_b_missing = meta.join("board_b_missing.json");
    write_json(&board_b_missing, &mutate_json(&board_init, |b| { b.as_object_mut().unwrap().remove("card_b"); }));
    let board_corrupt = meta.join("board_corrupt.json");
    fs::write(&board_corrupt, "{not_json").unwrap();
    let board_b_mut_mod = meta.join("board_b_mut_mod.json");
    write_json(&board_b_mut_mod, &mutate_json(&board_init, |b| b["card_b"]["task"]["model_override"] = json!("openai/other-worker")));

    assert_ne!(run(&repo_exp, &["unit", "cancel", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--reservation-id", &b_rid], &env_nh).status.code(), Some(0));
    for bf in [&board_b_running, &board_b_missing, &board_corrupt, &board_b_mut_mod] {
        let e = [("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()), ("PATH", path_with_hermes.as_str()), ("TEST_KANBAN_BOARD_FILE", bf.to_str().unwrap())];
        assert_ne!(run(&repo_exp, &["unit", "cancel", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--reservation-id", &b_rid], &e).status.code(), Some(0));
    }

    // N14: Remapping plan.json so task `b` points to `decoy_ready` (or drops kanban_card_id) while `card_b` is running
    // MUST reject BOTH `re-admit b` AND `cancel b`, and keep uncovered `c` blocked!
    let e_run = [("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()), ("PATH", path_with_hermes.as_str()), ("TEST_KANBAN_BOARD_FILE", board_b_running.to_str().unwrap())];
    for remapped in [Some("decoy_ready"), None] {
        write_json(&plan_exp, &plan_cards(&[
            ("a", "in_progress", &[], Some("card_a")),
            ("b", "ready", &[], remapped),
            ("c", "ready", &[], Some("card_c")),
        ]));
        for env_try in [&e_run[..], &env_h[..], &env_nh[..]] {
            assert_ne!(run(&repo_exp, &["unit", "admit", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--role", "implement", "--tier", "W"], env_try).status.code(), Some(0));
            assert_ne!(run(&repo_exp, &["unit", "cancel", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--reservation-id", &b_rid], env_try).status.code(), Some(0));
        }
        assert_eq!(run(&repo_exp, &["unit", "admit", "--plan", plan_exp.to_str().unwrap(), "--task", "c", "--role", "implement", "--tier", "W"], &e_run).status.code(), Some(1));
    }
    // Even when `b` keeps `Some("card_b")` and is re-admitted while `card_b` is running (or when board lookup fails),
    // the resulting retry token preserves `card_b` + `board_bound` + bound model, so cancel while `card_b` is running fails and uncovered `c` fails!
    write_json(&plan_exp, &plan_cards(&[
        ("a", "in_progress", &[], Some("card_a")),
        ("b", "ready", &[], Some("card_b")),
        ("c", "ready", &[], Some("card_c")),
    ]));
    let retry_run = run(&repo_exp, &["unit", "admit", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--role", "implement", "--tier", "W", "--json"], &e_run);
    assert_eq!(retry_run.status.code(), Some(0));
    let b_rid2 = serde_json::from_slice::<Value>(&retry_run.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();
    assert_ne!(run(&repo_exp, &["unit", "cancel", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--reservation-id", &b_rid2], &e_run).status.code(), Some(0));
    let retry_no_h = run(&repo_exp, &["unit", "admit", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--role", "implement", "--tier", "W", "--json"], &env_nh);
    assert_eq!(retry_no_h.status.code(), Some(0));
    let b_rid3 = serde_json::from_slice::<Value>(&retry_no_h.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();
    assert_ne!(run(&repo_exp, &["unit", "cancel", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--reservation-id", &b_rid3], &e_run).status.code(), Some(0));
    assert_ne!(run(&repo_exp, &["unit", "cancel", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--reservation-id", &b_rid3], &env_nh).status.code(), Some(0));
    assert_eq!(run(&repo_exp, &["unit", "admit", "--plan", plan_exp.to_str().unwrap(), "--task", "c", "--role", "implement", "--tier", "W"], &e_run).status.code(), Some(1));
    // Valid ready cancellation on original `card_b` succeeds, and genuine unlatched local model replacement still works!
    assert_eq!(run(&repo_exp, &["unit", "cancel", "--plan", plan_exp.to_str().unwrap(), "--task", "b", "--reservation-id", &b_rid3], &env_h).status.code(), Some(0));
    let repo_loc = tmp.path().join("repo_local_replace");
    init_hermetic_repo(&repo_loc);
    let plan_loc = meta.join("plan_loc.json");
    write_json(&plan_loc, &plan_cards(&[("loc_u1", "ready", &[], None)]));
    assert_eq!(run(&repo_loc, &["unit", "admit", "--plan", plan_loc.to_str().unwrap(), "--task", "loc_u1", "--role", "implement", "--tier", "W", "--model", "openai/local-v1"], &env_nh).status.code(), Some(0));
    let loc_r2 = run(&repo_loc, &["unit", "admit", "--plan", plan_loc.to_str().unwrap(), "--task", "loc_u1", "--role", "implement", "--tier", "W", "--model", "openai/local-v2", "--json"], &env_nh);
    assert_eq!(loc_r2.status.code(), Some(0));
    let loc_rid = serde_json::from_slice::<Value>(&loc_r2.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();
    assert_eq!(run(&repo_loc, &["unit", "cancel", "--plan", plan_loc.to_str().unwrap(), "--task", "loc_u1", "--reservation-id", &loc_rid], &env_nh).status.code(), Some(0));

    // N13 & N14 Case 2: Task ID is ITSELF a board card (no `kanban_card_id`), sticky across retry without Hermes,
    // failed query at admit never classified as local, and older pre-provenance state handled conservatively!
    let repo_imp = tmp.path().join("repo_imp");
    init_hermetic_repo(&repo_imp);
    let plan_imp = meta.join("plan_imp.json");
    write_json(&plan_imp, &plan_cards(&[
        ("a_card", "in_progress", &[], None),
        ("b_card", "ready", &[], None),
        ("c_card", "ready", &[], None),
    ]));
    let board_imp_p = meta.join("board_imp.json");
    write_json(&board_imp_p, &json!({
        "a_card": kanban_card("a_card", "running", Some("default"), Some("openai/model-worker"), &[], &[]),
        "b_card": kanban_card("b_card", "ready", Some("default"), Some("openai/model-worker"), &[], &[])
    }));
    let env_imp = [("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()), ("PATH", path_with_hermes.as_str()), ("TEST_KANBAN_BOARD_FILE", board_imp_p.to_str().unwrap())];
    assert_eq!(run(&repo_imp, &["unit", "admit", "--plan", plan_imp.to_str().unwrap(), "--task", "b_card", "--role", "implement", "--tier", "W"], &env_imp).status.code(), Some(0));
    // Retry without Hermes must NOT launder sticky board_provenance to local!
    let retry_imp = run(&repo_imp, &["unit", "admit", "--plan", plan_imp.to_str().unwrap(), "--task", "b_card", "--role", "implement", "--tier", "W", "--json"], &env_nh);
    assert_eq!(retry_imp.status.code(), Some(0));
    let b_imp_rid = serde_json::from_slice::<Value>(&retry_imp.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();
    assert_ne!(run(&repo_imp, &["unit", "cancel", "--plan", plan_imp.to_str().unwrap(), "--task", "b_card", "--reservation-id", &b_imp_rid], &env_nh).status.code(), Some(0));
    assert_eq!(run(&repo_imp, &["unit", "admit", "--plan", plan_imp.to_str().unwrap(), "--task", "c_card", "--role", "implement", "--tier", "W"], &env_nh).status.code(), Some(1));

    // Failed query during admit when Hermes IS on PATH (`c_card` absent from board_imp.json) must NOT classify `c_card` as local!
    assert_eq!(run(&repo_imp, &["unit", "cancel", "--plan", plan_imp.to_str().unwrap(), "--task", "b_card", "--reservation-id", &b_imp_rid], &env_imp).status.code(), Some(0));
    let adm_c_failed_q = run(&repo_imp, &["unit", "admit", "--plan", plan_imp.to_str().unwrap(), "--task", "c_card", "--role", "implement", "--tier", "W", "--json"], &env_imp);
    assert_eq!(adm_c_failed_q.status.code(), Some(0));
    let c_rid = serde_json::from_slice::<Value>(&adm_c_failed_q.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();
    assert_ne!(run(&repo_imp, &["unit", "cancel", "--plan", plan_imp.to_str().unwrap(), "--task", "c_card", "--reservation-id", &c_rid], &env_nh).status.code(), Some(0));

    // Older pre-provenance state (strip `board_provenance` from state JSON and test conservative board requirement):
    let repo_old = tmp.path().join("repo_old_state");
    init_hermetic_repo(&repo_old);
    let plan_old = meta.join("plan_old.json");
    write_json(&plan_old, &plan_cards(&[("b_card", "ready", &[], None)]));
    let adm_old = run(&repo_old, &["unit", "admit", "--plan", plan_old.to_str().unwrap(), "--task", "b_card", "--role", "implement", "--tier", "W", "--no-receipt", "--json"], &env_nh);
    assert_eq!(adm_old.status.code(), Some(0));
    let old_rid = serde_json::from_slice::<Value>(&adm_old.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();
    let (rk_old, pk_old) = canonical_repo_plan_keys(&repo_old, &plan_old);
    let sf_old = plan_state_file_path(&repo_old, &rk_old, &pk_old).unwrap();
    let mut raw_st: Value = serde_json::from_str(&fs::read_to_string(&sf_old).unwrap()).unwrap();
    raw_st["reservations"]["b_card"].as_object_mut().unwrap().remove("board_provenance");
    fs::write(&sf_old, serde_json::to_string_pretty(&raw_st).unwrap()).unwrap();
    fs::remove_file(birkin::fanout_state::obligation_journal_path(&repo_old).unwrap()).unwrap();
    assert_ne!(run(&repo_old, &["unit", "cancel", "--plan", plan_old.to_str().unwrap(), "--task", "b_card", "--reservation-id", &old_rid], &env_nh).status.code(), Some(0));
    assert_eq!(run(&repo_old, &["unit", "cancel", "--plan", plan_old.to_str().unwrap(), "--task", "b_card", "--reservation-id", &old_rid], &env_imp).status.code(), Some(0));
}

#[test]
fn canonical_plan_symlink_swap_post_snapshot_digest_contention_and_trusted_policy_model() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let meta = tmp.path().join("meta_sym");
    fs::create_dir_all(&meta).unwrap();
    let (_, no_hermes_path, path_with_hermes) = setup_fake_hermes_paths(tmp.path());
    let ledger_dir = meta.join("ledgers");

    let repo = tmp.path().join("repo_sym");
    init_hermetic_repo(&repo);
    fs::write(repo.join("src/work.txt"), "v1\n").unwrap();
    let td = git_revision_state(&repo, None).tree_digest.unwrap();

    // N10 & A14: Stable external symlink alias shares canonical binding; swapped external plan symlink
    // to a clean plan with identical task IDs during evaluate or admit fails closed (exit 5, zero receipt)!
    let plan_latched = meta.join("plan_latched.json");
    let plan_clean_same_ids = meta.join("plan_clean_same_ids.json");
    write_json(&plan_latched, &plan_cards_with_verifiers(&[
        ("w1", "in_progress", &[], None), ("w2", "in_progress", &[], None), ("w3", "ready", &[], None),
    ], &["v1"]));
    write_json(&plan_clean_same_ids, &plan_cards(&[
        ("w1", "ready", &[], None), ("w2", "ready", &[], None), ("w3", "ready", &[], None),
    ]));
    let board_p = meta.join("board_sym.json");
    write_json(&board_p, &json!({
        "w1": kanban_card("w1", "running", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w2": kanban_card("w2", "running", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w3": kanban_card("w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "v1": kanban_card("v1", "todo", Some("reviewer"), Some("anthropic/model-verifier"), &["w1", "w2", "w3"], &[])
    }));
    let env_h = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_p.to_str().unwrap()),
    ];
    let stable_alias = meta.join("stable_alias.json");
    std::os::unix::fs::symlink(&plan_latched, &stable_alias).unwrap();
    assert_eq!(run_birkin_with_policy(&repo, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_latched.to_str().unwrap(), "--task", "w3", "--role", "implement", "--tier", "W",
    ], None, &env_h).status.code(), Some(0));

    let checks_swap = meta.join("checks_swap.json");
    let swap_link = meta.join("swap_link.json");
    std::os::unix::fs::symlink(&plan_latched, &swap_link).unwrap();
    // During check replay inside `unit evaluate`, repoint `swap_link.json` to `plan_clean_same_ids.json`!
    fs::write(&checks_swap, format!(
        r#"{{"checks":[{{"id":"swap-check","kind":"measured_command","command":"ln -sf '{}' '{}' && grep -q v1 src/work.txt","pass_condition":"exit_code == 0","boundary":"src/work.txt"}}]}}"#,
        plan_clean_same_ids.display(), swap_link.display()
    )).unwrap();
    let h_w1 = meta.join("h_w1.json");
    write_json(&h_w1, &json!({
        "task_id": "w1", "claimed_status": "pass", "claimed_tree_digest": td,
        "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "swap-check", "exit_code": 0}]
    }));
    let count_recs = || -> usize {
        let Ok(rd) = fs::read_dir(&ledger_dir) else {
            return 0;
        };
        rd.filter_map(Result::ok)
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("jsonl"))
            .map(|e| read_receipts(&e.path()).len())
            .sum()
    };
    let before_swap = count_recs();
    let swap_ev = run_birkin_with_policy(&repo, &hermes_home, &policy_path, &[
        "unit", "evaluate", "--plan", swap_link.to_str().unwrap(), "--task", "w1",
        "--handoff", h_w1.to_str().unwrap(), "--checks", checks_swap.to_str().unwrap(), "--no-record-history",
    ], None, &env_h);
    assert_eq!(swap_ev.status.code(), Some(5), "N10 swapped external plan symlink during evaluate must exit 5");
    assert_eq!(count_recs(), before_swap, "swapped plan symlink must write no receipt");

    // Stable alias shares obligation & review receipt with canonical plan_latched!
    let checks_ok = meta.join("checks_ok.json");
    fs::write(&checks_ok, r#"{"checks":[{"id":"verify-v1","kind":"measured_command","command":"grep -q v1 src/work.txt","pass_condition":"exit_code == 0","boundary":"src/work.txt"}]}"#).unwrap();
    let h_ok = meta.join("h_ok.json");
    write_json(&h_ok, &json!({
        "task_id": "w1", "claimed_status": "pass", "claimed_tree_digest": td,
        "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]
    }));
    assert_eq!(run_birkin_with_policy(&repo, &hermes_home, &policy_path, &[
        "unit", "evaluate", "--plan", stable_alias.to_str().unwrap(), "--task", "w1",
        "--handoff", h_ok.to_str().unwrap(), "--checks", checks_ok.to_str().unwrap(), "--no-record-history",
    ], None, &env_h).status.code(), Some(1));
    let rev_alias = meta.join("rev_alias.json");
    write_json(&rev_alias, &json!({"canonical_review_items": [], "plan": stable_alias.to_str().unwrap(), "task": "w1", "reviewer_identity": "anthropic/model-verifier"}));
    assert_eq!(run_birkin_with_policy(&repo, &hermes_home, &policy_path, &[
        "review-closure", "verify", rev_alias.to_str().unwrap(),
    ], None, &env_h).status.code(), Some(0));
    assert_eq!(run_birkin_with_policy(&repo, &hermes_home, &policy_path, &[
        "unit", "evaluate", "--plan", plan_latched.to_str().unwrap(), "--task", "w1",
        "--handoff", h_ok.to_str().unwrap(), "--checks", checks_ok.to_str().unwrap(), "--no-record-history",
    ], None, &env_h).status.code(), Some(0));

    // N11: Post-snapshot tree digest recheck after FanoutPlanLock contention!
    // Wrap `git` so the 6th git call (after post-replay git_revision_state + collect_git_changed_paths)
    // writes a deterministic checkpoint marker while the parent test thread holds FanoutPlanLock!
    let git_wrap_dir = tmp.path().join("git_wrap");
    fs::create_dir_all(&git_wrap_dir).unwrap();
    let real_git = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join("git")).find(|p| p.is_file()).expect("git");
    let git_wrap = git_wrap_dir.join("git");
    fs::write(&git_wrap, format!(
        "#!/bin/sh\n'{}' \"$@\"\nrc=$?\nif [ -n \"$TEST_GIT_COUNTER_FILE\" ]; then\n  c=$(cat \"$TEST_GIT_COUNTER_FILE\" 2>/dev/null || echo 0)\n  c=$((c + 1))\n  echo \"$c\" > \"$TEST_GIT_COUNTER_FILE\"\n  if [ \"$c\" -ge 6 ] && [ -n \"$TEST_POST_REPLAY_MARKER\" ]; then\n    echo done > \"$TEST_POST_REPLAY_MARKER\"\n  fi\nfi\nexit $rc\n",
        real_git.display()
    )).unwrap();
    fs::set_permissions(&git_wrap, fs::Permissions::from_mode(0o755)).unwrap();
    let path_git_wrap = format!("{}:{no_hermes_path}", git_wrap_dir.display());
    let (rk, pk_clean) = canonical_repo_plan_keys(&repo, &plan_clean_same_ids);

    for mutate_during_wait in [false, true] {
        fs::write(repo.join("src/work.txt"), "v1\n").unwrap();
        let td_cur = git_revision_state(&repo, None).tree_digest.unwrap();
        write_json(&h_ok, &json!({
            "task_id": "w1", "claimed_status": "pass", "claimed_tree_digest": td_cur,
            "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]
        }));
        let cnt_f = meta.join(format!("git_cnt_{mutate_during_wait}"));
        let mrk_f = meta.join(format!("post_rep_{mutate_during_wait}"));
        let held_lock = FanoutPlanLock::acquire(&repo, &rk, &pk_clean).unwrap();
        let out = thread::scope(|s| {
            let child_h = s.spawn(|| {
                run_birkin_with_policy(&repo, &hermes_home, &policy_path, &[
                    "unit", "evaluate", "--plan", plan_clean_same_ids.to_str().unwrap(), "--task", "w1",
                    "--handoff", h_ok.to_str().unwrap(), "--checks", checks_ok.to_str().unwrap(),
                    "--no-record-history", "--json",
                ], None, &[
                    ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
                    ("PATH", path_git_wrap.as_str()),
                    ("TEST_GIT_COUNTER_FILE", cnt_f.to_str().unwrap()),
                    ("TEST_POST_REPLAY_MARKER", mrk_f.to_str().unwrap()),
                ])
            });
            let t0 = Instant::now();
            while !mrk_f.exists() {
                assert!(t0.elapsed() < Duration::from_secs(5), "timed out waiting for post-replay checkpoint");
                thread::yield_now();
            }
            if mutate_during_wait {
                fs::write(repo.join("src/work.txt"), "v1\nmutated_while_waiting_for_lock\n").unwrap();
            }
            drop(held_lock);
            child_h.join().unwrap()
        });
        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        if !mutate_during_wait {
            assert_eq!(out.status.code(), Some(0), "N11 unchanged-tree contention must succeed: {rep}");
            assert_eq!(rep["admitted"], true);
        } else {
            assert_eq!(out.status.code(), Some(1), "N11 mutated tree during lock wait must fail: {rep}");
            assert_eq!(rep["kernel_request"]["evidence_bound_to_tree"], false);
            assert_eq!(rep["kernel_request"]["checks_replayed_by_orchestrator"], false);
        }
    }

    // A8: Resolve candidate model from trusted Kanban evidence before dispatch policy & certify same identity!
    let repo_a8 = tmp.path().join("repo_a8");
    init_hermetic_repo(&repo_a8);
    let plan_a8 = meta.join("plan_a8.json");
    write_json(&plan_a8, &plan_cards(&[("w_allow", "ready", &[], None), ("w_deny", "ready", &[], None), ("w_unpin", "ready", &[], None)]));
    let board_a8 = meta.join("board_a8.json");
    write_json(&board_a8, &json!({
        "w_allow": kanban_card("w_allow", "ready", Some("default"), Some("openai/model-worker"), &[], &[]),
        "w_deny": kanban_card("w_deny", "ready", Some("default"), Some("anthropic/claude-opus-4"), &[], &[]),
        "w_unpin": kanban_card("w_unpin", "ready", Some("default"), Some("default"), &[], &[])
    }));
    let env_a8 = [
        ("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()),
        ("PATH", path_with_hermes.as_str()),
        ("TEST_KANBAN_BOARD_FILE", board_a8.to_str().unwrap()),
    ];
    // Allowed pinned worker with --model omitted + --forbidden-model *opus* + --certify PASSES!
    let a8_ok = run_birkin_with_policy(&repo_a8, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_a8.to_str().unwrap(), "--task", "w_allow",
        "--role", "implement", "--tier", "W", "--forbidden-model", "*opus*", "--certify", "--json",
    ], None, &env_a8);
    assert_eq!(a8_ok.status.code(), Some(0), "A8 pinned allowed worker must pass without --model: {}", String::from_utf8_lossy(&a8_ok.stdout));
    // Matching forbidden pattern (--model omitted), conflicting supplied --model, and unavailable pinned identity ALL fail closed!
    for bad_args in [
        &["unit", "admit", "--plan", plan_a8.to_str().unwrap(), "--task", "w_deny", "--role", "implement", "--tier", "W", "--forbidden-model", "*opus*"][..],
        &["unit", "admit", "--plan", plan_a8.to_str().unwrap(), "--task", "w_deny", "--role", "implement", "--tier", "W", "--forbidden-model", "*opus*", "--model", "openai/model-worker"][..],
        &["unit", "admit", "--plan", plan_a8.to_str().unwrap(), "--task", "w_allow", "--role", "implement", "--tier", "W", "--forbidden-model", "*opus*", "--model", "openai/conflicting-model"][..],
        &["unit", "admit", "--plan", plan_a8.to_str().unwrap(), "--task", "w_unpin", "--role", "implement", "--tier", "W", "--forbidden-model", "*opus*"][..],
    ] {
        assert_eq!(run_birkin_with_policy(&repo_a8, &hermes_home, &policy_path, bad_args, None, &env_a8).status.code(), Some(1), "A8 expected denial for {bad_args:?}");
    }
}

#[test]
fn fake_hermes_apostrophe_python_timeout_and_post_lock_cross_process_contention() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());

    // A6 & A7: Python path containing spaces and an apostrophe, verifying BOTH sub-second timeout
    // diagnostics AND fast JSON success through the exact same `fake_hermes` executable!
    let weird_py_dir = tmp.path().join("py dir with 'apostrophe' & spaces");
    fs::create_dir_all(&weird_py_dir).unwrap();
    let weird_py = weird_py_dir.join("python3");
    std::os::unix::fs::symlink(find_python3_abs(), &weird_py).unwrap();
    let (fake_hermes, _, path_with_weird_hermes) = setup_fake_hermes_paths_with_python(tmp.path(), &weird_py);

    let t0 = Instant::now();
    let to_err = query_kanban_card("card_slow", &fake_hermes, tmp.path(), t0 + Duration::from_millis(130))
        .expect_err("card_slow must time out");
    assert!(to_err.contains("timed out after"), "A7 expected timeout diagnostic, got: {to_err}");
    assert!(t0.elapsed() < Duration::from_millis(900));

    let fast_card = query_kanban_card("card_fast", &fake_hermes, tmp.path(), Instant::now() + Duration::from_secs(3))
        .expect("A6/A7 card_fast must succeed through the exact same fake_hermes executable");
    assert_eq!(fast_card.id, "card_fast");
    assert_eq!(fast_card.canonical_model.as_deref(), Some("model-worker"));

    // T1: Deterministic cross-process contention at a checkpoint AFTER Process 1 holds FanoutPlanLock,
    // proving Process 2 has entered handle_unit_admit right before FanoutPlanLock::acquire via OS FIFO
    // before releasing Process 1 (zero arbitrary sleeps as proof of contention).
    let repo_t1 = tmp.path().join("repo_t1");
    init_hermetic_repo(&repo_t1);
    let meta = tmp.path().join("meta_t1");
    fs::create_dir_all(&meta).unwrap();
    let plan_t1 = meta.join("plan_t1.json");
    write_json(&plan_t1, &plan_cards(&[
        ("w1", "in_progress", &[], None),
        ("w2", "ready", &[], None),
        ("w3", "ready", &[], None),
    ]));
    let board_t1 = meta.join("board_t1.json");
    write_json(&board_t1, &json!({
        "w1": kanban_card("w1", "running", Some("default"), Some("openai/model-worker"), &[], &[]),
        "w2": kanban_card("w2", "ready", Some("default"), Some("openai/model-worker"), &[], &[]),
        "w3": kanban_card("w3", "ready", Some("default"), Some("openai/model-worker"), &[], &[])
    }));
    let hold_ready = meta.join("p1_hold_ready");
    let hold_release = meta.join("p1_release");
    let fifo_policy = meta.join("p2_policy.fifo");
    let c_fifo = std::ffi::CString::new(fifo_policy.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0, "mkfifo failed");

    let ledger_t1 = meta.join("ledger_t1");
    let p1 = Command::new(birkin_bin())
        .current_dir(&repo_t1)
        .args(["unit", "admit", "--plan", plan_t1.to_str().unwrap(), "--task", "w2", "--role", "implement", "--tier", "W", "--json"])
        .env("HERMES_HOME", &hermes_home)
        .env("BIRKIN_POLICY_PATH", &policy_path)
        .env("BIRKIN_LEDGER_DIR", &ledger_t1)
        .env("PATH", &path_with_weird_hermes)
        .env("TEST_KANBAN_BOARD_FILE", &board_t1)
        .env("TEST_KANBAN_HOLD_READY_FILE", &hold_ready)
        .env("TEST_KANBAN_RELEASE_FILE", &hold_release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let wait_t0 = Instant::now();
    while !hold_ready.exists() {
        assert!(wait_t0.elapsed() < Duration::from_secs(4), "timed out waiting for P1 post-lock checkpoint");
        thread::yield_now();
    }
    let (rk_t1, pk_t1) = canonical_repo_plan_keys(&repo_t1, &plan_t1);
    let stem_t1 = plan_state_file_path(&repo_t1, &rk_t1, &pk_t1).unwrap()
        .file_stem().unwrap().to_string_lossy().into_owned();
    let lock_path_t1 = resolve_fanout_state_dir(&repo_t1).unwrap().join(format!("{stem_t1}.lock"));
    let lock_probe = OpenOptions::new().read(true).write(true).open(&lock_path_t1).unwrap();
    assert!(lock_probe.try_lock().is_err(), "T1 P1 must exclusively hold FanoutPlanLock at checkpoint");

    let mut p2 = Command::new(birkin_bin())
        .current_dir(&repo_t1)
        .args([
            "unit", "admit", "--plan", plan_t1.to_str().unwrap(), "--task", "w3",
            "--role", "implement", "--tier", "W", "--policy", fifo_policy.to_str().unwrap(), "--json",
        ])
        .env("HERMES_HOME", &hermes_home)
        .env("BIRKIN_POLICY_PATH", &policy_path)
        .env("BIRKIN_LEDGER_DIR", &ledger_t1)
        .env("PATH", &path_with_weird_hermes)
        .env("TEST_KANBAN_BOARD_FILE", &board_t1)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Opening the FIFO for write blocks in the kernel until P2 opens `--policy` inside handle_unit_admit
    // immediately prior to `FanoutPlanLock::acquire`!
    let policy_bytes = fs::read(&policy_path).unwrap();
    let mut fifo_w = OpenOptions::new().write(true).open(&fifo_policy).unwrap();
    fifo_w.write_all(&policy_bytes).unwrap();
    drop(fifo_w);

    assert!(lock_probe.try_lock().is_err(), "T1 P1 must still hold FanoutPlanLock while P2 contends");
    assert!(p2.try_wait().unwrap().is_none(), "T1 P2 must remain blocked before P1 releases FanoutPlanLock");

    fs::write(&hold_release, "release").unwrap();
    let out1 = p1.wait_with_output().unwrap();
    let out2 = p2.wait_with_output().unwrap();
    assert_eq!(out1.status.code(), Some(0), "P1 wave=2 must pass: {}", String::from_utf8_lossy(&out1.stdout));
    assert_eq!(out2.status.code(), Some(1), "P2 wave=3 contender must fail after P1 commits: {}", String::from_utf8_lossy(&out2.stdout));
}
