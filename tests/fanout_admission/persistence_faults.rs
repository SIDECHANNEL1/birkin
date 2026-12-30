use crate::common::{
    init_hermetic_repo, kanban_card, plan_cards, plan_cards_with_verifiers,
    run_birkin_with_policy, setup_fake_hermes_paths, write_json, write_test_policy,
};
use birkin::contracts::fanout::canonical_repo_plan_keys;
use birkin::fanout_io::{ParsedKanbanCard, PersistenceIo};
use birkin::fanout_journal::{append_journal_entries, JournalObligationEntry};
use birkin::fanout_kanban::parse_kanban_show_value;
use birkin::fanout_state::{
    obligation_journal_path, plan_state_file_path, read_durable_plan_state_readonly,
    resolve_fanout_state_dir,
};
use birkin::ledger::{
    canonical_spec_sha256, git_revision_state, preflight_ledger_writable, read_receipts_strict,
    receipt_hash, verify_chain,
};
use birkin::project_models::load_project_spec;
use birkin::cli::workflow::{
    handle_review_closure_verify_with_io, handle_unit_admit_with_io, handle_unit_cancel_with_io,
    UnitAdmitArgs, UnitCancelArgs, WorkflowRepoArgs,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FaultStep {
    None,
    ShortJournalWrite,
    JournalSyncFile,
    PostRenameStateDirSync,
    ShortLedgerWrite,
    LedgerDirSync,
    LedgerSyncAndTruncateFail,
    LedgerSyncAndStateRestoreFail,
}

struct FaultInjectingIo {
    fault: FaultStep,
    remaining_shots: AtomicUsize,
    cards: BTreeMap<String, ParsedKanbanCard>,
}

impl FaultInjectingIo {
    fn none(cards: &BTreeMap<String, ParsedKanbanCard>) -> Self {
        Self { fault: FaultStep::None, remaining_shots: AtomicUsize::new(0), cards: cards.clone() }
    }

    /// Inject exactly one primary failure so compensating rollback sync/truncate/restore succeeds.
    fn once(fault: FaultStep, cards: &BTreeMap<String, ParsedKanbanCard>) -> Self {
        Self { fault, remaining_shots: AtomicUsize::new(1), cards: cards.clone() }
    }

    /// Inject persistent failures across both primary commit and compensating rollback.
    fn double(fault: FaultStep, cards: &BTreeMap<String, ParsedKanbanCard>) -> Self {
        Self { fault, remaining_shots: AtomicUsize::new(usize::MAX), cards: cards.clone() }
    }

    fn consume_shot(&self) -> bool {
        let mut cur = self.remaining_shots.load(Ordering::SeqCst);
        while let Some(next) = cur.checked_sub(1) {
            match self.remaining_shots.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }
}

impl PersistenceIo for FaultInjectingIo {
    fn write_bytes(&self, target: &Path, fh: &mut File, buf: &[u8]) -> io::Result<()> {
        let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if self.fault == FaultStep::ShortJournalWrite
            && name == "obligations.journal.jsonl"
            && self.consume_shot()
        {
            let cut = buf.len().min(19);
            fh.write_all(&buf[..cut])?;
            return Err(io::Error::other("injected short journal append"));
        }
        if self.fault == FaultStep::ShortLedgerWrite
            && name.ends_with("fault_ledger.jsonl")
            && self.consume_shot()
        {
            let cut = buf.len().min(23);
            fh.write_all(&buf[..cut])?;
            return Err(io::Error::other("injected short ledger append"));
        }
        fh.write_all(buf)
    }

    fn sync_file(&self, target: &Path, fh: &File) -> io::Result<()> {
        let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if self.fault == FaultStep::JournalSyncFile
            && name == "obligations.journal.jsonl"
            && self.consume_shot()
        {
            return Err(io::Error::other("injected journal sync_all fault"));
        }
        fh.sync_all()
    }

    fn truncate_file(&self, target: &Path, fh: &File, len: u64) -> io::Result<()> {
        let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if self.fault == FaultStep::LedgerSyncAndTruncateFail
            && name.ends_with("_ledger.jsonl")
            && self.consume_shot()
        {
            return Err(io::Error::other("injected ledger rollback truncate failure"));
        }
        fh.set_len(len)
    }

    fn rename_file(&self, from: &Path, to: &Path) -> io::Result<()> {
        let from_name = from.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if self.fault == FaultStep::LedgerSyncAndStateRestoreFail
            && from_name.contains(".rb.")
            && self.consume_shot()
        {
            return Err(io::Error::other("injected state rollback restore rename failure"));
        }
        fs::rename(from, to)
    }

    fn sync_dir(&self, dir: &Path) -> Result<(), String> {
        let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if self.fault == FaultStep::PostRenameStateDirSync && name == "fanout" && self.consume_shot() {
            return Err("injected post-rename state dir sync fault".into());
        }
        if matches!(
            self.fault,
            FaultStep::LedgerDirSync
                | FaultStep::LedgerSyncAndTruncateFail
                | FaultStep::LedgerSyncAndStateRestoreFail
        ) && (name == "fault_ledger_dir" || name == "unc_ledger_dir")
            && self.consume_shot()
        {
            return Err("injected ledger dir sync fault".into());
        }
        birkin::fanout_io::sync_parent_dir(dir)
    }

    fn simulated_kanban_card(&self, card_id: &str) -> Option<Result<ParsedKanbanCard, String>> {
        Some(
            self.cards
                .get(card_id)
                .cloned()
                .ok_or_else(|| format!("simulated card '{card_id}' not found")),
        )
    }
}

fn commit_custom_spec(repo: &Path, name: &str, ledger_path: &Path) {
    fs::write(
        repo.join(".birkin/config.yaml"),
        format!(
            "version: 1\nproject:\n  name: {name}\n  languages: [rust]\ntelemetry:\n  enabled: true\n  ledger_path: '{}'\nworkflow:\n  enabled_contracts: [plan, scope, authority, review_closure]\n",
            ledger_path.display()
        ),
    )
    .unwrap();
    for args in [
        &["add", ".birkin/config.yaml"][..],
        &[
            "-c", "core.hooksPath=.git/unused-hooks",
            "-c", "commit.gpgSign=false",
            "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid",
            "commit", "-m", "configure-custom-ledger",
        ][..],
    ] {
        let out = Command::new("git").current_dir(repo).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    }
}

fn assert_cli_code(out: &std::process::Output, expected: i32, ctx: &str) {
    assert_eq!(
        out.status.code(),
        Some(expected),
        "{ctx} expected exit {expected}, got {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn exclusive_probes_lost_state_recovery_and_fault_injected_rollback_atomicity() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let meta = tmp.path().join("meta_n1");
    let ledger_dir = meta.join("fault_ledger_dir");
    fs::create_dir_all(&ledger_dir).unwrap();
    let (_, no_hermes_path, path_with_hermes) = setup_fake_hermes_paths(tmp.path());

    // A9 & N3: Exclusive probe files never overwrite/delete unowned files; lost state JSON
    // preserves reservations before threshold (2), after valid cancel, and after threshold (3+).
    let repo_n3 = tmp.path().join("repo_n3");
    init_hermetic_repo(&repo_n3);
    let ledger_n3 = ledger_dir.join("n3_ledger.jsonl");
    commit_custom_spec(&repo_n3, "n3", &ledger_n3);
    let (spec_n3, _) = load_project_spec(&repo_n3, None).unwrap();
    let decoy_ledger_probe = ledger_dir.join(format!(".ledger-preflight.{}", std::process::id()));
    fs::write(&decoy_ledger_probe, "unowned_decoy_keep").unwrap();
    let fanout_dir = resolve_fanout_state_dir(&repo_n3).unwrap();
    fs::create_dir_all(&fanout_dir).unwrap();
    let plan_n3_pre = meta.join("plan_n3_pre.json");
    write_json(&plan_n3_pre, &plan_cards(&[
        ("w1", "ready", &[], None), ("w2", "ready", &[], None),
        ("w3", "ready", &[], None), ("w4", "ready", &[], None),
    ]));
    let (rk_n3, pk_n3_pre) = canonical_repo_plan_keys(&repo_n3, &plan_n3_pre);
    let stem_pre = plan_state_file_path(&repo_n3, &rk_n3, &pk_n3_pre).unwrap()
        .file_stem().unwrap().to_string_lossy().into_owned();
    let decoy_state_tmp = fanout_dir.join(format!(".{stem_pre}.tmp.{}", std::process::id()));
    fs::write(&decoy_state_tmp, "unowned_state_decoy").unwrap();
    preflight_ledger_writable(&repo_n3, &spec_n3).unwrap();
    assert_eq!(fs::read_to_string(&decoy_ledger_probe).unwrap(), "unowned_decoy_keep");

    let env_nh = [("PATH", no_hermes_path.as_str())];
    let r1 = run_birkin_with_policy(&repo_n3, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_n3_pre.to_str().unwrap(), "--task", "w1", "--role", "implement", "--tier", "W", "--json",
    ], None, &env_nh);
    assert_cli_code(&r1, 0, "n3 w1 admit");
    let r2 = run_birkin_with_policy(&repo_n3, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_n3_pre.to_str().unwrap(), "--task", "w2", "--role", "implement", "--tier", "W", "--json",
    ], None, &env_nh);
    assert_cli_code(&r2, 0, "n3 w2 admit");
    let w2_rid = serde_json::from_slice::<Value>(&r2.stdout).unwrap()["reservation_id"].as_str().unwrap().to_string();
    assert_eq!(fs::read_to_string(&decoy_state_tmp).unwrap(), "unowned_state_decoy");
    assert_eq!(fs::read_to_string(&decoy_ledger_probe).unwrap(), "unowned_decoy_keep");

    let sf_pre = plan_state_file_path(&repo_n3, &rk_n3, &pk_n3_pre).unwrap();
    fs::remove_file(&sf_pre).unwrap();
    assert_cli_code(&run_birkin_with_policy(&repo_n3, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_n3_pre.to_str().unwrap(), "--task", "w3", "--role", "implement", "--tier", "W",
    ], None, &env_nh), 1, "n3 lost state pre-threshold w3 blocked");
    assert_cli_code(&run_birkin_with_policy(&repo_n3, &hermes_home, &policy_path, &[
        "unit", "cancel", "--plan", plan_n3_pre.to_str().unwrap(), "--task", "w2", "--reservation-id", &w2_rid,
    ], None, &env_nh), 0, "n3 w2 cancel");
    fs::remove_file(&sf_pre).unwrap();
    assert_cli_code(&run_birkin_with_policy(&repo_n3, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_n3_pre.to_str().unwrap(), "--task", "w3", "--role", "implement", "--tier", "W",
    ], None, &env_nh), 0, "n3 w3 admit after w2 cancel");
    assert_cli_code(&run_birkin_with_policy(&repo_n3, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_n3_pre.to_str().unwrap(), "--task", "w4", "--role", "implement", "--tier", "W",
    ], None, &env_nh), 1, "n3 w4 blocked");

    // N3 after threshold (3 admitted ready reservations + journal, delete state JSON -> uncovered 4th worker w4 rejected!):
    let plan_n3_post = meta.join("plan_n3_post.json");
    write_json(&plan_n3_post, &plan_cards_with_verifiers(&[
        ("w1", "ready", &[], None), ("w2", "ready", &[], None),
        ("w3", "ready", &[], None), ("w4", "ready", &[], None),
    ], &["v1"]));
    let board_n3 = meta.join("board_n3.json");
    let board_val = json!({
        "w1": kanban_card("w1", "ready", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w2": kanban_card("w2", "ready", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w3": kanban_card("w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "w4": kanban_card("w4", "ready", Some("default"), Some("openai/model-worker"), &[], &["v1"]),
        "v1": kanban_card("v1", "todo", Some("reviewer"), Some("anthropic/model-verifier"), &["w1", "w2", "w3"], &[])
    });
    write_json(&board_n3, &board_val);
    let env_wh = [("PATH", path_with_hermes.as_str()), ("TEST_KANBAN_BOARD_FILE", board_n3.to_str().unwrap())];
    for tid in ["w1", "w2", "w3"] {
        assert_cli_code(&run_birkin_with_policy(&repo_n3, &hermes_home, &policy_path, &[
            "unit", "admit", "--plan", plan_n3_post.to_str().unwrap(), "--task", tid, "--role", "implement", "--tier", "W",
        ], None, &env_wh), 0, "n3 post-threshold admit");
    }
    let (_, pk_n3_post) = canonical_repo_plan_keys(&repo_n3, &plan_n3_post);
    fs::remove_file(plan_state_file_path(&repo_n3, &rk_n3, &pk_n3_post).unwrap()).unwrap();
    assert_cli_code(&run_birkin_with_policy(&repo_n3, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_n3_post.to_str().unwrap(), "--task", "w4", "--role", "implement", "--tier", "W",
    ], None, &env_wh), 1, "N3 lost state JSON after 3 ready reservations must reject uncovered 4th worker");

    // N1, N4, N9, N12, A12, A13: Recoverable single-shot fault injection (primary fails, compensating rollback
    // syncs cleanly) vs double-fault permanent uncertainty; commit custom spec BEFORE changing src/work.txt!
    let repo_f = tmp.path().join("repo_fault");
    init_hermetic_repo(&repo_f);
    let fault_ledger = ledger_dir.join("fault_ledger.jsonl");
    commit_custom_spec(&repo_f, "fault-demo", &fault_ledger);
    fs::write(repo_f.join("src/work.txt"), "v1\n").unwrap();
    let mut cards = BTreeMap::new();
    for (cid, obj) in board_val.as_object().unwrap() {
        cards.insert(cid.clone(), parse_kanban_show_value(cid, obj).unwrap());
    }
    let plan_f = meta.join("plan_fault.json");
    write_json(&plan_f, &plan_cards_with_verifiers(&[
        ("w1", "ready", &[], None), ("w2", "ready", &[], None),
        ("w3", "ready", &[], None), ("w4", "ready", &[], None),
    ], &["v1"]));
    let plan_sib = meta.join("plan_unaffected.json");
    write_json(&plan_sib, &plan_cards(&[("u1", "ready", &[], None)]));
    let common_f = WorkflowRepoArgs {
        repo: repo_f.clone(), spec: None, surface: "cli".into(), as_json: true,
        no_receipt: false, certify: false, emit_proof: None,
    };
    let mk_admit = |p: &Path, tid: &str| UnitAdmitArgs {
        plan: p.to_path_buf(), task: tid.into(), role: "implement".into(), tier: "W".into(),
        explicit_f: false, model: None, runtime: None, implementer_model: None, implementer_runtime: None,
        forbidden_models: Vec::new(), policy: None, retries: 0, refusal: false, prev_tier: None,
        common: common_f.clone(),
    };

    for fstep in [FaultStep::ShortJournalWrite, FaultStep::JournalSyncFile] {
        let io = FaultInjectingIo::once(fstep, &cards);
        assert_ne!(handle_unit_admit_with_io(mk_admit(&plan_f, "w1"), &io), 0);
    }
    let ok_io = FaultInjectingIo::none(&cards);
    assert_eq!(handle_unit_admit_with_io(mk_admit(&plan_sib, "u1"), &ok_io), 0, "N1 partial failed journal append must not poison unrelated plan");
    for tid in ["w1", "w2", "w3"] {
        assert_eq!(handle_unit_admit_with_io(mk_admit(&plan_f, tid), &ok_io), 0);
    }

    let rev_w1 = meta.join("rev_f_w1.json");
    let rev_w2 = meta.join("rev_f_w2.json");
    write_json(&rev_w1, &json!({"canonical_review_items": [], "plan": plan_f.to_str().unwrap(), "task": "w1", "reviewer_identity": "anthropic/model-verifier"}));
    write_json(&rev_w2, &json!({"canonical_review_items": [], "plan": plan_f.to_str().unwrap(), "task": "w2", "reviewer_identity": "anthropic/model-verifier"}));
    let pre_rev_recs = read_receipts_strict(&fault_ledger).unwrap();
    let one_bad_rev_io = FaultInjectingIo::once(FaultStep::LedgerDirSync, &cards);
    assert_eq!(handle_review_closure_verify_with_io(&rev_w1, None, None, None, &common_f, &one_bad_rev_io), 5);
    assert_eq!(read_receipts_strict(&fault_ledger).unwrap(), pre_rev_recs, "single-fault review rollback must leave exact prior ledger");
    assert_eq!(handle_review_closure_verify_with_io(&rev_w1, None, None, None, &common_f, &ok_io), 0);
    assert_eq!(handle_review_closure_verify_with_io(&rev_w2, None, None, None, &common_f, &ok_io), 0);

    let td_f = git_revision_state(&repo_f, None).tree_digest.unwrap();
    let checks_f = meta.join("checks_f.json");
    fs::write(&checks_f, r#"{"checks":[{"id":"verify-v1","kind":"measured_command","command":"grep -q v1 src/work.txt","pass_condition":"exit_code == 0","boundary":"src/work.txt"}]}"#).unwrap();
    let (h_f1, h_f2, h_u1) = (meta.join("hf1.json"), meta.join("hf2.json"), meta.join("hu1.json"));
    for (hp, tid) in [(&h_f1, "w1"), (&h_f2, "w2"), (&h_u1, "u1")] {
        write_json(hp, &json!({"task_id": tid, "claimed_status": "pass", "claimed_tree_digest": td_f, "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]}));
    }
    let eval_f = |tid: &str, hp: &Path| run_birkin_with_policy(&repo_f, &hermes_home, &policy_path, &[
        "unit", "evaluate", "--plan", plan_f.to_str().unwrap(), "--task", tid,
        "--handoff", hp.to_str().unwrap(), "--checks", checks_f.to_str().unwrap(), "--no-record-history",
    ], None, &env_wh);
    assert_cli_code(&eval_f("w1", &h_f1), 0, "initial valid w1 review evaluation");

    let (rk_f, pk_f) = canonical_repo_plan_keys(&repo_f, &plan_f);
    let jpath_f = obligation_journal_path(&repo_f).unwrap();
    let state_before = read_durable_plan_state_readonly(&repo_f, &rk_f, &pk_f).unwrap();
    for fstep in [FaultStep::PostRenameStateDirSync, FaultStep::ShortLedgerWrite, FaultStep::LedgerDirSync] {
        let recs_before = read_receipts_strict(&fault_ledger).unwrap();
        let j_before = fs::read(&jpath_f).unwrap();
        let io = FaultInjectingIo::once(fstep, &cards);
        assert_eq!(handle_unit_admit_with_io(mk_admit(&plan_f, "w1"), &io), 1, "recoverable single fault must roll back without latching uncertainty");
        let reopened = read_durable_plan_state_readonly(&repo_f, &rk_f, &pk_f).unwrap();
        assert_eq!(reopened.obligations.get("w1"), state_before.obligations.get("w1"), "N12 failed re-admission must not advance review cutoff");
        assert_eq!(reopened.reservations.get("w1"), state_before.reservations.get("w1"));
        assert_eq!(fs::read(&jpath_f).unwrap(), j_before);
        let recs_after = read_receipts_strict(&fault_ledger).unwrap();
        assert!(verify_chain(&recs_after).0 && recs_after == recs_before, "failed attempt must leave exact prior receipt chain");
        assert_cli_code(&eval_f("w1", &h_f1), 0, "A13 prior valid review for w1 must remain valid after failed re-admission");
    }

    let w3_rid = state_before.reservations["w3"].reservation_id.clone();
    for fstep in [FaultStep::PostRenameStateDirSync, FaultStep::ShortLedgerWrite, FaultStep::LedgerDirSync] {
        let recs_before = read_receipts_strict(&fault_ledger).unwrap();
        let j_before = fs::read(&jpath_f).unwrap();
        let io = FaultInjectingIo::once(fstep, &cards);
        assert_eq!(handle_unit_cancel_with_io(UnitCancelArgs {
            plan: plan_f.clone(), task: "w3".into(), reservation_id: w3_rid.clone(), common: common_f.clone(),
        }, &io), 1);
        let reopened = read_durable_plan_state_readonly(&repo_f, &rk_f, &pk_f).unwrap();
        assert!(reopened.reservations.contains_key("w3"), "N9 failed cancellation must not commit reservation removal");
        assert_eq!(fs::read(&jpath_f).unwrap(), j_before);
        let recs_after = read_receipts_strict(&fault_ledger).unwrap();
        assert!(verify_chain(&recs_after).0 && recs_after == recs_before);
    }
    assert_eq!(handle_unit_admit_with_io(mk_admit(&plan_f, "w1"), &ok_io), 0);
    assert_cli_code(&eval_f("w1", &h_f1), 1, "successful re-admission of w1 must advance w1 cutoff");
    assert_cli_code(&eval_f("w2", &h_f2), 0, "sibling w2 review must stay valid");
    assert_eq!(handle_review_closure_verify_with_io(&rev_w1, None, None, None, &common_f, &ok_io), 0);
    assert_cli_code(&eval_f("w1", &h_f1), 0, "fresh valid review for w1 after re-admission evaluates PASS");
    assert_cli_code(&run_birkin_with_policy(&repo_f, &hermes_home, &policy_path, &[
        "unit", "evaluate", "--plan", plan_sib.to_str().unwrap(), "--task", "u1",
        "--handoff", h_u1.to_str().unwrap(), "--checks", checks_f.to_str().unwrap(), "--no-record-history",
    ], None, &env_wh), 0, "unaffected plan_sib in repo_f evaluates PASS");
    assert_eq!(handle_unit_cancel_with_io(UnitCancelArgs {
        plan: plan_f.clone(), task: "w3".into(), reservation_id: w3_rid, common: common_f,
    }, &ok_io), 0);
    assert!(!read_durable_plan_state_readonly(&repo_f, &rk_f, &pk_f).unwrap().reservations.contains_key("w3"));

    // Mixed-version legacy obligation-only journal recovery (old journal without v2 reservation records,
    // state JSON removed): retains obligations, blocks uncovered 4th worker w4, preserves read-only
    // review admission, legitimate cancellation, completed-task retirement, and clean new plans.
    let repo_mix = tmp.path().join("repo_mixed_legacy");
    init_hermetic_repo(&repo_mix);
    let mix_ledger = ledger_dir.join("mix_ledger.jsonl");
    commit_custom_spec(&repo_mix, "mix-demo", &mix_ledger);
    fs::write(repo_mix.join("src/work.txt"), "v1\n").unwrap();
    let plan_mix = meta.join("plan_mixed.json");
    write_json(&plan_mix, &plan_cards_with_verifiers(&[
        ("w1", "ready", &[], None), ("w2", "ready", &[], None), ("w3", "ready", &[], None),
        ("w4", "ready", &[], None), ("rev1", "ready", &[], None),
    ], &["v1"]));
    let (rk_mix, pk_mix) = canonical_repo_plan_keys(&repo_mix, &plan_mix);
    let old_drafts: Vec<JournalObligationEntry> = ["w1", "w2", "w3"]
        .iter()
        .enumerate()
        .map(|(i, tid)| {
            let mut d = JournalObligationEntry::empty_draft(&rk_mix, &pk_mix, tid, (i + 1) as u64);
            d.cutoff_admission_token = Some(format!("legacy-tok-{tid}"));
            d.worker_identity = Some("model-worker".into());
            d.worker_model = Some("model-worker".into());
            d.assigned_verifier_id = Some("v1".into());
            d.assigned_verifier_model = Some("model-verifier".into());
            d
        })
        .collect();
    append_journal_entries(&repo_mix, old_drafts).unwrap();
    let (spec_mix, _) = load_project_spec(&repo_mix, None).unwrap();
    let rev_mix = git_revision_state(&repo_mix, None);
    let mut w3_leg_rec = serde_json::Map::from_iter([
        ("schema_version".into(), json!(1)), ("recorded_at".into(), json!("2026-12-14T00:00:00Z")),
        ("repo".into(), json!(fs::canonicalize(&repo_mix).unwrap().to_string_lossy())),
        ("project".into(), json!("mix-demo")), ("command".into(), json!("unit-admit")),
        ("surface".into(), json!("cli")), ("outcome".into(), json!("PASS")), ("exit_code".into(), json!(0)),
        ("duration_ms".into(), json!(1)), ("git_head".into(), json!(rev_mix.git_head)),
        ("git_dirty".into(), json!(rev_mix.git_dirty)), ("tree_digest".into(), json!(rev_mix.tree_digest)),
        ("spec_sha256".into(), json!(canonical_spec_sha256(&spec_mix))),
        ("finding_count".into(), json!(0)), ("error_count".into(), json!(0)), ("rule_counts".into(), json!({})),
        ("files_checked".into(), json!([])), ("affected_files".into(), json!([])),
        ("meta".into(), json!({
            "repo_key": rk_mix, "plan_key": pk_mix, "task": "w3", "role": "implement",
            "admitted": true, "reservation_id": "res-legacy-w3-000003"
        })),
        ("prev_receipt_sha256".into(), json!("GENESIS")),
    ]);
    w3_leg_rec.insert("receipt_sha256".into(), json!(receipt_hash(&w3_leg_rec)));
    fs::write(&mix_ledger, format!("{}\n", serde_json::to_string(&w3_leg_rec).unwrap())).unwrap();
    assert!(!plan_state_file_path(&repo_mix, &rk_mix, &pk_mix).unwrap().exists());

    assert_cli_code(&run_birkin_with_policy(&repo_mix, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_mix.to_str().unwrap(), "--task", "w4", "--role", "implement", "--tier", "W",
    ], None, &env_wh), 1, "mixed-version uncovered 4th worker rejected");
    let h_mix_w1 = meta.join("h_mix_w1.json");
    write_json(&h_mix_w1, &json!({
        "task_id": "w1", "claimed_status": "pass", "claimed_tree_digest": rev_mix.tree_digest.clone().unwrap(),
        "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]
    }));
    assert_cli_code(&run_birkin_with_policy(&repo_mix, &hermes_home, &policy_path, &[
        "unit", "evaluate", "--plan", plan_mix.to_str().unwrap(), "--task", "w1",
        "--handoff", h_mix_w1.to_str().unwrap(), "--checks", checks_f.to_str().unwrap(), "--no-record-history",
    ], None, &env_wh), 1, "mixed-version w1 obligation enforced");
    assert_cli_code(&run_birkin_with_policy(&repo_mix, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_mix.to_str().unwrap(), "--task", "rev1", "--role", "review",
        "--tier", "R", "--model", "anthropic/model-verifier", "--implementer-model", "openai/model-worker", "--no-receipt",
    ], None, &env_nh), 0, "mixed-version read-only review allowed");
    assert_cli_code(&run_birkin_with_policy(&repo_mix, &hermes_home, &policy_path, &[
        "unit", "cancel", "--plan", plan_mix.to_str().unwrap(), "--task", "w2",
        "--reservation-id", "legacy-journal-unreconciled:w2",
    ], None, &env_wh), 1, "forged legacy sentinel rejected");
    assert_cli_code(&run_birkin_with_policy(&repo_mix, &hermes_home, &policy_path, &[
        "unit", "cancel", "--plan", plan_mix.to_str().unwrap(), "--task", "w3",
        "--reservation-id", "res-legacy-w3-000003",
    ], None, &env_wh), 0, "mixed-version real ledger token cancel");
    write_json(&plan_mix, &plan_cards_with_verifiers(&[
        ("w1", "done", &["verified commit 1"], None),
        ("w2", "done", &["verified commit 2"], None),
        ("w3", "ready", &[], None),
        ("w4", "ready", &[], None),
    ], &["v1"]));
    assert_cli_code(&run_birkin_with_policy(&repo_mix, &hermes_home, &policy_path, &[
        "unit", "admit", "--plan", plan_mix.to_str().unwrap(), "--task", "w4", "--role", "implement", "--tier", "W",
    ], None, &env_wh), 0, "completed tasks retire reservations for w4");
    assert_cli_code(&run_birkin_with_policy(&repo_mix, &hermes_home, &policy_path, &[
        "unit", "evaluate", "--plan", plan_mix.to_str().unwrap(), "--task", "w1",
        "--handoff", h_mix_w1.to_str().unwrap(), "--checks", checks_f.to_str().unwrap(), "--no-record-history",
    ], None, &env_wh), 1, "completed w1 still requires review");

    // Permanent double-fault uncertainty propagation across unit admit AND review-closure verify (N9):
    for (idx, unc_fault) in [
        FaultStep::PostRenameStateDirSync,
        FaultStep::LedgerSyncAndTruncateFail,
        FaultStep::LedgerSyncAndStateRestoreFail,
    ].into_iter().enumerate() {
        let repo_u = tmp.path().join(format!("repo_unc_{idx}"));
        init_hermetic_repo(&repo_u);
        let unc_dir = meta.join("unc_ledger_dir");
        fs::create_dir_all(&unc_dir).unwrap();
        let unc_lp = unc_dir.join(format!("p{idx}_unc_ledger.jsonl"));
        commit_custom_spec(&repo_u, "unc-demo", &unc_lp);
        let plan_u = meta.join(format!("plan_unc_{idx}.json"));
        write_json(&plan_u, &plan_cards_with_verifiers(&[
            ("w1", "ready", &[], None), ("w2", "ready", &[], None), ("w3", "ready", &[], None),
        ], &["v1"]));
        let common_u = WorkflowRepoArgs {
            repo: repo_u.clone(), spec: None, surface: "cli".into(), as_json: true,
            no_receipt: false, certify: false, emit_proof: None,
        };
        let mk_u = |p: &Path, tid: &str| UnitAdmitArgs {
            plan: p.to_path_buf(), task: tid.into(), role: "implement".into(), tier: "W".into(),
            explicit_f: false, model: None, runtime: None, implementer_model: None, implementer_runtime: None,
            forbidden_models: Vec::new(), policy: None, retries: 0, refusal: false, prev_tier: None,
            common: common_u.clone(),
        };
        for tid in ["w1", "w2", "w3"] {
            assert_eq!(handle_unit_admit_with_io(mk_u(&plan_u, tid), &ok_io), 0);
        }
        let jpath_u = obligation_journal_path(&repo_u).unwrap();
        let j_before = fs::read(&jpath_u).unwrap();
        let l_before = fs::read(&unc_lp).unwrap();
        let unc_io = FaultInjectingIo::double(unc_fault, &cards);
        assert_eq!(handle_unit_admit_with_io(mk_u(&plan_u, "w1"), &unc_io), 5, "double-fault rollback uncertainty must return exit 5");
        assert!(fs::read(&jpath_u).unwrap().starts_with(&j_before) && fs::read(&unc_lp).unwrap().starts_with(&l_before));
        let (rk_u, pk_u) = canonical_repo_plan_keys(&repo_u, &plan_u);
        assert!(read_durable_plan_state_readonly(&repo_u, &rk_u, &pk_u).is_err());
        assert_eq!(handle_unit_admit_with_io(mk_u(&plan_u, "w2"), &ok_io), 5);
        assert_eq!(handle_unit_admit_with_io(mk_u(&plan_sib, "u1"), &ok_io), 0, "unrelated plan in repo_u stays usable");
    }

    // N9 review-closure double fault: valid PASS line appended, sync fails + compensating truncate fails ->
    // latches plan uncertainty so reopening via `unit evaluate` fails closed (exit 5, never satisfied),
    // while prior valid reviews when rollback succeeds and unaffected plans stay usable!
    let repo_ru = tmp.path().join("repo_rev_unc");
    init_hermetic_repo(&repo_ru);
    let unc_dir = meta.join("unc_ledger_dir");
    let ru_lp = unc_dir.join("rev_unc_ledger.jsonl");
    commit_custom_spec(&repo_ru, "rev-unc-demo", &ru_lp);
    fs::write(repo_ru.join("src/work.txt"), "v1\n").unwrap();
    let td_ru = git_revision_state(&repo_ru, None).tree_digest.unwrap();
    let plan_ru = meta.join("plan_rev_unc.json");
    write_json(&plan_ru, &plan_cards_with_verifiers(&[
        ("w1", "ready", &[], None), ("w2", "ready", &[], None), ("w3", "ready", &[], None),
    ], &["v1"]));
    let common_ru = WorkflowRepoArgs {
        repo: repo_ru.clone(), spec: None, surface: "cli".into(), as_json: true,
        no_receipt: false, certify: false, emit_proof: None,
    };
    for (p, tid) in [(&plan_sib, "u1"), (&plan_ru, "w1"), (&plan_ru, "w2"), (&plan_ru, "w3")] {
        assert_eq!(handle_unit_admit_with_io(UnitAdmitArgs {
            plan: p.to_path_buf(), task: tid.into(), role: "implement".into(), tier: "W".into(),
            explicit_f: false, model: None, runtime: None, implementer_model: None, implementer_runtime: None,
            forbidden_models: Vec::new(), policy: None, retries: 0, refusal: false, prev_tier: None,
            common: common_ru.clone(),
        }, &ok_io), 0);
    }
    let (rev_ru_w1, rev_ru_w2, rev_ru_w3) = (meta.join("rev_ru_w1.json"), meta.join("rev_ru_w2.json"), meta.join("rev_ru_w3.json"));
    write_json(&rev_ru_w1, &json!({"canonical_review_items": [], "plan": plan_ru.to_str().unwrap(), "task": "w1", "reviewer_identity": "anthropic/model-verifier"}));
    write_json(&rev_ru_w2, &json!({"canonical_review_items": [], "plan": plan_ru.to_str().unwrap(), "task": "w2", "reviewer_identity": "anthropic/model-verifier"}));
    write_json(&rev_ru_w3, &json!({"canonical_review_items": [], "plan": plan_ru.to_str().unwrap(), "task": "w3", "reviewer_identity": "anthropic/model-verifier"}));
    assert_eq!(handle_review_closure_verify_with_io(&rev_ru_w2, None, None, None, &common_ru, &ok_io), 0);
    let (h_ru1, h_ru2, h_ru3, h_ru_sib) = (meta.join("hru1.json"), meta.join("hru2.json"), meta.join("hru3.json"), meta.join("hrusib.json"));
    for (hp, tid) in [(&h_ru1, "w1"), (&h_ru2, "w2"), (&h_ru3, "w3"), (&h_ru_sib, "u1")] {
        write_json(hp, &json!({"task_id": tid, "claimed_status": "pass", "claimed_tree_digest": td_ru, "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]}));
    }
    let eval_ru = |pp: &Path, tid: &str, hp: &Path| run_birkin_with_policy(&repo_ru, &hermes_home, &policy_path, &[
        "unit", "evaluate", "--plan", pp.to_str().unwrap(), "--task", tid,
        "--handoff", hp.to_str().unwrap(), "--checks", checks_f.to_str().unwrap(), "--no-record-history",
    ], None, &env_wh);
    // Recoverable single fault on w1 review preserves w2's valid review, allows clean w1 review retry, and keeps plan_sib working:
    assert_eq!(handle_review_closure_verify_with_io(&rev_ru_w1, None, None, None, &common_ru, &FaultInjectingIo::once(FaultStep::LedgerDirSync, &cards)), 5);
    assert_cli_code(&eval_ru(&plan_ru, "w2", &h_ru2), 0, "prior valid w2 review survives w1 single-fault review rollback");
    assert_cli_code(&eval_ru(&plan_ru, "w1", &h_ru1), 1, "w1 still lacks review after rolled-back review failure");
    assert_eq!(handle_review_closure_verify_with_io(&rev_ru_w1, None, None, None, &common_ru, &ok_io), 0);
    assert_cli_code(&eval_ru(&plan_ru, "w1", &h_ru1), 0, "valid review retry for w1 after rollback evaluates PASS");
    // Double fault on w3 review appends PASS line, fails sync + truncate, latches plan uncertainty -> evaluate fails closed (exit 5)!
    let ru_before = fs::read(&ru_lp).unwrap();
    let rev_dbl = FaultInjectingIo::double(FaultStep::LedgerSyncAndTruncateFail, &cards);
    assert_eq!(handle_review_closure_verify_with_io(&rev_ru_w3, None, None, None, &common_ru, &rev_dbl), 5);
    let ru_after = fs::read(&ru_lp).unwrap();
    assert!(ru_after.starts_with(&ru_before) && ru_after.len() > ru_before.len(), "PASS line remained un-truncated after double fault");
    assert_cli_code(&eval_ru(&plan_ru, "w3", &h_ru3), 5, "N9 unconfirmed review PASS line must fail closed on reopen via evaluate");
    assert_cli_code(&eval_ru(&plan_sib, "u1", &h_ru_sib), 0, "unaffected plan_sib in repo_ru evaluates normally");
}
