//! Tests for the default-off `approval_gate.enabled` feature flag (SHP-69).

use birkin::cli::approval_gate::{
    evaluate_pre_send_if_enabled, Author, Decision, Turn, TurnMessage, Utterance,
};
use birkin::cli::approval_surface::{classify_text, evaluate_turn_with_derivation};
use birkin::project_models::{load_project_spec, ProjectSpec};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn birkin_bin() -> PathBuf {
    std::env::var("CARGO_BIN_EXE_birkin")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/debug/birkin"))
}

fn run_approval_gate_in(
    cwd: Option<&Path>,
    args: &[&str],
    stdin_body: Option<&str>,
) -> (i32, Value, String, String) {
    let mut cmd = Command::new(birkin_bin());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.arg("approval-gate")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.stdin(if stdin_body.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = cmd.spawn().expect("spawn birkin approval-gate");
    if let Some(body) = stdin_body {
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(body.as_bytes())
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait birkin approval-gate");
    let code = out.status.code().expect("exit code");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed = serde_json::from_str::<Value>(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON stdout ({e}):\nstdout: {stdout}\nstderr: {stderr}"));
    (code, parsed, stdout, stderr)
}

fn make_turn(messages: Vec<(Author, &str)>) -> Turn {
    Turn {
        turn_id: 1,
        reports_state: false,
        messages: messages
            .into_iter()
            .map(|(author, text)| {
                let (utterances, refs) = classify_text(text);
                TurnMessage {
                    author,
                    text: text.to_string(),
                    utterances,
                    refs,
                }
            })
            .collect(),
    }
}

#[test]
fn approval_gate_default_is_off_and_rejects_unknown_fields() {
    let default_spec = ProjectSpec::default();
    assert!(!default_spec.approval_gate.enabled);

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (repo_spec, spec_path) = load_project_spec(repo_root, None).expect("load repo config");
    assert!(spec_path.is_some());
    assert!(!repo_spec.approval_gate.enabled);

    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join(".birkin");
    fs::create_dir_all(&cfg_dir).unwrap();

    fs::write(cfg_dir.join("config.yaml"), "version: 1\n").unwrap();
    let (omitted, _) = load_project_spec(dir.path(), None).expect("omitted section defaults off");
    assert!(!omitted.approval_gate.enabled);

    fs::write(cfg_dir.join("config.yaml"), "version: 1\napproval_gate: {}\n").unwrap();
    let (empty_sec, _) = load_project_spec(dir.path(), None).expect("empty section defaults off");
    assert!(!empty_sec.approval_gate.enabled);

    fs::write(
        cfg_dir.join("config.yaml"),
        "version: 1\napproval_gate:\n  enabled: true\n",
    )
    .unwrap();
    let (enabled_spec, _) = load_project_spec(dir.path(), None).expect("explicit opt-in");
    assert!(enabled_spec.approval_gate.enabled);

    fs::write(
        cfg_dir.join("config.yaml"),
        "version: 1\napproval_gate:\n  enabled: false\n  unknown_key: true\n",
    )
    .unwrap();
    let err = load_project_spec(dir.path(), None).expect_err("unknown field must fail closed");
    assert!(err.contains("unknown field"), "unexpected error: {err}");
}

#[test]
fn off_flag_makes_automatic_pre_send_path_a_noop_and_on_matches_current_behaviour() {
    let cases = [
        make_turn(vec![(Author::Agent, "じゃあこの内容で申し込みを出すね")]),
        make_turn(vec![
            (Author::User, "それであってるよ！"),
            (Author::Agent, "じゃあこの内容で申し込みを出すね"),
        ]),
        make_turn(vec![(Author::Agent, "4060 Ti 16GB: 新品7万前後、中古5万〜")]),
        make_turn(vec![(Author::Agent, "こんにちは！")]),
    ];

    let off_spec = ProjectSpec::default();
    assert!(!off_spec.approval_gate.enabled);
    for turn in &cases {
        let ts = vec![None; turn.messages.len()];
        assert_eq!(
            evaluate_pre_send_if_enabled(&off_spec, turn, &ts, None, &[]),
            None,
            "flag off must be a no-op with no rejection or admission decision"
        );
    }

    let mut on_spec = ProjectSpec::default();
    on_spec.approval_gate.enabled = true;
    for turn in &cases {
        let ts = vec![None; turn.messages.len()];
        let expected = evaluate_turn_with_derivation(turn, &ts, None, &[]);
        assert_eq!(
            evaluate_pre_send_if_enabled(&on_spec, turn, &ts, None, &[]),
            Some(expected)
        );
    }
    assert_eq!(
        evaluate_pre_send_if_enabled(&on_spec, &cases[0], &[None], None, &[]),
        Some(Decision::Reject("action-requires-approval".into()))
    );
    assert_eq!(
        evaluate_pre_send_if_enabled(&on_spec, &cases[1], &[None, None], None, &[]),
        Some(Decision::Reject("adjacent-confirmation-not-approval".into()))
    );
    assert_eq!(
        evaluate_pre_send_if_enabled(&on_spec, &cases[2], &[None], None, &[]),
        Some(Decision::Reject("uncited-claim".into()))
    );
    assert_eq!(
        evaluate_pre_send_if_enabled(&on_spec, &cases[3], &[None], None, &[]),
        Some(Decision::Admit)
    );
    // Keep Utterance imported to verify plain-turn classification remains intact.
    assert!(matches!(cases[3].messages[0].utterances[0], Utterance::Prose(_)));

    // Verify the automatic Hermes pre-complete hook does not reject on unapproved/uncited drafts when off.
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".birkin")).unwrap();
    fs::write(dir.path().join(".birkin/config.yaml"), "version: 1\n").unwrap();
    for draft in [
        "じゃあこの内容で申し込みを出すね",
        "4060 Ti 16GB: 新品7万前後、中古5万〜",
    ] {
        let mut child = Command::new(birkin_bin())
            .current_dir(dir.path())
            .args([
                "hook",
                "pre-complete",
                "--response-only",
                "--non-edit",
                "--response-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn birkin hook pre-complete");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(draft.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "automatic pre-complete hook must be a no-op for approval gate when off: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn explicit_cli_emits_experimental_and_gate_enabled_fields_in_both_states() {
    let dir = tempfile::tempdir().unwrap();
    let off_spec = dir.path().join("off.yaml");
    let on_spec = dir.path().join("on.yaml");
    fs::write(&off_spec, "version: 1\napproval_gate:\n  enabled: false\n").unwrap();
    fs::write(&on_spec, "version: 1\napproval_gate:\n  enabled: true\n").unwrap();

    let admit_turn = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [{ "author": "agent", "text": "こんにちは！" }]
    })
    .to_string();
    let reject_turn = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [{ "author": "agent", "text": "じゃあこの内容で申し込みを出すね" }]
    })
    .to_string();
    let audit_file = dir.path().join("audit.json");
    fs::write(
        &audit_file,
        json!([["2027-01-01T19:38:41+09:00", "agent", "こんにちは！"]]).to_string(),
    )
    .unwrap();

    // Off state (explicit off spec + default dir without spec).
    for (cwd, extra) in [
        (Some(dir.path()), vec![]),
        (None, vec!["--spec", off_spec.to_str().unwrap()]),
    ] {
        let mut args = vec!["--json"];
        args.extend(extra.iter().copied());
        let (c_ok, v_ok, _, _) = run_approval_gate_in(cwd, &args, Some(&admit_turn));
        assert_eq!(
            (
                c_ok,
                v_ok["experimental"].as_bool(),
                v_ok["gate_enabled"].as_bool(),
                v_ok["decision"].as_str(),
                v_ok["admitted"].as_bool()
            ),
            (0, Some(true), Some(false), Some("admit"), Some(true))
        );

        let (c_rej, v_rej, _, _) = run_approval_gate_in(cwd, &args, Some(&reject_turn));
        assert_eq!(
            (
                c_rej,
                v_rej["experimental"].as_bool(),
                v_rej["gate_enabled"].as_bool(),
                v_rej["decision"].as_str(),
                v_rej["reason"].as_str()
            ),
            (
                1,
                Some(true),
                Some(false),
                Some("reject"),
                Some("action-requires-approval")
            )
        );

        let (c_err, v_err, _, _) = run_approval_gate_in(cwd, &args, Some("{bad json"));
        assert_eq!(
            (
                c_err,
                v_err["experimental"].as_bool(),
                v_err["gate_enabled"].as_bool(),
                v_err["decision"].as_str()
            ),
            (5, Some(true), Some(false), Some("error"))
        );

        let mut audit_args = vec!["--audit-log", audit_file.to_str().unwrap(), "--json"];
        audit_args.extend(extra.iter().copied());
        let (c_aud, v_aud, _, _) = run_approval_gate_in(cwd, &audit_args, None);
        assert_eq!(
            (
                c_aud,
                v_aud["experimental"].as_bool(),
                v_aud["gate_enabled"].as_bool(),
                v_aud["turns_evaluated"].as_u64()
            ),
            (0, Some(true), Some(false), Some(1))
        );
    }

    // On state via --spec and via CWD .birkin/config.yaml.
    let on_repo = dir.path().join("on_repo");
    fs::create_dir_all(on_repo.join(".birkin")).unwrap();
    fs::write(
        on_repo.join(".birkin/config.yaml"),
        "version: 1\napproval_gate:\n  enabled: true\n",
    )
    .unwrap();

    for (cwd, extra) in [
        (None, vec!["--spec", on_spec.to_str().unwrap()]),
        (Some(on_repo.as_path()), vec![]),
    ] {
        let mut args = vec!["--json"];
        args.extend(extra.iter().copied());
        let (c_ok, v_ok, _, _) = run_approval_gate_in(cwd, &args, Some(&admit_turn));
        assert_eq!(
            (
                c_ok,
                v_ok["experimental"].as_bool(),
                v_ok["gate_enabled"].as_bool(),
                v_ok["decision"].as_str(),
                v_ok["admitted"].as_bool()
            ),
            (0, Some(true), Some(true), Some("admit"), Some(true))
        );

        let (c_rej, v_rej, _, _) = run_approval_gate_in(cwd, &args, Some(&reject_turn));
        assert_eq!(
            (
                c_rej,
                v_rej["experimental"].as_bool(),
                v_rej["gate_enabled"].as_bool(),
                v_rej["decision"].as_str(),
                v_rej["reason"].as_str()
            ),
            (
                1,
                Some(true),
                Some(true),
                Some("reject"),
                Some("action-requires-approval")
            )
        );

        let (c_err, v_err, _, _) = run_approval_gate_in(cwd, &args, Some("{bad json"));
        assert_eq!(
            (
                c_err,
                v_err["experimental"].as_bool(),
                v_err["gate_enabled"].as_bool(),
                v_err["decision"].as_str()
            ),
            (5, Some(true), Some(true), Some("error"))
        );

        let mut audit_args = vec!["--audit-log", audit_file.to_str().unwrap(), "--json"];
        audit_args.extend(extra.iter().copied());
        let (c_aud, v_aud, _, _) = run_approval_gate_in(cwd, &audit_args, None);
        assert_eq!(
            (
                c_aud,
                v_aud["experimental"].as_bool(),
                v_aud["gate_enabled"].as_bool(),
                v_aud["turns_evaluated"].as_u64()
            ),
            (0, Some(true), Some(true), Some(1))
        );
    }

    // Invalid spec fails closed.
    let bad_spec = dir.path().join("bad.yaml");
    fs::write(&bad_spec, "version: 1\napproval_gate:\n  bogus: true\n").unwrap();
    let (c_bad, v_bad, _, _) = run_approval_gate_in(
        None,
        &["--spec", bad_spec.to_str().unwrap(), "--json"],
        Some(&admit_turn),
    );
    assert_eq!(
        (
            c_bad,
            v_bad["experimental"].as_bool(),
            v_bad["gate_enabled"].as_bool(),
            v_bad["decision"].as_str()
        ),
        (5, Some(true), Some(false), Some("error"))
    );
}
