//! Integration tests for `approval_gate.enabled` default-off parity,
//! receipt hash stability, no-op pre-send hook when off, and fail-closed when on.

use birkin::approval_models::{
    ActionTarget, Approval, ApprovalGateSpec, ApprovalProducer, CanonicalJsonValue, Decision,
    RejectReason,
};
use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::contracts::approval::{build_signed_intent, evaluate_pre_dispatch_if_enabled};
use birkin::contracts::approval_adapter::{
    audit_repo_observable_bypasses, execute_guarded_if_enabled, AdapterExecutionArgs,
};
use birkin::ledger::{append_receipt, canonical_spec_sha256, verify_receipts_for_current_state};
use birkin::project_models::{load_project_spec, ProjectSpec};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn birkin_bin() -> &'static str {
    env!("CARGO_BIN_EXE_birkin")
}

fn intent_to_wire(i: &birkin::approval_models::ActionIntent) -> Value {
    json!({
        "schema_version": i.schema_version,
        "kind": i.kind.as_str(),
        "target": i.target,
        "payload": i.payload.to_serde_value(),
        "payload_digest": i.payload_digest,
        "intent_digest": i.intent_digest,
        "turn_id": i.turn_id,
        "created_at": i.created_at,
        "nonce": i.nonce,
    })
}

fn run_cli_stdin(args: &[&str], stdin_bytes: &[u8]) -> (i32, String, String) {
    let mut child = Command::new(birkin_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn birkin");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        // The child may exit before reading (for example when it rejects an absent intent),
        // so a closed pipe here is expected and is not a test failure.
        let _ = stdin.write_all(stdin_bytes);
    }
    let out = child.wait_with_output().expect("wait birkin");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn approval_gate_default_is_off_and_rejects_unknown_fields() {
    let spec = ProjectSpec::default();
    assert!(!spec.approval_gate.enabled);
    assert_eq!(spec.approval_gate, ApprovalGateSpec::default());

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("bad.yaml");
    fs::write(
        &cfg_path,
        "version: 1\napproval_gate:\n  enabled: false\n  unknown_knob: true\n",
    )
    .unwrap();
    let err = load_project_spec(tmp.path(), Some(&cfg_path)).unwrap_err();
    assert!(err.contains("unknown field"), "expected deny_unknown_fields error, got: {err}");

    let bad_ttl = tmp.path().join("bad_ttl.yaml");
    fs::write(
        &bad_ttl,
        "version: 1\napproval_gate:\n  enabled: true\n  max_ttl_seconds: 301\n",
    )
    .unwrap();
    let err_ttl = load_project_spec(tmp.path(), Some(&bad_ttl)).unwrap_err();
    assert!(err_ttl.contains("max_ttl_seconds"), "got: {err_ttl}");
}

#[test]
fn default_off_preserves_canonical_spec_sha256_and_existing_receipts() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    assert!(Command::new("git").args(["init"]).current_dir(root).output().unwrap().status.success());
    Command::new("git").args(["config", "user.email", "test@example.com"]).current_dir(root).output().unwrap();
    Command::new("git").args(["config", "user.name", "Test"]).current_dir(root).output().unwrap();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::write(root.join("README.md"), "hello\n").unwrap();
    Command::new("git").args(["add", "."]).current_dir(root).output().unwrap();
    Command::new("git").args(["commit", "-m", "init"]).current_dir(root).output().unwrap();

    // Spec without approval_gate (main baseline) vs explicit enabled: false
    let ledger_dir = TempDir::new().unwrap();
    let mut legacy_spec = ProjectSpec::default();
    legacy_spec.telemetry.ledger_path = Some(ledger_dir.path().join("ledger.jsonl").to_string_lossy().into_owned());
    let mut explicit_off = legacy_spec.clone();
    explicit_off.approval_gate = ApprovalGateSpec::default();

    assert_eq!(canonical_spec_sha256(&legacy_spec), canonical_spec_sha256(&explicit_off));
    append_receipt(root, &legacy_spec, "check", "cli", "PASS", 0, 1, &[], &[], Map::new()).unwrap();
    let verify = verify_receipts_for_current_state(root, &explicit_off, &["check".to_string()], false);
    assert_eq!(verify["status"], "PASS");
}

#[test]
fn off_flag_makes_pre_send_and_adapter_and_bypass_audit_noops() {
    let mut off_spec = ProjectSpec::default();
    off_spec.approval_gate.enabled = false;

    // 1. Automatic pre-dispatch returns None
    assert!(evaluate_pre_dispatch_if_enabled(&off_spec, b"{malformed", Some(1000), None).is_none());

    // 2. Capability adapter executes without requiring approvals when flag is off
    let mut payload = BTreeMap::new();
    payload.insert("body".into(), CanonicalJsonValue::String("hi".into()));
    let args = AdapterExecutionArgs {
        target: ActionTarget::Send {
            recipient: "alice@example.com".into(),
            cc: vec![],
            subject: "Hi".into(),
        },
        payload: CanonicalJsonValue::Object(payload),
        turn_id: 1,
        created_at: "2027-01-02T15:00:00+09:00".into(),
        nonce: "flag_off_nonce_0000000001".into(),
        actor: "test".into(),
    };
    let mut executed = false;
    let out = execute_guarded_if_enabled(&off_spec, &args, &[], &[], 1_798_869_605_000, None, |_| {
        executed = true;
        Ok(())
    })
    .expect("flag off must not reject");
    assert!(executed);
    assert!(out.receipt.is_none());

    // 3. Bypass detector returns empty when flag is off even with deleted tracked file
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    Command::new("git").args(["init"]).current_dir(root).output().unwrap();
    Command::new("git").args(["config", "user.email", "t@e.com"]).current_dir(root).output().unwrap();
    Command::new("git").args(["config", "user.name", "T"]).current_dir(root).output().unwrap();
    fs::write(root.join("victim.txt"), "data\n").unwrap();
    Command::new("git").args(["add", "victim.txt"]).current_dir(root).output().unwrap();
    Command::new("git").args(["commit", "-m", "add victim"]).current_dir(root).output().unwrap();
    fs::remove_file(root.join("victim.txt")).unwrap();
    assert!(audit_repo_observable_bypasses(root, &off_spec, false).is_empty());
}

#[test]
fn cli_pre_send_hook_noop_when_off_and_rejects_missing_approval_when_on() {
    let tmp = TempDir::new().unwrap();
    let off_cfg = tmp.path().join("off.yaml");
    let on_cfg = tmp.path().join("on.yaml");
    fs::write(&off_cfg, "version: 1\napproval_gate:\n  enabled: false\n").unwrap();
    fs::write(&on_cfg, "version: 1\napproval_gate:\n  enabled: true\n").unwrap();

    let intent = build_signed_intent(
        ActionTarget::Submit {
            url: "https://lu.ma/apply/evt-2027".into(),
            form_id: Some("luma".into()),
        },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "cli_flag_nonce_0000000001",
    )
    .unwrap();

    let req = json!({
        "schema_version": 1,
        "now": "2027-01-02T15:00:10+09:00",
        "intent": intent_to_wire(&intent),
        "approvals": [],
        "revocations": []
    });
    let req_bytes = serde_json::to_vec(&req).unwrap();

    // Flag off: pre-send hook is a no-op (rc=0)
    let (rc_off, out_off, _) = run_cli_stdin(
        &["hook", "pre-send", "--spec", off_cfg.to_str().unwrap(), "--json-stdin", "--json"],
        &req_bytes,
    );
    assert_eq!(rc_off, EXIT_PASS);
    let v_off: Value = serde_json::from_str(&out_off).unwrap();
    assert_eq!(v_off["gate_enabled"], false);
    assert_eq!(v_off["decision"], "noop");

    // Flag on without approval: rejects with missing-approval (rc=1)
    let (rc_on, out_on, _) = run_cli_stdin(
        &["hook", "pre-send", "--spec", on_cfg.to_str().unwrap(), "--json-stdin", "--json"],
        &req_bytes,
    );
    assert_eq!(rc_on, EXIT_STATIC);
    let v_on: Value = serde_json::from_str(&out_on).unwrap();
    assert_eq!(v_on["gate_enabled"], true);
    assert_eq!(v_on["decision"], "reject");
    assert_eq!(v_on["reason"], "missing-approval");

    // Flag on with valid user approval: admits (rc=0)
    let appr = Approval {
        schema_version: 1,
        approval_id: "appr_01JGP8W3K9M2R4T6V8X0".into(),
        producer: ApprovalProducer::UserConfirmAction,
        intent_digest: intent.intent_digest.clone(),
        turn_id: 1,
        granted_at: "2027-01-02T15:00:05+09:00".into(),
        granted_at_ms: intent.created_at_ms + 5000,
        ttl_ms: 120_000,
        consumed: false,
        revoked: false,
    };
    let req_ok = json!({
        "schema_version": 1,
        "now": "2027-01-02T15:00:10+09:00",
        "intent": intent_to_wire(&intent),
        "approvals": [{
            "schema_version": 1,
            "approval_id": appr.approval_id,
            "producer": "user_confirm_action",
            "intent_digest": appr.intent_digest,
            "turn_id": 1,
            "granted_at": "2027-01-02T15:00:05+09:00",
            "ttl_seconds": 120
        }],
        "revocations": []
    });
    let (rc_ok, out_ok, _) = run_cli_stdin(
        &["hook", "pre-send", "--spec", on_cfg.to_str().unwrap(), "--json-stdin", "--json"],
        &serde_json::to_vec(&req_ok).unwrap(),
    );
    assert_eq!(rc_ok, EXIT_PASS);
    let v_ok: Value = serde_json::from_str(&out_ok).unwrap();
    assert_eq!(v_ok["decision"], "admit");

    // evaluate_pre_dispatch_if_enabled matches RejectReason::MissingApproval when enabled
    let (on_spec, _) = load_project_spec(tmp.path(), Some(&on_cfg)).unwrap();
    let outcome = evaluate_pre_dispatch_if_enabled(&on_spec, &req_bytes, None, None).unwrap();
    assert_eq!(outcome.decision, Decision::Reject(RejectReason::MissingApproval));
}

/// A caller that omits the action block is a missing intent, not a malformed request.
/// The design names the reason "missing-intent"; the two cases reject either way, but the
/// reason code is what tells a host that it forgot to emit an intent instead of sending junk.
#[test]
fn cli_pre_send_reports_missing_intent_when_the_action_block_is_absent() {
    let tmp = TempDir::new().unwrap();
    let off_cfg = tmp.path().join("off.yaml");
    let on_cfg = tmp.path().join("on.yaml");
    fs::write(&off_cfg, "version: 1\napproval_gate:\n  enabled: false\n").unwrap();
    fs::write(&on_cfg, "version: 1\napproval_gate:\n  enabled: true\n").unwrap();

    // Flag off: nothing changes for an existing host that sends no intent.
    let (rc_off, out_off, _) = run_cli_stdin(
        &["hook", "pre-send", "--spec", off_cfg.to_str().unwrap(), "--json-stdin", "--json"],
        b"{}",
    );
    assert_eq!(rc_off, EXIT_PASS);
    let v_off: Value = serde_json::from_str(&out_off).unwrap();
    assert_eq!(v_off["decision"], "noop");

    // Flag on: an absent action block rejects, and the reason says the intent is missing.
    let (rc_on, out_on, _) = run_cli_stdin(
        &["hook", "pre-send", "--spec", on_cfg.to_str().unwrap(), "--json-stdin", "--json"],
        b"{}",
    );
    assert_eq!(rc_on, EXIT_STATIC);
    let v_on: Value = serde_json::from_str(&out_on).unwrap();
    assert_eq!(v_on["decision"], "reject");
    assert_eq!(v_on["reason"], "missing-intent");

    // A legacy prose payload is still malformed, not missing: the caller sent something wrong.
    let (rc_legacy, out_legacy, _) = run_cli_stdin(
        &["hook", "pre-send", "--spec", on_cfg.to_str().unwrap(), "--json-stdin", "--json"],
        br#"{"schema_version":1,"utterances":[{"author":"agent","text":"sent it"}]}"#,
    );
    assert_eq!(rc_legacy, EXIT_STATIC);
    let v_legacy: Value = serde_json::from_str(&out_legacy).unwrap();
    assert_eq!(v_legacy["reason"], "malformed-intent");
}
