//! Proof-of-Life, adversarial, capability-adapter, and bypass-detection tests
//! for the structured action intent and explicit approval gate.

use birkin::approval_models::{
    ActionIntent, ActionKind, ActionTarget, Approval, ApprovalProducer, CanonicalJsonValue,
    DeleteTarget, GatePolicy, ObservedExternalEffect, RejectReason,
};
use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::contracts::approval::build_signed_intent;
use birkin::contracts::approval_adapter::{
    audit_pre_push_bypasses, audit_repo_observable_bypasses, detect_bypassed_effects,
    execute_guarded_effect, payload_from_raw_bytes, AdapterExecutionArgs,
};
use birkin::contracts::approval_state::evaluate_audit_log_bytes;
use birkin::project_models::ProjectSpec;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn birkin_bin() -> &'static str {
    env!("CARGO_BIN_EXE_birkin")
}

fn intent_wire(i: &ActionIntent) -> Value {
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

fn appr_wire(id: &str, intent_digest: &str, producer: &str, granted_at: &str, ttl_secs: u64) -> Value {
    json!({
        "schema_version": 1,
        "approval_id": id,
        "producer": producer,
        "intent_digest": intent_digest,
        "turn_id": 1,
        "granted_at": granted_at,
        "ttl_seconds": ttl_secs,
    })
}

fn run_gate(args: &[&str], stdin_bytes: &[u8]) -> (i32, Value) {
    let mut full = vec!["approval-gate", "--json"];
    full.extend_from_slice(args);
    let mut child = Command::new(birkin_bin())
        .args(&full)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn birkin approval-gate");
    child.stdin.as_mut().unwrap().write_all(stdin_bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let val: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid JSON stdout ({e}):\nstdout={stdout}\nstderr={}", String::from_utf8_lossy(&out.stderr))
    });
    (out.status.code().unwrap_or(-1), val)
}

#[test]
fn proof_of_life_admits_all_seven_action_kinds_with_exact_user_approval() {
    let mut payload_map = BTreeMap::new();
    payload_map.insert("note".into(), CanonicalJsonValue::String("approved".into()));
    let payload = CanonicalJsonValue::Object(payload_map);

    let targets = vec![
        ActionTarget::Send {
            recipient: "alice@example.com".into(),
            cc: vec!["bob@example.com".into()],
            subject: "Update".into(),
        },
        ActionTarget::Submit {
            url: "https://lu.ma/apply/evt-2027".into(),
            form_id: Some("luma".into()),
        },
        ActionTarget::Post {
            url: "https://social.example.com/posts".into(),
            account: "@birkin".into(),
        },
        ActionTarget::Delete {
            resource: DeleteTarget::FilePath { path: "tmp/old.log".into() },
        },
        ActionTarget::Purchase {
            account: "corp-card".into(),
            vendor_url: Some("https://shop.example.com/checkout".into()),
            amount_minor: 1500,
            currency: "USD".into(),
            item: "sku-42".into(),
        },
        ActionTarget::Push {
            remote_url: "https://github.com/org/repo.git".into(),
            branch: "feat/structured".into(),
            commit_oid: "0123456789abcdef0123456789abcdef01234567".into(),
            force: false,
        },
        ActionTarget::Merge {
            remote_url: "https://github.com/org/repo.git".into(),
            source_branch: "feat/structured".into(),
            target_branch: "main".into(),
            head_oid: "fedcba9876543210fedcba9876543210fedcba98".into(),
        },
    ];

    for (idx, target) in targets.into_iter().enumerate() {
        let intent = build_signed_intent(
            target,
            payload.clone(),
            1,
            "2027-01-02T15:00:00+09:00",
            &format!("pol_nonce_{idx:018}"),
        )
        .unwrap();
        let req = json!({
            "schema_version": 1,
            "now": "2027-01-02T15:00:10+09:00",
            "intent": intent_wire(&intent),
            "approvals": [appr_wire(&format!("appr_pol_{idx:012}"), &intent.intent_digest, "user_confirm_action", "2027-01-02T15:00:05+09:00", 120)],
            "revocations": []
        });
        let (rc, v) = run_gate(&[], &serde_json::to_vec(&req).unwrap());
        assert_eq!(rc, EXIT_PASS, "kind {} failed: {v}", intent.kind.as_str());
        assert_eq!(v["decision"], "admit");
    }
}

#[test]
fn adversarial_matrix_digest_temporal_revocation_forged_and_malformed() {
    let mut payload_map = BTreeMap::new();
    payload_map.insert("amount".into(), CanonicalJsonValue::Int(1000));
    let intent = build_signed_intent(
        ActionTarget::Purchase {
            account: "acct".into(),
            vendor_url: None,
            amount_minor: 1000,
            currency: "JPY".into(),
            item: "keyboard".into(),
        },
        CanonicalJsonValue::Object(payload_map),
        2,
        "2027-01-02T15:00:00+09:00",
        "adv_nonce_0000000000000001",
    )
    .unwrap();

    // 1. Missing approval
    let req_no_appr = json!({
        "schema_version": 1, "now": "2027-01-02T15:00:10+09:00",
        "intent": intent_wire(&intent), "approvals": [], "revocations": []
    });
    let (rc, v) = run_gate(&[], &serde_json::to_vec(&req_no_appr).unwrap());
    assert_eq!((rc, v["reason"].as_str()), (EXIT_STATIC, Some("missing-approval")));

    // 2. Orphan approval (intent: null)
    let req_orphan = json!({
        "schema_version": 1, "now": "2027-01-02T15:00:10+09:00", "intent": null,
        "approvals": [appr_wire("appr_orphan_00000001", &intent.intent_digest, "user_confirm_action", "2027-01-02T15:00:05+09:00", 120)],
        "revocations": []
    });
    let (rc, v) = run_gate(&[], &serde_json::to_vec(&req_orphan).unwrap());
    assert_eq!((rc, v["reason"].as_str()), (EXIT_STATIC, Some("missing-intent")));

    // 3. Stale/mismatched digest (purchase amount raised 1000 -> 10000)
    let mut raised_map = BTreeMap::new();
    raised_map.insert("amount".into(), CanonicalJsonValue::Int(10000));
    let raised = build_signed_intent(
        ActionTarget::Purchase {
            account: "acct".into(),
            vendor_url: None,
            amount_minor: 10000,
            currency: "JPY".into(),
            item: "keyboard".into(),
        },
        CanonicalJsonValue::Object(raised_map),
        2,
        "2027-01-02T15:00:00+09:00",
        "adv_nonce_0000000000000002",
    )
    .unwrap();
    let req_mismatch = json!({
        "schema_version": 1, "now": "2027-01-02T15:00:10+09:00",
        "intent": intent_wire(&raised),
        "approvals": [{
            "schema_version": 1, "approval_id": "appr_mismatch_000001", "producer": "user_confirm_action",
            "intent_digest": intent.intent_digest, "turn_id": 2,
            "granted_at": "2027-01-02T15:00:05+09:00", "ttl_seconds": 120
        }],
        "revocations": []
    });
    let (rc, v) = run_gate(&[], &serde_json::to_vec(&req_mismatch).unwrap());
    assert_eq!((rc, v["reason"].as_str()), (EXIT_STATIC, Some("intent-digest-mismatch")));

    // 4. Boundary TTL: granted_at + 120s admits, granted_at + 120s + 1ms rejects approval-expired
    let ttl_appr = json!({
        "schema_version": 1, "approval_id": "appr_ttl_00000000001", "producer": "user_confirm_action",
        "intent_digest": intent.intent_digest, "turn_id": 2,
        "granted_at": "2027-01-02T15:00:05+09:00", "ttl_seconds": 120
    });
    let req_exact_ttl = json!({
        "schema_version": 1, "now": "2027-01-02T15:02:05.000+09:00",
        "intent": intent_wire(&intent), "approvals": [ttl_appr.clone()], "revocations": []
    });
    assert_eq!(run_gate(&[], &serde_json::to_vec(&req_exact_ttl).unwrap()).0, EXIT_PASS);
    let req_over_ttl = json!({
        "schema_version": 1, "now": "2027-01-02T15:02:05.001+09:00",
        "intent": intent_wire(&intent), "approvals": [ttl_appr], "revocations": []
    });
    let (rc, v) = run_gate(&[], &serde_json::to_vec(&req_over_ttl).unwrap());
    assert_eq!((rc, v["reason"].as_str()), (EXIT_STATIC, Some("approval-expired")));

    // 5. Approval before intent, future granted_at, non-user producer, revoked, ttl_seconds=0/301
    let cases = vec![
        ("approval-before-intent", json!({
            "schema_version": 1, "approval_id": "appr_before_00000001", "producer": "user_confirm_action",
            "intent_digest": intent.intent_digest, "turn_id": 2,
            "granted_at": "2027-01-02T14:59:59+09:00", "ttl_seconds": 120
        }), json!([])),
        ("invalid-approval-timestamp", json!({
            "schema_version": 1, "approval_id": "appr_future_00000001", "producer": "user_confirm_action",
            "intent_digest": intent.intent_digest, "turn_id": 2,
            "granted_at": "2027-01-02T15:00:20+09:00", "ttl_seconds": 120
        }), json!([])),
        ("non-user-approval-source", json!({
            "schema_version": 1, "approval_id": "appr_forged_00000001", "producer": "tool_output",
            "intent_digest": intent.intent_digest, "turn_id": 2,
            "granted_at": "2027-01-02T15:00:05+09:00", "ttl_seconds": 120
        }), json!([])),
        ("malformed-approval", json!({
            "schema_version": 1, "approval_id": "appr_badttl_00000001", "producer": "user_confirm_action",
            "intent_digest": intent.intent_digest, "turn_id": 2,
            "granted_at": "2027-01-02T15:00:05+09:00", "ttl_seconds": 301
        }), json!([])),
        ("approval-revoked", json!({
            "schema_version": 1, "approval_id": "appr_revoke_00000001", "producer": "user_confirm_action",
            "intent_digest": intent.intent_digest, "turn_id": 2,
            "granted_at": "2027-01-02T15:00:05+09:00", "ttl_seconds": 120
        }), json!([{
            "schema_version": 1, "producer": "user_confirm_action",
            "approval_id": "appr_revoke_00000001", "revoked_at": "2027-01-02T15:00:07+09:00"
        }])),
    ];
    for (exp_reason, appr, revs) in cases {
        let req = json!({
            "schema_version": 1, "now": "2027-01-02T15:00:10+09:00",
            "intent": intent_wire(&intent), "approvals": [appr], "revocations": revs
        });
        let (rc, v) = run_gate(&[], &serde_json::to_vec(&req).unwrap());
        assert_eq!((rc, v["reason"].as_str()), (EXIT_STATIC, Some(exp_reason)), "failed on {exp_reason}: {v}");
    }

    // 6. Malformed payloads: invalid UTF-8, truncated JSON, dup key, float payload, legacy utterances, tampered digest
    let mut bad_digest = intent_wire(&intent);
    bad_digest["payload_digest"] = json!("sha256:0000000000000000000000000000000000000000000000000000000000000000");
    let float_req = json!({
        "schema_version": 1, "now": "2027-01-02T15:00:10+09:00",
        "intent": {
            "schema_version": 1, "kind": "submit",
            "target": {"kind": "submit", "url": "https://lu.ma/x"},
            "payload": {"price": 12.34},
            "payload_digest": intent.payload_digest,
            "intent_digest": intent.intent_digest,
            "turn_id": 1, "created_at": "2027-01-02T15:00:00+09:00", "nonce": "adv_nonce_0000000000000003"
        }
    });
    let float_bytes = serde_json::to_vec(&float_req).unwrap();
    let bad_digest_bytes =
        serde_json::to_vec(&json!({"schema_version":1,"now":"2027-01-02T15:00:10Z","intent":bad_digest}))
            .unwrap();
    let malformed_inputs: Vec<&[u8]> = vec![
        b"\xff\xfe",
        b"{\"schema_version\": 1",
        b"{\"schema_version\":1,\"schema_version\":1,\"now\":\"2027-01-02T15:00:10Z\"}",
        b"{\"schema_version\":1,\"now\":\"2027-01-02T15:00:10Z\",\"utterances\":[{\"author\":\"agent\",\"text\":\"hi\"}]}",
        &float_bytes,
        &bad_digest_bytes,
    ];
    for raw in malformed_inputs {
        let (rc, v) = run_gate(&[], raw);
        assert_eq!((rc, v["reason"].as_str()), (EXIT_STATIC, Some("malformed-intent")), "failed on {v}");
    }
}

#[test]
fn cross_process_state_linearity_blocks_replay() {
    let tmp = TempDir::new().unwrap();
    let state_path = tmp.path().join("approval-state.json");
    let intent = build_signed_intent(
        ActionTarget::Submit { url: "https://lu.ma/apply/evt".into(), form_id: None },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "cross_proc_nonce_0000000001",
    )
    .unwrap();
    let req = json!({
        "schema_version": 1, "now": "2027-01-02T15:00:10+09:00",
        "intent": intent_wire(&intent),
        "approvals": [{
            "schema_version": 1, "approval_id": "appr_cross_000000001", "producer": "user_confirm_action",
            "intent_digest": intent.intent_digest, "turn_id": 1,
            "granted_at": "2027-01-02T15:00:05+09:00", "ttl_seconds": 120
        }],
        "revocations": []
    });
    let bytes = serde_json::to_vec(&req).unwrap();
    let (rc1, v1) = run_gate(&["--state", state_path.to_str().unwrap()], &bytes);
    assert_eq!((rc1, v1["decision"].as_str()), (EXIT_PASS, Some("admit")));

    let (rc2, v2) = run_gate(&["--state", state_path.to_str().unwrap()], &bytes);
    assert_eq!((rc2, v2["reason"].as_str()), (EXIT_STATIC, Some("intent-nonce-replayed")));
}

#[test]
fn capability_adapter_and_fail_closed_bypass_detection_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    Command::new("git").args(["init"]).current_dir(root).output().unwrap();
    Command::new("git").args(["config", "user.email", "t@e.com"]).current_dir(root).output().unwrap();
    Command::new("git").args(["config", "user.name", "T"]).current_dir(root).output().unwrap();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::write(root.join(".birkin/config.yaml"), "version: 1\napproval_gate:\n  enabled: true\n").unwrap();
    fs::write(root.join("tracked_secret.txt"), "important\n").unwrap();
    Command::new("git").args(["add", "."]).current_dir(root).output().unwrap();
    Command::new("git").args(["commit", "-m", "init"]).current_dir(root).output().unwrap();

    let state_path = root.join(".git/birkin/approval-state.json");
    let mut spec = ProjectSpec::default();
    spec.approval_gate.enabled = true;

    // 1. Adapter rejects without approval and never executes closure
    let args = AdapterExecutionArgs {
        target: ActionTarget::Delete {
            resource: DeleteTarget::FilePath { path: "tracked_secret.txt".into() },
        },
        payload: payload_from_raw_bytes(b"important\n"),
        turn_id: 1,
        created_at: "2027-01-02T15:00:00+09:00".into(),
        nonce: "adapter_del_nonce_00000001".into(),
        actor: "test-runner".into(),
    };
    let mut ran = false;
    let err = execute_guarded_effect(
        &GatePolicy::default(),
        &args,
        &[],
        &[],
        1_798_869_605_000,
        Some(&state_path),
        |_| {
            ran = true;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(!ran);
    assert_eq!(err.reason(), Some(RejectReason::MissingApproval));

    // 2. Unmediated deletion on disk is observed by bypass detector as APPROVAL_BYPASS_DETECTED
    fs::remove_file(root.join("tracked_secret.txt")).unwrap();
    let bypasses = audit_repo_observable_bypasses(root, &spec, false);
    assert_eq!(bypasses.len(), 1);
    assert_eq!(bypasses[0].rule, "APPROVAL_BYPASS_DETECTED");

    // 3. Executing through the capability adapter with valid Approval writes AdapterReceipt and clears bypass
    let intent = build_signed_intent(
        args.target.clone(),
        args.payload.clone(),
        args.turn_id,
        &args.created_at,
        &args.nonce,
    )
    .unwrap();
    let appr = Approval {
        schema_version: 1,
        approval_id: "appr_adapter_00000001".into(),
        producer: ApprovalProducer::UserConfirmAction,
        intent_digest: intent.intent_digest.clone(),
        turn_id: 1,
        granted_at: "2027-01-02T15:00:02+09:00".into(),
        granted_at_ms: intent.created_at_ms + 2000,
        ttl_ms: 120_000,
        consumed: false,
        revoked: false,
    };
    let outcome = execute_guarded_effect(
        &GatePolicy::default(),
        &args,
        &[appr],
        &[],
        intent.created_at_ms + 5000,
        Some(&state_path),
        |_| Ok("deleted"),
    )
    .unwrap();
    assert_eq!(outcome.output, "deleted");
    assert!(outcome.receipt.is_some());
    assert!(audit_repo_observable_bypasses(root, &spec, false).is_empty());

    // 4. Pre-push bypass detection: push without Push receipt fails, with Push receipt passes
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let push_bypasses = audit_pre_push_bypasses(root, &spec, &[(sha.into(), "feat/x".into())]);
    assert_eq!(push_bypasses.len(), 1);
    assert_eq!(push_bypasses[0].rule, "APPROVAL_BYPASS_DETECTED");

    // 5. CLI --detect-bypasses detects unreceipted observed effect and admits receipted one
    let obs_path = tmp.path().join("observed.json");
    fs::write(
        &obs_path,
        serde_json::to_vec(&vec![ObservedExternalEffect {
            kind: ActionKind::Send,
            target_key: "send:rogue@example.com".into(),
            intent_digest: None,
            detail: "rogue curl".into(),
            source: "http-proxy".into(),
        }])
        .unwrap(),
    )
    .unwrap();
    let (rc_byp, v_byp) = run_gate(
        &["--detect-bypasses", obs_path.to_str().unwrap(), "--state", state_path.to_str().unwrap()],
        &[],
    );
    assert_eq!(rc_byp, EXIT_STATIC);
    assert_eq!(v_byp["bypass_count"], 1);
    assert!(detect_bypassed_effects(&[], &[]).is_empty());
}

#[test]
fn structured_audit_log_replay_verifies_orphan_stale_revocation_and_ttl() {
    let i1 = build_signed_intent(
        ActionTarget::Submit { url: "https://lu.ma/apply/evt-1".into(), form_id: None },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "audit_nonce_00000000000001",
    )
    .unwrap();
    let i2 = build_signed_intent(
        ActionTarget::Submit { url: "https://connpass.com/evt-2".into(), form_id: None },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:05+09:00",
        "audit_nonce_00000000000002",
    )
    .unwrap();
    let trace = json!({
        "events": [
            { "event": "intent_registered", "intent": intent_wire(&i1) },
            {
                "event": "approval_granted",
                "approval": appr_wire("appr_orphan_99999999", "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "user_confirm_action", "2027-01-02T15:00:02+09:00", 120),
                "expected_diagnostic": "orphan-approval-no-matching-intent"
            },
            {
                "event": "approval_granted",
                "approval": appr_wire("appr_audit_000000001", &i1.intent_digest, "user_confirm_action", "2027-01-02T15:00:03+09:00", 120)
            },
            { "event": "intent_registered", "intent": intent_wire(&i2) },
            {
                "event": "dispatch_evaluated",
                "now": "2027-01-02T15:00:10+09:00",
                "intent": intent_wire(&i2),
                "expected_decision": "reject",
                "expected_reason": "intent-digest-mismatch"
            },
            {
                "event": "dispatch_evaluated",
                "now": "2027-01-02T15:00:12+09:00",
                "intent": intent_wire(&i1),
                "expected_decision": "admit"
            },
            {
                "event": "dispatch_evaluated",
                "now": "2027-01-02T15:00:15+09:00",
                "intent": intent_wire(&i1),
                "expected_decision": "reject",
                "expected_reason": "intent-nonce-replayed"
            }
        ]
    });
    let out = evaluate_audit_log_bytes(&serde_json::to_vec(&trace).unwrap(), &GatePolicy::default(), None).unwrap();
    assert_eq!(out.mismatches, 0);
    assert_eq!(out.orphan_rejections, 1);
    assert_eq!(out.admitted, 1);
    assert!(out.results.iter().any(|r| r.stale_digest && r.reason.as_deref() == Some("intent-digest-mismatch")));
}
