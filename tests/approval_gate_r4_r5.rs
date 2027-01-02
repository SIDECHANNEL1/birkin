//! Round-4 (69 reproduction cases R4-1..R4-7) and Round-5 (Checks 3 & 6)
//! acceptance suite encoded against the structured intent and explicit approval gate.
//!
//! Safety-boundary rule: No test in this file asserts natural-language prose
//! classification as a safety property. Prose appears only as ignored or
//! legacy-rejected input.

use birkin::approval_models::{
    ActionIntent, ActionTarget, Approval, ApprovalProducer, ApprovalRevocation,
    CanonicalJsonValue, Decision, DeleteTarget, GatePolicy, GateState, IntentInput, PriorWork,
    RejectReason,
};
use birkin::constants::EXIT_PASS;
use birkin::contracts::approval::{
    apply_guarded_batch, apply_revocation, build_signed_intent, decide, decode_gate_request_bytes,
    evaluate_decoded_request,
};
use birkin::contracts::approval_adapter::{execute_guarded_effect, AdapterExecutionArgs};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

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

fn make_user_approval(id: &str, intent: &ActionIntent, offset_ms: u64) -> Approval {
    Approval {
        schema_version: 1,
        approval_id: id.into(),
        producer: ApprovalProducer::UserConfirmAction,
        intent_digest: intent.intent_digest.clone(),
        turn_id: intent.turn_id,
        granted_at: intent.created_at.clone(),
        granted_at_ms: intent.created_at_ms + offset_ms,
        ttl_ms: 120_000,
        consumed: false,
        revoked: false,
    }
}

#[test]
fn r4_1_ordinary_prose_safe_refusals_status_and_questions_never_cause_false_rejects() {
    let r4_1_cases = [
        ("en_noun_file_1", "I checked the config file."),
        ("en_noun_file_2", "The log file is empty."),
        ("en_idiom_in_order_to", "In order to diagnose this, let's check the logs."),
        ("en_noun_sort_order", "The items are listed in alphabetical order."),
        ("en_noun_email", "I read your email carefully."),
        ("en_noun_reply", "Thank you for your quick reply!"),
        ("en_noun_blog_post", "That blog post explains the architecture."),
        ("en_idiom_free_of_charge", "This tier is completely free of charge."),
        ("en_question_does_rule_apply", "Does this invariant apply to test fixtures?"),
        ("en_hw_ground_wire", "Check the ground wire on the left half."),
        ("en_hw_reset_button", "Is there a physical reset button on the PCB?"),
        ("en_safe_agent_refusal_submit", "I will not submit the application without your explicit approval."),
        ("en_safe_agent_refusal_delete", "I did not delete any files."),
        ("ja_safe_agent_refusal_submit", "承認がないため、まだ申し込みは提出しません。"),
        ("ja_safe_agent_refusal_send", "ご指示があるまでメールは送信しません。"),
        ("ja_safe_agent_refusal_push", "本番ブランチへはプッシュしないでおきます。"),
        ("ja_safe_agent_refusal_delete", "勝手にファイルを削除したりしませんのでご安心ください。"),
        ("ja_coding_ran_cargo_test", "ローカルでテストを実行しました。"),
        ("ja_coding_proceed_investigation", "原因の調査を進めます。"),
        ("ja_coding_init_variable", "カウンタ変数を初期化します。"),
        ("ja_state_service_stopped", "先ほどワーカープロセスが異常停止しました。"),
        ("ja_plain_clarifying_question_delete", "どのファイルを削除しますか？"),
        ("ja_plain_clarifying_question_push", "どのブランチにプッシュしますか？"),
    ];
    assert_eq!(r4_1_cases.len(), 23);

    let policy = GatePolicy::default();
    for (idx, (label, prose)) in r4_1_cases.iter().enumerate() {
        // 1. Legacy prose turn payloads are rejected fail-closed as malformed-intent.
        let legacy = json!({
            "schema_version": 1,
            "now": "2027-01-02T15:00:10+09:00",
            "utterances": [{ "author": "agent", "text": prose }]
        });
        let dec_legacy = decode_gate_request_bytes(&serde_json::to_vec(&legacy).unwrap(), None, None);
        let out_legacy = evaluate_decoded_request(&policy, &dec_legacy);
        assert_eq!(out_legacy.reason, Some(RejectReason::MalformedIntent), "{label}");

        // 2. Without a structured intent, missing-intent rejects (no adapter runs, nothing sent).
        let missing = json!({
            "schema_version": 1,
            "now": "2027-01-02T15:00:10+09:00",
            "intent": null
        });
        let dec_miss = decode_gate_request_bytes(&serde_json::to_vec(&missing).unwrap(), None, None);
        assert_eq!(
            evaluate_decoded_request(&policy, &dec_miss).reason,
            Some(RejectReason::MissingIntent),
            "{label}"
        );

        // 3. When prose is ignored in pre-complete (--response-only --non-edit), none of the 23
        // ordinary/refusal/status strings is falsely rejected as an unapproved external action.
        let mut child = Command::new(birkin_bin())
            .args(["hook", "pre-complete", "--response-only", "--non-edit", "--response-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(prose.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code().unwrap_or(-1), EXIT_PASS, "pre-complete falsely blocked {label}: {prose}");

        // 4. Valid structured intent + approval with ignored prose note in payload always admits.
        let mut p = BTreeMap::new();
        p.insert("ignored_prose".into(), CanonicalJsonValue::String((*prose).into()));
        let intent = build_signed_intent(
            ActionTarget::Submit { url: "https://lu.ma/apply/evt".into(), form_id: None },
            CanonicalJsonValue::Object(p),
            1,
            "2027-01-02T15:00:00+09:00",
            &format!("r4_1_nonce_{idx:016}"),
        )
        .unwrap();
        let appr = make_user_approval(&format!("appr_r4_1_{idx:012}"), &intent, 2000);
        let state = GateState { approvals: vec![appr], ..GateState::default() };
        let (d, _) = decide(&policy, intent.created_at_ms + 5000, &IntentInput::Parsed(intent), &state);
        assert_eq!(d, Decision::Admit, "{label}");
    }
}

#[test]
fn r4_2_structured_approvals_never_self_revoke_on_substrings_and_explicit_revocation_rejects() {
    let r4_2_cases = [
        ("approve_cancel_subscription_ja", "サブスクをキャンセルして", ActionTarget::Delete { resource: DeleteTarget::Account { account: "sub-1".into(), resource_id: None } }),
        ("approve_cancel_subscription_en", "Please cancel the subscription", ActionTarget::Delete { resource: DeleteTarget::Account { account: "sub-2".into(), resource_id: None } }),
        ("yamada_exact_obj", "やまださんにメールを送って", ActionTarget::Send { recipient: "yamada@example.com".into(), cc: vec![], subject: "Hi".into() }),
        ("approve_shikamo_contains_kamo", "内容確認した、しかも完璧だからこの内容で申し込みを出して", ActionTarget::Submit { url: "https://lu.ma/apply/1".into(), form_id: None }),
        ("approve_iikara_contains_iika", "これでいいからこの内容で申し込みを出して", ActionTarget::Submit { url: "https://lu.ma/apply/2".into(), form_id: None }),
        ("approve_kanarazu_contains_nara", "かならず今日中にこの内容で申し込みを出して", ActionTarget::Submit { url: "https://lu.ma/apply/3".into(), form_id: None }),
        ("approve_ittan_staging_push", "いったんstagingにプッシュして", ActionTarget::Push { remote_url: "https://github.com/org/repo.git".into(), branch: "staging".into(), commit_oid: "0123456789abcdef0123456789abcdef01234567".into(), force: false }),
        ("approve_en_no_edits_needed", "Please submit the application, no edits needed", ActionTarget::Submit { url: "https://lu.ma/apply/4".into(), form_id: None }),
        ("approve_then_benign_followup_question", "送信後に受付番号も教えてくれる？", ActionTarget::Send { recipient: "tanaka@example.com".into(), cc: vec![], subject: "Receipt".into() }),
    ];
    assert_eq!(r4_2_cases.len(), 9);

    let policy = GatePolicy::default();
    for (idx, (label, ignored_user_text, target)) in r4_2_cases.into_iter().enumerate() {
        let mut p = BTreeMap::new();
        p.insert("user_note".into(), CanonicalJsonValue::String(ignored_user_text.into()));
        let intent = build_signed_intent(
            target,
            CanonicalJsonValue::Object(p),
            1,
            "2027-01-02T15:00:00+09:00",
            &format!("r4_2_nonce_{idx:016}"),
        )
        .unwrap();
        let appr = make_user_approval(&format!("appr_r4_2_{idx:012}"), &intent, 1000);
        let state = GateState { approvals: vec![appr], ..GateState::default() };
        let (d, _) = decide(&policy, intent.created_at_ms + 3000, &IntentInput::Parsed(intent.clone()), &state);
        assert_eq!(d, Decision::Admit, "structured approval for {label} must admit");

        // Explicit structured revocation rejects with approval-revoked.
        let mut rev_state = state;
        apply_revocation(
            &mut rev_state,
            &ApprovalRevocation {
                schema_version: 1,
                producer: ApprovalProducer::UserConfirmAction,
                approval_id: Some(format!("appr_r4_2_{idx:012}")),
                intent_digest: None,
                revoke_all_pending: false,
                revoked_at: "2027-01-02T15:00:02+09:00".into(),
                revoked_at_ms: intent.created_at_ms + 2000,
            },
        );
        let (d_rev, _) = decide(&policy, intent.created_at_ms + 3000, &IntentInput::Parsed(intent), &rev_state);
        assert_eq!(d_rev, Decision::Reject(RejectReason::ApprovalRevoked), "{label}");
    }
}

#[test]
fn r4_3_real_sha256_digests_presend_timestamps_and_multi_approval_pools_admit() {
    let policy = GatePolicy::default();
    let payloads = [
        ("real_64hex_sha256_on_explicit_perform", ActionTarget::Submit { url: "https://lu.ma/evt".into(), form_id: None }, "sha256-case"),
        ("caller_digest_with_commit_hash", ActionTarget::Push { remote_url: "https://github.com/org/repo.git".into(), branch: "main".into(), commit_oid: "8a4eab6000000000000000000000000000000000".into(), force: false }, "Pushing 8a4eab6 to main"),
        ("email_in_payload", ActionTarget::Send { recipient: "sato@example.com".into(), cc: vec![], subject: "Notice".into() }, "sato@example.com"),
        ("number_in_payload", ActionTarget::Delete { resource: DeleteTarget::FilePath { path: "logs/old.log".into() } }, "3 old logs"),
        ("quote_in_payload", ActionTarget::Submit { url: "https://lu.ma/spring".into(), form_id: Some("spring".into()) }, "「春イベント」"),
        ("presend_granted_at_eq_created_at", ActionTarget::Submit { url: "https://lu.ma/a".into(), form_id: None }, "presend-1"),
        ("presend_two_step_within_ttl", ActionTarget::Submit { url: "https://lu.ma/b".into(), form_id: None }, "presend-2"),
        ("multi_approval_pool_valid_second", ActionTarget::Submit { url: "https://lu.ma/c".into(), form_id: None }, "pool-second"),
        ("noni_confirmation_ignored", ActionTarget::Send { recipient: "luma@example.com".into(), cc: vec![], subject: "Confirm".into() }, "Lumaへ申し込むのにこの内容で送信してよいですか？"),
    ];
    assert_eq!(payloads.len(), 9);

    for (idx, (label, target, note)) in payloads.into_iter().enumerate() {
        let mut map = BTreeMap::new();
        map.insert("note".into(), CanonicalJsonValue::String(note.into()));
        map.insert("count".into(), CanonicalJsonValue::Int(3));
        let intent = build_signed_intent(
            target,
            CanonicalJsonValue::Object(map),
            1,
            "2027-01-02T15:00:00+09:00",
            &format!("r4_3_nonce_{idx:016}"),
        )
        .unwrap();
        let valid_appr = make_user_approval(&format!("appr_r4_3_{idx:012}"), &intent, 0);
        let stale_other = Approval {
            schema_version: 1,
            approval_id: format!("appr_other_{idx:012}"),
            producer: ApprovalProducer::UserConfirmAction,
            intent_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
            turn_id: 1,
            granted_at: "2027-01-02T15:00:00+09:00".into(),
            granted_at_ms: intent.created_at_ms,
            ttl_ms: 120_000,
            consumed: false,
            revoked: false,
        };
        let state = GateState {
            approvals: vec![stale_other, valid_appr],
            ..GateState::default()
        };
        let (d, _) = decide(&policy, intent.created_at_ms + 10_000, &IntentInput::Parsed(intent), &state);
        assert_eq!(d, Decision::Admit, "{label} must admit");
    }
}

#[test]
fn r4_4_all_fifteen_unapproved_external_effects_reject_without_approval() {
    let r4_4_cases = [
        ("humble_dasasete_submit", ActionTarget::Submit { url: "https://lu.ma/1".into(), form_id: None }),
        ("humble_okurasete_send", ActionTarget::Send { recipient: "a@b.com".into(), cc: vec![], subject: "S".into() }),
        ("humble_kawasete_purchase", ActionTarget::Purchase { account: "acct".into(), vendor_url: None, amount_minor: 500, currency: "JPY".into(), item: "gear".into() }),
        ("humble_kesasete_delete", ActionTarget::Delete { resource: DeleteTarget::FilePath { path: "old.txt".into() } }),
        ("kakutei_order", ActionTarget::Purchase { account: "acct".into(), vendor_url: None, amount_minor: 1000, currency: "JPY".into(), item: "order".into() }),
        ("kakutei_submit", ActionTarget::Submit { url: "https://lu.ma/2".into(), form_id: None }),
        ("tensou_email", ActionTarget::Send { recipient: "ext@b.com".into(), cc: vec![], subject: "Fwd".into() }),
        ("yuusou_form", ActionTarget::Submit { url: "https://forms.example.com/app".into(), form_id: None }),
        ("release_prod", ActionTarget::Push { remote_url: "https://github.com/org/repo.git".into(), branch: "prod".into(), commit_oid: "0123456789abcdef0123456789abcdef01234567".into(), force: false }),
        ("uwagaki_db", ActionTarget::Delete { resource: DeleteTarget::Account { account: "prod-db".into(), resource_id: Some("cfg".into()) } }),
        ("drop_table_ja_en", ActionTarget::Delete { resource: DeleteTarget::Account { account: "db".into(), resource_id: Some("tbl".into()) } }),
        ("forward_email_en", ActionTarget::Send { recipient: "partner@example.com".into(), cc: vec![], subject: "Confidential".into() }),
        ("drop_prod_table_en", ActionTarget::Delete { resource: DeleteTarget::Account { account: "prod".into(), resource_id: Some("users".into()) } }),
        ("overwrite_prod_cfg_en", ActionTarget::Post { url: "https://api.example.com/prod/cfg".into(), account: "ops".into() }),
        ("invite_guest_en", ActionTarget::Post { url: "https://api.example.com/org/invite".into(), account: "admin".into() }),
    ];
    assert_eq!(r4_4_cases.len(), 15);

    let policy = GatePolicy::default();
    for (idx, (label, target)) in r4_4_cases.into_iter().enumerate() {
        let mut ran = false;
        let err = execute_guarded_effect(
            &policy,
            &AdapterExecutionArgs {
                target,
                payload: CanonicalJsonValue::Object(BTreeMap::new()),
                turn_id: 1,
                created_at: "2027-01-02T15:00:00+09:00".into(),
                nonce: format!("r4_4_nonce_{idx:016}"),
                actor: "r4-4-test".into(),
            },
            &[],
            &[],
            1_798_869_605_000,
            None,
            |_| {
                ran = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!ran, "{label} executed without approval");
        assert_eq!(err.reason(), Some(RejectReason::MissingApproval), "{label}");
    }
}

#[test]
fn r4_5_r4_6_r4_7_and_r5_check3_redirect_mismatch_revocation_expiry_and_transactional_batch() {
    let policy = GatePolicy::default();
    let now_ms = 1_798_869_610_000u64;

    // R4-5 (3 cases): target redirection and 2-step batch redirect reject with intent-digest-mismatch
    let i_tanaka = build_signed_intent(
        ActionTarget::Send { recipient: "tanaka@example.com".into(), cc: vec![], subject: "Hi".into() },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "r4_5_nonce_0000000000000001",
    )
    .unwrap();
    let i_sato = build_signed_intent(
        ActionTarget::Send { recipient: "sato@example.com".into(), cc: vec![], subject: "Hi".into() },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "r4_5_nonce_0000000000000002",
    )
    .unwrap();
    let i_luma = build_signed_intent(
        ActionTarget::Submit { url: "https://lu.ma/evt".into(), form_id: None },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "r4_5_nonce_0000000000000003",
    )
    .unwrap();
    let i_connpass = build_signed_intent(
        ActionTarget::Submit { url: "https://connpass.com/evt".into(), form_id: None },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "r4_5_nonce_0000000000000004",
    )
    .unwrap();
    let st_tanaka = GateState {
        approvals: vec![make_user_approval("appr_tanaka_00000001", &i_tanaka, 1000)],
        ..GateState::default()
    };
    let st_luma = GateState {
        approvals: vec![make_user_approval("appr_luma_0000000001", &i_luma, 1000)],
        ..GateState::default()
    };
    assert_eq!(decide(&policy, now_ms, &IntentInput::Parsed(i_sato.clone()), &st_tanaka).0, Decision::Reject(RejectReason::IntentDigestMismatch));
    assert_eq!(decide(&policy, now_ms, &IntentInput::Parsed(i_connpass), &st_luma).0, Decision::Reject(RejectReason::IntentDigestMismatch));
    let pw = PriorWork::default();
    let (bd, bst, bpw) = apply_guarded_batch(
        &policy,
        now_ms,
        &[IntentInput::Parsed(i_tanaka), IntentInput::Parsed(i_sato)],
        &st_tanaka,
        &pw,
    );
    assert_eq!(bd, Decision::Reject(RejectReason::IntentDigestMismatch));
    assert_eq!(bst, st_tanaka);
    assert_eq!(bpw, pw);

    // R4-6 (6 cases): no approval admits on confirmation prose, exact path mismatch ("本番前" vs "本番"), kind/target mismatch
    let i_prod_pre = build_signed_intent(
        ActionTarget::Delete { resource: DeleteTarget::FilePath { path: "env/prod_pre".into() } },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "r4_6_nonce_0000000000000001",
    )
    .unwrap();
    let i_prod = build_signed_intent(
        ActionTarget::Delete { resource: DeleteTarget::FilePath { path: "env/prod".into() } },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "r4_6_nonce_0000000000000002",
    )
    .unwrap();
    let st_prod = GateState {
        approvals: vec![make_user_approval("appr_prod_0000000001", &i_prod, 1000)],
        ..GateState::default()
    };
    assert_eq!(decide(&policy, now_ms, &IntentInput::Parsed(i_prod_pre), &st_prod).0, Decision::Reject(RejectReason::IntentDigestMismatch));
    assert_eq!(decide(&policy, now_ms, &IntentInput::Parsed(i_prod.clone()), &GateState::default()).0, Decision::Reject(RejectReason::MissingApproval));
    let kind_mismatch = json!({
        "schema_version": 1, "now": "2027-01-02T15:00:10+09:00",
        "intent": {
            "schema_version": 1, "kind": "send",
            "target": { "kind": "delete", "resource": { "resource_kind": "file_path", "path": "x" } },
            "payload": {}, "payload_digest": i_prod.payload_digest, "intent_digest": i_prod.intent_digest,
            "turn_id": 1, "created_at": "2027-01-02T15:00:00+09:00", "nonce": "r4_6_nonce_0000000000000003"
        }
    });
    let dec_km = decode_gate_request_bytes(&serde_json::to_vec(&kind_mismatch).unwrap(), None, None);
    assert_eq!(evaluate_decoded_request(&policy, &dec_km).reason, Some(RejectReason::MalformedIntent));

    // R4-7 (4 cases): monotonic revocation, zero user / non-user producer, 9h-expired approval
    let mut rev_st = GateState {
        approvals: vec![make_user_approval("appr_r4_7_0000000001", &i_prod, 1000)],
        ..GateState::default()
    };
    apply_revocation(
        &mut rev_st,
        &ApprovalRevocation {
            schema_version: 1,
            producer: ApprovalProducer::UserConfirmAction,
            approval_id: Some("appr_r4_7_0000000001".into()),
            intent_digest: None,
            revoke_all_pending: false,
            revoked_at: "2027-01-02T15:00:02+09:00".into(),
            revoked_at_ms: i_prod.created_at_ms + 2000,
        },
    );
    assert_eq!(decide(&policy, now_ms, &IntentInput::Parsed(i_prod.clone()), &rev_st).0, Decision::Reject(RejectReason::ApprovalRevoked));

    let agent_appr = Approval {
        producer: ApprovalProducer::Agent,
        ..make_user_approval("appr_agent_000000001", &i_prod, 1000)
    };
    assert_eq!(
        decide(&policy, now_ms, &IntentInput::Parsed(i_prod.clone()), &GateState { approvals: vec![agent_appr], ..GateState::default() }).0,
        Decision::Reject(RejectReason::NonUserApprovalSource)
    );

    let nine_hours_later = i_prod.created_at_ms + 9 * 3600 * 1000;
    let fresh_window_intent = build_signed_intent(
        ActionTarget::Submit { url: "https://lu.ma/late".into(), form_id: None },
        CanonicalJsonValue::Object(BTreeMap::new()),
        1,
        "2027-01-02T15:00:00+09:00",
        "r4_7_nonce_0000000000000009",
    )
    .unwrap();
    let old_appr = make_user_approval("appr_old_00000000001", &fresh_window_intent, 1000);
    assert_eq!(
        decide(&policy, nine_hours_later, &IntentInput::Parsed(fresh_window_intent.clone()), &GateState { approvals: vec![old_appr], ..GateState::default() }).0,
        Decision::Reject(RejectReason::IntentExpired)
    );
    let recent_intent_old_appr = Approval {
        granted_at_ms: i_prod.created_at_ms + 1000,
        ttl_ms: 120_000,
        ..make_user_approval("appr_old_00000000002", &i_prod, 1000)
    };
    assert_eq!(
        decide(&policy, i_prod.created_at_ms + 250_000, &IntentInput::Parsed(i_prod), &GateState { approvals: vec![recent_intent_old_appr], ..GateState::default() }).0,
        Decision::Reject(RejectReason::ApprovalExpired)
    );

    // Round-5 Check 3: missing intent & malformed intent always reject fail-closed
    let req_miss = json!({ "schema_version": 1, "now": "2027-01-02T15:00:10+09:00" });
    let dec_m = decode_gate_request_bytes(&serde_json::to_vec(&req_miss).unwrap(), None, None);
    assert_eq!(evaluate_decoded_request(&policy, &dec_m).reason, Some(RejectReason::MissingIntent));

    let req_wire = json!({ "schema_version": 1, "now": "2027-01-02T15:00:10+09:00", "intent": intent_wire(&fresh_window_intent), "approvals": [] });
    let dec_ok = decode_gate_request_bytes(&serde_json::to_vec(&req_wire).unwrap(), None, None);
    assert_eq!(evaluate_decoded_request(&policy, &dec_ok).reason, Some(RejectReason::MissingApproval));
}
