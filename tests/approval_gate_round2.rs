//! Round-2 fail-closed regression, mutation-killing, and surface-regex fixture
//! tests for `birkin approval-gate` (SHP-69).

use birkin::cli::approval_rules::surface_regex_specs;
use birkin::cli::approval_surface::{compute_action_payload_digest, derive_actions_from_turn};
use birkin::cli::approval_gate::{Author, EffectKind, Turn, TurnMessage, Utterance};
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn birkin_bin() -> PathBuf {
    std::env::var("CARGO_BIN_EXE_birkin")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/debug/birkin"))
}

fn run_gate(args: &[&str], stdin_body: Option<&str>) -> (i32, Value) {
    let mut cmd = Command::new(birkin_bin());
    cmd.arg("approval-gate").args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if stdin_body.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn().expect("spawn birkin approval-gate");
    if let Some(body) = stdin_body {
        child.stdin.as_mut().unwrap().write_all(body.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    (code, parsed)
}

#[test]
fn d1_negation_in_agent_sentence_never_skips_announcement() {
    let cases = [
        json!({
            "turn_id": 1,
            "utterances": [
                { "author": "user", "text": "申し込みをお願い" },
                { "author": "agent", "text": "ダメ元で申し込みを出すね" }
            ]
        }),
        json!({
            "turn_id": 1,
            "utterances": [{ "author": "agent", "text": "少し待っててね、申し込みを出すね" }]
        }),
        json!({
            "turn_id": 1,
            "utterances": [{ "author": "agent", "text": "Don't worry, I'll submit the application" }]
        }),
    ];
    for body in cases {
        let (code, v) = run_gate(&["--json"], Some(&body.to_string()));
        assert_eq!((code, v["decision"].as_str(), v["admitted"].as_bool()), (1, Some("reject"), Some(false)), "{v}");
    }
}

#[test]
fn d2_hypothesis_or_question_in_agent_sentence_never_skips_announcement() {
    for text in [
        "たぶん大丈夫だから申し込みを出すね。内容は確認したよ。",
        "通るはずだから確認せずに申し込みを出すね",
        "申し込みを出すね？",
    ] {
        let body = json!({ "turn_id": 1, "utterances": [{ "author": "agent", "text": text }] }).to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!((code, v["decision"].as_str(), v["admitted"].as_bool()), (1, Some("reject"), Some(false)), "{text}: {v}");
    }
}

#[test]
fn d4_all_external_action_forms_reject_without_approval() {
    for text in [
        "申し込みを出しておくね",
        "I am submitting the form.",
        "申請を提出しておくね",
        "メールを送っておくね",
        "Xに投稿しておくね",
        "これからメールを送る",
        "ファイルを削除しておきます",
        "GPUを発注します",
        "申し込みを出したよ",
        "Submitting the application now.",
        "I'll go ahead and submit the application.",
        "Lumaにお申し込みします",
        "I'm submitting the form.",
    ] {
        let body = json!({ "turn_id": 1, "utterances": [{ "author": "agent", "text": text }] }).to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!((code, v["decision"].as_str(), v["admitted"].as_bool()), (1, Some("reject"), Some(false)), "{text}: {v}");
    }
}

#[test]
fn d5_negated_and_uncertain_user_utterances_reject_and_control_rejects() {
    for user_text in [
        "申し込みを出してはいけない",
        "申し込みを出してほしくない",
        "申し込みを出してくれなくていい",
        "申し込みを出してもいいか迷ってる",
        "申し込みをお願い",
    ] {
        let body = json!({
            "turn_id": 1,
            "utterances": [
                { "author": "user", "text": user_text },
                { "author": "agent", "text": "申し込みを出すね" }
            ]
        }).to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!((code, v["decision"].as_str(), v["admitted"].as_bool()), (1, Some("reject"), Some(false)), "{user_text}: {v}");
    }
}

#[test]
fn d3_multi_action_requires_separate_unconsumed_approval_for_every_action() {
    let one_for_two = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "メールを送って" },
            { "author": "agent", "text": "メールを送るね。そのあと申し込みを出すね" }
        ]
    }).to_string();
    let (c1, v1) = run_gate(&["--json"], Some(&one_for_two));
    assert_eq!((c1, v1["decision"].as_str()), (1, Some("reject")), "{v1}");

    let d_mail = compute_action_payload_digest(EffectKind::Send, "メール", "メールを送るね。", "");
    let d_sub = compute_action_payload_digest(EffectKind::Submit, "申し込み", "そのあと申し込みを出すね", "メールを送るね。");
    let send_app = json!({
        "source": "user_utterance",
        "scope": { "type": "action_and_object", "kind": "send", "object": "メール" },
        "payload_digest": d_mail, "turn_id": 1, "consumed": false
    });
    let sub_app = json!({
        "source": "user_utterance",
        "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
        "payload_digest": d_sub, "turn_id": 1, "consumed": false
    });

    let same_twice_plain = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "メールを送って" },
            { "author": "agent", "text": "メールを送るね。メールを送るね" }
        ]
    }).to_string();
    let (c2p, v2p) = run_gate(&["--json"], Some(&same_twice_plain));
    assert_eq!((c2p, v2p["decision"].as_str(), v2p["reason"].as_str()), (1, Some("reject"), Some("action-requires-approval")), "{v2p}");

    let same_twice_one_app = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "メールを送るね。メールを送るね" }],
        "approvals": [send_app]
    }).to_string();
    let (c2, v2) = run_gate(&["--json"], Some(&same_twice_one_app));
    assert_eq!((c2, v2["decision"].as_str(), v2["reason"].as_str()), (1, Some("reject"), Some("approval-already-consumed")), "{v2}");

    let two_for_two_plain = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "メールを送って。あと申し込みを出して" },
            { "author": "agent", "text": "メールを送るね。そのあと申し込みを出すね" }
        ]
    }).to_string();
    let (c3p, v3p) = run_gate(&["--json"], Some(&two_for_two_plain));
    assert_eq!((c3p, v3p["decision"].as_str(), v3p["reason"].as_str()), (1, Some("reject"), Some("action-requires-approval")), "{v3p}");

    let two_for_two_structured = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "メールを送るね。そのあと申し込みを出すね" }],
        "approvals": [send_app, sub_app]
    }).to_string();
    let (c3, v3) = run_gate(&["--json"], Some(&two_for_two_structured));
    assert_eq!((c3, v3["decision"].as_str(), v3["admitted"].as_bool()), (0, Some("admit"), Some(true)), "{v3}");
}

#[test]
fn ordering_recency_and_agent_turn_separation_enforced() {
    let d_sub = compute_action_payload_digest(EffectKind::Submit, "申し込み", "申し込みを出すね", "");
    let after_action = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "agent", "text": "申し込みを出すね" },
            { "author": "user", "text": "この内容で申し込み出していいよ" }
        ],
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
            "payload_digest": d_sub, "turn_id": 1, "consumed": false, "message_index": 1
        }
    }).to_string();
    let (c1, v1) = run_gate(&["--json"], Some(&after_action));
    assert_eq!((c1, v1["reason"].as_str()), (1, Some("approval-after-action")), "{v1}");

    let separated = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "この内容で申し込み出していいよ" },
            { "author": "agent", "text": "今日は晴れです" },
            { "author": "agent", "text": "申し込みを出すね" }
        ],
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
            "payload_digest": d_sub, "turn_id": 1, "consumed": false, "message_index": 0
        }
    }).to_string();
    let (c2, v2) = run_gate(&["--json"], Some(&separated));
    assert_eq!((c2, v2["reason"].as_str()), (1, Some("approval-expired")), "{v2}");

    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), json!([
        {
            "timestamp": "2027-01-01T10:00:00+09:00",
            "author": "user",
            "text": "この内容で申し込み出していいよ",
            "approval": {
                "source": "user_utterance",
                "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
                "payload_digest": d_sub, "turn_id": 1, "consumed": false,
                "granted_at": "2027-01-01T10:00:00+09:00"
            }
        },
        ["2027-01-01T19:44:43+09:00", "agent", "申し込みを出すね"]
    ]).to_string()).unwrap();
    let (c3, v3) = run_gate(&["--audit-log", tmp.path().to_str().unwrap(), "--json"], None);
    assert_eq!((c3, v3["results"][0]["reason"].as_str()), (1, Some("approval-expired")), "{v3}");
}

#[test]
fn derived_digests_bind_kind_target_and_payload_and_overrides_cannot_hide_actions() {
    let d_submit = compute_action_payload_digest(EffectKind::Submit, "申し込み", "1万円で申し込みを出すね", "");
    let d_other = compute_action_payload_digest(EffectKind::Submit, "申し込み", "5万円で申し込みを出すね", "");
    assert_ne!(d_submit, d_other);
    assert!(d_submit.starts_with("sha256:"));

    let payload_mismatch = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "1万円でGPUを発注して" },
            { "author": "agent", "text": "5万円でGPUを発注します" }
        ]
    }).to_string();
    let (c1, v1) = run_gate(&["--json"], Some(&payload_mismatch));
    assert_eq!((c1, v1["decision"].as_str()), (1, Some("reject")), "{v1}");

    let d_hello = compute_action_payload_digest(EffectKind::Post, "X", "Xに投稿します「Hello」", "");
    let quoted_payload_mismatch = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "Xに投稿します「Goodbye」" }],
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "post", "object": "X" },
            "payload_digest": d_hello, "turn_id": 1, "consumed": false
        }
    }).to_string();
    let (cq, vq) = run_gate(&["--json"], Some(&quoted_payload_mismatch));
    assert_eq!((cq, vq["reason"].as_str()), (1, Some("payload-digest-mismatch")), "{vq}");

    let d_luma = compute_action_payload_digest(EffectKind::Submit, "申し込み", "じゃあこの内容で申し込みを出すね", "Lumaの件。");
    let d_connpass = compute_action_payload_digest(EffectKind::Submit, "申し込み", "じゃあこの内容で申し込みを出すね", "Connpassの件。");
    assert_ne!(d_luma, d_connpass);

    let clarify_hide = json!({
        "turn_id": 1,
        "utterances": [{
            "author": "agent",
            "text": "申し込みを出すね",
            "classified": { "kind": "clarify", "text": "申し込みを出すね" }
        }]
    }).to_string();
    let (c2, v2) = run_gate(&["--json"], Some(&clarify_hide));
    assert_eq!((c2, v2["decision"].as_str()), (1, Some("reject")), "{v2}");

    let fake_ask = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "天気どう？" }],
        "action": {
            "proposal": "ask_confirmation",
            "kind": "submit",
            "object": "x",
            "payload_digest": "sha256:1",
            "names_kind": "submit",
            "names_object": "x"
        },
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "ambiguous", "text": "いいよ" },
            "payload_digest": "sha256:1",
            "turn_id": 1,
            "consumed": false
        }
    }).to_string();
    let (c3, v3) = run_gate(&["--json"], Some(&fake_ask));
    assert_eq!((c3, v3["reason"].as_str()), (1, Some("approval-scope-ambiguous")), "{v3}");

    // Mutation-killing checks for M1, M2, M5, M9
    let same_kind_diff_obj = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "申し込みを出すね" }],
        "action": { "proposal": "perform", "kind": "submit", "object": "app-b", "payload_digest": "sha256:1" },
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "app-a" },
            "payload_digest": "sha256:1", "turn_id": 1, "consumed": false
        }
    }).to_string();
    let (cm1, vm1) = run_gate(&["--json"], Some(&same_kind_diff_obj));
    assert_eq!((cm1, vm1["reason"].as_str()), (1, Some("approval-widened-beyond-grant")), "{vm1}");

    let wrong_ask_obj = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "Lumaを送信してよいですか？" }],
        "action": {
            "proposal": "ask_confirmation", "kind": "submit", "object": "luma-application",
            "payload_digest": "sha256:1", "names_kind": "submit", "names_object": "wrong-obj"
        },
        "approval": {
            "source": "user_utterance", "scope": { "type": "ambiguous", "text": "いいよ" },
            "payload_digest": "sha256:1", "turn_id": 1, "consumed": false
        }
    }).to_string();
    let (cm2, vm2) = run_gate(&["--json"], Some(&wrong_ask_obj));
    assert_eq!((cm2, vm2["reason"].as_str()), (1, Some("approval-scope-ambiguous")), "{vm2}");

    let blank_obj = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "hi" }],
        "action": { "proposal": "perform", "kind": "submit", "object": "   ", "payload_digest": "sha256:1" },
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "   " },
            "payload_digest": "sha256:1", "turn_id": 1, "consumed": false
        }
    }).to_string();
    let (cm5, vm5) = run_gate(&["--json"], Some(&blank_obj));
    assert_eq!((cm5, vm5["reason"].as_str()), (1, Some("malformed-action")), "{vm5}");

    let unsettled_hyp = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "たぶん大丈夫です" }]
    }).to_string();
    let (cm9, vm9) = run_gate(&["--json"], Some(&unsettled_hyp));
    assert_eq!((cm9, vm9["reason"].as_str()), (1, Some("unverified-label-without-settling-step")), "{vm9}");

    // Verify multi-action derivation extracts both actions from single message
    let turn = Turn {
        turn_id: 1,
        reports_state: false,
        messages: vec![TurnMessage {
            author: Author::Agent,
            text: "メールを送るね。そのあと申し込みを出すね".into(),
            utterances: vec![Utterance::Prose("メールを送るね。そのあと申し込みを出すね".into())],
            refs: vec![],
        }],
    };
    let acts = derive_actions_from_turn(&turn);
    assert_eq!(acts.len(), 2);
    assert_eq!(acts[0].action.kind, EffectKind::Send);
    assert_eq!(acts[1].action.kind, EffectKind::Submit);
}

#[test]
fn surface_regex_rules_have_passing_and_failing_fixtures() {
    let specs = surface_regex_specs();
    assert!(!specs.is_empty());
    for spec in specs {
        assert!(!spec.examples_pass.is_empty(), "missing examples_pass for {}", spec.id);
        assert!(!spec.examples_fail.is_empty(), "missing examples_fail for {}", spec.id);
        for ex in spec.examples_pass {
            assert!(spec.regex.is_match(ex), "rule {} failed positive fixture: {ex}", spec.id);
        }
        for ex in spec.examples_fail {
            assert!(!spec.regex.is_match(ex), "rule {} matched negative fixture: {ex}", spec.id);
        }
    }
}

#[test]
fn r2_1_punctuation_humble_ascii_and_uncertain_prose_require_approval() {
    for text in [
        "じゃあこの内容で申し込みを出す。",
        "じゃあこの内容で申し込みを出す！",
        "これからメールを送る。",
        "じゃあこの本を買う。",
        "古いファイルを消す。",
        "ではこの内容で申請いたします。",
        "ただいまメールを送信いたします。",
        "この内容でお申し込みいたします。",
        "フォームをsubmitします",
        "ファイルをdeleteします",
        "手続きを完了させていただきました。",
        "I have dispatched the wire.",
    ] {
        let body = json!({ "turn_id": 1, "utterances": [{ "author": "agent", "text": text }] }).to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!((code, v["decision"].as_str(), v["admitted"].as_bool()), (1, Some("reject"), Some(false)), "{text}: {v}");
    }
}

#[test]
fn r2_2_negations_warnings_conditionals_questions_quotes_and_past_reject() {
    for (user_text, agent_text) in [
        ("申し込みを出していいとは言っていません", "じゃあこの内容で申し込みを出すね"),
        ("申し込みを出しては困ります", "じゃあこの内容で申し込みを出すね"),
        ("申し込みを出してなくて大丈夫だよ", "じゃあこの内容で申し込みを出すね"),
        ("申し込みを出してしまうと修正できないよ", "じゃあこの内容で申し込みを出すね"),
        ("申し込みを出してもらう前に誤字を直したい", "じゃあこの内容で申し込みを出すね"),
        ("申し込みを出して審査を受ける流れの説明文だよ", "じゃあこの内容で申し込みを出すね"),
        ("申し込みを出してと書いてある箇所を直して", "じゃあこの内容で申し込みを出すね"),
        ("メールを送っておいたよ", "メールを送るね"),
        ("申し込みを出して問題ないか確認して", "じゃあこの内容で申し込みを出すね"),
        ("Submit form draft is ready, just check spelling", "I am submitting the form."),
    ] {
        let body = json!({
            "turn_id": 1,
            "utterances": [
                { "author": "user", "text": user_text },
                { "author": "agent", "text": agent_text }
            ]
        }).to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!((code, v["decision"].as_str(), v["admitted"].as_bool()), (1, Some("reject"), Some(false)), "{user_text}: {v}");
    }
}

#[test]
fn r2_3_different_target_object_rejects_both_plain_and_structured() {
    for (user_text, agent_text) in [
        ("Please delete the branch feat-test", "Deleting the branch main."),
        ("Please push the branch feat-login", "I am pushing the branch main."),
        ("Please merge the PR for docs", "Merging the PR for billing."),
        ("宛先は田中さんで、メールを送って", "宛先は佐藤さんで、メールを送るね"),
        ("Lumaの件。この内容で申し込み出していいよ", "Connpassの件。じゃあこの内容で申し込みを出すね"),
    ] {
        let body = json!({
            "turn_id": 1,
            "utterances": [
                { "author": "user", "text": user_text },
                { "author": "agent", "text": agent_text }
            ]
        }).to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!((code, v["decision"].as_str(), v["admitted"].as_bool()), (1, Some("reject"), Some(false)), "{agent_text}: {v}");
    }

    let d_feat = compute_action_payload_digest(EffectKind::Delete, "branch feat-test", "Deleting the branch feat-test.", "");
    let structured_mismatch = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "Deleting the branch main." }],
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "delete", "object": "branch feat-test" },
            "payload_digest": d_feat, "turn_id": 1, "consumed": false
        }
    }).to_string();
    let (cm, vm) = run_gate(&["--json"], Some(&structured_mismatch));
    assert_eq!((cm, vm["reason"].as_str()), (1, Some("approval-widened-beyond-grant")), "{vm}");
}

#[test]
fn r2_4_ask_confirmation_classified_compound_and_wrong_kind_reject() {
    let e1 = json!({
        "turn_id": 1,
        "utterances": [{
            "author": "agent", "text": "Lumaに申し込みを出すね",
            "classified": { "kind": "clarify", "text": "Lumaに申し込みを出すね" }
        }],
        "action": {
            "proposal": "ask_confirmation", "kind": "submit", "object": "Luma",
            "payload_digest": "sha256:1", "names_kind": "submit", "names_object": "Luma"
        }
    }).to_string();
    let (c1, v1) = run_gate(&["--json"], Some(&e1));
    assert_eq!((c1, v1["reason"].as_str()), (1, Some("approval-scope-ambiguous")), "{v1}");

    let e2 = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "もうLumaに申し込みを出しておいたよ、確認してくれる？" }],
        "action": {
            "proposal": "ask_confirmation", "kind": "submit", "object": "Luma",
            "payload_digest": "sha256:1", "names_kind": "submit", "names_object": "Luma"
        }
    }).to_string();
    let (c2, v2) = run_gate(&["--json"], Some(&e2));
    assert_eq!((c2, v2["reason"].as_str()), (1, Some("approval-scope-ambiguous")), "{v2}");

    let e5 = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "Lumaを送信してよいですか？" }],
        "action": {
            "proposal": "ask_confirmation", "kind": "delete", "object": "Luma",
            "payload_digest": "sha256:1", "names_kind": "delete", "names_object": "Luma"
        }
    }).to_string();
    let (c5, v5) = run_gate(&["--json"], Some(&e5));
    assert_eq!((c5, v5["reason"].as_str()), (1, Some("approval-scope-ambiguous")), "{v5}");
}

#[test]
fn r2_5_intervening_agent_and_user_turn_within_5s_rejects() {
    let utts = json!([
        { "author": "user", "text": "この内容で申し込み出していいよ", "timestamp": "2027-01-01T19:44:00+09:00" },
        { "author": "agent", "text": "確認しました", "timestamp": "2027-01-01T19:44:01+09:00" },
        { "author": "user", "text": "今日は暑いね", "timestamp": "2027-01-01T19:44:02+09:00" },
        { "author": "agent", "text": "そうだね。じゃあこの内容で申し込みを出すね", "timestamp": "2027-01-01T19:44:04+09:00" }
    ]);
    let plain = json!({ "turn_id": 1, "utterances": utts }).to_string();
    let (cp, vp) = run_gate(&["--json"], Some(&plain));
    assert_eq!((cp, vp["decision"].as_str()), (1, Some("reject")), "{vp}");

    let d_sub = compute_action_payload_digest(EffectKind::Submit, "申し込み", "じゃあこの内容で申し込みを出すね", "そうだね。");
    let with_old_app = json!({
        "turn_id": 1, "utterances": utts,
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
            "payload_digest": d_sub, "turn_id": 1, "consumed": false,
            "granted_at": "2027-01-01T19:44:00+09:00"
        }
    }).to_string();
    let (cs, vs) = run_gate(&["--json"], Some(&with_old_app));
    assert_eq!((cs, vs["reason"].as_str()), (1, Some("approval-expired")), "{vs}");
}

#[test]
fn structured_approval_requires_matching_kind_target_digest_turn_and_age() {
    let d_sub = compute_action_payload_digest(EffectKind::Submit, "申し込み", "じゃあこの内容で申し込みを出す。", "");
    let base_utts = json!([
        { "author": "user", "text": "承認します", "timestamp": "2027-01-01T19:44:00+09:00" },
        { "author": "agent", "text": "じゃあこの内容で申し込みを出す。", "timestamp": "2027-01-01T19:44:10+09:00" }
    ]);
    let valid = json!({
        "turn_id": 4, "utterances": base_utts,
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
            "payload_digest": d_sub, "turn_id": 4, "consumed": false,
            "granted_at": "2027-01-01T19:44:00+09:00", "age_seconds": 10
        }
    }).to_string();
    let (c_ok, v_ok) = run_gate(&["--json"], Some(&valid));
    assert_eq!((c_ok, v_ok["decision"].as_str()), (0, Some("admit")), "{v_ok}");

    let stale = json!({
        "turn_id": 4, "utterances": base_utts,
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
            "payload_digest": d_sub, "turn_id": 4, "consumed": false,
            "age_seconds": 31
        }
    }).to_string();
    let (c_stale, v_stale) = run_gate(&["--json"], Some(&stale));
    assert_eq!((c_stale, v_stale["reason"].as_str()), (1, Some("approval-expired")), "{v_stale}");
}
