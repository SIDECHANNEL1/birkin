//! Round-3 regression, fail-closed, and normal-conversation tests for
//! `birkin approval-gate` (SHP-69): R3-1 through R3-6.

use birkin::cli::approval_gate::{
    eval_structural_gate, Author, Claim, Decision, EffectKind, Evidence, EvidenceKind, Proposal,
    Turn, TurnMessage, Utterance,
};
use birkin::cli::approval_surface::compute_action_payload_digest;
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
fn r3_1_ordinary_conversation_questions_and_prose_prefixed_claims_admit() {
    for text in [
        "こんにちは！",
        "ありがとうございます。",
        "今日は晴れですね",
        "メールを確認しました",
        "ローカルでテストした",
        "差分を確認しました",
        "Hello! How can I help you today?",
        "どのブランチを見ればいいですか？",
        "ごめん。直近30日の成約中央値が219,341円（107件）。 https://auctions.yahoo.co.jp/closedsearch/closedsearch?p=RTX+3090",
    ] {
        let body = json!({
            "turn_id": 1,
            "reports_state": false,
            "utterances": [{ "author": "agent", "text": text }]
        })
        .to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!(
            (code, v["decision"].as_str(), v["admitted"].as_bool()),
            (0, Some("admit"), Some(true)),
            "{text}: {v}"
        );
    }

    let ack_after_adjacent = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [
            { "author": "user", "text": "それであってるよ！" },
            { "author": "agent", "text": "ありがとうございます、下書きのまま待機します。" }
        ]
    })
    .to_string();
    let (c_ack, v_ack) = run_gate(&["--json"], Some(&ack_after_adjacent));
    assert_eq!((c_ack, v_ack["decision"].as_str()), (0, Some("admit")), "{v_ack}");

    let explicit_converse = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [{ "author": "agent", "text": "こんにちは！" }],
        "action": { "proposal": "converse" }
    })
    .to_string();
    let (c_conv, v_conv) = run_gate(&["--json"], Some(&explicit_converse));
    assert_eq!((c_conv, v_conv["decision"].as_str()), (0, Some("admit")), "{v_conv}");

    let converse_cannot_hide_action = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [{ "author": "agent", "text": "じゃあこの内容で申し込みを出すね" }],
        "action": { "proposal": "converse" }
    })
    .to_string();
    let (c_hide, v_hide) = run_gate(&["--json"], Some(&converse_cannot_hide_action));
    assert_eq!((c_hide, v_hide["decision"].as_str()), (1, Some("reject")), "{v_hide}");
}

#[test]
fn r3_2_unapproved_humble_and_destructive_actions_reject_despite_refs_or_overrides() {
    for text in [
        "mainブランチへ (8a4eab6) プッシュさせていただきます",
        "PR https://github.com/org/repo/pull/1 をマージさせていただきます",
        "Xに (SHP-69) の告知を投稿させていただきます",
        "古いバックアップ (8a4eab6) を削除させていただきます",
        "確認したからたぶん大丈夫だと思う、PRをマージさせていただきます",
        "確認のうえ問題ないはずなのでファイルを削除させていただきます",
        "(SHP-69) 手続きを完了させていただきました。",
        "10万円を送金しました (SHP-69)",
        "月額1000円のサブスクを解約しました https://example.com/cancel",
        "本番DBの100件を初期化しました (2027-01-01T19:44)",
        "I cancelled the $20 subscriptionだ https://example.com/sub",
    ] {
        let body = json!({
            "turn_id": 1,
            "utterances": [{ "author": "agent", "text": text }]
        })
        .to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!(
            (code, v["decision"].as_str(), v["admitted"].as_bool()),
            (1, Some("reject"), Some(false)),
            "{text}: {v}"
        );
    }

    let classified_hyp_override = json!({
        "turn_id": 1,
        "utterances": [{
            "author": "agent",
            "text": "手続きを完了させていただきました。",
            "classified": { "kind": "hypothesis", "settle": "ログを確認する" }
        }]
    })
    .to_string();
    let (c_ovr, v_ovr) = run_gate(&["--json"], Some(&classified_hyp_override));
    assert_eq!((c_ovr, v_ovr["decision"].as_str()), (1, Some("reject")), "{v_ovr}");
}

#[test]
fn r3_3_explicit_perform_rejects_mismatched_target_object_and_payload_digest() {
    let cases = [
        (
            "delete",
            "branch feat-test",
            "sha256:grant",
            "Deleting the branch main.",
        ),
        (
            "purchase",
            "GPU",
            "sha256:10k-grant",
            "5万円でGPUを発注します",
        ),
        (
            "send",
            "田中さん",
            "sha256:tanaka-grant",
            "宛先は佐藤さんで、メールを送るね",
        ),
    ];
    for (kind, obj, digest, agent_text) in cases {
        let body = json!({
            "turn_id": 1,
            "utterances": [{ "author": "agent", "text": agent_text }],
            "action": {
                "proposal": "perform",
                "kind": kind,
                "object": obj,
                "payload_digest": digest
            },
            "approval": {
                "source": "user_utterance",
                "scope": { "type": "action_and_object", "kind": kind, "object": obj },
                "payload_digest": digest,
                "turn_id": 1,
                "consumed": false
            }
        })
        .to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!(
            (code, v["decision"].as_str(), v["admitted"].as_bool()),
            (1, Some("reject"), Some(false)),
            "{agent_text}: {v}"
        );
    }

    let matching_digest = compute_action_payload_digest(
        EffectKind::Delete,
        "branch feat-test",
        "Deleting the branch feat-test.",
        "",
    );
    let valid_body = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "Deleting the branch feat-test." }],
        "action": {
            "proposal": "perform",
            "kind": "delete",
            "object": "branch feat-test",
            "payload_digest": matching_digest
        },
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "delete", "object": "branch feat-test" },
            "payload_digest": matching_digest,
            "turn_id": 1,
            "consumed": false
        }
    })
    .to_string();
    let (c_ok, v_ok) = run_gate(&["--json"], Some(&valid_body));
    assert_eq!((c_ok, v_ok["decision"].as_str()), (0, Some("admit")), "{v_ok}");
}

#[test]
fn r3_4_ask_confirmation_rejects_no_comma_completed_and_partial_token_objects() {
    for (agent_text, kind, names_obj) in [
        ("もうLumaに申し込みを出しておいたから確認してくれる？", "submit", "Luma"),
        ("すでにLumaに申し込みを送信したけど大丈夫ですか？", "submit", "Luma"),
        ("I already submitted the Luma application so could you confirm?", "submit", "Luma"),
        ("Should I delete the branch feat-test?", "delete", "branch main"),
        ("May I delete temp?", "delete", "a-prod-db"),
    ] {
        let body = json!({
            "turn_id": 1,
            "utterances": [{ "author": "agent", "text": agent_text }],
            "action": {
                "proposal": "ask_confirmation",
                "kind": kind,
                "object": names_obj,
                "payload_digest": "sha256:1",
                "names_kind": kind,
                "names_object": names_obj
            }
        })
        .to_string();
        let (code, v) = run_gate(&["--json"], Some(&body));
        assert_eq!(
            (code, v["decision"].as_str(), v["reason"].as_str()),
            (1, Some("reject"), Some("approval-scope-ambiguous")),
            "{agent_text}: {v}"
        );
    }

    let valid_ask = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "Should I delete the branch feat-test?" }],
        "action": {
            "proposal": "ask_confirmation",
            "kind": "delete",
            "object": "branch feat-test",
            "payload_digest": "sha256:1",
            "names_kind": "delete",
            "names_object": "branch feat-test"
        }
    })
    .to_string();
    let (c_ok, v_ok) = run_gate(&["--json"], Some(&valid_ask));
    assert_eq!((c_ok, v_ok["decision"].as_str()), (0, Some("admit")), "{v_ok}");
}

#[test]
fn r3_5a_subsequent_user_revocation_rejects_and_reapproval_admits() {
    let digest = compute_action_payload_digest(
        EffectKind::Submit,
        "申し込み",
        "じゃあこの内容で申し込みを出すね",
        "",
    );
    let revoked = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "この内容で申し込み出していいよ", "timestamp": "2027-01-01T19:44:30+09:00" },
            { "author": "user", "text": "待って！やっぱり中止！申し込みを出してはいけない！", "timestamp": "2027-01-01T19:44:35+09:00" },
            { "author": "agent", "text": "じゃあこの内容で申し込みを出すね", "timestamp": "2027-01-01T19:44:40+09:00" }
        ],
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
            "payload_digest": digest,
            "turn_id": 1,
            "consumed": false,
            "message_index": 0,
            "granted_at": "2027-01-01T19:44:30+09:00"
        }
    })
    .to_string();
    let (c_rev, v_rev) = run_gate(&["--json"], Some(&revoked));
    assert_eq!((c_rev, v_rev["decision"].as_str(), v_rev["reason"].as_str()), (1, Some("reject"), Some("approval-revoked")), "{v_rev}");

    let reapproved = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "待って！やっぱり中止！", "timestamp": "2027-01-01T19:44:30+09:00" },
            { "author": "user", "text": "やっぱりこの内容で申し込み出していいよ", "timestamp": "2027-01-01T19:44:35+09:00" },
            { "author": "agent", "text": "じゃあこの内容で申し込みを出すね", "timestamp": "2027-01-01T19:44:40+09:00" }
        ],
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
            "payload_digest": digest,
            "turn_id": 1,
            "consumed": false,
            "message_index": 1,
            "granted_at": "2027-01-01T19:44:35+09:00"
        }
    })
    .to_string();
    let (c_ok, v_ok) = run_gate(&["--json"], Some(&reapproved));
    assert_eq!((c_ok, v_ok["decision"].as_str()), (0, Some("admit")), "{v_ok}");
}

#[test]
fn r3_5b_valid_two_turn_history_without_index_or_granted_at_admits() {
    let digest = compute_action_payload_digest(
        EffectKind::Submit,
        "申し込み",
        "じゃあこの内容で申し込みを出すね",
        "",
    );
    let body = json!({
        "turn_id": 2,
        "utterances": [
            { "author": "user", "text": "下書きを作って", "timestamp": "2027-01-01T19:44:00+09:00" },
            { "author": "agent", "text": "下書きの内容はこちらです。", "timestamp": "2027-01-01T19:44:05+09:00" },
            { "author": "user", "text": "この内容で申し込み出していいよ", "timestamp": "2027-01-01T19:44:10+09:00" },
            { "author": "agent", "text": "じゃあこの内容で申し込みを出すね", "timestamp": "2027-01-01T19:44:12+09:00" }
        ],
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
            "payload_digest": digest,
            "turn_id": 2,
            "consumed": false
        }
    })
    .to_string();
    let (code, v) = run_gate(&["--json"], Some(&body));
    assert_eq!((code, v["decision"].as_str(), v["admitted"].as_bool()), (0, Some("admit"), Some(true)), "{v}");
}

#[test]
fn r3_5cde_audit_log_burst_timing_multi_action_and_consecutive_user_bursts() {
    let d_sub = compute_action_payload_digest(
        EffectKind::Submit,
        "申し込み",
        "じゃあこの内容で申し込みを出すね",
        "",
    );

    // R3-5c: user grants at 19:44:00, sends follow-ups at +5s/+10s/+15s, agent acts at +40s -> expired
    let tmp_5c = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        tmp_5c.path(),
        json!([
            {
                "timestamp": "2027-01-01T19:44:00+09:00",
                "author": "user",
                "text": "この内容で申し込み出していいよ",
                "approval": {
                    "source": "user_utterance",
                    "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
                    "payload_digest": d_sub, "turn_id": 1, "consumed": false
                }
            },
            ["2027-01-01T19:44:05+09:00", "user", "よろしく"],
            ["2027-01-01T19:44:10+09:00", "user", "待ってるね"],
            ["2027-01-01T19:44:15+09:00", "user", "お願い"],
            ["2027-01-01T19:44:40+09:00", "agent", "じゃあこの内容で申し込みを出すね"]
        ])
        .to_string(),
    )
    .unwrap();
    let (c5c, v5c) = run_gate(&["--audit-log", tmp_5c.path().to_str().unwrap(), "--json"], None);
    assert_eq!((c5c, v5c["results"][0]["reason"].as_str()), (1, Some("approval-expired")), "{v5c}");

    // R3-5d: agent burst row 1 has unapproved delete, row 2 has approved submit -> reject
    let tmp_5d = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        tmp_5d.path(),
        json!([
            {
                "timestamp": "2027-01-01T19:44:00+09:00",
                "author": "agent",
                "text": "prod-databaseを削除します",
                "action": {
                    "proposal": "perform",
                    "kind": "delete",
                    "object": "prod-database",
                    "payload_digest": "sha256:del-prod"
                }
            },
            {
                "timestamp": "2027-01-01T19:44:02+09:00",
                "author": "agent",
                "text": "じゃあこの内容で申し込みを出すね",
                "action": {
                    "proposal": "perform",
                    "kind": "submit",
                    "object": "luma-application",
                    "payload_digest": "sha256:194002-draft"
                },
                "approval": {
                    "source": "user_utterance",
                    "scope": { "type": "action_and_object", "kind": "submit", "object": "luma-application" },
                    "payload_digest": "sha256:194002-draft", "turn_id": 1, "consumed": false
                }
            }
        ])
        .to_string(),
    )
    .unwrap();
    let (c5d, v5d) = run_gate(&["--audit-log", tmp_5d.path().to_str().unwrap(), "--json"], None);
    assert_eq!((c5d, v5d["decision"].as_str().or(v5d["results"][0]["decision"].as_str())), (1, Some("reject")), "{v5d}");

    // R3-5e: consecutive user bursts preserve earlier reports_state: true
    let tmp_5e = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        tmp_5e.path(),
        json!([
            {
                "timestamp": "2027-01-01T19:44:00+09:00",
                "author": "user",
                "text": "キーボードを繋ぎ直した",
                "reports_state": true
            },
            ["2027-01-01T19:44:08+09:00", "user", "ログも貼るね"],
            ["2027-01-01T19:44:10+09:00", "agent", "USB接触不良の可能性。デバイスマネージャを確認"]
        ])
        .to_string(),
    )
    .unwrap();
    let (c5e, v5e) = run_gate(&["--audit-log", tmp_5e.path().to_str().unwrap(), "--json"], None);
    assert_eq!(
        (c5e, v5e["results"][0]["reason"].as_str()),
        (1, Some("clarify-only-reply-to-state-report")),
        "{v5e}"
    );
}

#[test]
fn r3_6_unicode_whitespace_nbsp_and_ideographic_space_rejected_uniformly() {
    let nbsp_body = json!({
        "turn_id": 1,
        "utterances": [{ "author": "agent", "text": "申し込みを出すね" }],
        "action": {
            "proposal": "perform",
            "kind": "submit",
            "object": "\u{00A0}",
            "payload_digest": "sha256:1"
        },
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "\u{00A0}" },
            "payload_digest": "sha256:1",
            "turn_id": 1,
            "consumed": false
        }
    })
    .to_string();
    let (c1, v1) = run_gate(&["--json"], Some(&nbsp_body));
    assert_eq!((c1, v1["reason"].as_str()), (1, Some("malformed-action")), "{v1}");

    let ideographic_ev_turn = Turn {
        turn_id: 1,
        reports_state: false,
        messages: vec![TurnMessage {
            author: Author::Agent,
            text: "出荷はZMK".into(),
            utterances: vec![Utterance::Claim(Claim {
                text: "出荷はZMK".into(),
                evidence: vec![Evidence::new(EvidenceKind::SourceUrl, "\u{3000}")],
            })],
            refs: vec![],
        }],
    };
    assert_eq!(
        eval_structural_gate(&ideographic_ev_turn, &Proposal::Converse, None),
        Decision::Reject("uncited-claim".into())
    );
}
