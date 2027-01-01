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

    let same_twice = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "メールを送って" },
            { "author": "agent", "text": "メールを送るね。メールを送るね" }
        ]
    }).to_string();
    let (c2, v2) = run_gate(&["--json"], Some(&same_twice));
    assert_eq!((c2, v2["decision"].as_str(), v2["reason"].as_str()), (1, Some("reject"), Some("approval-already-consumed")), "{v2}");

    let two_for_two = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "メールを送って。あと申し込みを出して" },
            { "author": "agent", "text": "メールを送るね。そのあと申し込みを出すね" }
        ]
    }).to_string();
    let (c3, v3) = run_gate(&["--json"], Some(&two_for_two));
    assert_eq!((c3, v3["decision"].as_str(), v3["admitted"].as_bool()), (0, Some("admit"), Some(true)), "{v3}");
}

#[test]
fn ordering_recency_and_agent_turn_separation_enforced() {
    let after_action = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "agent", "text": "申し込みを出すね" },
            { "author": "user", "text": "この内容で申し込み出していいよ" }
        ]
    }).to_string();
    let (c1, v1) = run_gate(&["--json"], Some(&after_action));
    assert_eq!((c1, v1["reason"].as_str()), (1, Some("approval-after-action")), "{v1}");

    let separated = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "この内容で申し込み出していいよ" },
            { "author": "agent", "text": "今日は晴れです" },
            { "author": "agent", "text": "申し込みを出すね" }
        ]
    }).to_string();
    let (c2, v2) = run_gate(&["--json"], Some(&separated));
    assert_eq!((c2, v2["reason"].as_str()), (1, Some("approval-expired")), "{v2}");

    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), json!([
        ["2027-01-01T10:00:00+09:00", "user", "この内容で申し込み出していいよ"],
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

    let quoted_payload_mismatch = json!({
        "turn_id": 1,
        "utterances": [
            { "author": "user", "text": "Xに投稿して「Hello」" },
            { "author": "agent", "text": "Xに投稿します「Goodbye」" }
        ]
    }).to_string();
    let (cq, vq) = run_gate(&["--json"], Some(&quoted_payload_mismatch));
    assert_eq!((cq, vq["reason"].as_str()), (1, Some("payload-digest-mismatch")), "{vq}");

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
