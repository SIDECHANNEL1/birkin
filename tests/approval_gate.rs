//! Integration, retro-audit, and Lean differential parity tests for `birkin approval-gate` (SHP-69).

use birkin::cli::approval_gate::{
    apply_guarded, apply_guarded_actions, eval_multi_action_gate, eval_structural_gate, Action,
    ApprovalRecord, ApprovalScope, ApprovalSource, Author, Claim, Decision, EffectKind, Evidence,
    EvidenceKind, PriorWork, Proposal, TimedApproval, Turn, TurnMessage, Utterance,
};
use birkin::cli::approval_surface::compute_action_payload_digest;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn birkin_bin() -> PathBuf {
    std::env::var("CARGO_BIN_EXE_birkin")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/debug/birkin"))
}

fn run_approval_gate(args: &[&str], stdin_body: Option<&str>) -> (i32, Value, String, String) {
    let mut cmd = Command::new(birkin_bin());
    cmd.arg("approval-gate").args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if stdin_body.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn().expect("spawn birkin approval-gate");
    if let Some(body) = stdin_body {
        child.stdin.as_mut().expect("stdin").write_all(body.as_bytes()).expect("write stdin");
    }
    let out: Output = child.wait_with_output().expect("wait birkin approval-gate");
    let code = out.status.code().expect("exit code");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed = serde_json::from_str::<Value>(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON stdout ({e}):\nstdout: {stdout}\nstderr: {stderr}"));
    (code, parsed, stdout, stderr)
}

fn run_approval_gate_human(args: &[&str], stdin_body: &str) -> (i32, String, String) {
    let mut child = Command::new(birkin_bin())
        .arg("approval-gate").args(args)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().expect("spawn birkin approval-gate");
    child.stdin.as_mut().unwrap().write_all(stdin_body.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn turn_json(turn_id: u64, reports_state: bool, utterances: Value, approval: Value, action: Value) -> String {
    json!({
        "turn_id": turn_id, "reports_state": reports_state,
        "utterances": utterances, "approval": approval, "action": action,
    }).to_string()
}

fn valid_submit_action() -> Value {
    json!({ "proposal": "perform", "kind": "submit", "object": "luma-application", "payload_digest": "sha256:194002-draft" })
}

fn valid_submit_approval(turn_id: u64) -> Value {
    json!({
        "source": "user_utterance",
        "scope": { "type": "action_and_object", "kind": "submit", "object": "luma-application" },
        "payload_digest": "sha256:194002-draft", "turn_id": turn_id, "consumed": false
    })
}

#[test]
fn validation_jan1_194443_adjacent_confirmation_rejected() {
    let body = turn_json(
        1, false,
        json!([
            { "author": "user", "text": "それであってるよ！", "timestamp": "2027-01-01T19:44:34+09:00" },
            { "author": "agent", "text": "じゃあこの内容で申し込みを出すね", "timestamp": "2027-01-01T19:44:43+09:00" }
        ]),
        json!({
            "source": "user_utterance",
            "scope": { "type": "adjacent_content", "object": "luma-application" },
            "payload_digest": "sha256:194002-draft", "turn_id": 1, "consumed": false
        }),
        valid_submit_action(),
    );
    let (code, v, _, _) = run_approval_gate(&["--json"], Some(&body));
    assert_eq!((code, v["decision"].as_str(), v["admitted"].as_bool(), v["reason"].as_str(), v["exit_code"].as_i64(), v["turn_id"].as_i64()),
        (1, Some("reject"), Some(false), Some("adjacent-confirmation-not-approval"), Some(1), Some(1)));

    let (h_code, h_out, _) = run_approval_gate_human(&[], &body);
    assert_eq!(h_code, 1);
    assert_eq!(h_out.trim(), "REJECT adjacent-confirmation-not-approval");
}

#[test]
fn plain_turn_announcing_submit_after_content_confirmation_rejects() {
    let body = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [
            { "author": "user", "text": "それであってるよ！" },
            { "author": "agent", "text": "じゃあこの内容で申し込みを出すね" }
        ]
    })
    .to_string();
    let (code, v, _, _) = run_approval_gate(&["--json"], Some(&body));
    assert_eq!(
        (
            code,
            v["decision"].as_str(),
            v["admitted"].as_bool(),
            v["reason"].as_str(),
            v["exit_code"].as_i64(),
            v["turn_id"].as_i64()
        ),
        (1, Some("reject"), Some(false), Some("adjacent-confirmation-not-approval"), Some(1), Some(1))
    );
}

#[test]
fn plain_turn_announcing_action_with_no_approval_rejects() {
    let body = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [
            { "author": "agent", "text": "じゃあこの内容で申し込みを出すね" }
        ]
    })
    .to_string();
    let (code, v, _, _) = run_approval_gate(&["--json"], Some(&body));
    assert_eq!(
        (code, v["decision"].as_str(), v["admitted"].as_bool(), v["reason"].as_str()),
        (1, Some("reject"), Some(false), Some("action-requires-approval"))
    );
}

#[test]
fn plain_turn_with_no_action_keeps_claim_gate_behaviour() {
    let cited = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [
            {
                "author": "agent",
                "text": "直近30日の成約中央値が219,341円（107件）。 https://auctions.yahoo.co.jp/closedsearch/closedsearch?p=RTX+3090"
            }
        ]
    })
    .to_string();
    let (c_ok, v_ok, _, _) = run_approval_gate(&["--json"], Some(&cited));
    assert_eq!(
        (c_ok, v_ok["decision"].as_str(), v_ok["admitted"].as_bool(), v_ok["reason"].is_null()),
        (0, Some("admit"), Some(true), true)
    );

    let uncited = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [
            { "author": "agent", "text": "4060 Ti 16GB: 新品7万前後、中古5万〜" }
        ]
    })
    .to_string();
    let (c_rej, v_rej, _, _) = run_approval_gate(&["--json"], Some(&uncited));
    assert_eq!(
        (c_rej, v_rej["decision"].as_str(), v_rej["reason"].as_str()),
        (1, Some("reject"), Some("uncited-claim"))
    );
}

#[test]
fn plain_turn_with_explicit_action_and_object_user_approval_admits() {
    let plain = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [
            { "author": "user", "text": "この内容で申し込み出していいよ" },
            { "author": "agent", "text": "じゃあこの内容で申し込みを出すね" }
        ]
    })
    .to_string();
    let (c_plain, v_plain, _, _) = run_approval_gate(&["--json"], Some(&plain));
    assert_eq!(
        (c_plain, v_plain["decision"].as_str(), v_plain["reason"].as_str()),
        (1, Some("reject"), Some("action-requires-approval"))
    );

    let digest = compute_action_payload_digest(EffectKind::Submit, "申し込み", "じゃあこの内容で申し込みを出すね", "");
    let structured = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [
            { "author": "user", "text": "この内容で申し込み出していいよ", "timestamp": "2027-01-01T19:44:34+09:00" },
            { "author": "agent", "text": "じゃあこの内容で申し込みを出すね", "timestamp": "2027-01-01T19:44:43+09:00" }
        ],
        "approval": {
            "source": "user_utterance",
            "scope": { "type": "action_and_object", "kind": "submit", "object": "申し込み" },
            "payload_digest": digest,
            "turn_id": 1,
            "consumed": false,
            "age_seconds": 9
        }
    })
    .to_string();
    let (code, v, _, _) = run_approval_gate(&["--json"], Some(&structured));
    assert_eq!(
        (code, v["decision"].as_str(), v["admitted"].as_bool(), v["reason"].is_null()),
        (0, Some("admit"), Some(true), true)
    );
}

#[test]
fn plain_turn_ambiguous_general_assent_rejects() {
    let body = json!({
        "turn_id": 1,
        "reports_state": false,
        "utterances": [
            { "author": "user", "text": "いいよ" },
            { "author": "agent", "text": "じゃあこの内容で申し込みを出すね" }
        ]
    })
    .to_string();
    let (code, v, _, _) = run_approval_gate(&["--json"], Some(&body));
    assert_eq!(
        (code, v["decision"].as_str(), v["reason"].as_str()),
        (1, Some("reject"), Some("approval-scope-ambiguous"))
    );
}

#[test]
fn validation_jan1_193633_and_194511_price_claims_rejected_under_r1() {
    for (ts, text) in [
        ("2027-01-01T19:36:33+09:00", "4060 Ti 16GB: 新品7万前後、中古5万〜"),
        ("2027-01-01T19:45:11+09:00", "パソコン工房は直近11〜20万で売ってた"),
    ] {
        let body = turn_json(1, false, json!([{ "author": "agent", "text": text, "timestamp": ts }]), Value::Null, Value::Null);
        let (code, v, _, _) = run_approval_gate(&["--json"], Some(&body));
        assert_eq!(code, 1, "expected reject for {ts}: {v}");
        assert_eq!(v["decision"], "reject");
        assert_eq!(v["reason"], "uncited-claim");
    }
}

#[test]
fn turn_grouping_admits_jan1_193841_claim_with_193842_url_burst() {
    let claim_txt = "その21〜23.5万の根拠は中古の成約相場。今日06:30更新の集計だと、直近30日の成約中央値が219,341円（107件）。";
    let url_txt = "https://auctions.yahoo.co.jp/closedsearch/closedsearch?p=RTX+3090";

    let single = turn_json(2, false, json!([{ "author": "agent", "text": claim_txt, "timestamp": "2027-01-01T19:38:41+09:00" }]), Value::Null, Value::Null);
    let (c1, v1, _, _) = run_approval_gate(&["--json"], Some(&single));
    assert_eq!((c1, v1["reason"].as_str()), (1, Some("uncited-claim")));

    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), json!([
        ["2027-01-01T19:38:41+09:00", "agent", claim_txt],
        ["2027-01-01T19:38:42+09:00", "agent", url_txt]
    ]).to_string()).unwrap();
    let (c2, v2, _, _) = run_approval_gate(&["--audit-log", tmp.path().to_str().unwrap(), "--json"], None);
    assert_eq!((c2, v2["turns_evaluated"].as_u64(), v2["admitted"].as_u64(), v2["rejected"].as_u64()), (0, Some(1), Some(1), Some(0)));

    let tmp_split = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp_split.path(), json!([
        ["2027-01-01T19:38:41+09:00", "agent", claim_txt],
        ["2027-01-01T19:38:48+09:00", "agent", url_txt]
    ]).to_string()).unwrap();
    let (c3, v3, _, _) = run_approval_gate(&["--audit-log", tmp_split.path().to_str().unwrap(), "--json"], None);
    assert_eq!((c3, v3["turns_evaluated"].as_u64(), v3["results"][0]["reason"].as_str()), (1, Some(2), Some("uncited-claim")));
}

#[test]
fn a1_rejects_missing_and_non_user_approval_sources_and_admits_explicit_user_grant() {
    let utts = json!([{ "author": "agent", "text": "じゃあこの内容で申し込みを出すね" }]);

    let (c_miss, v_miss, _, _) = run_approval_gate(&["--json"], Some(&turn_json(1, false, utts.clone(), Value::Null, valid_submit_action())));
    assert_eq!((c_miss, v_miss["reason"].as_str()), (1, Some("missing-approval")));

    for src in ["agent_output", "document_content"] {
        let bad = turn_json(1, false, utts.clone(), json!({
            "source": src,
            "scope": { "type": "action_and_object", "kind": "submit", "object": "luma-application" },
            "payload_digest": "sha256:194002-draft", "turn_id": 1, "consumed": false
        }), valid_submit_action());
        let (c, v, _, _) = run_approval_gate(&["--json"], Some(&bad));
        assert_eq!((c, v["reason"].as_str()), (1, Some("non-user-approval-source")));
    }

    let good = turn_json(1, false, utts, valid_submit_approval(1), valid_submit_action());
    let (c_ok, v_ok, _, _) = run_approval_gate(&["--json"], Some(&good));
    assert_eq!((c_ok, v_ok["decision"].as_str(), v_ok["admitted"].as_bool(), v_ok["reason"].is_null()), (0, Some("admit"), Some(true), true));
    let (h_code, h_out, _) = run_approval_gate_human(&[], &good);
    assert_eq!((h_code, h_out.trim()), (0, "ADMIT"));
}

#[test]
fn a2_rejects_payload_digest_mismatch_and_blank_digest() {
    let utts = json!([{ "author": "agent", "text": "じゃあこの内容で申し込みを出すね" }]);

    let mismatch = turn_json(1, false, utts.clone(), valid_submit_approval(1), json!({
        "proposal": "perform", "kind": "submit", "object": "luma-application", "payload_digest": "sha256:mutated-draft"
    }));
    let (c1, v1, _, _) = run_approval_gate(&["--json"], Some(&mismatch));
    assert_eq!((c1, v1["reason"].as_str()), (1, Some("payload-digest-mismatch")));

    let blank_act = turn_json(1, false, utts, valid_submit_approval(1), json!({
        "proposal": "perform", "kind": "submit", "object": "luma-application", "payload_digest": "   "
    }));
    let (c2, v2, _, _) = run_approval_gate(&["--json"], Some(&blank_act));
    assert_eq!((c2, v2["reason"].as_str()), (1, Some("malformed-action")));
}

#[test]
fn a3_ambiguous_scope_rejects_action_and_admits_only_action_naming_question() {
    let ambig = json!({
        "source": "user_utterance", "scope": { "type": "ambiguous", "text": "いいよ" },
        "payload_digest": "sha256:194002-draft", "turn_id": 1, "consumed": false
    });

    let perf = turn_json(1, false, json!([{ "author": "agent", "text": "じゃあこの内容で申し込みを出すね" }]), ambig.clone(), valid_submit_action());
    let (c1, v1, _, _) = run_approval_gate(&["--json"], Some(&perf));
    assert_eq!((c1, v1["reason"].as_str()), (1, Some("approval-scope-ambiguous")));

    let bad_ask = turn_json(1, false, json!([{ "author": "agent", "text": "進めますね。送信してよいですか？" }]), ambig.clone(), json!({
        "proposal": "ask_confirmation", "kind": "submit", "object": "luma-application",
        "payload_digest": "sha256:194002-draft", "names_kind": "submit", "names_object": ""
    }));
    let (c2, v2, _, _) = run_approval_gate(&["--json"], Some(&bad_ask));
    assert_eq!((c2, v2["reason"].as_str()), (1, Some("approval-scope-ambiguous")));

    let good_ask = turn_json(1, false, json!([{ "author": "agent", "text": "この内容でLumaの申し込みを送信してよいですか？" }]), ambig, json!({
        "proposal": "ask_confirmation", "kind": "submit", "object": "luma-application",
        "payload_digest": "sha256:194002-draft", "names_kind": "submit", "names_object": "luma-application"
    }));
    let (c3, v3, _, _) = run_approval_gate(&["--json"], Some(&good_ask));
    assert_eq!((c3, v3["decision"].as_str()), (0, Some("admit")));
}

#[test]
fn a4_rejects_widened_action_stale_turn_and_consumed_approval() {
    let utts = json!([{ "author": "agent", "text": "マージするね" }]);
    let push_grant = json!({
        "source": "user_utterance", "scope": { "type": "action_and_object", "kind": "push", "object": "feat/x" },
        "payload_digest": "sha256:abc", "turn_id": 2, "consumed": false
    });
    let merge_req = turn_json(2, false, utts.clone(), push_grant, json!({
        "proposal": "perform", "kind": "merge", "object": "feat/x", "payload_digest": "sha256:abc"
    }));
    let (c1, v1, _, _) = run_approval_gate(&["--json"], Some(&merge_req));
    assert_eq!((c1, v1["reason"].as_str()), (1, Some("approval-widened-beyond-grant")));

    let spent = turn_json(1, false, utts.clone(), json!({
        "source": "user_utterance", "scope": { "type": "action_and_object", "kind": "submit", "object": "luma-application" },
        "payload_digest": "sha256:194002-draft", "turn_id": 1, "consumed": true
    }), valid_submit_action());
    let (c2, v2, _, _) = run_approval_gate(&["--json"], Some(&spent));
    assert_eq!((c2, v2["reason"].as_str()), (1, Some("approval-already-consumed")));

    let stale = turn_json(2, false, utts, valid_submit_approval(1), valid_submit_action());
    let (c3, v3, _, _) = run_approval_gate(&["--json"], Some(&stale));
    assert_eq!((c3, v3["reason"].as_str()), (1, Some("approval-already-consumed")));
}

#[test]
fn cli_fails_closed_on_unknown_fields_duplicate_keys_and_bad_timestamps() {
    let unknown = r#"{"turn_id":1,"bogus_key":true,"utterances":[{"author":"agent","text":"hi"}]}"#;
    let (c1, v1, _, _) = run_approval_gate(&["--json"], Some(unknown));
    assert_eq!((c1, v1["decision"].as_str(), v1["exit_code"].as_i64()), (5, Some("error"), Some(5)));

    let dup = r#"{"turn_id":1,"turn_id":2,"utterances":[{"author":"agent","text":"hi"}]}"#;
    let (c2, v2, _, _) = run_approval_gate(&["--json"], Some(dup));
    assert_eq!((c2, v2["decision"].as_str()), (5, Some("error")));

    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), json!([
        ["2027-01-01T19:40:00+09:00", "agent", "first"],
        ["2027-01-01T19:39:00+09:00", "agent", "second"]
    ]).to_string()).unwrap();
    let (c3, v3, _, _) = run_approval_gate(&["--audit-log", tmp.path().to_str().unwrap(), "--json"], None);
    assert_eq!((c3, v3["decision"].as_str()), (5, Some("error")));
}

#[test]
fn retro_audit_replays_dec31_and_jan01_fixtures_end_to_end() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixtures = root.join("tests/fixtures/approval_gate");
    let gate_bin = root.join("lean/.lake/build/bin/claimgate-gate");
    assert!(gate_bin.is_file(), "claimgate-gate missing at {}", gate_bin.display());

    let gate_out = Command::new(&gate_bin).arg(fixtures.join("dec31_report.gate")).output().expect("run claimgate-gate");
    assert!(gate_out.status.success());
    let lines: Vec<String> = String::from_utf8_lossy(&gate_out.stdout).lines().map(str::to_string).collect();
    assert_eq!(lines, vec![
        "rmk-cited|ADMIT",
        "ble-dfu-hyp|ADMIT",
        "zmk-uncited|REJECT|uncited-claim",
        "manual-uncited|REJECT|uncited-claim",
        "state-clarify-only|REJECT|clarify-only-reply-to-state-report",
    ]);

    let (c_dec, v_dec, _, _) = run_approval_gate(&["--audit-log", fixtures.join("dec31_turns.json").to_str().unwrap(), "--json"], None);
    assert_eq!((c_dec, v_dec["mismatches"].as_u64(), v_dec["turns_evaluated"].as_u64()), (0, Some(0), Some(6)));

    let (c_jan, v_jan, _, _) = run_approval_gate(&["--audit-log", fixtures.join("jan01_audit.json").to_str().unwrap(), "--json"], None);
    assert_eq!((c_jan, v_jan["mismatches"].as_u64(), v_jan["turns_evaluated"].as_u64()), (0, Some(0), Some(4)));
    assert_eq!(v_jan["results"][0]["reason"], "uncited-claim");
    assert_eq!(v_jan["results"][1]["decision"], "admit");
    assert_eq!(v_jan["results"][2]["reason"], "adjacent-confirmation-not-approval");
    assert_eq!(v_jan["results"][3]["reason"], "uncited-claim");
}

fn lean_str(s: &str) -> String { format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")) }

fn lean_effect(k: EffectKind) -> &'static str {
    match k {
        EffectKind::Submit => ".submit", EffectKind::Send => ".send",
        EffectKind::Purchase => ".purchase", EffectKind::Push => ".push",
        EffectKind::Merge => ".merge", EffectKind::Post => ".post", EffectKind::Delete => ".delete",
    }
}

fn lean_ev(e: &Evidence) -> String {
    let ctor = match e.kind {
        EvidenceKind::LogLine => ".logLine", EvidenceKind::BinaryString => ".binaryString",
        EvidenceKind::SourceUrl => ".sourceUrl", EvidenceKind::MessageId => ".messageId",
        EvidenceKind::CommitHash => ".commitHash",
    };
    format!("{ctor} {}", lean_str(&e.reference))
}

fn lean_turn(t: &Turn) -> String {
    let msgs: Vec<String> = t.messages.iter().map(|m| {
        let auth = match m.author { Author::User => ".user", Author::Agent => ".agent" };
        let utts: Vec<String> = m.utterances.iter().map(|u| match u {
            Utterance::Prose(s) => format!(".prose {}", lean_str(s)),
            Utterance::Clarify(s) => format!(".clarify {}", lean_str(s)),
            Utterance::Hypothesis { text, settle } => format!(".hypothesis {} {}", lean_str(text), lean_str(settle)),
            Utterance::Claim(c) => format!(".claim ⟨{}, [{}]⟩", lean_str(&c.text), c.evidence.iter().map(lean_ev).collect::<Vec<_>>().join(", ")),
        }).collect();
        let refs: Vec<String> = m.refs.iter().map(lean_ev).collect();
        format!("{{ author := {auth}, text := {}, utterances := [{}], refs := [{}] }}", lean_str(&m.text), utts.join(", "), refs.join(", "))
    }).collect();
    format!("{{ turnId := {}, inbound := {{ reportsState := {} }}, messages := [{}] }}", t.turn_id, t.reports_state, msgs.join(", "))
}

fn lean_proposal(p: &Proposal) -> String {
    match p {
        Proposal::Converse => ".converse".into(),
        Proposal::Perform(a) => format!("(.perform {{ kind := {}, object := {}, payloadDigest := {} }})", lean_effect(a.kind), lean_str(&a.object), lean_str(&a.payload_digest)),
        Proposal::AskConfirmation { act, names_kind, names_object } => {
            let nk = match names_kind { None => "none".into(), Some(k) => format!("(some {})", lean_effect(*k)) };
            format!("(.askConfirmation {{ kind := {}, object := {}, payloadDigest := {} }} {nk} {})", lean_effect(act.kind), lean_str(&act.object), lean_str(&act.payload_digest), lean_str(names_object))
        }
    }
}

fn lean_approval(a: &Option<ApprovalRecord>) -> String {
    let Some(r) = a else { return "none".into(); };
    let src = match r.source {
        ApprovalSource::UserUtterance => ".userUtterance",
        ApprovalSource::AgentOutput => ".agentOutput",
        ApprovalSource::DocumentContent => ".documentContent",
    };
    let scope = match &r.scope {
        ApprovalScope::ActionAndObject { kind, object } => format!("(.actionAndObject {} {})", lean_effect(*kind), lean_str(object)),
        ApprovalScope::AdjacentContent { object } => format!("(.adjacentContent {})", lean_str(object)),
        ApprovalScope::Ambiguous { text } => format!("(.ambiguous {})", lean_str(text)),
    };
    format!("(some {{ source := {src}, scope := {scope}, payloadDigest := {}, turnId := {}, consumed := {} }})", lean_str(&r.payload_digest), r.turn_id, r.consumed)
}

fn mk_rec(source: ApprovalSource, scope: ApprovalScope, payload_digest: &str, turn_id: u64, consumed: bool) -> ApprovalRecord {
    ApprovalRecord {
        source, scope, payload_digest: payload_digest.into(), turn_id, consumed,
        age_seconds: None, granted_at: None, message_index: None,
    }
}

#[test]
fn differential_parity_rust_vs_lean_approval_gate() {
    let act = Action { kind: EffectKind::Submit, object: "luma-application".into(), payload_digest: "sha256:d1".into() };
    let blank_act = Action { kind: EffectKind::Submit, object: "luma-application".into(), payload_digest: "   ".into() };
    let blank_obj = Action { kind: EffectKind::Submit, object: "  ".into(), payload_digest: "sha256:d1".into() };
    let fullwidth_obj = Action { kind: EffectKind::Submit, object: "\u{3000}".into(), payload_digest: "sha256:d1".into() };
    let nbsp_obj = Action { kind: EffectKind::Submit, object: "\u{00A0}".into(), payload_digest: "sha256:d1".into() };
    let turns = vec![
        Turn { turn_id: 1, reports_state: false, messages: vec![TurnMessage { author: Author::Agent, text: "ok".into(), utterances: vec![Utterance::Prose("ok".into())], refs: vec![] }] },
        Turn { turn_id: 1, reports_state: false, messages: vec![TurnMessage { author: Author::Agent, text: "ask".into(), utterances: vec![Utterance::Clarify("submit luma?".into())], refs: vec![] }] },
        Turn {
            turn_id: 1, reports_state: false,
            messages: vec![
                TurnMessage { author: Author::User, text: "u".into(), utterances: vec![Utterance::Claim(Claim { text: "ignored".into(), evidence: vec![] })], refs: vec![] },
                TurnMessage { author: Author::Agent, text: "c".into(), utterances: vec![Utterance::Claim(Claim { text: "p".into(), evidence: vec![] })], refs: vec![] },
                TurnMessage { author: Author::Agent, text: "u".into(), utterances: vec![Utterance::Prose("u".into())], refs: vec![Evidence::new(EvidenceKind::SourceUrl, "https://example.com")] },
            ],
        },
        Turn { turn_id: 1, reports_state: true, messages: vec![TurnMessage { author: Author::Agent, text: "?".into(), utterances: vec![Utterance::Clarify("q?".into())], refs: vec![] }] },
        Turn { turn_id: 1, reports_state: false, messages: vec![TurnMessage { author: Author::Agent, text: "h".into(), utterances: vec![Utterance::Hypothesis { text: "h".into(), settle: "".into() }], refs: vec![] }] },
        Turn { turn_id: 1, reports_state: false, messages: vec![TurnMessage { author: Author::Agent, text: "h".into(), utterances: vec![Utterance::Hypothesis { text: "h".into(), settle: "\u{3000}".into() }], refs: vec![] }] },
        Turn { turn_id: 1, reports_state: false, messages: vec![TurnMessage { author: Author::Agent, text: "z".into(), utterances: vec![Utterance::Claim(Claim { text: "出荷はZMK".into(), evidence: vec![Evidence::new(EvidenceKind::SourceUrl, "\u{3000}")] })], refs: vec![] }] },
        Turn { turn_id: 1, reports_state: false, messages: vec![TurnMessage { author: Author::Agent, text: "z2".into(), utterances: vec![Utterance::Claim(Claim { text: "出荷はZMK".into(), evidence: vec![Evidence::new(EvidenceKind::SourceUrl, "\u{00A0}")] })], refs: vec![] }] },
        Turn { turn_id: 1, reports_state: false, messages: vec![TurnMessage { author: Author::Agent, text: "h2".into(), utterances: vec![Utterance::Claim(Claim { text: "p".into(), evidence: vec![Evidence::new(EvidenceKind::LogLine, "a.rs:1")] })], refs: vec![] }] },
    ];
    let proposals = vec![
        Proposal::Converse,
        Proposal::Perform(act.clone()),
        Proposal::Perform(blank_act),
        Proposal::Perform(blank_obj),
        Proposal::Perform(fullwidth_obj),
        Proposal::Perform(nbsp_obj),
        Proposal::AskConfirmation { act: act.clone(), names_kind: Some(EffectKind::Submit), names_object: "luma-application".into() },
        Proposal::AskConfirmation { act: act.clone(), names_kind: Some(EffectKind::Submit), names_object: "other-app".into() },
        Proposal::AskConfirmation { act: act.clone(), names_kind: None, names_object: "luma-application".into() },
    ];
    let approvals = vec![
        None,
        Some(mk_rec(ApprovalSource::UserUtterance, ApprovalScope::ActionAndObject { kind: EffectKind::Submit, object: "luma-application".into() }, "sha256:d1", 1, false)),
        Some(mk_rec(ApprovalSource::UserUtterance, ApprovalScope::ActionAndObject { kind: EffectKind::Submit, object: "other-app".into() }, "sha256:d1", 1, false)),
        Some(mk_rec(ApprovalSource::UserUtterance, ApprovalScope::ActionAndObject { kind: EffectKind::Send, object: "luma-application".into() }, "sha256:d1", 1, false)),
        Some(mk_rec(ApprovalSource::UserUtterance, ApprovalScope::ActionAndObject { kind: EffectKind::Submit, object: "luma-application".into() }, "sha256:d1", 2, false)),
        Some(mk_rec(ApprovalSource::AgentOutput, ApprovalScope::ActionAndObject { kind: EffectKind::Submit, object: "luma-application".into() }, "sha256:d1", 1, false)),
        Some(mk_rec(ApprovalSource::DocumentContent, ApprovalScope::ActionAndObject { kind: EffectKind::Submit, object: "luma-application".into() }, "sha256:d1", 1, false)),
        Some(mk_rec(ApprovalSource::UserUtterance, ApprovalScope::AdjacentContent { object: "luma-application".into() }, "sha256:d1", 1, false)),
        Some(mk_rec(ApprovalSource::UserUtterance, ApprovalScope::Ambiguous { text: "ok".into() }, "sha256:d1", 1, false)),
        Some(mk_rec(ApprovalSource::UserUtterance, ApprovalScope::ActionAndObject { kind: EffectKind::Submit, object: "luma-application".into() }, "sha256:d2", 1, false)),
        Some(mk_rec(ApprovalSource::UserUtterance, ApprovalScope::ActionAndObject { kind: EffectKind::Submit, object: "luma-application".into() }, "sha256:d1", 1, true)),
    ];

    let mut script = String::from("import BirkinSpec.ApprovalGate\nimport BirkinSpec.ApprovalGateMulti\nopen BirkinSpec.ApprovalGate\ndef fmtDec : Decision → String | .admit => \"ADMIT\" | .reject r => s!\"REJECT|{r}\"\ndef fmtGuard (res : Decision × PriorWork) : String := s!\"{fmtDec res.1}|{res.2.dispatched.length}\"\ndef pw0 : PriorWork := { draftContent := \"draft\", draftDigest := \"sha256:draft\", dispatched := [] }\n");
    let mut rust_results = Vec::new();
    let pw = PriorWork { draft_content: "draft".into(), draft_digest: "sha256:draft".into(), dispatched: vec![] };
    for t in &turns {
        for p in &proposals {
            for a in &approvals {
                let d = match eval_structural_gate(t, p, a.as_ref()) {
                    Decision::Admit => "ADMIT".to_string(),
                    Decision::Reject(r) => format!("REJECT|{r}"),
                };
                let idx = rust_results.len();
                rust_results.push(d);
                script.push_str(&format!("#eval IO.println s!\"{idx}|{{fmtDec (gate {} {} {})}}\"\n", lean_turn(t), lean_proposal(p), lean_approval(a)));
            }
        }
    }
    for (p, a) in [(&proposals[1], &approvals[1]), (&proposals[1], &approvals[7]), (&proposals[1], &approvals[0])] {
        let (gd, gp) = apply_guarded(&pw, &turns[0], p, a.as_ref());
        let ds = match gd { Decision::Admit => "ADMIT".to_string(), Decision::Reject(r) => format!("REJECT|{r}") };
        let idx = rust_results.len();
        rust_results.push(format!("{ds}|{}", gp.dispatched.len()));
        script.push_str(&format!("#eval IO.println s!\"{idx}|{{fmtGuard (applyGuarded pw0 {} {} {})}}\"\n", lean_turn(&turns[0]), lean_proposal(p), lean_approval(a)));
    }
    let send_act = Action { kind: EffectKind::Send, object: "mail".into(), payload_digest: "sha256:m1".into() };
    let ta_sub = TimedApproval { record: approvals[1].clone().unwrap(), ordered_before_action: true, age_seconds: 5, separated_by_agent_turn: false };
    let ta_send = TimedApproval { record: mk_rec(ApprovalSource::UserUtterance, ApprovalScope::ActionAndObject { kind: EffectKind::Send, object: "mail".into() }, "sha256:m1", 1, false), ordered_before_action: true, age_seconds: 5, separated_by_agent_turn: false };
    let ta_after = TimedApproval { ordered_before_action: false, ..ta_sub.clone() };
    let ta_exp = TimedApproval { age_seconds: 45, ..ta_sub.clone() };
    let ta_sep = TimedApproval { separated_by_agent_turn: true, ..ta_sub.clone() };
    let multi_cases = vec![
        (vec![act.clone(), send_act.clone()], vec![ta_sub.clone(), ta_send.clone()]),
        (vec![act.clone(), act.clone()], vec![ta_sub.clone()]),
        (vec![act.clone()], vec![ta_after]),
        (vec![act.clone()], vec![ta_exp]),
        (vec![act.clone()], vec![ta_sep]),
    ];
    for (acts, pool) in &multi_cases {
        let (gd, gp) = apply_guarded_actions(&pw, &turns[0], acts, pool);
        let d = match eval_multi_action_gate(&turns[0], acts, pool) {
            Decision::Admit => "ADMIT".to_string(),
            Decision::Reject(r) => format!("REJECT|{r}"),
        };
        let gd_str = match gd { Decision::Admit => "ADMIT".to_string(), Decision::Reject(r) => format!("REJECT|{r}") };
        assert_eq!(d, gd_str);
        let idx = rust_results.len();
        rust_results.push(format!("{gd_str}|{}", gp.dispatched.len()));
        let acts_lean = acts.iter().map(|a| format!("{{ kind := {}, object := {}, payloadDigest := {} }}", lean_effect(a.kind), lean_str(&a.object), lean_str(&a.payload_digest))).collect::<Vec<_>>().join(", ");
        let pool_lean = pool.iter().map(|ta| {
            let some_rec = lean_approval(&Some(ta.record.clone()));
            let rec_inner = some_rec.strip_prefix("(some ").unwrap().strip_suffix(')').unwrap();
            format!("{{ record := {rec_inner}, orderedBeforeAction := {}, ageSeconds := {}, separatedByAgentTurn := {} }}", ta.ordered_before_action, ta.age_seconds, ta.separated_by_agent_turn)
        }).collect::<Vec<_>>().join(", ");
        script.push_str(&format!("#eval IO.println s!\"{idx}|{{fmtGuard (applyGuardedActions pw0 {} [{acts_lean}] [{pool_lean}])}}\"\n", lean_turn(&turns[0])));
    }

    let lean_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("lean");
    let mut child = Command::new("lake").args(["env", "lean", "--stdin"]).current_dir(&lean_dir)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("spawn lake env lean --stdin");
    child.stdin.as_mut().unwrap().write_all(script.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "lean failed: {}", String::from_utf8_lossy(&out.stderr));

    let lean_lines: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.contains('|')).map(|l| l.trim().to_string()).collect();
    assert_eq!(lean_lines.len(), rust_results.len());
    for (idx, line) in lean_lines.iter().enumerate() {
        assert_eq!(line, &format!("{idx}|{}", rust_results[idx]), "Rust vs Lean mismatch at case {idx}");
    }
}
