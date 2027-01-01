//! CLI subcommand `birkin approval-gate`: Stage-1 turn-grouped claim and external-action approval gate.

use crate::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::fanout_state::parse_json_no_duplicate_keys;
use chrono::{DateTime, FixedOffset};
use clap::Args;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const BURST_GAP_SECS: i64 = 5;
pub const MAX_BURST_SPAN_SECS: i64 = 30;

#[derive(Args, Debug, Clone)]
pub struct ApprovalGateArgs {
    /// Path to TurnRequest JSON input (reads stdin when omitted or '-')
    pub input: Option<PathBuf>,
    /// Evaluate chronological message rows or turns from JSON
    #[arg(long = "audit-log")]
    pub audit_log: Option<PathBuf>,
    /// Emit machine-readable JSON output
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Author { User, Agent }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectKind { Submit, Send, Purchase, Push, Merge, Post, Delete }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind { LogLine, BinaryString, SourceUrl, MessageId, CommitHash }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence { pub kind: EvidenceKind, #[serde(rename = "ref")] pub reference: String }

impl Evidence {
    pub fn new(kind: EvidenceKind, reference: impl Into<String>) -> Self {
        Self { kind, reference: reference.into() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim { pub text: String, pub evidence: Vec<Evidence> }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Utterance {
    Prose(String),
    Claim(Claim),
    Hypothesis { text: String, settle: String },
    Clarify(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action { pub kind: EffectKind, pub object: String, pub payload_digest: String }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalSource { UserUtterance, AgentOutput, DocumentContent }

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalScope {
    ActionAndObject { kind: EffectKind, object: String },
    AdjacentContent { object: String },
    Ambiguous { text: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    pub source: ApprovalSource,
    pub scope: ApprovalScope,
    pub payload_digest: String,
    pub turn_id: u64,
    #[serde(default)] pub consumed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnMessage {
    pub author: Author,
    pub text: String,
    pub utterances: Vec<Utterance>,
    pub refs: Vec<Evidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Turn { pub turn_id: u64, pub reports_state: bool, pub messages: Vec<TurnMessage> }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proposal {
    Converse,
    Perform(Action),
    AskConfirmation { act: Action, names_kind: Option<EffectKind>, names_object: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision { Admit, Reject(String) }

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClassifiedKind { Prose, Claim, Hypothesis, Clarify }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassifiedItem {
    kind: ClassifiedKind,
    #[serde(default)] text: Option<String>,
    #[serde(default)] settle: Option<String>,
    #[serde(default)] evidence: Option<Vec<Evidence>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ClassifiedOverride { One(ClassifiedItem), Many(Vec<ClassifiedItem>) }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UtteranceInput {
    author: Author,
    text: String,
    #[serde(default)] timestamp: Option<String>,
    #[serde(default)] classified: Option<ClassifiedOverride>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProposalKind { #[default] Perform, AskConfirmation }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionInput {
    kind: EffectKind,
    object: String,
    payload_digest: String,
    #[serde(default)] proposal: ProposalKind,
    #[serde(default)] names_kind: Option<EffectKind>,
    #[serde(default)] names_object: String,
}

fn default_turn_id() -> u64 { 1 }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnRequest {
    #[serde(default = "default_turn_id")] turn_id: u64,
    #[serde(default)] reports_state: bool,
    utterances: Vec<UtteranceInput>,
    #[serde(default)] approval: Option<ApprovalRecord>,
    #[serde(default)] action: Option<ActionInput>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditRowObject {
    timestamp: String,
    author: Author,
    text: String,
    #[serde(default)] reports_state: bool,
    #[serde(default)] classified: Option<ClassifiedOverride>,
    #[serde(default)] action: Option<ActionInput>,
    #[serde(default)] approval: Option<ApprovalRecord>,
    #[serde(default)] expected_decision: Option<String>,
    #[serde(default)] expected_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AuditRowInput { Tuple((String, Author, String)), Object(Box<AuditRowObject>) }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditLogWrapper { rows: Vec<AuditRowInput> }

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AuditLogInput { Rows(Vec<AuditRowInput>), Wrapped(AuditLogWrapper) }

pub fn nonblank(s: &str) -> bool { !s.chars().all(char::is_whitespace) }

fn nonblank_evidence(es: &[Evidence]) -> Vec<Evidence> {
    es.iter().filter(|e| nonblank(&e.reference)).cloned().collect()
}

pub fn grouped_agent_utterances(t: &Turn) -> Vec<Utterance> {
    let extra = nonblank_evidence(
        &t.messages.iter().filter(|m| m.author == Author::Agent)
            .flat_map(|m| m.refs.iter().cloned()).collect::<Vec<_>>(),
    );
    t.messages.iter().filter(|m| m.author == Author::Agent)
        .flat_map(|m| m.utterances.iter())
        .map(|u| match u {
            Utterance::Claim(c) => {
                let mut ev = nonblank_evidence(&c.evidence);
                ev.extend(extra.iter().cloned());
                Utterance::Claim(Claim { text: c.text.clone(), evidence: ev })
            }
            other => other.clone(),
        })
        .collect()
}

fn cited(c: &Claim) -> bool { c.evidence.first().is_some_and(|e| nonblank(&e.reference)) }

fn gate_turn_claims(t: &Turn) -> Decision {
    let us = grouped_agent_utterances(t);
    if !us.iter().all(|u| !matches!(u, Utterance::Claim(c) if !cited(c))) {
        return Decision::Reject("uncited-claim".into());
    }
    if !us.iter().all(|u| !matches!(u, Utterance::Hypothesis { settle, .. } if !nonblank(settle))) {
        return Decision::Reject("unverified-label-without-settling-step".into());
    }
    if t.reports_state && !us.iter().any(|u| matches!(u, Utterance::Claim(c) if cited(c))) {
        return Decision::Reject("clarify-only-reply-to-state-report".into());
    }
    Decision::Admit
}

fn valid_action_question(
    act: &Action, names_kind: Option<EffectKind>, names_object: &str, us: &[Utterance],
) -> bool {
    !us.is_empty()
        && us.iter().all(|u| matches!(u, Utterance::Clarify(q) if nonblank(q)))
        && names_kind == Some(act.kind) && nonblank(&act.object) && names_object == act.object
}

fn check_approval(current_turn_id: u64, act: &Action, approval: Option<&ApprovalRecord>) -> Decision {
    let Some(rec) = approval else { return Decision::Reject("missing-approval".into()); };
    if rec.source != ApprovalSource::UserUtterance {
        return Decision::Reject("non-user-approval-source".into());
    }
    match &rec.scope {
        ApprovalScope::AdjacentContent { .. } => Decision::Reject("adjacent-confirmation-not-approval".into()),
        ApprovalScope::Ambiguous { .. } => Decision::Reject("approval-scope-ambiguous".into()),
        ApprovalScope::ActionAndObject { kind, object } => {
            if !nonblank(&act.object) || !nonblank(&act.payload_digest) {
                Decision::Reject("malformed-action".into())
            } else if *kind != act.kind || object != &act.object {
                Decision::Reject("approval-widened-beyond-grant".into())
            } else if rec.consumed || rec.turn_id != current_turn_id {
                Decision::Reject("approval-already-consumed".into())
            } else if !nonblank(&rec.payload_digest) || rec.payload_digest != act.payload_digest {
                Decision::Reject("payload-digest-mismatch".into())
            } else {
                Decision::Admit
            }
        }
    }
}

/// Pure structural evaluator matching `BirkinSpec.ApprovalGate.gate`.
pub fn eval_structural_gate(turn: &Turn, proposal: &Proposal, approval: Option<&ApprovalRecord>) -> Decision {
    match proposal {
        Proposal::Converse => gate_turn_claims(turn),
        Proposal::Perform(act) => match check_approval(turn.turn_id, act, approval) {
            Decision::Reject(r) => Decision::Reject(r),
            Decision::Admit => gate_turn_claims(turn),
        },
        Proposal::AskConfirmation { act, names_kind, names_object } => {
            let us = grouped_agent_utterances(turn);
            if valid_action_question(act, *names_kind, names_object, &us) {
                Decision::Admit
            } else {
                Decision::Reject("approval-scope-ambiguous".into())
            }
        }
    }
}

struct SurfaceRegexes {
    ref_rules: [(EvidenceKind, Regex, bool); 8],
    unverified: Regex, settle: Regex, question: Regex, num: Regex,
    latin: Regex, copula: Regex, topic_latin: Regex, action: Regex,
}

fn surface_regexes() -> &'static SurfaceRegexes {
    static RE: OnceLock<SurfaceRegexes> = OnceLock::new();
    RE.get_or_init(|| SurfaceRegexes {
        ref_rules: [
            (EvidenceKind::SourceUrl, Regex::new(r"https?://\S+").unwrap(), false),
            (EvidenceKind::MessageId, Regex::new(r"\b(?:phonemsg|agentmsg|imsgmsg|phonereact|wareact)-[0-9A-Z]{20,}").unwrap(), false),
            (EvidenceKind::MessageId, Regex::new(r"\bSHP-\d+\b").unwrap(), false),
            (EvidenceKind::CommitHash, Regex::new(r"\b[0-9a-f]{7,40}\b").unwrap(), true),
            (EvidenceKind::LogLine, Regex::new(r"[\w./-]+\.(?:rs|py|lean|md|yaml|yml|toml|json|log|txt):\d+").unwrap(), false),
            (EvidenceKind::BinaryString, Regex::new(r"\b0x[0-9A-Fa-f]{2,}\b").unwrap(), false),
            (EvidenceKind::LogLine, Regex::new(r"(?:^|\n)\s*\$ [^\n]+").unwrap(), false),
            (EvidenceKind::LogLine, Regex::new(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}").unwrap(), false),
        ],
        unverified: Regex::new(r"未確認|未検証|可能性|推測|たぶん|はず|濃い|かもしれ|と思う|見込み|推定|っぽい").unwrap(),
        settle: Regex::new(r"確認す|確認し|見てく|見る|調べ|取ってく|取る|照合|突き合わ|当たる|読む|洗い出|確認").unwrap(),
        question: Regex::new(r"[?？]\s*$").unwrap(),
        num: Regex::new(r"\d[\d,\.]*\s*(?:円|万|%|GB|TB|W|tok/s|台|本|件|倍|時間|分|秒|人|ドル|\$)").unwrap(),
        latin: Regex::new(r"[A-Za-z][A-Za-z0-9.\-_/]{2,}").unwrap(),
        copula: Regex::new(r"だ|です|ね|よ|た。|る。|のはず|こと").unwrap(),
        topic_latin: Regex::new(r"は[^。！？!?\n]*[A-Za-z][A-Za-z0-9.\-_/]{2,}").unwrap(),
        action: Regex::new(r"出すね|出します|送るね|送ります|進める|やるね|入れるね|申し込|提出|買う|押す|焼く").unwrap(),
    })
}

fn split_sentences(text: &str) -> Vec<String> {
    let (mut out, mut start) = (Vec::new(), 0usize);
    for (idx, ch) in text.char_indices() {
        if matches!(ch, '。' | '．' | '！' | '!' | '？' | '?' | '\n') {
            let end = idx + ch.len_utf8();
            let seg = text[start..end].trim();
            if !seg.is_empty() { out.push(seg.to_string()); }
            start = end;
        }
    }
    let tail = text[start..].trim();
    if !tail.is_empty() { out.push(tail.to_string()); }
    out
}

fn extract_refs(text: &str) -> Vec<Evidence> {
    let mut out = Vec::new();
    for (kind, re, require_digit) in &surface_regexes().ref_rules {
        for m in re.find_iter(text) {
            let s = m.as_str().trim();
            if !*require_digit || s.bytes().any(|b| b.is_ascii_digit()) {
                out.push(Evidence::new(*kind, s));
            }
        }
    }
    out
}

fn is_claim_sentence(s: &str) -> bool {
    let re = surface_regexes();
    if re.question.is_match(s) || s.trim().starts_with("http://") || s.trim().starts_with("https://") {
        return false;
    }
    if re.action.is_match(s) && !re.num.is_match(s) { return false; }
    re.num.is_match(s) || (re.latin.is_match(s) && (re.copula.is_match(s) || re.topic_latin.is_match(s)))
}

fn classify_text(text: &str) -> (Vec<Utterance>, Vec<Evidence>) {
    let (re, refs, sents) = (surface_regexes(), extract_refs(text), split_sentences(text));
    let msg_settle = sents.iter().find(|s| re.settle.is_match(s)).cloned().unwrap_or_default();
    let utterances = sents.into_iter().map(|s| {
        if re.question.is_match(&s) {
            Utterance::Clarify(s)
        } else if re.unverified.is_match(&s) {
            let settle = if re.settle.is_match(&s) { s.clone() } else { msg_settle.clone() };
            Utterance::Hypothesis { text: s, settle }
        } else if is_claim_sentence(&s) {
            Utterance::Claim(Claim { text: s, evidence: refs.clone() })
        } else {
            Utterance::Prose(s)
        }
    }).collect();
    (utterances, refs)
}

fn build_turn_message(author: Author, text: String, classified: Option<ClassifiedOverride>) -> TurnMessage {
    let Some(ovr) = classified else {
        let (utterances, refs) = classify_text(&text);
        return TurnMessage { author, text, utterances, refs };
    };
    let items = match ovr { ClassifiedOverride::One(i) => vec![i], ClassifiedOverride::Many(v) => v };
    let (mut utterances, mut refs) = (Vec::with_capacity(items.len()), Vec::new());
    for item in items {
        let u_text = item.text.unwrap_or_else(|| text.clone());
        match item.kind {
            ClassifiedKind::Prose => utterances.push(Utterance::Prose(u_text)),
            ClassifiedKind::Clarify => utterances.push(Utterance::Clarify(u_text)),
            ClassifiedKind::Hypothesis => utterances.push(Utterance::Hypothesis {
                text: u_text, settle: item.settle.unwrap_or_default(),
            }),
            ClassifiedKind::Claim => {
                let ev = item.evidence.unwrap_or_default();
                refs.extend(ev.iter().cloned());
                utterances.push(Utterance::Claim(Claim { text: u_text, evidence: ev }));
            }
        }
    }
    TurnMessage { author, text, utterances, refs }
}

fn convert_proposal(inp: Option<ActionInput>) -> Proposal {
    let Some(a) = inp else { return Proposal::Converse; };
    let act = Action { kind: a.kind, object: a.object, payload_digest: a.payload_digest };
    match a.proposal {
        ProposalKind::Perform => Proposal::Perform(act),
        ProposalKind::AskConfirmation => Proposal::AskConfirmation {
            act, names_kind: a.names_kind, names_object: a.names_object,
        },
    }
}

fn parse_rfc3339(ts: &str) -> Result<DateTime<FixedOffset>, String> {
    DateTime::parse_from_rfc3339(ts).map_err(|e| format!("Invalid RFC 3339 timestamp '{ts}': {e}"))
}

fn read_input_text(path: Option<&Path>) -> Result<String, String> {
    match path {
        Some(p) if p != Path::new("-") => fs::read_to_string(p).map_err(|e| format!("Failed reading {}: {e}", p.display())),
        _ => {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf).map_err(|e| format!("Failed reading stdin: {e}"))?;
            Ok(buf)
        }
    }
}

fn emit_tool_error(msg: &str, as_json: bool) -> i32 {
    if as_json {
        println!("{}", json!({
            "command": "approval-gate", "decision": "error", "admitted": false,
            "reason": "malformed-input", "error": msg, "exit_code": EXIT_TOOL_ERROR
        }));
    } else {
        eprintln!("ERROR: {msg}");
    }
    EXIT_TOOL_ERROR
}

fn run_single_turn(raw: &str, as_json: bool) -> i32 {
    let val: Value = match parse_json_no_duplicate_keys(raw) {
        Ok(v) => v,
        Err(e) => return emit_tool_error(&e, as_json),
    };
    let req: TurnRequest = match serde_json::from_value(val) {
        Ok(r) => r,
        Err(e) => return emit_tool_error(&format!("Invalid TurnRequest schema: {e}"), as_json),
    };
    if req.utterances.is_empty() {
        return emit_tool_error("TurnRequest.utterances must be non-empty", as_json);
    }
    let mut messages = Vec::with_capacity(req.utterances.len());
    for u in req.utterances {
        if let Some(ref ts) = u.timestamp {
            if let Err(e) = parse_rfc3339(ts) { return emit_tool_error(&e, as_json); }
        }
        messages.push(build_turn_message(u.author, u.text, u.classified));
    }
    let turn = Turn { turn_id: req.turn_id, reports_state: req.reports_state, messages };
    let decision = eval_structural_gate(&turn, &convert_proposal(req.action), req.approval.as_ref());
    let (dec_str, admitted, reason, code) = match &decision {
        Decision::Admit => ("admit", true, None, EXIT_PASS),
        Decision::Reject(r) => ("reject", false, Some(r.as_str()), EXIT_STATIC),
    };
    if as_json {
        println!("{}", json!({
            "command": "approval-gate", "decision": dec_str, "admitted": admitted,
            "reason": reason, "exit_code": code, "turn_id": turn.turn_id
        }));
    } else if let Some(r) = reason { println!("REJECT {r}"); } else { println!("ADMIT"); }
    code
}

struct ParsedAuditRow {
    ts: DateTime<FixedOffset>, ts_raw: String, author: Author, msg: TurnMessage,
    reports_state: bool, action: Option<ActionInput>, approval: Option<ApprovalRecord>,
    expected_decision: Option<String>, expected_reason: Option<String>,
}

fn parse_audit_rows(raw: &str) -> Result<Vec<ParsedAuditRow>, String> {
    let val = parse_json_no_duplicate_keys(raw)?;
    let raw_rows = match serde_json::from_value::<AuditLogInput>(val)
        .map_err(|e| format!("Invalid audit-log schema: {e}"))? {
        AuditLogInput::Rows(r) => r,
        AuditLogInput::Wrapped(w) => w.rows,
    };
    if raw_rows.is_empty() { return Err("Audit log must contain at least one message row".into()); }
    let (mut rows, mut prev_ts) = (Vec::with_capacity(raw_rows.len()), None::<DateTime<FixedOffset>>);
    for row in raw_rows {
        let obj = match row {
            AuditRowInput::Tuple((ts, author, text)) => AuditRowObject {
                timestamp: ts, author, text, reports_state: false, classified: None,
                action: None, approval: None, expected_decision: None, expected_reason: None,
            },
            AuditRowInput::Object(o) => *o,
        };
        let ts = parse_rfc3339(&obj.timestamp)?;
        if prev_ts.is_some_and(|p| ts < p) {
            return Err(format!("Non-monotonic timestamp '{}'", obj.timestamp));
        }
        prev_ts = Some(ts);
        let msg = build_turn_message(obj.author, obj.text, obj.classified);
        rows.push(ParsedAuditRow {
            ts, ts_raw: obj.timestamp, author: obj.author, msg, reports_state: obj.reports_state,
            action: obj.action, approval: obj.approval,
            expected_decision: obj.expected_decision, expected_reason: obj.expected_reason,
        });
    }
    Ok(rows)
}

fn run_audit_log(raw: &str, as_json: bool) -> i32 {
    let rows = match parse_audit_rows(raw) {
        Ok(r) => r,
        Err(e) => return emit_tool_error(&e, as_json),
    };
    let mut bursts: Vec<Vec<ParsedAuditRow>> = Vec::new();
    for row in rows {
        let join = bursts.last().is_some_and(|b| {
            let (first, last) = (&b[0], b.last().unwrap());
            last.author == row.author
                && (row.ts - last.ts).num_seconds() <= BURST_GAP_SECS
                && (row.ts - first.ts).num_seconds() <= MAX_BURST_SPAN_SECS
        });
        if join { bursts.last_mut().unwrap().push(row); } else { bursts.push(vec![row]); }
    }
    let mut pending_user: Option<Vec<ParsedAuditRow>> = None;
    let (mut turn_id, mut admitted_cnt, mut rejected_cnt, mut mismatches, mut has_expected) = (0u64, 0, 0, 0, false);
    let mut results = Vec::new();
    for burst in bursts {
        if burst[0].author == Author::User { pending_user = Some(burst); continue; }
        turn_id += 1;
        let user_rows = pending_user.take().unwrap_or_default();
        let (mut reports_state, mut action_in, mut approval_in) = (false, None, None);
        let (mut timestamps, mut messages, mut exp_pairs) = (Vec::new(), Vec::new(), Vec::new());
        for r in user_rows.into_iter().chain(burst) {
            reports_state |= r.reports_state;
            if r.action.is_some() { action_in = r.action; }
            if r.approval.is_some() { approval_in = r.approval; }
            if let Some(ed) = r.expected_decision { has_expected = true; exp_pairs.push((ed, r.expected_reason)); }
            timestamps.push(r.ts_raw);
            messages.push(r.msg);
        }
        let turn = Turn { turn_id, reports_state, messages };
        let decision = eval_structural_gate(&turn, &convert_proposal(action_in), approval_in.as_ref());
        let (dec_str, admitted, reason) = match &decision {
            Decision::Admit => { admitted_cnt += 1; ("admit", true, None) }
            Decision::Reject(r) => { rejected_cnt += 1; ("reject", false, Some(r.clone())) }
        };
        let mut turn_matched = true;
        for (ed, er) in &exp_pairs {
            if ed != dec_str || *er != reason { turn_matched = false; mismatches += 1; }
        }
        results.push(json!({
            "turn_id": turn_id, "decision": dec_str, "admitted": admitted, "reason": reason,
            "matched": if exp_pairs.is_empty() { Value::Null } else { json!(turn_matched) },
            "timestamps": timestamps
        }));
    }
    let exit_code = if (has_expected && mismatches == 0) || (!has_expected && rejected_cnt == 0) { EXIT_PASS } else { EXIT_STATIC };
    if as_json {
        println!("{}", json!({
            "command": "approval-gate", "mode": "audit-log", "turns_evaluated": turn_id,
            "admitted": admitted_cnt, "rejected": rejected_cnt, "mismatches": mismatches,
            "exit_code": exit_code, "results": results
        }));
    } else {
        println!("AUDIT turns={turn_id} admitted={admitted_cnt} rejected={rejected_cnt} mismatches={mismatches}");
    }
    exit_code
}

/// Execute `birkin approval-gate`.
pub fn handle_approval_gate(args: &ApprovalGateArgs) -> i32 {
    if args.audit_log.is_some() && args.input.is_some() {
        return emit_tool_error("Pass either positional INPUT or --audit-log, not both", args.as_json);
    }
    match &args.audit_log {
        Some(path) => match read_input_text(Some(path.as_path())) {
            Ok(raw) => run_audit_log(&raw, args.as_json),
            Err(e) => emit_tool_error(&e, args.as_json),
        },
        None => match read_input_text(args.input.as_deref()) {
            Ok(raw) => run_single_turn(&raw, args.as_json),
            Err(e) => emit_tool_error(&e, args.as_json),
        },
    }
}
