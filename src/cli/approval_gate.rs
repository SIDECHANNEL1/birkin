//! CLI subcommand `birkin approval-gate`: Stage-1 turn-grouped claim and external-action approval gate.

use crate::cli::approval_surface::{
    classify_text, evaluate_audit_burst_actions, evaluate_turn_with_derivation,
    resolve_approval_gate_enabled,
};
pub use crate::cli::approval_surface::evaluate_pre_send_if_enabled;
use crate::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::fanout_state::parse_json_no_duplicate_keys;
use chrono::{DateTime, FixedOffset};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, io::{self, Read}, path::{Path, PathBuf}};

pub const BURST_GAP_SECS: i64 = 5;
pub const MAX_BURST_SPAN_SECS: i64 = 30;
pub const MAX_APPROVAL_AGE_SECS: u64 = 30;

#[derive(Args, Debug, Clone)]
pub struct ApprovalGateArgs {
    /// Path to TurnRequest JSON input (reads stdin when omitted or '-')
    pub input: Option<PathBuf>,
    /// Evaluate chronological message rows or turns from JSON
    #[arg(long = "audit-log")]
    pub audit_log: Option<PathBuf>,
    /// Explicit .birkin/config.yaml path
    #[arg(long)]
    pub spec: Option<PathBuf>,
    /// Emit machine-readable JSON output
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
pub enum Author { User, Agent }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
pub enum EffectKind { Submit, Send, Purchase, Push, Merge, Post, Delete }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
pub enum EvidenceKind { LogLine, BinaryString, SourceUrl, MessageId, CommitHash }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct Evidence { pub kind: EvidenceKind, #[serde(rename = "ref")] pub reference: String }

impl Evidence { pub fn new(kind: EvidenceKind, reference: impl Into<String>) -> Self { Self { kind, reference: reference.into() } } }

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
    #[serde(default)] pub age_seconds: Option<u64>,
    #[serde(default)] pub granted_at: Option<String>,
    #[serde(default)] pub message_index: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorWork {
    pub draft_content: String,
    pub draft_digest: String,
    pub dispatched: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedApproval {
    pub record: ApprovalRecord,
    pub ordered_before_action: bool,
    pub age_seconds: u64,
    pub separated_by_agent_turn: bool,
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
enum ProposalKind { #[default] Perform, Converse, AskConfirmation }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionInput {
    #[serde(default)] kind: Option<EffectKind>,
    #[serde(default)] object: Option<String>,
    #[serde(default)] payload_digest: Option<String>,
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
    #[serde(default)] approvals: Option<Vec<ApprovalRecord>>,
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
    #[serde(default)] approvals: Option<Vec<ApprovalRecord>>,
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

pub fn gate_turn_claims(t: &Turn) -> Decision {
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

pub fn check_timed_approval(current_turn_id: u64, act: &Action, ta: &TimedApproval) -> Decision {
    if !ta.ordered_before_action {
        Decision::Reject("approval-after-action".into())
    } else if ta.separated_by_agent_turn || ta.age_seconds > MAX_APPROVAL_AGE_SECS {
        Decision::Reject("approval-expired".into())
    } else {
        check_approval(current_turn_id, act, Some(&ta.record))
    }
}

pub fn consume_approval_with_idx(
    current_turn_id: u64,
    act: &Action,
    pool: &[TimedApproval],
) -> Result<usize, String> {
    if let Some((idx, _)) = pool
        .iter()
        .enumerate()
        .find(|(_, ta)| check_timed_approval(current_turn_id, act, ta) == Decision::Admit)
    {
        return Ok(idx);
    }
    let mut fallback: Option<String> = None;
    for (idx, ta) in pool.iter().enumerate() {
        let Decision::Reject(r) = check_timed_approval(current_turn_id, act, ta) else {
            continue;
        };
        if idx + 1 == pool.len()
            || matches!(
                r.as_str(),
                "adjacent-confirmation-not-approval"
                    | "approval-scope-ambiguous"
                    | "approval-after-action"
                    | "approval-expired"
            )
        {
            return Err(r);
        }
        fallback = Some(r);
    }
    Err(fallback.unwrap_or_else(|| "missing-approval".into()))
}

/// Multi-action evaluator matching `BirkinSpec.ApprovalGate.gateActions`.
pub fn eval_multi_action_gate(turn: &Turn, actions: &[Action], pool: &[TimedApproval]) -> Decision {
    let mut working = pool.to_vec();
    for act in actions {
        match consume_approval_with_idx(turn.turn_id, act, &working) {
            Ok(idx) => working[idx].record.consumed = true,
            Err(r) => return Decision::Reject(r),
        }
    }
    gate_turn_claims(turn)
}

/// Guarded single-action state transition matching `BirkinSpec.ApprovalGate.applyGuarded`.
pub fn apply_guarded(pw: &PriorWork, turn: &Turn, proposal: &Proposal, approval: Option<&ApprovalRecord>) -> (Decision, PriorWork) {
    match eval_structural_gate(turn, proposal, approval) {
        Decision::Reject(r) => (Decision::Reject(r), pw.clone()),
        Decision::Admit => {
            let mut next = pw.clone();
            if let Proposal::Perform(act) = proposal { next.dispatched.push(act.clone()); }
            (Decision::Admit, next)
        }
    }
}

/// Guarded multi-action transition matching `BirkinSpec.ApprovalGate.applyGuardedActions`.
pub fn apply_guarded_actions(pw: &PriorWork, turn: &Turn, actions: &[Action], pool: &[TimedApproval]) -> (Decision, PriorWork) {
    match eval_multi_action_gate(turn, actions, pool) {
        Decision::Reject(r) => (Decision::Reject(r), pw.clone()),
        Decision::Admit => {
            let mut next = pw.clone();
            next.dispatched.extend(actions.iter().cloned());
            (Decision::Admit, next)
        }
    }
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

fn convert_proposal(inp: Option<ActionInput>) -> Result<Proposal, String> {
    let Some(a) = inp else { return Ok(Proposal::Converse); };
    if a.proposal == ProposalKind::Converse { return Ok(Proposal::Converse); }
    let kind = a.kind.ok_or_else(|| "ActionInput.kind is required for perform/ask_confirmation".to_string())?;
    let object = a.object.ok_or_else(|| "ActionInput.object is required for perform/ask_confirmation".to_string())?;
    let payload_digest = a.payload_digest.ok_or_else(|| "ActionInput.payload_digest is required for perform/ask_confirmation".to_string())?;
    let act = Action { kind, object, payload_digest };
    Ok(match a.proposal {
        ProposalKind::Converse => Proposal::Converse,
        ProposalKind::Perform => Proposal::Perform(act),
        ProposalKind::AskConfirmation => Proposal::AskConfirmation { act, names_kind: a.names_kind, names_object: a.names_object },
    })
}

pub fn parse_rfc3339(ts: &str) -> Result<DateTime<FixedOffset>, String> {
    DateTime::parse_from_rfc3339(ts).map_err(|e| format!("Invalid RFC 3339 timestamp '{ts}': {e}"))
}

fn collect_and_validate_approvals(
    single: Option<ApprovalRecord>,
    many: Option<Vec<ApprovalRecord>>,
) -> Result<Vec<ApprovalRecord>, String> {
    let mut out = Vec::new();
    if let Some(a) = single { out.push(a); }
    if let Some(v) = many { out.extend(v); }
    for rec in &out {
        if let Some(ref ts) = rec.granted_at { parse_rfc3339(ts)?; }
    }
    Ok(out)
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

fn emit_tool_error(msg: &str, as_json: bool, gate_enabled: bool) -> i32 {
    if as_json {
        println!("{}", json!({
            "command": "approval-gate", "experimental": true, "gate_enabled": gate_enabled,
            "decision": "error", "admitted": false, "reason": "malformed-input", "error": msg, "exit_code": EXIT_TOOL_ERROR
        }));
    } else {
        eprintln!("ERROR: {msg}");
    }
    EXIT_TOOL_ERROR
}

fn run_single_turn(raw: &str, as_json: bool, gate_enabled: bool) -> i32 {
    let val: Value = match parse_json_no_duplicate_keys(raw) {
        Ok(v) => v,
        Err(e) => return emit_tool_error(&e, as_json, gate_enabled),
    };
    let req: TurnRequest = match serde_json::from_value(val) {
        Ok(r) => r,
        Err(e) => return emit_tool_error(&format!("Invalid TurnRequest schema: {e}"), as_json, gate_enabled),
    };
    if req.utterances.is_empty() { return emit_tool_error("TurnRequest.utterances must be non-empty", as_json, gate_enabled); }
    let (mut messages, mut timestamps) = (Vec::with_capacity(req.utterances.len()), Vec::with_capacity(req.utterances.len()));
    for u in req.utterances {
        let ts = match u.timestamp.as_deref().map(parse_rfc3339).transpose() {
            Ok(p) => p,
            Err(e) => return emit_tool_error(&e, as_json, gate_enabled),
        };
        timestamps.push(ts);
        messages.push(build_turn_message(u.author, u.text, u.classified));
    }
    let explicit_approvals = match collect_and_validate_approvals(req.approval, req.approvals) {
        Ok(v) => v,
        Err(e) => return emit_tool_error(&e, as_json, gate_enabled),
    };
    let explicit_proposal = match req.action.map(|a| convert_proposal(Some(a))).transpose() {
        Ok(p) => p,
        Err(e) => return emit_tool_error(&e, as_json, gate_enabled),
    };
    let turn = Turn { turn_id: req.turn_id, reports_state: req.reports_state, messages };
    let decision = evaluate_turn_with_derivation(&turn, &timestamps, explicit_proposal, &explicit_approvals);
    let (dec_str, admitted, reason, code) = match &decision {
        Decision::Admit => ("admit", true, None, EXIT_PASS),
        Decision::Reject(r) => ("reject", false, Some(r.as_str()), EXIT_STATIC),
    };
    if as_json {
        println!("{}", json!({"command":"approval-gate","experimental":true,"gate_enabled":gate_enabled,"decision":dec_str,"admitted":admitted,"reason":reason,"exit_code":code,"turn_id":turn.turn_id}));
    } else if let Some(r) = reason { println!("REJECT {r}"); } else { println!("ADMIT"); }
    code
}

struct ParsedAuditRow {
    ts: DateTime<FixedOffset>, ts_raw: String, author: Author, msg: TurnMessage,
    reports_state: bool, action: Option<ActionInput>, approvals: Vec<ApprovalRecord>,
    expected_decision: Option<String>, expected_reason: Option<String>,
}

fn parse_audit_rows(raw: &str) -> Result<Vec<ParsedAuditRow>, String> {
    let val = parse_json_no_duplicate_keys(raw)?;
    let raw_rows = match serde_json::from_value::<AuditLogInput>(val).map_err(|e| format!("Invalid audit-log schema: {e}"))? {
        AuditLogInput::Rows(r) => r,
        AuditLogInput::Wrapped(w) => w.rows,
    };
    if raw_rows.is_empty() { return Err("Audit log must contain at least one message row".into()); }
    let (mut rows, mut prev_ts) = (Vec::with_capacity(raw_rows.len()), None::<DateTime<FixedOffset>>);
    for row in raw_rows {
        let obj = match row {
            AuditRowInput::Tuple((ts, author, text)) => AuditRowObject {
                timestamp: ts, author, text, reports_state: false, classified: None,
                action: None, approval: None, approvals: None, expected_decision: None, expected_reason: None,
            },
            AuditRowInput::Object(o) => *o,
        };
        let ts = parse_rfc3339(&obj.timestamp)?;
        if prev_ts.is_some_and(|p| ts < p) { return Err(format!("Non-monotonic timestamp '{}'", obj.timestamp)); }
        prev_ts = Some(ts);
        let approvals = collect_and_validate_approvals(obj.approval, obj.approvals)?;
        let msg = build_turn_message(obj.author, obj.text, obj.classified);
        rows.push(ParsedAuditRow {
            ts, ts_raw: obj.timestamp, author: obj.author, msg, reports_state: obj.reports_state,
            action: obj.action, approvals, expected_decision: obj.expected_decision, expected_reason: obj.expected_reason,
        });
    }
    Ok(rows)
}

fn run_audit_log(raw: &str, as_json: bool, gate_enabled: bool) -> i32 {
    let rows = match parse_audit_rows(raw) { Ok(r) => r, Err(e) => return emit_tool_error(&e, as_json, gate_enabled) };
    let mut bursts: Vec<Vec<ParsedAuditRow>> = Vec::new();
    for row in rows {
        let join = bursts.last().is_some_and(|b| {
            let (first, last) = (&b[0], b.last().unwrap());
            last.author == row.author && (row.ts - last.ts).num_seconds() <= BURST_GAP_SECS && (row.ts - first.ts).num_seconds() <= MAX_BURST_SPAN_SECS
        });
        if join { bursts.last_mut().unwrap().push(row); } else { bursts.push(vec![row]); }
    }
    let (mut pending_users, mut turn_id, mut admitted_cnt, mut rejected_cnt, mut mismatches, mut has_expected) = (Vec::<ParsedAuditRow>::new(), 0u64, 0, 0, 0, false);
    let mut results = Vec::new();
    for burst in bursts {
        if burst[0].author == Author::User { pending_users.extend(burst); continue; }
        turn_id += 1;
        let (mut reports_state, mut actions_in, mut approvals_in) = (false, Vec::new(), Vec::new());
        let (mut timestamps, mut parsed_ts, mut messages, mut exp_pairs) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for r in std::mem::take(&mut pending_users).into_iter().chain(burst) {
            let msg_idx = messages.len();
            reports_state |= r.reports_state;
            if let Some(a) = r.action {
                match convert_proposal(Some(a)) { Ok(p) => actions_in.push((msg_idx, p)), Err(e) => return emit_tool_error(&e, as_json, gate_enabled) }
            }
            for mut rec in r.approvals {
                if r.author == Author::User {
                    if rec.message_index.is_none() { rec.message_index = Some(msg_idx); }
                    if rec.granted_at.is_none() { rec.granted_at = Some(r.ts_raw.clone()); }
                }
                approvals_in.push(rec);
            }
            if let Some(ed) = r.expected_decision { has_expected = true; exp_pairs.push((ed, r.expected_reason)); }
            timestamps.push(r.ts_raw);
            parsed_ts.push(Some(r.ts));
            messages.push(r.msg);
        }
        let turn = Turn { turn_id, reports_state, messages };
        let decision = evaluate_audit_burst_actions(&turn, &parsed_ts, &actions_in, &approvals_in);
        let (dec_str, admitted, reason) = match &decision {
            Decision::Admit => { admitted_cnt += 1; ("admit", true, None) }
            Decision::Reject(r) => { rejected_cnt += 1; ("reject", false, Some(r.clone())) }
        };
        let mut turn_matched = true;
        for (ed, er) in &exp_pairs { if ed != dec_str || *er != reason { turn_matched = false; mismatches += 1; } }
        results.push(json!({"turn_id":turn_id,"decision":dec_str,"admitted":admitted,"reason":reason,"matched":if exp_pairs.is_empty(){Value::Null}else{json!(turn_matched)},"timestamps":timestamps}));
    }
    let exit_code = if (has_expected && mismatches == 0) || (!has_expected && rejected_cnt == 0) { EXIT_PASS } else { EXIT_STATIC };
    if as_json {
        println!("{}", json!({"command":"approval-gate","experimental":true,"gate_enabled":gate_enabled,"mode":"audit-log","turns_evaluated":turn_id,"admitted":admitted_cnt,"rejected":rejected_cnt,"mismatches":mismatches,"exit_code":exit_code,"results":results}));
    } else {
        println!("AUDIT turns={turn_id} admitted={admitted_cnt} rejected={rejected_cnt} mismatches={mismatches}");
    }
    exit_code
}

/// Execute `birkin approval-gate`.
pub fn handle_approval_gate(args: &ApprovalGateArgs) -> i32 {
    let (src, is_audit) = match &args.audit_log { Some(p) => (Some(p.as_path()), true), None => (args.input.as_deref(), false) };
    let gate_enabled = match resolve_approval_gate_enabled(args.spec.as_deref(), src) {
        Ok(v) => v,
        Err(e) => return emit_tool_error(&e, args.as_json, false),
    };
    if args.audit_log.is_some() && args.input.is_some() { return emit_tool_error("Pass either positional INPUT or --audit-log, not both", args.as_json, gate_enabled); }
    match read_input_text(src) {
        Ok(raw) if is_audit => run_audit_log(&raw, args.as_json, gate_enabled),
        Ok(raw) => run_single_turn(&raw, args.as_json, gate_enabled),
        Err(e) => emit_tool_error(&e, args.as_json, gate_enabled),
    }
}
