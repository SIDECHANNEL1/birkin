//! Deterministic surface classifier and fail-closed plain-turn proposal/approval
//! derivation for `birkin approval-gate` (SHP-69).

use crate::cli::approval_gate::{
    consume_approval_with_idx, eval_multi_action_gate, eval_structural_gate, gate_turn_claims,
    nonblank, Action, ApprovalRecord, ApprovalScope, ApprovalSource, Author, Claim, Decision,
    EffectKind, Evidence, Proposal, TimedApproval, Turn, Utterance, BURST_GAP_SECS,
};
use crate::cli::approval_rules::surface_regexes;
use chrono::{DateTime, FixedOffset};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedAction {
    pub msg_idx: usize,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedUserApproval {
    pub msg_idx: usize,
    pub record: ApprovalRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserTurnApprovals {
    pub has_refusal: bool,
    pub approvals: Vec<DerivedUserApproval>,
}

pub fn split_sentences(text: &str) -> Vec<String> {
    let (mut out, mut start) = (Vec::new(), 0usize);
    for (idx, ch) in text.char_indices() {
        if matches!(ch, '。' | '．' | '！' | '!' | '？' | '?' | '\n') {
            let end = idx + ch.len_utf8();
            let seg = text[start..end].trim();
            if !seg.is_empty() {
                out.push(seg.to_string());
            }
            start = end;
        }
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

pub fn split_clauses(sentence: &str) -> Vec<String> {
    static JOINER: OnceLock<Regex> = OnceLock::new();
    let joiner = JOINER.get_or_init(|| {
        Regex::new(r"(?i)(?:[、;；]|そして|そのあと|その後|それから|\band\b|\bthen\b)").unwrap()
    });
    let mut split_points = Vec::new();
    for m in joiner.find_iter(sentence) {
        split_points.push((m.start(), m.end()));
    }
    for (idx, ch) in sentence.char_indices() {
        if ch == ',' {
            let prev_digit = sentence[..idx].chars().next_back().is_some_and(|c| c.is_ascii_digit());
            let next_digit = sentence[idx + 1..].chars().next().is_some_and(|c| c.is_ascii_digit());
            if !(prev_digit && next_digit) {
                split_points.push((idx, idx + 1));
            }
        }
    }
    split_points.sort_unstable();
    let (mut out, mut cur) = (Vec::new(), 0usize);
    for (s, e) in split_points {
        if s >= cur {
            let seg = sentence[cur..s].trim();
            if !seg.is_empty() {
                out.push(seg.to_string());
            }
            cur = e;
        }
    }
    let tail = sentence[cur..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    if out.is_empty() && nonblank(sentence) {
        out.push(sentence.trim().to_string());
    }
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

fn clause_has_agent_action(s: &str) -> bool {
    surface_regexes().agent_verbs.iter().any(|r| r.regex.is_match(s))
}

fn is_claim_sentence(s: &str) -> bool {
    let re = surface_regexes();
    if re.question.is_match(s) || s.trim().starts_with("http://") || s.trim().starts_with("https://") {
        return false;
    }
    if clause_has_agent_action(s) && !re.num.is_match(s) {
        return false;
    }
    re.num.is_match(s) || (re.latin.is_match(s) && (re.copula.is_match(s) || re.topic_latin.is_match(s)))
}

pub fn classify_text(text: &str) -> (Vec<Utterance>, Vec<Evidence>) {
    let (re, refs, sents) = (surface_regexes(), extract_refs(text), split_sentences(text));
    let msg_settle = sents.iter().find(|s| re.settle.is_match(s)).cloned().unwrap_or_default();
    let utterances = sents
        .into_iter()
        .map(|s| {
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
        })
        .collect();
    (utterances, refs)
}

fn is_deictic_or_blank(s: &str) -> bool {
    !nonblank(s)
        || matches!(
            s,
            "それ" | "これ" | "あれ" | "どれ" | "内容" | "この内容" | "その内容" | "今の内容"
                | "そのまま" | "そちら" | "こちら" | "そこ" | "ここ"
                | "it" | "this" | "that" | "them" | "please" | "now"
        )
}

fn extract_action_object(clause: &str, verb_start: usize, verb_end: usize) -> Option<String> {
    let mut prefix = clause[..verb_start].trim();
    prefix = prefix.trim_end_matches(['を', 'に', 'へ', 'は', 'が', 'も']);
    loop {
        let trimmed = prefix.trim_start_matches(|c: char| {
            c.is_whitespace() || matches!(c, '、' | '。' | '，' | ',' | '！' | '!' | '？' | '?')
        });
        let next = [
            "じゃあ", "では", "それでは", "それで", "あと", "まず", "念のため", "これから",
            "そのあと", "その後", "それから", "この内容で", "その内容で", "今の内容で",
            "この内容の", "その内容の", "これで", "それで", "あれで", "そのまま",
            "please", "you can", "you may", "go ahead and", "i'll", "i will", "i am", "i'm",
            "let me", "going to", "I'll", "I will", "I am", "I'm", "Let me",
        ]
        .iter()
        .find_map(|p| trimmed.strip_prefix(p))
        .unwrap_or(trimmed);
        if next.len() == prefix.len() {
            prefix = next.trim();
            break;
        }
        prefix = next;
    }
    if !is_deictic_or_blank(prefix) {
        return Some(prefix.to_string());
    }
    let mut suffix = clause[verb_end..].trim();
    for art in ["the ", "a ", "an ", "my ", "this ", "that ", "The ", "A ", "An "] {
        if let Some(rest) = suffix.strip_prefix(art) {
            suffix = rest.trim_start();
            break;
        }
    }
    let tok = suffix
        .split(|c: char| c.is_whitespace() || matches!(c, '.' | ',' | '!' | '?' | '。' | '、'))
        .next()
        .unwrap_or("");
    if !is_deictic_or_blank(tok) { Some(tok.to_string()) } else { None }
}

fn payload_tokens(text: &str) -> Vec<String> {
    let re = surface_regexes();
    let mut tokens = Vec::new();
    for r in extract_refs(text) {
        tokens.push(r.reference);
    }
    for m in re.payload_quote.find_iter(text) {
        tokens.push(m.as_str().to_string());
    }
    for m in re.payload_email.find_iter(text) {
        tokens.push(m.as_str().to_ascii_lowercase());
    }
    for m in re.payload_number.find_iter(text) {
        tokens.push(m.as_str().trim().to_string());
    }
    tokens.sort();
    tokens.dedup();
    tokens
}

pub fn compute_action_payload_digest(
    kind: EffectKind,
    object: &str,
    clause: &str,
    prior_context: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{kind:?}").to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(object.trim().as_bytes());
    hasher.update(b"\0");
    for tok in payload_tokens(clause) {
        hasher.update(tok.as_bytes());
        hasher.update(b"\x1f");
    }
    hasher.update(b"\0");
    hasher.update(prior_context.trim().as_bytes());
    format!("sha256:{:x}", hasher.finalize())
}

fn find_non_overlapping_agent_matches(clause: &str) -> Vec<(usize, usize, EffectKind)> {
    let mut hits = Vec::new();
    for rule in &surface_regexes().agent_verbs {
        for m in rule.regex.find_iter(clause) {
            hits.push((m.start(), m.end(), rule.kind));
        }
    }
    hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let (mut out, mut cursor) = (Vec::new(), 0usize);
    for (s, e, k) in hits {
        if s >= cursor {
            out.push((s, e, k));
            cursor = e;
        }
    }
    out
}

pub fn derive_actions_from_turn(turn: &Turn) -> Vec<ExtractedAction> {
    let mut out = Vec::new();
    for (msg_idx, msg) in turn.messages.iter().enumerate() {
        if msg.author != Author::Agent {
            continue;
        }
        for sent in split_sentences(&msg.text) {
            for clause in split_clauses(&sent) {
                let mut prev_end = 0usize;
                for (s, e, kind) in find_non_overlapping_agent_matches(&clause) {
                    let sub = &clause[prev_end..];
                    let object = extract_action_object(sub, s - prev_end, e - prev_end)
                        .unwrap_or_else(|| "unspecified-action".to_string());
                    let digest = compute_action_payload_digest(kind, &object, sub, "");
                    out.push(ExtractedAction {
                        msg_idx,
                        action: Action { kind, object, payload_digest: digest },
                    });
                    prev_end = e;
                }
            }
        }
    }
    out
}

pub fn derive_proposal_from_turn(turn: &Turn) -> Proposal {
    derive_actions_from_turn(turn)
        .into_iter()
        .next()
        .map(|ea| Proposal::Perform(ea.action))
        .unwrap_or(Proposal::Converse)
}

fn is_safe_adjacent_phrase(s: &str) -> bool {
    let re = surface_regexes();
    re.user_adjacent.is_match(s)
        && !re.user_verbs.iter().any(|r| r.regex.is_match(s))
        && !re.user_adjacent_block.is_match(s)
}

pub fn derive_user_approvals_from_turn(turn: &Turn) -> UserTurnApprovals {
    let re = surface_regexes();
    let (mut has_refusal, mut approvals) = (false, Vec::new());
    for (msg_idx, msg) in turn.messages.iter().enumerate() {
        if msg.author != Author::User {
            continue;
        }
        for sent in split_sentences(&msg.text) {
            if !is_safe_adjacent_phrase(&sent)
                && (re.user_refusal_or_hedge.is_match(&sent) || re.question.is_match(&sent))
            {
                has_refusal = true;
                continue;
            }
            if is_safe_adjacent_phrase(&sent) {
                approvals.push(DerivedUserApproval {
                    msg_idx,
                    record: ApprovalRecord {
                        source: ApprovalSource::UserUtterance,
                        scope: ApprovalScope::AdjacentContent { object: "adjacent-content".into() },
                        payload_digest: compute_action_payload_digest(
                            EffectKind::Submit, "adjacent-content", &sent, "",
                        ),
                        turn_id: turn.turn_id,
                        consumed: false,
                    },
                });
                continue;
            }
            let mut matched_verb = false;
            for clause in split_clauses(&sent) {
                let mut hits = Vec::new();
                for rule in &re.user_verbs {
                    for m in rule.regex.find_iter(&clause) {
                        hits.push((m.start(), m.end(), rule.kind));
                    }
                }
                hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
                let mut prev_end = 0usize;
                for (s, e, kind) in hits {
                    if s < prev_end {
                        continue;
                    }
                    let sub = &clause[prev_end..];
                    if let Some(object) = extract_action_object(sub, s - prev_end, e - prev_end) {
                        matched_verb = true;
                        let digest = compute_action_payload_digest(kind, &object, sub, "");
                        approvals.push(DerivedUserApproval {
                            msg_idx,
                            record: ApprovalRecord {
                                source: ApprovalSource::UserUtterance,
                                scope: ApprovalScope::ActionAndObject { kind, object },
                                payload_digest: digest,
                                turn_id: turn.turn_id,
                                consumed: false,
                            },
                        });
                    }
                    prev_end = e;
                }
            }
            if !matched_verb && re.user_ambiguous.is_match(&sent) {
                approvals.push(DerivedUserApproval {
                    msg_idx,
                    record: ApprovalRecord {
                        source: ApprovalSource::UserUtterance,
                        scope: ApprovalScope::Ambiguous { text: sent.clone() },
                        payload_digest: compute_action_payload_digest(
                            EffectKind::Submit, "ambiguous", &sent, "",
                        ),
                        turn_id: turn.turn_id,
                        consumed: false,
                    },
                });
            }
        }
    }
    if has_refusal {
        approvals.retain(|a| !matches!(a.record.scope, ApprovalScope::ActionAndObject { .. }));
    }
    UserTurnApprovals { has_refusal, approvals }
}

pub fn derive_approval_from_turn(turn: &Turn) -> Option<ApprovalRecord> {
    let parsed = derive_user_approvals_from_turn(turn);
    if parsed.has_refusal {
        return None;
    }
    let mut best: Option<ApprovalRecord> = None;
    for item in parsed.approvals {
        match (&best.as_ref().map(|b| &b.scope), &item.record.scope) {
            (_, ApprovalScope::ActionAndObject { .. }) => return Some(item.record),
            (None | Some(ApprovalScope::Ambiguous { .. }), ApprovalScope::AdjacentContent { .. }) => {
                best = Some(item.record);
            }
            (None, ApprovalScope::Ambiguous { .. }) => best = Some(item.record),
            _ => {}
        }
    }
    best
}

pub fn text_mentions_action_confirmation(
    turn: &Turn,
    names_kind: Option<EffectKind>,
    names_object: &str,
) -> bool {
    let Some(_) = names_kind else { return false; };
    if !nonblank(names_object) {
        return false;
    }
    let agent_text: String = turn
        .messages
        .iter()
        .filter(|m| m.author == Author::Agent)
        .map(|m| m.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let low_text = agent_text.to_ascii_lowercase();
    let has_action_cue = clause_has_agent_action(&agent_text)
        || surface_regexes().user_verbs.iter().any(|r| r.regex.is_match(&agent_text));
    let obj_tokens: Vec<String> = names_object
        .split(|c: char| !c.is_alphanumeric() && c.is_ascii())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let has_obj_cue = !obj_tokens.is_empty() && obj_tokens.iter().any(|t| low_text.contains(t));
    has_action_cue && has_obj_cue
}

pub fn timed_approval_for_pair(
    record: ApprovalRecord,
    user_msg_idx: usize,
    agent_msg_idx: usize,
    turn: &Turn,
    timestamps: &[Option<DateTime<FixedOffset>>],
    burst_gap_secs: i64,
) -> TimedApproval {
    let u_ts = timestamps.get(user_msg_idx).and_then(|t| *t);
    let a_ts = timestamps.get(agent_msg_idx).and_then(|t| *t);
    let ordered_before_action = user_msg_idx < agent_msg_idx
        && match (u_ts, a_ts) {
            (Some(u), Some(a)) => u <= a,
            _ => true,
        };
    let age_seconds = match (u_ts, a_ts) {
        (Some(u), Some(a)) if a >= u => (a - u).num_seconds() as u64,
        _ => 0,
    };
    let separated_by_agent_turn = if user_msg_idx < agent_msg_idx {
        (user_msg_idx + 1..agent_msg_idx).any(|mid| {
            turn.messages[mid].author == Author::Agent
                && match (timestamps.get(mid).and_then(|t| *t), a_ts) {
                    (Some(m), Some(a)) => (a - m).num_seconds() > burst_gap_secs,
                    _ => true,
                }
        })
    } else {
        false
    };
    TimedApproval { record, ordered_before_action, age_seconds, separated_by_agent_turn }
}

/// Evaluate a turn with message timestamps, deriving multi-action proposals and
/// ordered, bounded, single-use user approvals when explicit `action` is absent.
pub fn evaluate_turn_with_derivation(
    turn: &Turn,
    timestamps: &[Option<DateTime<FixedOffset>>],
    explicit_proposal: Option<Proposal>,
    explicit_approval: Option<&ApprovalRecord>,
) -> Decision {
    let extracted = derive_actions_from_turn(turn);
    if let Some(proposal) = explicit_proposal {
        let res = eval_structural_gate(turn, &proposal, explicit_approval);
        if !matches!(res, Decision::Admit) {
            return res;
        }
        return match &proposal {
            Proposal::AskConfirmation { names_kind, names_object, .. } => {
                if text_mentions_action_confirmation(turn, *names_kind, names_object) {
                    res
                } else {
                    Decision::Reject("approval-scope-ambiguous".into())
                }
            }
            Proposal::Perform(act) => {
                if extracted.len() > 1 {
                    Decision::Reject("approval-already-consumed".into())
                } else if extracted.len() == 1 && extracted[0].action.kind != act.kind {
                    Decision::Reject("approval-widened-beyond-grant".into())
                } else {
                    res
                }
            }
            Proposal::Converse => res,
        };
    }
    if extracted.is_empty() {
        return eval_structural_gate(turn, &Proposal::Converse, explicit_approval);
    }
    if let Some(app) = explicit_approval {
        let pool = vec![TimedApproval {
            record: app.clone(),
            ordered_before_action: true,
            age_seconds: 0,
            separated_by_agent_turn: false,
        }];
        let actions: Vec<Action> = extracted.into_iter().map(|e| e.action).collect();
        return eval_multi_action_gate(turn, &actions, &pool);
    }
    let derived = derive_user_approvals_from_turn(turn);
    if derived.has_refusal {
        return Decision::Reject("action-requires-approval".into());
    }
    let mut spent = vec![false; derived.approvals.len()];
    for ea in &extracted {
        let pool: Vec<TimedApproval> = derived
            .approvals
            .iter()
            .enumerate()
            .map(|(idx, ua)| {
                let mut rec = ua.record.clone();
                rec.consumed |= spent[idx];
                timed_approval_for_pair(rec, ua.msg_idx, ea.msg_idx, turn, timestamps, BURST_GAP_SECS)
            })
            .collect();
        match consume_approval_with_idx(turn.turn_id, &ea.action, &pool) {
            Ok(hit_idx) => spent[hit_idx] = true,
            Err(r) if r == "missing-approval" => {
                return Decision::Reject("action-requires-approval".into())
            }
            Err(r) => return Decision::Reject(r),
        }
    }
    gate_turn_claims(turn)
}
