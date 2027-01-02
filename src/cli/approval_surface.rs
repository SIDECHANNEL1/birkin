//! Deterministic surface classifier and fail-closed proposal/approval gate
//! boundary for `birkin approval-gate` (SHP-69).

use crate::cli::approval_gate::{
    check_timed_approval, consume_approval_with_idx, eval_structural_gate, gate_turn_claims,
    nonblank, parse_rfc3339, Action, ApprovalRecord, Author, Claim, Decision, EffectKind,
    Evidence, Proposal, TimedApproval, Turn, Utterance, BURST_GAP_SECS, MAX_APPROVAL_AGE_SECS,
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

pub fn split_sentences(text: &str) -> Vec<String> {
    let (mut out, mut start) = (Vec::new(), 0usize);
    let mut in_url = false;
    for (idx, ch) in text.char_indices() {
        if !in_url && (text[idx..].starts_with("http://") || text[idx..].starts_with("https://")) {
            in_url = true;
        } else if in_url && ch.is_whitespace() {
            in_url = false;
        }
        if (!in_url && matches!(ch, '。' | '．' | '！' | '!' | '？' | '?')) || ch == '\n' {
            let end = idx + ch.len_utf8();
            let seg = text[start..end].trim();
            if !seg.is_empty() { out.push(seg.to_string()); }
            start = end;
            in_url = false;
        }
    }
    let tail = text[start..].trim();
    if !tail.is_empty() { out.push(tail.to_string()); }
    out
}

pub fn split_clauses(sentence: &str) -> Vec<String> {
    static JOINER: OnceLock<Regex> = OnceLock::new();
    let joiner = JOINER.get_or_init(|| Regex::new(r"(?i)(?:[、;；]|そして|そのあと|その後|それから|\band\b|\bthen\b)").unwrap());
    let mut split_points: Vec<(usize, usize)> = joiner.find_iter(sentence).map(|m| (m.start(), m.end())).collect();
    for (idx, ch) in sentence.char_indices() {
        if ch == ',' {
            let prev_d = sentence[..idx].chars().next_back().is_some_and(|c| c.is_ascii_digit());
            let next_d = sentence[idx + 1..].chars().next().is_some_and(|c| c.is_ascii_digit());
            if !(prev_d && next_d) { split_points.push((idx, idx + 1)); }
        }
    }
    split_points.sort_unstable();
    let (mut out, mut cur) = (Vec::new(), 0usize);
    for (s, e) in split_points {
        if s >= cur {
            let seg = sentence[cur..s].trim();
            if !seg.is_empty() { out.push(seg.to_string()); }
            cur = e;
        }
    }
    let tail = sentence[cur..].trim();
    if !tail.is_empty() { out.push(tail.to_string()); }
    if out.is_empty() && nonblank(sentence) { out.push(sentence.trim().to_string()); }
    out
}

fn extract_refs(text: &str) -> Vec<Evidence> {
    let mut out = Vec::new();
    for (kind, re, require_digit) in &surface_regexes().ref_rules {
        for m in re.find_iter(text) {
            let s = m.as_str().trim();
            if !*require_digit || s.bytes().any(|b| b.is_ascii_digit()) { out.push(Evidence::new(*kind, s)); }
        }
    }
    out
}

fn is_pure_reference(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && !t.chars().any(char::is_whitespace) && (t.starts_with("http://") || t.starts_with("https://"))
}

fn clause_has_agent_action(s: &str) -> bool {
    surface_regexes().agent_verbs.iter().any(|r| r.regex.is_match(s))
}

fn is_claim_sentence(s: &str) -> bool {
    let re = surface_regexes();
    if re.question.is_match(s) || is_pure_reference(s) || clause_has_agent_action(s) { return false; }
    re.num.is_match(s) || (re.latin.is_match(s) && (re.copula.is_match(s) || re.topic_latin.is_match(s)))
}

pub fn classify_text(text: &str) -> (Vec<Utterance>, Vec<Evidence>) {
    let (re, refs, sents) = (surface_regexes(), extract_refs(text), split_sentences(text));
    let msg_settle = sents.iter().find(|s| re.settle.is_match(s)).cloned().unwrap_or_default();
    let utterances = sents.into_iter().map(|s| {
        if re.question.is_match(&s) { Utterance::Clarify(s) }
        else if re.unverified.is_match(&s) {
            let settle = if re.settle.is_match(&s) { s.clone() } else { msg_settle.clone() };
            Utterance::Hypothesis { text: s, settle }
        } else if is_claim_sentence(&s) { Utterance::Claim(Claim { text: s, evidence: refs.clone() }) }
        else { Utterance::Prose(s) }
    }).collect();
    (utterances, refs)
}

fn is_deictic_or_blank(s: &str) -> bool {
    !nonblank(s) || matches!(s, "それ" | "これ" | "あれ" | "どれ" | "内容" | "この内容" | "その内容" | "今の内容" | "そのまま" | "そちら" | "こちら" | "そこ" | "ここ" | "it" | "this" | "that" | "them" | "please" | "now")
}

fn extract_action_object(clause: &str, verb_start: usize, verb_end: usize) -> Option<String> {
    let mut prefix = clause[..verb_start].trim().trim_end_matches(['を', 'に', 'へ', 'は', 'が', 'も']);
    loop {
        let trimmed = prefix.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '、' | '。' | '，' | ',' | '！' | '!' | '？' | '?'));
        let next = ["じゃあ", "では", "それでは", "それで", "あと", "まず", "念のため", "これから", "そのあと", "その後", "それから", "この内容で", "その内容で", "今の内容で", "この内容の", "その内容の", "これで", "それで", "あれで", "そのまま", "please", "you can", "you may", "go ahead and", "i'll", "i will", "i am", "i'm", "let me", "going to", "I'll", "I will", "I am", "I'm", "Let me"]
            .iter().find_map(|p| trimmed.strip_prefix(p)).unwrap_or(trimmed);
        if next.len() == prefix.len() { prefix = next.trim(); break; }
        prefix = next;
    }
    if !is_deictic_or_blank(prefix) { return Some(prefix.to_string()); }
    let mut suffix = clause[verb_end..].trim().split(['.', ',', '!', '?', ';', '。', '、', '；']).next().unwrap_or("").trim();
    for art in ["the ", "a ", "an ", "my ", "this ", "that ", "The ", "A ", "An "] {
        if let Some(rest) = suffix.strip_prefix(art) { suffix = rest.trim_start(); break; }
    }
    while let Some(tail) = [" now", " please", " today"].iter().find(|t| suffix.to_ascii_lowercase().ends_with(**t)) {
        suffix = suffix[..suffix.len() - tail.len()].trim_end();
    }
    (!is_deictic_or_blank(suffix)).then(|| suffix.to_string())
}

fn payload_tokens(text: &str) -> Vec<String> {
    let re = surface_regexes();
    let mut tokens: Vec<String> = extract_refs(text).into_iter().map(|r| r.reference).collect();
    tokens.extend(re.payload_quote.find_iter(text).map(|m| m.as_str().to_string()));
    tokens.extend(re.payload_email.find_iter(text).map(|m| m.as_str().to_ascii_lowercase()));
    tokens.extend(re.payload_number.find_iter(text).map(|m| m.as_str().trim().to_string()));
    tokens.sort();
    tokens.dedup();
    tokens
}

pub fn compute_action_payload_digest(kind: EffectKind, object: &str, clause: &str, prior_context: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{kind:?}").to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(object.trim().as_bytes());
    hasher.update(b"\0");
    for tok in payload_tokens(clause) { hasher.update(tok.as_bytes()); hasher.update(b"\x1f"); }
    hasher.update(b"\0");
    hasher.update(prior_context.trim().as_bytes());
    format!("sha256:{:x}", hasher.finalize())
}

fn find_non_overlapping_agent_matches(clause: &str) -> Vec<(usize, usize, EffectKind)> {
    let mut hits: Vec<_> = surface_regexes().agent_verbs.iter()
        .flat_map(|r| r.regex.find_iter(clause).map(|m| (m.start(), m.end(), r.kind)))
        .collect();
    hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let (mut out, mut cursor) = (Vec::new(), 0usize);
    for (s, e, k) in hits { if s >= cursor { out.push((s, e, k)); cursor = e; } }
    out
}

pub fn derive_actions_from_turn(turn: &Turn) -> Vec<ExtractedAction> {
    let mut out = Vec::new();
    for (msg_idx, msg) in turn.messages.iter().enumerate() {
        if msg.author != Author::Agent { continue; }
        let mut prior_ctx = String::new();
        for sent in split_sentences(&msg.text) {
            for clause in split_clauses(&sent) {
                let mut prev_end = 0usize;
                for (s, e, kind) in find_non_overlapping_agent_matches(&clause) {
                    let sub = &clause[prev_end..];
                    let object = extract_action_object(sub, s - prev_end, e - prev_end)
                        .unwrap_or_else(|| "unspecified-action".to_string());
                    let payload_digest = compute_action_payload_digest(kind, &object, sub, &prior_ctx);
                    out.push(ExtractedAction { msg_idx, action: Action { kind, object, payload_digest } });
                    prev_end = e;
                }
                if !prior_ctx.is_empty() { prior_ctx.push(' '); }
                prior_ctx.push_str(&clause);
            }
        }
    }
    out
}

fn is_safe_adjacent_phrase(s: &str) -> bool {
    let re = surface_regexes();
    re.user_adjacent.is_match(s) && !re.user_verbs.iter().any(|r| r.regex.is_match(s)) && !re.user_adjacent_block.is_match(s)
}

/// Inspect user utterances only for explicit rejection hints (`adjacent` or `ambiguous`).
/// Never synthesizes `ActionAndObject` approval from raw user prose.
pub fn derive_user_rejection_hint(turn: &Turn) -> Option<&'static str> {
    let re = surface_regexes();
    let (mut has_refusal, mut has_adjacent, mut has_ambiguous) = (false, false, false);
    for msg in turn.messages.iter().filter(|m| m.author == Author::User) {
        for sent in split_sentences(&msg.text) {
            if !is_safe_adjacent_phrase(&sent) && (re.user_refusal_or_hedge.is_match(&sent) || re.question.is_match(&sent)) {
                has_refusal = true;
            } else if is_safe_adjacent_phrase(&sent) {
                has_adjacent = true;
            } else if !re.user_verbs.iter().any(|r| r.regex.is_match(&sent)) && re.user_ambiguous.is_match(&sent) {
                has_ambiguous = true;
            }
        }
    }
    if has_refusal { None }
    else if has_adjacent { Some("adjacent-confirmation-not-approval") }
    else if has_ambiguous { Some("approval-scope-ambiguous") }
    else { None }
}

fn sentence_is_confident_non_action(s: &str, msg_has_hypothesis: bool, allow_clarify: bool) -> bool {
    let re = surface_regexes();
    if clause_has_agent_action(s) || re.user_verbs.iter().any(|r| r.regex.is_match(s)) { return false; }
    is_pure_reference(s) || is_claim_sentence(s) || re.unverified.is_match(s)
        || (msg_has_hypothesis && re.settle.is_match(s) && !re.question.is_match(s))
        || (allow_clarify && re.question.is_match(s))
}

fn turn_has_uncertain_agent_sentence(turn: &Turn) -> bool {
    for msg in turn.messages.iter().filter(|m| m.author == Author::Agent) {
        let sents = split_sentences(&msg.text);
        if sents.is_empty() { return true; }
        if !msg.utterances.is_empty() && msg.utterances.iter().all(|u| matches!(u, Utterance::Claim(_) | Utterance::Hypothesis { .. })) {
            continue;
        }
        let msg_has_hyp = msg.utterances.iter().any(|u| matches!(u, Utterance::Hypothesis { .. }));
        if sents.iter().any(|s| !sentence_is_confident_non_action(s, msg_has_hyp, turn.reports_state)) { return true; }
    }
    false
}

fn matched_effect_kinds(text: &str) -> Vec<EffectKind> {
    static NOUN_CUES: OnceLock<[(EffectKind, Regex); 7]> = OnceLock::new();
    let cues = NOUN_CUES.get_or_init(|| [
        (EffectKind::Submit, Regex::new(r"申し込み|お申し込み|申請|応募|提出|エントリー|届出|(?i)\b(?:submit|application|apply)\b").unwrap()),
        (EffectKind::Send, Regex::new(r"送信|送付|発送|メール|(?i)\b(?:send|email|reply)\b").unwrap()),
        (EffectKind::Purchase, Regex::new(r"購入|注文|発注|決済|支払|(?i)\b(?:purchase|buy|order|pay)\b").unwrap()),
        (EffectKind::Push, Regex::new(r"プッシュ|(?i)\bpush\b").unwrap()),
        (EffectKind::Merge, Regex::new(r"マージ|(?i)\bmerge\b").unwrap()),
        (EffectKind::Post, Regex::new(r"投稿|ポスト|ツイート|公開|(?i)\b(?:post|tweet|publish)\b").unwrap()),
        (EffectKind::Delete, Regex::new(r"削除|消去|破棄|(?i)\b(?:delete|remove|erase)\b").unwrap()),
    ]);
    let re = surface_regexes();
    let mut kinds: Vec<EffectKind> = re.agent_verbs.iter().filter(|r| r.regex.is_match(text)).map(|r| r.kind).collect();
    kinds.extend(re.user_verbs.iter().filter(|r| r.regex.is_match(text)).map(|r| r.kind));
    kinds.extend(cues.iter().filter(|(_, p)| p.is_match(text)).map(|(k, _)| *k));
    kinds
}

fn is_confirmation_question_clause(clause: &str) -> bool {
    static CONFIRM_CUE: OnceLock<Regex> = OnceLock::new();
    static COMPLETED_OR_CASUAL: OnceLock<Regex> = OnceLock::new();
    let confirm = CONFIRM_CUE.get_or_init(|| Regex::new(r"(?:ですか|でしょうか|ますか|いいですか|よいですか|よろしいですか|いいでしょうか|よろしいでしょうか|構いませんか|かまいませんか|確認(?:して)?(?:いい|よい|よろしい|くれ)|(?i)\b(?:should\s+i|may\s+i|can\s+i|shall\s+i|would\s+you|do\s+you\s+want|confirm|approve|ok\s+to)\b)").unwrap());
    let bad = COMPLETED_OR_CASUAL.get_or_init(|| Regex::new(r"(?:おいた|出した|送った|買った|消した|ました|出すね|送るね|買うね|消すね)[。．！!？?.]*$").unwrap());
    confirm.is_match(clause) && !bad.is_match(clause.trim())
}

pub fn text_mentions_action_confirmation(turn: &Turn, names_kind: Option<EffectKind>, names_object: &str) -> bool {
    let Some(expected_kind) = names_kind else { return false; };
    if !nonblank(names_object) { return false; }
    let re = surface_regexes();
    let mut agent_chunks = Vec::new();
    for msg in turn.messages.iter().filter(|m| m.author == Author::Agent) {
        let sents = split_sentences(&msg.text);
        if sents.is_empty() { return false; }
        for sent in &sents {
            if !re.question.is_match(sent) { return false; }
            let clauses = split_clauses(sent);
            if clauses.len() > 1 && clauses[..clauses.len() - 1].iter().any(|c| clause_has_agent_action(c) || re.user_verbs.iter().any(|r| r.regex.is_match(c))) {
                return false;
            }
            if !clauses.last().is_some_and(|last| is_confirmation_question_clause(last)) { return false; }
        }
        agent_chunks.push(msg.text.as_str());
    }
    if agent_chunks.is_empty() { return false; }
    let agent_text = agent_chunks.join(" ");
    if !matched_effect_kinds(&agent_text).contains(&expected_kind) { return false; }
    let low_text = agent_text.to_ascii_lowercase();
    let obj_tokens: Vec<String> = names_object.split(|c: char| !c.is_alphanumeric() && c.is_ascii())
        .filter(|t| !t.is_empty()).map(|t| t.to_ascii_lowercase()).collect();
    !obj_tokens.is_empty() && obj_tokens.iter().any(|t| low_text.contains(t))
}

pub fn timed_approval_for_pair(
    record: ApprovalRecord, user_msg_idx: usize, agent_msg_idx: usize, turn: &Turn,
    timestamps: &[Option<DateTime<FixedOffset>>], burst_gap_secs: i64,
) -> TimedApproval {
    let (u_ts, a_ts) = (timestamps.get(user_msg_idx).and_then(|t| *t), timestamps.get(agent_msg_idx).and_then(|t| *t));
    let ordered_before_action = user_msg_idx < agent_msg_idx && match (u_ts, a_ts) { (Some(u), Some(a)) => u <= a, _ => true };
    let mut age_seconds = record.age_seconds.unwrap_or(0);
    if let (Some(u), Some(a)) = (u_ts, a_ts) { if a >= u { age_seconds = age_seconds.max((a - u).num_seconds() as u64); } }
    let separated_by_agent_turn = user_msg_idx < agent_msg_idx && (user_msg_idx + 1..agent_msg_idx).any(|mid| {
        turn.messages[mid].author == Author::Agent && (
            (mid + 1..agent_msg_idx).any(|u| turn.messages[u].author == Author::User)
            || match (timestamps.get(mid).and_then(|t| *t), a_ts) { (Some(m), Some(a)) => (a - m).num_seconds() > burst_gap_secs, _ => true }
        )
    });
    TimedApproval { record, ordered_before_action, age_seconds, separated_by_agent_turn }
}

fn build_timed_approval_for_explicit(
    rec: &ApprovalRecord, action_msg_idx: usize, turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>],
) -> TimedApproval {
    let a_ts = timestamps.get(action_msg_idx).and_then(|t| *t);
    let granted_ts = rec.granted_at.as_deref().and_then(|s| parse_rfc3339(s).ok());
    let matched_u_idx = if let Some(idx) = rec.message_index {
        Some(idx)
    } else if let Some(g) = granted_ts {
        (0..turn.messages.len()).rfind(|&i| turn.messages[i].author == Author::User && timestamps.get(i).and_then(|t| *t).is_some_and(|u| u == g))
    } else {
        let user_indices: Vec<usize> = (0..turn.messages.len()).filter(|&i| turn.messages[i].author == Author::User).collect();
        (user_indices.len() == 1).then(|| user_indices[0])
    };
    if let Some(u_idx) = matched_u_idx {
        if u_idx >= action_msg_idx || turn.messages.get(u_idx).is_none_or(|m| m.author != Author::User) {
            return TimedApproval { record: rec.clone(), ordered_before_action: false, age_seconds: rec.age_seconds.unwrap_or(0), separated_by_agent_turn: false };
        }
        let mut ta = timed_approval_for_pair(rec.clone(), u_idx, action_msg_idx, turn, timestamps, BURST_GAP_SECS);
        if let Some(g) = granted_ts {
            match a_ts {
                Some(a) if g <= a => ta.age_seconds = ta.age_seconds.max((a - g).num_seconds() as u64),
                Some(_) => ta.ordered_before_action = false,
                None => ta.age_seconds = MAX_APPROVAL_AGE_SECS + 1,
            }
        }
        return ta;
    }
    let (mut ordered_before_action, mut age_seconds, mut separated_by_agent_turn) = (true, rec.age_seconds.unwrap_or(0), false);
    if let Some(g) = granted_ts {
        match a_ts {
            Some(a) if g <= a => age_seconds = age_seconds.max((a - g).num_seconds() as u64),
            Some(_) => ordered_before_action = false,
            None => age_seconds = MAX_APPROVAL_AGE_SECS + 1,
        }
        separated_by_agent_turn = (0..action_msg_idx).any(|mid| {
            turn.messages[mid].author == Author::Agent && timestamps.get(mid).and_then(|t| *t).is_some_and(|m| {
                m > g && ((mid + 1..action_msg_idx).any(|u| turn.messages[u].author == Author::User) || a_ts.is_none_or(|a| (a - m).num_seconds() > BURST_GAP_SECS))
            })
        });
    } else {
        let last_user_before = (0..action_msg_idx).rfind(|&i| turn.messages[i].author == Author::User);
        if last_user_before.is_none() && (action_msg_idx + 1..turn.messages.len()).any(|i| turn.messages[i].author == Author::User) {
            ordered_before_action = false;
        }
        if let (Some(u), Some(a)) = (last_user_before.and_then(|i| timestamps.get(i).and_then(|t| *t)), a_ts) {
            if u > a { ordered_before_action = false; } else if rec.age_seconds.is_none() { age_seconds = age_seconds.max((a - u).num_seconds() as u64); }
        }
        if let Some(u) = last_user_before { separated_by_agent_turn = (0..u).any(|mid| turn.messages[mid].author == Author::Agent); }
    }
    TimedApproval { record: rec.clone(), ordered_before_action, age_seconds, separated_by_agent_turn }
}

fn reject_for_unapproved(turn: &Turn) -> Decision {
    Decision::Reject(derive_user_rejection_hint(turn).unwrap_or("action-requires-approval").into())
}

/// Evaluate a turn with message timestamps and structured `ApprovalRecord`s.
pub fn evaluate_turn_with_derivation(
    turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>],
    explicit_proposal: Option<Proposal>, explicit_approvals: &[ApprovalRecord],
) -> Decision {
    let extracted = derive_actions_from_turn(turn);
    if let Some(proposal) = explicit_proposal {
        let primary = explicit_approvals.first();
        let res = eval_structural_gate(turn, &proposal, primary);
        if !matches!(res, Decision::Admit) { return res; }
        return match &proposal {
            Proposal::AskConfirmation { names_kind, names_object, .. } => {
                if text_mentions_action_confirmation(turn, *names_kind, names_object) { res } else { Decision::Reject("approval-scope-ambiguous".into()) }
            }
            Proposal::Perform(act) => {
                let msg_idx = extracted.first().map(|e| e.msg_idx).or_else(|| turn.messages.iter().rposition(|m| m.author == Author::Agent)).unwrap_or(0);
                if let Some(rec) = primary {
                    let ta = build_timed_approval_for_explicit(rec, msg_idx, turn, timestamps);
                    if let Decision::Reject(r) = check_timed_approval(turn.turn_id, act, &ta) { return Decision::Reject(r); }
                }
                if extracted.len() > 1 { Decision::Reject("approval-already-consumed".into()) }
                else if extracted.len() == 1 && extracted[0].action.kind != act.kind { Decision::Reject("approval-widened-beyond-grant".into()) }
                else { res }
            }
            Proposal::Converse => res,
        };
    }
    if extracted.is_empty() {
        let claim_res = gate_turn_claims(turn);
        if !matches!(claim_res, Decision::Admit) { return claim_res; }
        return if turn_has_uncertain_agent_sentence(turn) { reject_for_unapproved(turn) } else { Decision::Admit };
    }
    if explicit_approvals.is_empty() { return reject_for_unapproved(turn); }
    let mut spent = vec![false; explicit_approvals.len()];
    for ea in &extracted {
        let pool: Vec<TimedApproval> = explicit_approvals.iter().enumerate().map(|(idx, rec)| {
            let mut cloned = rec.clone();
            cloned.consumed |= spent[idx];
            build_timed_approval_for_explicit(&cloned, ea.msg_idx, turn, timestamps)
        }).collect();
        match consume_approval_with_idx(turn.turn_id, &ea.action, &pool) {
            Ok(hit_idx) => spent[hit_idx] = true,
            Err(r) if r == "missing-approval" => return reject_for_unapproved(turn),
            Err(r) => return Decision::Reject(r),
        }
    }
    gate_turn_claims(turn)
}
