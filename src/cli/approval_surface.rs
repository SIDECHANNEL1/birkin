//! Deterministic surface classifier and fail-closed proposal/approval gate
//! boundary for `birkin approval-gate` (SHP-69).

use crate::cli::approval_gate::{
    check_timed_approval, consume_approval_with_idx, eval_multi_action_gate, eval_structural_gate,
    gate_turn_claims, nonblank, parse_rfc3339, Action, ApprovalRecord, Author, Claim, Decision,
    EffectKind, Evidence, Proposal, TimedApproval, Turn, Utterance, BURST_GAP_SECS,
    MAX_APPROVAL_AGE_SECS,
};
use crate::cli::approval_rules::surface_regexes;
use crate::project_models::{find_repo_root, find_spec_file, load_project_spec, ProjectSpec};
use chrono::{DateTime, FixedOffset};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::path::Path;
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
    let joiner = &surface_regexes().clause_joiner;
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

fn matched_effect_kinds(text: &str) -> Vec<EffectKind> {
    let re = surface_regexes();
    let mut kinds: Vec<EffectKind> = re.agent_verbs.iter().filter(|r| r.regex.is_match(text)).map(|r| r.kind).collect();
    kinds.extend(re.user_verbs.iter().filter(|r| r.regex.is_match(text)).map(|r| r.kind));
    kinds.extend(re.noun_cues.iter().filter(|(_, p)| p.is_match(text)).map(|(k, _)| *k));
    kinds
}

fn split_object_tokens(s: &str) -> Vec<String> {
    s.split(|c: char| c.is_whitespace() || (c.is_ascii() && !c.is_alphanumeric()) || matches!(c, 'の' | 'に' | 'へ' | 'を' | 'で' | 'と' | 'が' | 'は' | '・'))
        .filter(|t| !t.is_empty()).map(str::to_string).collect()
}

fn ascii_token_in_text(text: &str, token_lower: &str) -> bool {
    let hay = text.to_ascii_lowercase();
    let (bytes, tlen) = (hay.as_bytes(), token_lower.len());
    if tlen == 0 || tlen > bytes.len() { return false; }
    let mut pos = 0;
    while let Some(rel) = hay[pos..].find(token_lower) {
        let (start, end) = (pos + rel, pos + rel + tlen);
        if (start == 0 || !bytes[start - 1].is_ascii_alphanumeric()) && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric()) {
            return true;
        }
        pos = start + 1;
    }
    false
}

fn bilingual_category_match(tok: &str, text: &str) -> bool {
    match tok.to_ascii_lowercase().as_str() {
        "application" | "form" => text.contains("申し込み") || text.contains("申請") || text.contains("フォーム"),
        "email" | "mail" => text.contains("メール"),
        "branch" => text.contains("ブランチ"),
        "file" => text.contains("ファイル"),
        "post" => text.contains("投稿"),
        "pr" => text.contains("プルリク"),
        "申し込み" | "お申し込み" | "申請" => ascii_token_in_text(text, "application") || ascii_token_in_text(text, "form"),
        "メール" => ascii_token_in_text(text, "email") || ascii_token_in_text(text, "mail"),
        "ブランチ" => ascii_token_in_text(text, "branch"),
        "ファイル" => ascii_token_in_text(text, "file"),
        _ => false,
    }
}

fn token_matches_text(tok: &str, text: &str) -> bool {
    (if tok.is_ascii() { ascii_token_in_text(text, &tok.to_ascii_lowercase()) } else { text.contains(tok) })
        || bilingual_category_match(tok, text)
}

fn is_generic_category_token(tok: &str) -> bool {
    matches!(tok.to_ascii_lowercase().as_str(), "unspecified" | "action" | "application" | "form" | "email" | "mail" | "file" | "post" | "pr" | "branch" | "申し込み" | "お申し込み" | "申請" | "応募" | "提出" | "メール" | "送信" | "手続き" | "ファイル")
}

fn is_generic_category_object(s: &str) -> bool {
    matches!(s.trim(), "unspecified-action" | "申し込み" | "お申し込み" | "申請" | "応募" | "提出" | "メール" | "送信" | "手続き")
}

fn is_confirmation_question_clause(clause: &str) -> bool {
    let re = surface_regexes();
    re.confirm_cue.is_match(clause) && !re.already_executed.is_match(clause.trim())
}

pub fn text_mentions_action_confirmation(turn: &Turn, names_kind: Option<EffectKind>, names_object: &str) -> bool {
    static CONFIRM_SPLIT: OnceLock<Regex> = OnceLock::new();
    let confirm_split = CONFIRM_SPLIT.get_or_init(|| Regex::new(r"(?i)(?:から|けど|けれど|ので|のに|\bso\b|\bbecause\b|\bsince\b)").unwrap());
    let Some(expected_kind) = names_kind else { return false; };
    if !nonblank(names_object) { return false; }
    let re = surface_regexes();
    let mut agent_chunks = Vec::new();
    for msg in turn.messages.iter().filter(|m| m.author == Author::Agent) {
        let sents = split_sentences(&msg.text);
        if sents.is_empty() { return false; }
        for sent in &sents {
            if !re.question.is_match(sent) || re.already_executed.is_match(sent) { return false; }
            let clauses: Vec<String> = split_clauses(sent).into_iter()
                .flat_map(|c| confirm_split.split(&c).map(|s| s.trim().to_string()).collect::<Vec<_>>())
                .filter(|s| !s.is_empty()).collect();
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
    let obj_tokens = split_object_tokens(names_object);
    !obj_tokens.is_empty() && obj_tokens.iter().all(|t| token_matches_text(t, &agent_text))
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

fn resolve_approval_user_idx(
    rec: &ApprovalRecord, turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>],
) -> (Option<DateTime<FixedOffset>>, Option<usize>) {
    let granted_ts = rec.granted_at.as_deref().and_then(|s| parse_rfc3339(s).ok());
    let matched_u_idx = if let Some(idx) = rec.message_index { Some(idx) }
        else if let Some(g) = granted_ts { (0..turn.messages.len()).rfind(|&i| turn.messages[i].author == Author::User && timestamps.get(i).and_then(|t| *t).is_some_and(|u| u == g)) }
        else { let us: Vec<usize> = (0..turn.messages.len()).filter(|&i| turn.messages[i].author == Author::User).collect(); (us.len() == 1).then(|| us[0]) };
    (granted_ts, matched_u_idx)
}

fn build_timed_approval_for_explicit(
    rec: &ApprovalRecord, action_msg_idx: usize, turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>],
) -> TimedApproval {
    let a_ts = timestamps.get(action_msg_idx).and_then(|t| *t);
    let (granted_ts, matched_u_idx) = resolve_approval_user_idx(rec, turn, timestamps);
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
    if let Some(g) = granted_ts {
        let (mut ordered_before_action, mut age_seconds) = (true, rec.age_seconds.unwrap_or(0));
        match a_ts {
            Some(a) if g <= a => age_seconds = age_seconds.max((a - g).num_seconds() as u64),
            Some(_) => ordered_before_action = false,
            None => age_seconds = MAX_APPROVAL_AGE_SECS + 1,
        }
        let separated_by_agent_turn = (0..action_msg_idx).any(|mid| {
            turn.messages[mid].author == Author::Agent && timestamps.get(mid).and_then(|t| *t).is_some_and(|m| {
                m > g && ((mid + 1..action_msg_idx).any(|u| turn.messages[u].author == Author::User) || a_ts.is_none_or(|a| (a - m).num_seconds() > BURST_GAP_SECS))
            })
        });
        return TimedApproval { record: rec.clone(), ordered_before_action, age_seconds, separated_by_agent_turn };
    }
    if let Some(u) = (0..action_msg_idx).rfind(|&i| turn.messages[i].author == Author::User) {
        return timed_approval_for_pair(rec.clone(), u, action_msg_idx, turn, timestamps, BURST_GAP_SECS);
    }
    let has_later_user = (action_msg_idx + 1..turn.messages.len()).any(|i| turn.messages[i].author == Author::User);
    TimedApproval { record: rec.clone(), ordered_before_action: !has_later_user, age_seconds: rec.age_seconds.unwrap_or(0), separated_by_agent_turn: false }
}

fn msg_has_user_revocation(text: &str, include_questions: bool) -> bool {
    let re = surface_regexes();
    split_sentences(text).iter().any(|sent| {
        !is_safe_adjacent_phrase(sent) && (re.user_refusal_or_hedge.is_match(sent) || (include_questions && re.question.is_match(sent)))
    })
}

fn approval_is_revoked(
    rec: &ApprovalRecord, action_msg_idx: usize, turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>],
) -> bool {
    let (granted_ts, matched_u_idx) = resolve_approval_user_idx(rec, turn, timestamps);
    if let Some(u_idx) = matched_u_idx {
        return (u_idx..action_msg_idx).any(|k| turn.messages[k].author == Author::User && msg_has_user_revocation(&turn.messages[k].text, k > u_idx));
    }
    if let Some(g) = granted_ts {
        return (0..action_msg_idx).any(|k| {
            turn.messages[k].author == Author::User
                && timestamps.get(k).and_then(|t| *t).is_none_or(|u| u >= g)
                && msg_has_user_revocation(&turn.messages[k].text, timestamps.get(k).and_then(|t| *t).is_some_and(|u| u > g))
        });
    }
    let start = (0..action_msg_idx).rfind(|&i| turn.messages[i].author == Author::User).unwrap_or(0);
    (start..action_msg_idx).any(|k| turn.messages[k].author == Author::User && msg_has_user_revocation(&turn.messages[k].text, k > start))
}

fn non_generic_target_tokens(s: &str) -> Vec<String> {
    let re = surface_regexes();
    split_object_tokens(s).into_iter()
        .filter(|t| !is_generic_category_token(t) && !re.payload_number.is_match(t))
        .collect()
}

fn perform_matches_extracted(act: &Action, ea: &ExtractedAction, turn: &Turn) -> Result<(), &'static str> {
    if ea.action.kind != act.kind {
        return Err("approval-widened-beyond-grant");
    }
    let msg_text = &turn.messages[ea.msg_idx].text;
    let (ea_obj, act_obj) = (ea.action.object.trim(), act.object.trim());
    if ea_obj != act_obj {
        let act_targets = non_generic_target_tokens(act_obj);
        if !is_generic_category_object(ea_obj) {
            let ea_targets = non_generic_target_tokens(ea_obj);
            let fwd_ok = ea_targets.iter().all(|t| token_matches_text(t, act_obj));
            let bwd_ok = act_targets.iter().all(|t| token_matches_text(t, ea_obj));
            if (ea_targets.is_empty() && act_targets.is_empty()) || !fwd_ok || !bwd_ok {
                return Err("approval-widened-beyond-grant");
            }
        } else if !act_targets.is_empty() {
            let all_sents = split_sentences(msg_text);
            let has_prior_context = all_sents.len() > 1
                || all_sents.first().is_some_and(|s| split_clauses(s).len() > 1);
            if has_prior_context && !act_targets.iter().all(|t| token_matches_text(t, msg_text)) {
                return Err("approval-widened-beyond-grant");
            }
        }
    }
    let has_concrete_payload = !payload_tokens(msg_text).is_empty();
    let is_computed_sha256 = act.payload_digest.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    if (has_concrete_payload || is_computed_sha256) && act.payload_digest != ea.action.payload_digest {
        return Err("payload-digest-mismatch");
    }
    Ok(())
}

fn reject_for_unapproved(turn: &Turn) -> Decision {
    Decision::Reject(derive_user_rejection_hint(turn).unwrap_or("action-requires-approval").into())
}

fn build_pool_with_revocation(
    turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>], msg_idx: usize,
    explicit_approvals: &[ApprovalRecord], spent: &[bool],
) -> (Vec<TimedApproval>, bool) {
    let mut saw_revoked = false;
    let pool = explicit_approvals.iter().enumerate().map(|(idx, rec)| {
        let mut cloned = rec.clone();
        cloned.consumed |= spent[idx];
        if approval_is_revoked(rec, msg_idx, turn, timestamps) {
            saw_revoked = true;
            cloned.consumed = true;
        }
        build_timed_approval_for_explicit(&cloned, msg_idx, turn, timestamps)
    }).collect();
    (pool, saw_revoked)
}

fn consume_action_step(
    turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>], msg_idx: usize,
    act: &Action, explicit_approvals: &[ApprovalRecord], spent: &mut [bool],
    map_missing_to_hint: bool,
) -> Result<(), Decision> {
    let (pool, saw_revoked) = build_pool_with_revocation(turn, timestamps, msg_idx, explicit_approvals, spent);
    match consume_approval_with_idx(turn.turn_id, act, &pool) {
        Ok(hit_idx) => { spent[hit_idx] = true; Ok(()) }
        Err(r) if saw_revoked && matches!(r.as_str(), "approval-already-consumed" | "missing-approval") => {
            Err(Decision::Reject("approval-revoked".into()))
        }
        Err(r) if map_missing_to_hint && r == "missing-approval" => Err(reject_for_unapproved(turn)),
        Err(r) => Err(Decision::Reject(r)),
    }
}

fn eval_single_msg_extracted(
    turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>],
    extracted: &[ExtractedAction], explicit_approvals: &[ApprovalRecord],
) -> Decision {
    let spent = vec![false; explicit_approvals.len()];
    let (pool, saw_revoked) = build_pool_with_revocation(turn, timestamps, extracted[0].msg_idx, explicit_approvals, &spent);
    let actions: Vec<Action> = extracted.iter().map(|ea| ea.action.clone()).collect();
    match eval_multi_action_gate(turn, &actions, &pool) {
        Decision::Admit => Decision::Admit,
        Decision::Reject(r) if saw_revoked && matches!(r.as_str(), "approval-already-consumed" | "missing-approval") => {
            Decision::Reject("approval-revoked".into())
        }
        Decision::Reject(r) if r == "missing-approval" => reject_for_unapproved(turn),
        Decision::Reject(r) => Decision::Reject(r),
    }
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
                    if approval_is_revoked(rec, msg_idx, turn, timestamps) { return Decision::Reject("approval-revoked".into()); }
                }
                if extracted.len() > 1 { Decision::Reject("approval-already-consumed".into()) }
                else if extracted.len() == 1 {
                    match perform_matches_extracted(act, &extracted[0], turn) {
                        Ok(()) => res,
                        Err(reason) => Decision::Reject(reason.into()),
                    }
                } else { res }
            }
            Proposal::Converse => if extracted.is_empty() { res } else { reject_for_unapproved(turn) },
        };
    }
    if extracted.is_empty() { return gate_turn_claims(turn); }
    if explicit_approvals.is_empty() { return reject_for_unapproved(turn); }
    if extracted.iter().all(|ea| ea.msg_idx == extracted[0].msg_idx) {
        return eval_single_msg_extracted(turn, timestamps, &extracted, explicit_approvals);
    }
    let mut spent = vec![false; explicit_approvals.len()];
    for ea in &extracted {
        if let Err(dec) = consume_action_step(turn, timestamps, ea.msg_idx, &ea.action, explicit_approvals, &mut spent, true) {
            return dec;
        }
    }
    gate_turn_claims(turn)
}

/// Evaluate an `--audit-log` agent burst that may contain multiple `action` declarations.
pub fn evaluate_audit_burst_actions(
    turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>],
    actions_in: &[(usize, Proposal)], explicit_approvals: &[ApprovalRecord],
) -> Decision {
    if actions_in.is_empty() {
        return evaluate_turn_with_derivation(turn, timestamps, None, explicit_approvals);
    }
    if actions_in.len() == 1 {
        return evaluate_turn_with_derivation(turn, timestamps, Some(actions_in[0].1.clone()), explicit_approvals);
    }
    if actions_in.iter().any(|(_, p)| matches!(p, Proposal::AskConfirmation { .. })) {
        return Decision::Reject("approval-scope-ambiguous".into());
    }
    let extracted = derive_actions_from_turn(turn);
    let performs: Vec<(usize, &Action)> = actions_in.iter().filter_map(|(idx, p)| match p {
        Proposal::Perform(act) => Some((*idx, act)),
        _ => None,
    }).collect();
    if extracted.iter().any(|ea| performs.iter().all(|(idx, _)| *idx != ea.msg_idx)) {
        return reject_for_unapproved(turn);
    }
    let mut spent = vec![false; explicit_approvals.len()];
    for (msg_idx, act) in performs {
        if let Err(dec) = consume_action_step(turn, timestamps, msg_idx, act, explicit_approvals, &mut spent, false) {
            return dec;
        }
        let msg_extracted: Vec<&ExtractedAction> = extracted.iter().filter(|ea| ea.msg_idx == msg_idx).collect();
        if msg_extracted.len() > 1 { return Decision::Reject("approval-already-consumed".into()); }
        if let Some(ea) = msg_extracted.first() {
            if let Err(reason) = perform_matches_extracted(act, ea, turn) {
                return Decision::Reject(reason.into());
            }
        }
    }
    gate_turn_claims(turn)
}

/// Resolve `approval_gate.enabled` from `--spec`, CWD repo spec, or input path repo spec (default `false`).
pub fn resolve_approval_gate_enabled(spec_path: Option<&Path>, input_path: Option<&Path>) -> Result<bool, String> {
    if let Some(p) = spec_path {
        return Ok(load_project_spec(&find_repo_root(p), Some(p))?.0.approval_gate.enabled);
    }
    let cwd = std::env::current_dir().ok();
    let inp = input_path.filter(|p| *p != Path::new("-"));
    for cand in [cwd.as_deref(), inp].into_iter().flatten() {
        let root = find_repo_root(cand);
        if find_spec_file(&root).is_some() { return Ok(load_project_spec(&root, None)?.0.approval_gate.enabled); }
    }
    Ok(false)
}

/// Config-gated pre-send entry point: no-op (`None`) when `spec.approval_gate.enabled` is `false`.
pub fn evaluate_pre_send_if_enabled(
    spec: &ProjectSpec, turn: &Turn, timestamps: &[Option<DateTime<FixedOffset>>],
    explicit_proposal: Option<Proposal>, explicit_approvals: &[ApprovalRecord],
) -> Option<Decision> {
    spec.approval_gate.enabled.then(|| evaluate_turn_with_derivation(turn, timestamps, explicit_proposal, explicit_approvals))
}
