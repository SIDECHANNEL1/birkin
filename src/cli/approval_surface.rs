//! Deterministic surface classifier and plain-turn proposal/approval derivation
//! for `birkin approval-gate` (SHP-69).
//!
//! When an external caller invokes `approval-gate` on a plain conversational turn
//! without explicit `action` / `approval` metadata, this module derives both:
//! 1. `Proposal::Perform(Action)` from non-question, non-negated agent utterances
//!    that match the external-action surface regexes; otherwise `Proposal::Converse`.
//! 2. `ApprovalRecord` from user utterances in the same turn:
//!    - any refusal/negation blocks approval derivation (`None`);
//!    - naming both an `EffectKind` and a concrete non-deictic object yields
//!      `ApprovalScope::ActionAndObject`;
//!    - confirming draft/document accuracy without naming an action yields
//!      `ApprovalScope::AdjacentContent`;
//!    - bare general assent yields `ApprovalScope::Ambiguous`;
//!    - otherwise `None`.

use crate::cli::approval_gate::{
    nonblank, Action, ApprovalRecord, ApprovalScope, ApprovalSource, Author, Claim, EffectKind,
    Evidence, EvidenceKind, Proposal, Turn, Utterance,
};
use regex::Regex;
use std::sync::OnceLock;

struct SurfaceRegexes {
    ref_rules: [(EvidenceKind, Regex, bool); 8],
    unverified: Regex,
    settle: Regex,
    question: Regex,
    num: Regex,
    latin: Regex,
    copula: Regex,
    topic_latin: Regex,
    action: Regex,
    negated_or_refusal: Regex,
    agent_verbs: [(EffectKind, Regex); 8],
    user_verbs: [(EffectKind, Regex); 7],
    user_adjacent: Regex,
    user_ambiguous: Regex,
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
        action: Regex::new(
            r"出すね|出します|送るね|送ります|進める|やるね|入れるね|申し込|提出|買う|押す|焼く|(?:送信|購入|注文|決済|プッシュ|マージ|投稿|ポスト|削除)(?:するね|します|するよ|しよう|しますね)",
        )
        .unwrap(),
        negated_or_refusal: Regex::new(
            r"(?:違|ちが)う|ダメ|だめ|駄目|やめて|待って|ストップ|中止|ないで|しない(?:で|よ)|出さない|送らない|買わない|提出しない|申し込まない|削除しない|マージしない|プッシュしない|投稿しない|(?i)\b(?:don't|do not|cancel|stop|reject|never)\b",
        )
        .unwrap(),
        agent_verbs: [
            (EffectKind::Submit, Regex::new(r"(?:提出|申請)(?:するね|しますね|します|するよ|しよう|する)|出すね|出します|出すよ|申し込(?:むね|みますね|みます|むよ|もう|む)|(?i)\b(?:I'll|I will|let me|going to)\s+(?:submit|apply)\b").unwrap()),
            (EffectKind::Send, Regex::new(r"送信(?:するね|しますね|します|するよ|しよう|する)|送るね|送ります|送るよ|(?i)\b(?:I'll|I will|let me|going to)\s+send\b").unwrap()),
            (EffectKind::Purchase, Regex::new(r"(?:購入|注文|決済)(?:するね|しますね|します|するよ|しよう|する)|買うね|買います|買うよ|買う|(?i)\b(?:I'll|I will|let me|going to)\s+(?:purchase|buy|order)\b").unwrap()),
            (EffectKind::Push, Regex::new(r"(?:プッシュ|push)(?:するね|しますね|します|するよ|しよう|する)|(?i)\b(?:I'll|I will|let me|going to)\s+push\b").unwrap()),
            (EffectKind::Merge, Regex::new(r"(?:マージ|merge)(?:するね|しますね|します|するよ|しよう|する)|(?i)\b(?:I'll|I will|let me|going to)\s+merge\b").unwrap()),
            (EffectKind::Post, Regex::new(r"(?:投稿|ポスト|ツイート|公開)(?:するね|しますね|します|するよ|しよう|する)|post(?:するね|します|するよ)|(?i)\b(?:I'll|I will|let me|going to)\s+(?:post|publish)\b").unwrap()),
            (EffectKind::Delete, Regex::new(r"(?:削除|消去)(?:するね|しますね|します|するよ|しよう|する)|消すね|消します|消すよ|(?i)\b(?:I'll|I will|let me|going to)\s+(?:delete|remove)\b").unwrap()),
            (EffectKind::Submit, Regex::new(r"進める|進めます|やるね|やります|入れるね|入れます|押す|押します|焼く|焼きます").unwrap()),
        ],
        user_verbs: [
            (EffectKind::Submit, Regex::new(r"(?:提出|申請)(?:して|しろ|頼む|お願い)|出して|出そう|申し込(?:んで|もう)|(?i)\b(?:submit|apply)\b").unwrap()),
            (EffectKind::Send, Regex::new(r"送信(?:して|お願い)|送って|送ろう|(?i)\bsend\b").unwrap()),
            (EffectKind::Purchase, Regex::new(r"(?:購入|注文|決済)(?:して|お願い)|買って|買おう|(?i)\b(?:purchase|buy|order)\b").unwrap()),
            (EffectKind::Push, Regex::new(r"(?:プッシュ|push)(?:して|お願い)|(?i)\bpush\b").unwrap()),
            (EffectKind::Merge, Regex::new(r"(?:マージ|merge)(?:して|お願い)|(?i)\bmerge\b").unwrap()),
            (EffectKind::Post, Regex::new(r"(?:投稿|ポスト|ツイート|公開|post)(?:して|お願い)|(?i)\b(?:post|publish)\b").unwrap()),
            (EffectKind::Delete, Regex::new(r"(?:削除|消去)(?:して|お願い)|消して|(?i)\b(?:delete|remove)\b").unwrap()),
        ],
        user_adjacent: Regex::new(
            r"あってる|合ってる|あってます|合ってます|間違いな|まちがいな|その通り|そのとおり|正確|合致|誤りな|(?:内容|文面|下書き|ドラフト|中身)(?:は|も|で)?(?:大丈夫|OK|ok|オーケー|いい|よい|問題ない|確認した|完了)",
        )
        .unwrap(),
        user_ambiguous: Regex::new(
            r"いいよ|いいです|よい|よいです|OK|ok|オーケー|お願い|大丈夫|問題ない|進めて|やって|どうぞ|はい|うん|了解|りょうかい|任せる|まかせる|任せた|まかせた|(?i)\b(?:yes|ok|okay|sure|go ahead|sounds good|approved?)\b",
        )
        .unwrap(),
    })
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
    if re.action.is_match(s) && !re.num.is_match(s) {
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
                | "it" | "this" | "that" | "them" | "please"
        )
}

/// Extract the concrete target object adjacent to a matched action verb.
fn extract_action_object(sentence: &str, verb_start: usize, verb_end: usize) -> Option<String> {
    let mut prefix = sentence[..verb_start].trim();
    prefix = prefix.trim_end_matches(['を', 'に', 'へ', 'は', 'が', 'も']);
    loop {
        let trimmed = prefix.trim_start_matches(|c: char| {
            c.is_whitespace() || matches!(c, '、' | '。' | '，' | ',' | '！' | '!')
        });
        let next = [
            "じゃあ", "では", "それでは", "それで", "あと", "まず", "念のため",
            "この内容で", "その内容で", "今の内容で", "この内容の", "その内容の",
            "これで", "それで", "あれで", "そのまま", "please", "you can", "go ahead and",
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
    // English verb-first fallback: `<verb> [the|a|an] <object>`
    let mut suffix = sentence[verb_end..].trim();
    for art in ["the ", "a ", "an "] {
        if let Some(rest) = suffix.strip_prefix(art) {
            suffix = rest.trim_start();
            break;
        }
    }
    let tok = suffix
        .split(|c: char| c.is_whitespace() || matches!(c, '.' | ',' | '!' | '?' | '。' | '、'))
        .next()
        .unwrap_or("");
    if !is_deictic_or_blank(tok) {
        Some(tok.to_string())
    } else {
        None
    }
}

/// Derive a `Proposal` from non-question, non-negated agent utterances in `turn`.
///
/// Rule: scan non-`Clarify`, non-`Hypothesis` agent sentences in turn order for the
/// first match in `agent_verbs`; if found, emit `Proposal::Perform` with the
/// extracted concrete object (or `"unspecified-action"` fallback) and a deterministic
/// turn-scoped digest. Otherwise return `Proposal::Converse` (claim gate only).
pub fn derive_proposal_from_turn(turn: &Turn) -> Proposal {
    let re = surface_regexes();
    let digest = format!("derived:turn-{}", turn.turn_id);
    for msg in turn.messages.iter().filter(|m| m.author == Author::Agent) {
        for utt in &msg.utterances {
            let text = match utt {
                Utterance::Prose(s) => s.as_str(),
                Utterance::Claim(c) => c.text.as_str(),
                Utterance::Clarify(_) | Utterance::Hypothesis { .. } => continue,
            };
            if re.question.is_match(text) || re.negated_or_refusal.is_match(text) {
                continue;
            }
            if let Some((kind, m)) = re.agent_verbs.iter().find_map(|(k, r)| r.find(text).map(|m| (*k, m))) {
                let object = extract_action_object(text, m.start(), m.end())
                    .unwrap_or_else(|| "unspecified-action".to_string());
                return Proposal::Perform(Action { kind, object, payload_digest: digest });
            }
        }
    }
    Proposal::Converse
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UserSignal {
    None,
    Ambiguous(String),
    AdjacentContent,
    ActionAndObject { kind: EffectKind, object: String },
    Refusal,
}

fn classify_user_sentence(s: &str) -> UserSignal {
    let re = surface_regexes();
    if re.question.is_match(s) {
        return UserSignal::None;
    }
    if re.negated_or_refusal.is_match(s) {
        return UserSignal::Refusal;
    }
    for (kind, r) in &re.user_verbs {
        if let Some(m) = r.find(s) {
            if let Some(object) = extract_action_object(s, m.start(), m.end()) {
                return UserSignal::ActionAndObject { kind: *kind, object };
            }
        }
    }
    if re.user_adjacent.is_match(s) {
        return UserSignal::AdjacentContent;
    }
    if re.user_ambiguous.is_match(s) {
        return UserSignal::Ambiguous(s.to_string());
    }
    UserSignal::None
}

/// Derive a user-utterance `ApprovalRecord` from user messages in `turn`.
///
/// Precedence across user sentences in the turn:
/// - Any refusal/negation fails closed (`None`).
/// - Otherwise `ActionAndObject` > `AdjacentContent` > `Ambiguous` > `None`.
pub fn derive_approval_from_turn(turn: &Turn) -> Option<ApprovalRecord> {
    let mut best = UserSignal::None;
    for msg in turn.messages.iter().filter(|m| m.author == Author::User) {
        for sent in split_sentences(&msg.text) {
            match classify_user_sentence(&sent) {
                UserSignal::Refusal => return None,
                sig @ UserSignal::ActionAndObject { .. } => best = sig,
                UserSignal::AdjacentContent => {
                    if !matches!(best, UserSignal::ActionAndObject { .. }) {
                        best = UserSignal::AdjacentContent;
                    }
                }
                sig @ UserSignal::Ambiguous(_) => {
                    if matches!(best, UserSignal::None) {
                        best = sig;
                    }
                }
                UserSignal::None => {}
            }
        }
    }
    let scope = match best {
        UserSignal::ActionAndObject { kind, object } => ApprovalScope::ActionAndObject { kind, object },
        UserSignal::AdjacentContent => ApprovalScope::AdjacentContent { object: "adjacent-content".into() },
        UserSignal::Ambiguous(text) => ApprovalScope::Ambiguous { text },
        UserSignal::None | UserSignal::Refusal => return None,
    };
    Some(ApprovalRecord {
        source: ApprovalSource::UserUtterance,
        scope,
        payload_digest: format!("derived:turn-{}", turn.turn_id),
        turn_id: turn.turn_id,
        consumed: false,
    })
}
