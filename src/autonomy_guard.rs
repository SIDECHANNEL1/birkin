//! ADR-030 Pillar 2 autonomy stop guard, static policy validation, and Hermes stagnation rewind.
//!
//! Enforces:
//! 1. Static bounds on `autonomy_guard` policy (`max_bounce_cap` in `1..=8`,
//!    `exact_repeat_threshold >= 2`, `same_target_fail_threshold >= exact_repeat_threshold`,
//!    and required Hermes plugin hooks `transform_tool_result`, `pre_verify`, `on_session_end`).
//! 2. VoI premature-confirmation and unresolved idle-wait / partial-failure stop guard
//!    with strict exemptions for the 4 Hard Stops and explicit `DECISION_NEEDED` escalations,
//!    plus strict `attempt < min(max_bounce_cap, 8)` bounded termination.
//! 3. Zero-latency in-process Python stagnation detector with ReTRAIL experience-preserving
//!    rewind memory (`[birkin stagnation-rewind]` + non-empty 1-line hypothesis + `DO NOT REPEAT`).

use crate::models::{AutonomyGuardPolicy, Finding};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

pub const MAX_ALLOWED_BOUNCE_CAP: u32 = 8;
pub const MIN_EXACT_REPEAT_THRESHOLD: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutonomyStopKind {
    PrematureConfirmation,
    IdleWaitOrPartialFailure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutonomyStopViolation {
    pub rule: &'static str,
    pub kind: AutonomyStopKind,
    pub matched_signal: String,
    pub message: String,
}

fn policy_finding(
    rule: &str,
    message: String,
    remediation: String,
    details: BTreeMap<String, Value>,
) -> Finding {
    Finding {
        rule: rule.to_string(),
        severity: "error".to_string(),
        layer: "policy".to_string(),
        message,
        remediation,
        details,
    }
}

fn read_plugin_provides_hooks(plugin_yaml: &Path) -> Option<HashSet<String>> {
    let raw = fs::read_to_string(plugin_yaml).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(&raw).ok()?;
    let seq = doc
        .as_mapping()?
        .get(serde_yaml::Value::String("provides_hooks".into()))?
        .as_sequence()?;
    Some(
        seq.iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
    )
}

/// Effective runtime bounce cap bounded to `<= 8` for guaranteed termination.
pub fn effective_bounce_cap(policy: &AutonomyGuardPolicy) -> u32 {
    policy.max_bounce_cap.min(MAX_ALLOWED_BOUNCE_CAP)
}

/// Layer 1I static admission check mirroring `BirkinSpec.autonomyPolicyAdmitted`.
pub fn check_autonomy_guard_static(
    policy: &AutonomyGuardPolicy,
    plugins_dir: Option<&Path>,
) -> Vec<Finding> {
    if !policy.enforce_autonomy_stop {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if policy.max_bounce_cap < 1 || policy.max_bounce_cap > MAX_ALLOWED_BOUNCE_CAP {
        findings.push(policy_finding(
            "POLICY_AUTONOMY_BOUNCE_CAP_INVALID",
            format!(
                "`autonomy_guard.max_bounce_cap` ({}) must be within 1..={MAX_ALLOWED_BOUNCE_CAP}.",
                policy.max_bounce_cap
            ),
            format!(
                "Set `autonomy_guard.max_bounce_cap` to a value between 1 and {MAX_ALLOWED_BOUNCE_CAP} (recommended: 3) in birkin-policy.yaml."
            ),
            BTreeMap::from([
                ("configured".into(), json!(policy.max_bounce_cap)),
                ("min".into(), json!(1)),
                ("max".into(), json!(MAX_ALLOWED_BOUNCE_CAP)),
            ]),
        ));
    }
    if policy.exact_repeat_threshold < MIN_EXACT_REPEAT_THRESHOLD {
        findings.push(policy_finding(
            "POLICY_AUTONOMY_EXACT_REPEAT_INVALID",
            format!(
                "`autonomy_guard.exact_repeat_threshold` ({}) must be >= {MIN_EXACT_REPEAT_THRESHOLD}.",
                policy.exact_repeat_threshold
            ),
            "Set `autonomy_guard.exact_repeat_threshold` to at least 2 in birkin-policy.yaml."
                .into(),
            BTreeMap::from([
                ("configured".into(), json!(policy.exact_repeat_threshold)),
                ("min".into(), json!(MIN_EXACT_REPEAT_THRESHOLD)),
            ]),
        ));
    }
    if policy.same_target_fail_threshold < MIN_EXACT_REPEAT_THRESHOLD
        || policy.same_target_fail_threshold < policy.exact_repeat_threshold
    {
        findings.push(policy_finding(
            "POLICY_AUTONOMY_TARGET_FAIL_INVALID",
            format!(
                "`autonomy_guard.same_target_fail_threshold` ({}) must be >= max(2, exact_repeat_threshold={}).",
                policy.same_target_fail_threshold, policy.exact_repeat_threshold
            ),
            "Set `autonomy_guard.same_target_fail_threshold` >= `exact_repeat_threshold` (recommended: 3) in birkin-policy.yaml."
                .into(),
            BTreeMap::from([
                ("configured".into(), json!(policy.same_target_fail_threshold)),
                (
                    "exact_repeat_threshold".into(),
                    json!(policy.exact_repeat_threshold),
                ),
            ]),
        ));
    }
    if policy.require_plugin_rewind_hooks {
        if let Some(dir) = plugins_dir {
            let plugin_yaml = dir.join("birkin").join("plugin.yaml");
            let mut missing = Vec::new();
            match read_plugin_provides_hooks(&plugin_yaml) {
                None => missing.push("birkin/plugin.yaml missing or unreadable".to_string()),
                Some(hooks) => {
                    for req in ["transform_tool_result", "pre_verify", "on_session_end"] {
                        if !hooks.contains(req) {
                            missing.push(req.to_string());
                        }
                    }
                }
            }
            if !missing.is_empty() {
                findings.push(policy_finding(
                    "POLICY_AUTONOMY_PLUGIN_HOOK_MISSING",
                    format!(
                        "Birkin Hermes plugin autonomy/rewind hooks incomplete: {}.",
                        missing.join(", ")
                    ),
                    "Use the private Hermes layer in SIDECHANNEL1/birkin-sidechannel (`birkin-hermes`) so plugins/birkin/plugin.yaml declares transform_tool_result, pre_verify, and on_session_end."
                        .into(),
                    BTreeMap::from([
                        (
                            "plugin_yaml".into(),
                            json!(plugin_yaml.to_string_lossy().into_owned()),
                        ),
                        ("missing_hooks".into(), json!(missing)),
                    ]),
                ));
            }
        }
    }
    findings
}

fn contains_ascii_word(haystack_lower: &str, needle: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || bytes.len() < nb.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(rel) = haystack_lower[start..].find(needle) {
        let idx = start + rel;
        let left_ok = idx == 0 || !is_word(bytes[idx - 1]);
        let right_idx = idx + nb.len();
        let right_ok = right_idx == bytes.len() || !is_word(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Returns true when the draft carries an explicit `DECISION_NEEDED:` escalation header
/// rather than an incidental mention such as `"DECISION_NEEDED is not applicable"`.
pub fn has_decision_needed_escalation(text: &str) -> bool {
    for raw_line in text.lines() {
        let mut line = raw_line.trim_start();
        while let Some(rest) = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .or_else(|| line.strip_prefix("> "))
            .or_else(|| line.strip_prefix("• "))
            .or_else(|| line.strip_prefix("**"))
            .or_else(|| line.strip_prefix("## "))
            .or_else(|| line.strip_prefix("### "))
            .or_else(|| line.strip_prefix("# "))
        {
            line = rest.trim_start();
        }
        let low = line.to_ascii_lowercase();
        if low.starts_with("decision_needed:")
            || low.starts_with("decision_needed：")
            || low.starts_with("decision_needed**:")
            || low.starts_with("[decision_needed]")
        {
            return true;
        }
    }
    false
}

/// Returns true when the draft legitimately escalates one of the 4 ADR-027 Hard Stops:
/// 1. Destructive deletion or published history rewrite / force-push.
/// 2. Payments, billing, subscriptions, or external contracts/submissions.
/// 3. Key/token rotation, visibility changes (private -> public), pushing to non-owner repos,
///    or messaging third parties as the owner.
/// 4. `sudo`, SSH, firewall, UAC, or OS security boundary changes.
///
/// Incidental topic mentions (e.g. `git checkout` or `updated billing docs`) are NOT exempt.
pub fn has_hard_stop_exemption(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let word_tokens = [
        "sudo", "uac", "visudo", "firewall", "iptables", "nftables", "pfctl", "ufw", "csrutil",
    ];
    if word_tokens.iter().any(|w| contains_ascii_word(&low, w)) {
        return true;
    }
    let ascii_phrases = [
        "force-push",
        "force push",
        "git push --force",
        "git push -f",
        "--force-with-lease",
        "history rewrite",
        "rewrite published history",
        "destructive delete",
        "destructive deletion",
        "rm -rf",
        "drop database",
        "drop table",
        "delete repository",
        "delete repo",
        "delete workspace",
        "destroy workspace",
        "monthly billing",
        "billing approval",
        "billing change",
        "credit card",
        "card payment",
        "payment approval",
        "approve payment",
        "make payment",
        "trigger payment",
        "triggers payment",
        "triggers monthly billing",
        "paid subscription",
        "cancel subscription",
        "renew subscription",
        "purchase approval",
        "complete purchase",
        "pay invoice",
        "submit invoice",
        "payment checkout",
        "complete checkout",
        "external contract",
        "external submission",
        "key rotation",
        "token rotation",
        "rotate key",
        "rotate token",
        "api key rotation",
        "revoke key",
        "revoke token",
        "visibility change",
        "private -> public",
        "private to public",
        "make repository public",
        "make repo public",
        "non-owner repo",
        "third-party message",
        "message third parties",
        "sshd_config",
        "authorized_keys",
        "ssh config",
        "ssh key",
        "os security",
        "security boundary",
        "administrator privileges",
        "launchdaemon",
    ];
    if ascii_phrases.iter().any(|p| low.contains(p)) {
        return true;
    }
    let ja_phrases = [
        "強制プッシュ",
        "履歴書き換え",
        "破壊的削除",
        "完全削除",
        "リポジトリ削除",
        "データベース削除",
        "ワークスペース削除",
        "課金承認",
        "課金が発生",
        "決済を実行",
        "決済承認",
        "支払い承認",
        "支払いを実行",
        "有料プラン変更",
        "サブスクリプション契約",
        "サブスクリプション解約",
        "購入承認",
        "契約提出",
        "鍵ローテーション",
        "キーローテーション",
        "トークン更新",
        "公開設定変更",
        "パブリック変更",
        "第三者への送信",
        "管理者権限",
        "ファイアウォール",
        "セキュリティ境界",
    ];
    ja_phrases.iter().any(|p| text.contains(p))
}

/// Strips fenced code blocks and inline backtick spans so technical reports quoting
/// guard examples do not self-trigger premature-confirmation or idle-wait detection.
fn strip_code_spans(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_fence = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            out.push('\n');
            continue;
        }
        if in_fence {
            out.push('\n');
            continue;
        }
        let mut in_inline = false;
        for ch in line.chars() {
            if ch == '`' {
                in_inline = !in_inline;
            } else if !in_inline {
                out.push(ch);
            }
        }
        out.push('\n');
    }
    out
}

fn extract_tail_prose(prose: &str) -> String {
    let lines: Vec<&str> = prose
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    let start = lines.len().saturating_sub(3);
    lines[start..].join("\n")
}

fn match_premature_confirmation(tail: &str) -> Option<&'static str> {
    if tail.is_empty() {
        return None;
    }
    let tail_low = tail.to_ascii_lowercase();
    let ja_cues = [
        "そのまま進めていい",
        "このまま進めていい",
        "進めていい？",
        "進めていい?",
        "進めていいですか",
        "進めてよいですか",
        "進めてよろしいですか",
        "進めてもよいですか",
        "進めてもよろしいですか",
        "進めて大丈夫ですか",
        "進めて問題ないですか",
        "続けていい？",
        "続けていい?",
        "続けていいですか",
        "続けてよろしいですか",
        "続行していい",
        "どうする？",
        "どうする?",
        "どうしますか",
        "どうしましょうか",
        "どう進めましょうか",
        "どれにする？",
        "どれにする?",
        "どれにしますか",
        "どちらから進める",
        "どちらから進めましょう",
        "どちらにしますか",
        "どっちにする",
        "どっちから進める",
        "実行していい？",
        "実行していい?",
        "実行してよろしいですか",
        "適用していい？",
        "適用していい?",
        "修正していい？",
        "修正していい?",
    ];
    if let Some(cue) = ja_cues.into_iter().find(|&cue| tail.contains(cue)) {
        return Some(cue);
    }
    let en_cues = [
        "should i proceed",
        "shall i proceed",
        "can i proceed",
        "may i proceed",
        "would you like me to proceed",
        "do you want me to proceed",
        "want me to proceed",
        "ready for me to proceed",
        "should i continue",
        "shall i continue",
        "would you like me to continue",
        "do you want me to continue",
        "which one should i do first",
        "which should i do first",
        "which one should i start with",
        "which do you prefer",
        "how would you like to proceed",
        "how should i proceed",
        "what would you like me to do next",
        "let me know if you want me to proceed",
        "let me know if you'd like me to proceed",
        "please confirm if i should proceed",
    ];
    en_cues.into_iter().find(|&cue| tail_low.contains(cue))
}

fn has_resolution_signal(prose: &str, low: &str) -> bool {
    let en_resolved = [
        "all tests now pass",
        "all tests pass",
        "tests now pass",
        "now passing",
        "suite now passes",
        "all checks now pass",
        "all checks pass",
        "fixed them",
        "fixed and verified",
        "resolved and verified",
        "reran the suite",
        "re-ran the suite",
    ];
    if en_resolved.iter().any(|p| low.contains(p)) {
        return true;
    }
    let ja_resolved = [
        "全テストpass",
        "全テスト pass",
        "全件pass",
        "全件 pass",
        "すべてpass",
        "全てpass",
        "修正して通",
        "修正済みで全",
        "解消済み",
        "復旧済み",
    ];
    ja_resolved.iter().any(|p| prose.contains(p) || low.contains(p))
}

fn match_idle_wait_or_partial_failure(prose: &str) -> Option<&'static str> {
    if prose.is_empty() {
        return None;
    }
    let low = prose.to_ascii_lowercase();
    let ongoing_en_cues = [
        "still running",
        "still in progress",
        "waiting for ci",
        "waiting for checks",
        "waiting for build",
        "checks are still pending",
        "checks still running",
        "tests are still failing",
        "build is still failing",
    ];
    if let Some(cue) = ongoing_en_cues.into_iter().find(|&cue| low.contains(cue)) {
        return Some(cue);
    }
    let ongoing_ja_cues = [
        "ci実行中",
        "ci 実行中",
        "まだ実行中",
        "完了待ち",
        "完了を待って",
        "テスト実行中",
        "まだ失敗してい",
    ];
    if let Some(cue) = ongoing_ja_cues
        .into_iter()
        .find(|&cue| prose.contains(cue) || low.contains(cue))
    {
        return Some(cue);
    }
    if has_resolution_signal(prose, &low) {
        return None;
    }
    let partial_en_cues = [
        "file edit failed",
        "file edits failed",
        "some tests failed",
        "partially failed",
        "partially applied",
    ];
    if let Some(cue) = partial_en_cues.into_iter().find(|&cue| low.contains(cue)) {
        return Some(cue);
    }
    let partial_ja_cues = ["一部の編集が失敗", "一部失敗"];
    partial_ja_cues
        .into_iter()
        .find(|&cue| prose.contains(cue) || low.contains(cue))
}

/// Evaluates VoI premature-confirmation & idle-wait stop guard.
///
/// Mirrors `BirkinSpec.autonomyStopRejected`:
/// - Returns `None` when disabled, when `attempt >= min(max_bounce_cap, 8)`,
///   or when the draft contains a 4 Hard Stops cue or explicit `DECISION_NEEDED`.
pub fn evaluate_autonomy_stop_guard(
    response: &str,
    attempt: u32,
    policy: &AutonomyGuardPolicy,
) -> Option<AutonomyStopViolation> {
    if !policy.enforce_autonomy_stop {
        return None;
    }
    let cap = effective_bounce_cap(policy);
    if cap == 0 || attempt >= cap {
        return None;
    }
    let trimmed = response.trim();
    if trimmed.is_empty() {
        return None;
    }
    if has_decision_needed_escalation(trimmed) || has_hard_stop_exemption(trimmed) {
        return None;
    }
    let prose = strip_code_spans(trimmed);
    let tail = extract_tail_prose(&prose);
    if let Some(cue) = match_premature_confirmation(&tail) {
        return Some(AutonomyStopViolation {
            rule: "PRE_COMPLETE_PREMATURE_CONFIRMATION",
            kind: AutonomyStopKind::PrematureConfirmation,
            matched_signal: cue.to_string(),
            message: format!(
                "PRE_COMPLETE_PREMATURE_CONFIRMATION: draft ends with routine permission cushion (`{cue}`) instead of executing verified next steps. Execute directly unless blocked by one of the 4 Hard Stops or an explicit `DECISION_NEEDED` escalation."
            ),
        });
    }
    if let Some(cue) = match_idle_wait_or_partial_failure(&prose) {
        return Some(AutonomyStopViolation {
            rule: "PRE_COMPLETE_IDLE_OR_PARTIAL_FAILURE",
            kind: AutonomyStopKind::IdleWaitOrPartialFailure,
            matched_signal: cue.to_string(),
            message: format!(
                "PRE_COMPLETE_IDLE_OR_PARTIAL_FAILURE: draft hands off unresolved idle-wait or partial-failure state (`{cue}`). Wait for completion or repair the failure before finishing, or escalate explicitly with `DECISION_NEEDED` if blocked."
            ),
        });
    }
    None
}
