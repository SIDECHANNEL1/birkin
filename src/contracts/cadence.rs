//! Fail-closed Hermes live-cadence static policy verification.
//!
//! Enforces consistent streaming, interim progress commentary, tool progress,
//! and bounded long-running notification intervals across every Hermes host.

use crate::models::{Finding, LiveCadencePolicy};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

fn parse_number(val: Option<&Value>) -> Option<f64> {
    match val? {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
        _ => None,
    }
}

fn cadence_finding(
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

/// Checks Hermes `config.yaml` against `live_cadence` invariants.
pub fn check_live_cadence(cfg: &Map<String, Value>, policy: &LiveCadencePolicy) -> Vec<Finding> {
    if !policy.enforce_live_cadence {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let display = cfg.get("display").and_then(Value::as_object);
    let agent = cfg.get("agent").and_then(Value::as_object);

    if policy.require_streaming_enabled {
        let enabled = cfg
            .get("streaming")
            .and_then(|s| s.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !enabled {
            findings.push(cadence_finding(
                "POLICY_LIVE_STREAMING_DISABLED",
                "Top-level `streaming.enabled` is not true while live_cadence.require_streaming_enabled=true.".into(),
                "Run `hermes config set streaming.enabled true` so gateway platforms stream incrementally instead of bulk-buffering.".into(),
                BTreeMap::new(),
            ));
        }
    }

    if policy.require_display_streaming {
        let display_streaming = display
            .and_then(|d| d.get("streaming"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !display_streaming {
            findings.push(cadence_finding(
                "POLICY_DISPLAY_STREAMING_DISABLED",
                "`display.streaming` is not true while live_cadence.require_display_streaming=true.".into(),
                "Run `hermes config set display.streaming true`.".into(),
                BTreeMap::new(),
            ));
        }
    }

    if policy.require_interim_assistant_messages {
        let interim = display
            .and_then(|d| d.get("interim_assistant_messages"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !interim {
            findings.push(cadence_finding(
                "POLICY_INTERIM_MESSAGES_DISABLED",
                "`display.interim_assistant_messages` is not explicitly true while live_cadence.require_interim_assistant_messages=true.".into(),
                "Run `hermes config set display.interim_assistant_messages true` so mid-turn progress updates surface immediately.".into(),
                BTreeMap::new(),
            ));
        }
    }

    if policy.require_show_commentary {
        let show_commentary = display
            .and_then(|d| d.get("show_commentary"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !show_commentary {
            findings.push(cadence_finding(
                "POLICY_SHOW_COMMENTARY_DISABLED",
                "`display.show_commentary` is not explicitly true while live_cadence.require_show_commentary=true.".into(),
                "Run `hermes config set display.show_commentary true` so structured commentary streams onto the interim channel.".into(),
                BTreeMap::new(),
            ));
        }
    }

    if policy.require_tool_progress_enabled {
        let tool_progress = display
            .and_then(|d| d.get("tool_progress"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase());
        let ok = matches!(
            tool_progress.as_deref(),
            Some("all") | Some("new") | Some("compact")
        );
        if !ok {
            let mut details = BTreeMap::new();
            details.insert(
                "configured".into(),
                tool_progress.map(Value::String).unwrap_or(Value::Null),
            );
            findings.push(cadence_finding(
                "POLICY_TOOL_PROGRESS_DISABLED",
                "`display.tool_progress` is missing or 'off' while live_cadence.require_tool_progress_enabled=true.".into(),
                "Run `hermes config set display.tool_progress all`.".into(),
                details,
            ));
        }
    }

    if policy.require_long_running_notifications {
        let long_running = display
            .and_then(|d| d.get("long_running_notifications"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !long_running {
            findings.push(cadence_finding(
                "POLICY_LONG_RUNNING_NOTIFICATIONS_DISABLED",
                "`display.long_running_notifications` is not explicitly true while live_cadence.require_long_running_notifications=true.".into(),
                "Run `hermes config set display.long_running_notifications true`.".into(),
                BTreeMap::new(),
            ));
        }
    }

    if policy.require_streaming_enabled {
        let tg_streaming = display
            .and_then(|d| d.get("platforms"))
            .and_then(Value::as_object)
            .and_then(|p| p.get("telegram"))
            .and_then(Value::as_object)
            .and_then(|t| t.get("streaming"))
            .and_then(Value::as_bool);
        if tg_streaming == Some(false) {
            findings.push(cadence_finding(
                "POLICY_TELEGRAM_STREAMING_OVERRIDDEN_OFF",
                "`display.platforms.telegram.streaming` explicitly overrides streaming to false.".into(),
                "Run `hermes config set display.platforms.telegram.streaming true`.".into(),
                BTreeMap::new(),
            ));
        }
    }

    if policy.max_gateway_notify_interval_seconds == 0 {
        let mut details = BTreeMap::new();
        details.insert("max_seconds".into(), json!(0));
        findings.push(cadence_finding(
            "POLICY_GATEWAY_NOTIFY_MAX_INVALID",
            "`live_cadence.max_gateway_notify_interval_seconds` must be positive when enforce_live_cadence=true (got 0).".into(),
            "Set `live_cadence.max_gateway_notify_interval_seconds` to a positive value (e.g. 180) in birkin-policy.yaml.".into(),
            details,
        ));
    } else {
        let max_secs = policy.max_gateway_notify_interval_seconds;
        let interval = parse_number(agent.and_then(|a| a.get("gateway_notify_interval")));
        match interval {
            Some(v) if v > 0.0 && v <= max_secs as f64 => {}
            other => {
                let recommended = max_secs.clamp(1, 90);
                let mut details = BTreeMap::new();
                details.insert(
                    "configured".into(),
                    other.map(|v| json!(v)).unwrap_or(Value::Null),
                );
                details.insert("max_seconds".into(), json!(max_secs));
                findings.push(cadence_finding(
                    "POLICY_GATEWAY_NOTIFY_INTERVAL_OUT_OF_BOUNDS",
                    format!(
                        "`agent.gateway_notify_interval` must be within 1..={max_secs} seconds (got {other:?})."
                    ),
                    format!(
                        "Run `hermes config set agent.gateway_notify_interval {recommended}` (allowed: 1..={max_secs}s)."
                    ),
                    details,
                ));
            }
        }
    }

    findings
}
