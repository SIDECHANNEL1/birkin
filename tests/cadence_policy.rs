//! Integration and proof-of-life tests for fleet-wide live-cadence defaults
//! (static policy checks; the Hermes native plugin half moved to SIDECHANNEL1/birkin-sidechannel).

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::models::{LiveCadencePolicy, RuntimePolicy};
use birkin::static_check::verify_static;
use serde_json::{json, Value};

fn cadence_enabled_policy() -> RuntimePolicy {
    RuntimePolicy {
        live_cadence: LiveCadencePolicy {
            enforce_live_cadence: true,
            ..LiveCadencePolicy::default()
        },
        ..RuntimePolicy::default()
    }
}

fn valid_cadence_hermes_cfg() -> Value {
    json!({
        "model": {
            "provider": "custom",
            "default": "group/makima",
            "base_url": "http://127.0.0.1:3425/v1"
        },
        "providers": {
            "custom": {
                "base_url": "http://127.0.0.1:3425/v1",
                "api_key": "test-key",
                "models": {
                    "group/makima": { "context_length": 1048576 }
                }
            }
        },
        "fallback_providers": [],
        "compression": {
            "enabled": true,
            "threshold": 0.7,
            "target_ratio": 0.2
        },
        "streaming": {
            "enabled": true
        },
        "agent": {
            "gateway_notify_interval": 90
        },
        "display": {
            "streaming": true,
            "interim_assistant_messages": true,
            "show_commentary": true,
            "tool_progress": "all",
            "long_running_notifications": true,
            "platforms": {
                "telegram": {
                    "streaming": true
                }
            }
        }
    })
}

#[test]
fn live_cadence_static_passes_when_all_invariants_hold() {
    let policy = cadence_enabled_policy();
    let cfg = valid_cadence_hermes_cfg();
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_PASS, "expected pass, got {findings:?}");
}

#[test]
fn live_cadence_static_rejects_bulk_only_or_excessive_silence_configs() {
    let policy = cadence_enabled_policy();

    // 1. Top-level streaming disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["streaming"]["enabled"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_LIVE_STREAMING_DISABLED"));

    // 2. display.streaming disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["streaming"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_DISPLAY_STREAMING_DISABLED"));

    // 3. display.interim_assistant_messages disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["interim_assistant_messages"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_INTERIM_MESSAGES_DISABLED"));

    // 4. display.show_commentary disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["show_commentary"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SHOW_COMMENTARY_DISABLED"));

    // 5. display.tool_progress set to off
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["tool_progress"] = json!("off");
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_TOOL_PROGRESS_DISABLED"));

    // 6. display.long_running_notifications disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["long_running_notifications"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_LONG_RUNNING_NOTIFICATIONS_DISABLED"));

    // 7. Telegram streaming explicitly overridden off
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["platforms"]["telegram"]["streaming"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_TELEGRAM_STREAMING_OVERRIDDEN_OFF"));

    // 8. agent.gateway_notify_interval exceeds bound (e.g., 600s)
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["agent"]["gateway_notify_interval"] = json!(600);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_GATEWAY_NOTIFY_INTERVAL_OUT_OF_BOUNDS"));

    // 9. Remediation respects tighter max_gateway_notify_interval_seconds (e.g., 30s)
    let mut tight_policy = cadence_enabled_policy();
    tight_policy.live_cadence.max_gateway_notify_interval_seconds = 30;
    let (code, findings) = verify_static(&valid_cadence_hermes_cfg(), &tight_policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    let f = findings
        .iter()
        .find(|f| f.rule == "POLICY_GATEWAY_NOTIFY_INTERVAL_OUT_OF_BOUNDS")
        .expect("expected interval bound finding");
    assert!(
        f.remediation.contains("30"),
        "expected remediation to respect max=30, got: {}",
        f.remediation
    );
    assert!(!f.remediation.contains("90"));

    // 10. Zero maximum fails closed instead of disabling interval validation
    let mut zero_max_policy = cadence_enabled_policy();
    zero_max_policy.live_cadence.max_gateway_notify_interval_seconds = 0;
    let (code, findings) = verify_static(&valid_cadence_hermes_cfg(), &zero_max_policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_GATEWAY_NOTIFY_MAX_INVALID"));
}

