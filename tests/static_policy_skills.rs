//! Static policy checks that stayed in the public crate after the Hermes layer moved out:
//! forbidden default model and forbidden skill names. Restored from the deleted
//! `tests/hermes_runtime.rs`, which was the only test covering these paths.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::models::RuntimePolicy;
use birkin::static_check::verify_static;
use serde_json::{json, Value};
use std::fs;
use tempfile::TempDir;

fn valid_hermes_cfg(base_url: &str) -> Value {
    json!({
        "model": {
            "provider": "custom",
            "default": "group/lvmh",
            "base_url": base_url
        },
        "providers": {
            "custom": {
                "base_url": base_url,
                "api_key": "test-key",
                "models": {
                    "group/lvmh": { "context_length": 128000 }
                }
            }
        },
        "fallback_providers": [],
        "compression": {
            "enabled": true,
            "threshold": 0.75,
            "target_ratio": 0.50
        }
    })
}

#[test]
fn static_passes_clean_config_and_rejects_forbidden_model_and_skill() {
    let tmp = TempDir::new().unwrap();
    let skills_dir = tmp.path().join("skills");
    fs::create_dir_all(skills_dir.join("good-skill")).unwrap();
    fs::write(
        skills_dir.join("good-skill").join("SKILL.md"),
        "---\nname: good-skill\n---\n# ok\n",
    )
    .unwrap();

    let policy = RuntimePolicy::default();
    let cfg = valid_hermes_cfg("http://127.0.0.1:3425/v1");
    let (code, findings) = verify_static(&cfg, &policy, None, Some(&skills_dir));
    assert_eq!(code, EXIT_PASS, "expected pass, got {findings:?}");

    // Negative: forbidden model pattern (*opus*)
    let mut bad_cfg = cfg.clone();
    bad_cfg["model"]["default"] = json!("anthropic/claude-opus-5");
    let (code2, f2) = verify_static(&bad_cfg, &policy, None, Some(&skills_dir));
    assert_eq!(code2, EXIT_STATIC);
    assert!(f2.iter().any(|f| f.rule == "POLICY_FORBIDDEN_DEFAULT_MODEL"));

    // Negative: forbidden skill name (*-hub)
    fs::create_dir_all(skills_dir.join("ops-hub")).unwrap();
    fs::write(
        skills_dir.join("ops-hub").join("SKILL.md"),
        "---\nname: ops-hub\n---\n# bad\n",
    )
    .unwrap();
    let (code3, f3) = verify_static(&cfg, &policy, None, Some(&skills_dir));
    assert_eq!(code3, EXIT_STATIC);
    assert!(f3.iter().any(|f| f.rule == "POLICY_FORBIDDEN_SKILL_NAME"));
}
