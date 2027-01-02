//! Integration and negative proof-of-life tests for
//! skill routing static policy enforcement.

use birkin::config_utils::load_policy;
use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::models::{RuntimePolicy, SkillRoutingPolicy};
use birkin::static_check::{verify_static, verify_static_with_plugins};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn write_skill_routing_plugin_fixture(plugins_dir: &Path) {
    let dir = plugins_dir.join("birkin");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.yaml"),
        "name: birkin\nprovides_hooks:\n  - pre_llm_call\n  - post_tool_call\n",
    )
    .unwrap();
    fs::write(dir.join("skill_router.py"), "# skill router fixture\n").unwrap();
}

fn routing_enabled_policy() -> RuntimePolicy {
    RuntimePolicy {
        skill_routing: SkillRoutingPolicy {
            enforce_skill_routing: true,
            ..SkillRoutingPolicy::default()
        },
        ..RuntimePolicy::default()
    }
}

fn valid_skill_routing_cfg() -> Value {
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
        "skills": {
            "index_desc_limit": 120,
            "auto_load": []
        }
    })
}

#[test]
fn skill_routing_static_passes_when_bounds_and_plugin_hooks_hold() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let skills_dir = tmp.path().join("skills");
    fs::create_dir_all(&skills_dir).unwrap();
    write_skill_routing_plugin_fixture(&plugins_dir);

    let policy = routing_enabled_policy();
    let cfg = valid_skill_routing_cfg();
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, Some(&skills_dir), Some(&plugins_dir));
    assert_eq!(code, EXIT_PASS, "expected pass, got {findings:?}");

    // Also verify derived plugins_dir via legacy verify_static signature.
    let (code2, findings2) = verify_static(&cfg, &policy, None, Some(&skills_dir));
    assert_eq!(code2, EXIT_PASS, "expected derived pass, got {findings2:?}");
}

#[test]
fn skill_routing_static_rejects_bad_desc_limit_auto_load_and_missing_hooks() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    write_skill_routing_plugin_fixture(&plugins_dir);
    let policy = routing_enabled_policy();

    // 1. Unset index_desc_limit defaults to 60 < 120 -> POLICY_SKILL_DESC_LIMIT_TOO_LOW
    let mut cfg = valid_skill_routing_cfg();
    cfg["skills"].as_object_mut().unwrap().remove("index_desc_limit");
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_DESC_LIMIT_TOO_LOW"));

    // 2. Explicit low index_desc_limit (80 < 120) -> POLICY_SKILL_DESC_LIMIT_TOO_LOW
    let mut cfg = valid_skill_routing_cfg();
    cfg["skills"]["index_desc_limit"] = json!(80);
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_DESC_LIMIT_TOO_LOW"));

    // 3. Excessive index_desc_limit (300 > 240) -> POLICY_SKILL_DESC_LIMIT_TOO_HIGH
    let mut cfg = valid_skill_routing_cfg();
    cfg["skills"]["index_desc_limit"] = json!(300);
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_DESC_LIMIT_TOO_HIGH"));

    // 4. Excessive auto_load (4 > 3) -> POLICY_SKILL_AUTO_LOAD_EXCESSIVE
    let mut cfg = valid_skill_routing_cfg();
    cfg["skills"]["auto_load"] = json!(["a", "b", "c", "d"]);
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_AUTO_LOAD_EXCESSIVE"));

    // 5. Missing plugins_dir -> POLICY_SKILL_ROUTING_HOOKS_MISSING
    let cfg = valid_skill_routing_cfg();
    let (code, findings) = verify_static_with_plugins(&cfg, &policy, None, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_ROUTING_HOOKS_MISSING"));

    // 6. Missing skill_router.py -> POLICY_SKILL_ROUTING_HOOKS_MISSING
    fs::remove_file(plugins_dir.join("birkin/skill_router.py")).unwrap();
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_ROUTING_HOOKS_MISSING"));

    // 7. Missing pre_llm_call in plugin.yaml -> POLICY_SKILL_ROUTING_HOOKS_MISSING
    fs::write(plugins_dir.join("birkin/skill_router.py"), "# stub\n").unwrap();
    fs::write(
        plugins_dir.join("birkin/plugin.yaml"),
        "name: birkin\nprovides_hooks:\n  - post_tool_call\n",
    )
    .unwrap();
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_ROUTING_HOOKS_MISSING"));
}

#[test]
fn policy_example_enables_skill_routing_and_unknown_fields_fail_closed() {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("birkin-policy.example.yaml");
    let loaded = load_policy(&example_path).expect("example policy must parse cleanly");
    assert!(loaded.skill_routing.enforce_skill_routing);
    assert_eq!(loaded.skill_routing.min_index_desc_limit, 120);
    assert_eq!(loaded.skill_routing.max_index_desc_limit, 240);
    assert_eq!(loaded.skill_routing.max_auto_load_skills, 3);
    assert!(loaded.skill_routing.require_plugin_skill_hooks);

    let tmp = TempDir::new().unwrap();
    let bad = tmp.path().join("bad-policy.yaml");
    fs::write(
        &bad,
        "version: 1\nskill_routing:\n  enforce_skill_routing: true\n  bogus_field: 1\n",
    )
    .unwrap();
    let err = load_policy(&bad).unwrap_err();
    assert!(err.contains("unknown field"), "expected deny_unknown_fields, got: {err}");
}
