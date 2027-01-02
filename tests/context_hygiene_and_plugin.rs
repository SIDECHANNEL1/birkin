//! Integration and runtime tests for Birkin context hygiene and headless UI policy:
//! 1. Atomic policy YAML schema deserialization (`birkin-policy.example.yaml`, defaults, unknown fields)
//! 2. `context_hygiene` static bounds, host file budgets, compression limits, auxiliary separation,
//!    poison-guard plugin marker verification, and `ui_philosophy.headless_host`

use birkin::config_utils::load_policy;
use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::context_hygiene::{check_context_hygiene_bounds, check_context_hygiene_static};
use birkin::models::{ContextHygienePolicy, RuntimePolicy, UiPhilosophyPolicy};
use birkin::project_models::ProjectSpec;
use birkin::static_check::verify_static_with_plugins;
use birkin::sensors::surface::audit_ui_philosophy_contract;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn write_context_guard_plugin_fixture(plugins_dir: &Path) {
    let dir = plugins_dir.join("birkin");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("plugin.yaml"), "name: birkin\nprovides_hooks:\n  - pre_tool_call\n").unwrap();
    fs::write(
        dir.join("__init__.py"),
        "def _check_context_poison_write(): pass\ndef _scan_untrusted_tool_output(): pass\n",
    )
    .unwrap();
}

fn enabled_context_hygiene_policy() -> RuntimePolicy {
    RuntimePolicy {
        context_hygiene: ContextHygienePolicy {
            enforce_context_hygiene: true,
            require_auxiliary_model_separation: true,
            require_context_poison_guard: true,
            ..ContextHygienePolicy::default()
        },
        ..RuntimePolicy::default()
    }
}

fn valid_hygiene_hermes_cfg() -> Value {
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
                    "group/makima": { "context_length": 1048576 },
                    "group/mini": { "context_length": 128000 }
                }
            }
        },
        "fallback_providers": [],
        "compression": {
            "enabled": true,
            "threshold": 0.45,
            "target_ratio": 0.20,
            "hygiene_hard_message_limit": 300
        },
        "auxiliary": {
            "compression": { "provider": "auto", "model": "group/mini" },
            "title_generation": { "provider": "auto", "model": "group/mini" }
        }
    })
}

#[test]
fn example_policy_schema_deserializes_and_validates() {
    let def = RuntimePolicy::default();
    assert!(!def.context_hygiene.enforce_context_hygiene);
    assert_eq!(def.context_hygiene.max_memory_file_bytes, 2600);
    assert_eq!(def.context_hygiene.max_user_file_bytes, 3200);
    assert_eq!(def.context_hygiene.max_soul_file_bytes, 8192);
    assert_eq!(def.context_hygiene.max_skills_snapshot_bytes, 120000);
    assert_eq!(def.context_hygiene.max_state_db_mb, 300);
    assert!((def.context_hygiene.max_compression_threshold - 0.50).abs() < 1e-9);
    assert_eq!(def.context_hygiene.max_hygiene_hard_message_limit, 400);
    assert!(!def.context_hygiene.require_auxiliary_model_separation);
    assert!(!def.context_hygiene.require_context_poison_guard);
    assert!(!def.ui_philosophy.headless_host);
    assert!(check_context_hygiene_bounds(&def.context_hygiene).is_empty());

    let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("birkin-policy.example.yaml");
    let loaded = load_policy(&example_path).expect("birkin-policy.example.yaml must deserialize");
    assert!(loaded.context_hygiene.enforce_context_hygiene);
    assert!(loaded.context_hygiene.require_auxiliary_model_separation);
    assert!(loaded.context_hygiene.require_context_poison_guard);
    assert!(!loaded.ui_philosophy.headless_host);
    let bound_findings = check_context_hygiene_bounds(&loaded.context_hygiene);
    assert!(
        bound_findings.is_empty(),
        "example policy failed context_hygiene bounds: {bound_findings:?}"
    );

    // Unknown field under context_hygiene fails closed.
    let tmp = TempDir::new().unwrap();
    let bad_path = tmp.path().join("bad-policy.yaml");
    fs::write(
        &bad_path,
        "version: 1\ncontext_hygiene:\n  enforce_context_hygiene: true\n  bogus_field: 1\n",
    )
    .unwrap();
    let err = load_policy(&bad_path).unwrap_err();
    assert!(err.contains("unknown field"), "unexpected error: {err}");
}

#[test]
fn context_hygiene_static_enforces_bounds_files_compression_aux_and_poison_guard() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let plugins_dir = home.join("plugins");
    let skills_dir = home.join("skills");
    fs::create_dir_all(home.join("memories")).unwrap();
    fs::create_dir_all(&skills_dir).unwrap();
    fs::write(home.join("memories/MEMORY.md"), "concise memory\n").unwrap();
    fs::write(home.join("memories/USER.md"), "concise user\n").unwrap();
    fs::write(home.join("SOUL.md"), "concise soul\n").unwrap();
    fs::write(home.join(".skills_prompt_snapshot.json"), "{}\n").unwrap();
    write_context_guard_plugin_fixture(&plugins_dir);

    let policy = enabled_context_hygiene_policy();
    let cfg = valid_hygiene_hermes_cfg();
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, Some(&skills_dir), Some(&plugins_dir));
    assert_eq!(code, EXIT_PASS, "expected pass, got {findings:?}");

    // Out-of-bounds policy settings fail closed.
    let mut bad_bounds = policy.context_hygiene.clone();
    bad_bounds.max_memory_file_bytes = 256;
    bad_bounds.max_user_file_bytes = 9000;
    bad_bounds.max_soul_file_bytes = 100;
    bad_bounds.max_skills_snapshot_bytes = 1024;
    bad_bounds.max_state_db_mb = 4096;
    bad_bounds.max_compression_threshold = 0.95;
    bad_bounds.max_hygiene_hard_message_limit = 5000;
    let bf = check_context_hygiene_bounds(&bad_bounds);
    for rule in [
        "POLICY_CONTEXT_MEMORY_BOUND_INVALID",
        "POLICY_CONTEXT_USER_BOUND_INVALID",
        "POLICY_CONTEXT_SOUL_BOUND_INVALID",
        "POLICY_CONTEXT_SKILLS_SNAPSHOT_BOUND_INVALID",
        "POLICY_CONTEXT_STATE_DB_BOUND_INVALID",
        "POLICY_CONTEXT_COMPRESSION_BOUND_INVALID",
        "POLICY_CONTEXT_MSG_LIMIT_BOUND_INVALID",
    ] {
        assert!(bf.iter().any(|f| f.rule == rule), "missing {rule} in {bf:?}");
    }

    // Excessive compression.threshold & hygiene_hard_message_limit rejected.
    let mut bad_comp = cfg.clone();
    bad_comp["compression"]["threshold"] = json!(0.70);
    bad_comp["compression"]["hygiene_hard_message_limit"] = json!(5000);
    let comp_f = check_context_hygiene_static(
        bad_comp.as_object().unwrap(),
        &policy,
        Some(home),
        Some(&plugins_dir),
    );
    assert!(comp_f
        .iter()
        .any(|f| f.rule == "POLICY_CONTEXT_COMPRESSION_THRESHOLD_EXCEEDED"));
    assert!(comp_f
        .iter()
        .any(|f| f.rule == "POLICY_CONTEXT_HYGIENE_MSG_LIMIT_EXCEEDED"));

    // Oversized host files detected; missing files skipped gracefully.
    fs::write(home.join("memories/MEMORY.md"), "x".repeat(3000)).unwrap();
    fs::remove_file(home.join("SOUL.md")).unwrap();
    let bloat_f = check_context_hygiene_static(
        cfg.as_object().unwrap(),
        &policy,
        Some(home),
        Some(&plugins_dir),
    );
    assert!(bloat_f
        .iter()
        .any(|f| f.rule == "POLICY_CONTEXT_MEMORY_FILE_BLOAT"));
    assert!(!bloat_f
        .iter()
        .any(|f| f.rule == "POLICY_CONTEXT_SOUL_FILE_BLOAT"));
    fs::write(home.join("memories/MEMORY.md"), "ok\n").unwrap();

    // Auxiliary separation: empty, same-as-default, and forbidden patterns rejected.
    let mut aux_bad = cfg.clone();
    aux_bad["auxiliary"]["compression"]["model"] = json!("");
    aux_bad["auxiliary"]["title_generation"]["model"] = json!("group/makima");
    aux_bad["auxiliary"]["web_extract"] = json!({"provider": "auto", "model": "anthropic/claude-opus-5"});
    let aux_f = check_context_hygiene_static(
        aux_bad.as_object().unwrap(),
        &policy,
        Some(home),
        Some(&plugins_dir),
    );
    assert!(aux_f
        .iter()
        .any(|f| f.rule == "POLICY_CONTEXT_AUX_MODEL_UNSEPARATED"));
    assert!(aux_f
        .iter()
        .any(|f| f.rule == "POLICY_CONTEXT_AUX_MODEL_SAME_AS_DEFAULT"));
    assert!(aux_f
        .iter()
        .any(|f| f.rule == "POLICY_CONTEXT_AUX_MODEL_FORBIDDEN"));

    // Missing poison-guard markers rejected.
    fs::write(plugins_dir.join("birkin/__init__.py"), "# stale plugin\n").unwrap();
    let guard_f = check_context_hygiene_static(
        cfg.as_object().unwrap(),
        &policy,
        Some(home),
        Some(&plugins_dir),
    );
    assert!(guard_f
        .iter()
        .any(|f| f.rule == "POLICY_CONTEXT_POISON_GUARD_MISSING"));

    // Verify verify_static returns EXIT_STATIC when context_hygiene fails.
    let (bad_code, _) =
        verify_static_with_plugins(&cfg, &policy, None, Some(&skills_dir), Some(&plugins_dir));
    assert_eq!(bad_code, EXIT_STATIC);
}

#[test]
fn ui_philosophy_headless_host_skips_browser_verify_requirement() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".birkin")).unwrap();
    fs::write(tmp.path().join(".birkin/config.yaml"), "version: 1\n").unwrap();
    let spec = ProjectSpec::default();

    let desktop_policy = UiPhilosophyPolicy {
        require_design_system_spec: false,
        require_browser_ui_verify: true,
        require_visual_entity_media_declarations: false,
        headless_host: false,
        ..UiPhilosophyPolicy::default()
    };
    let desktop_f =
        audit_ui_philosophy_contract(tmp.path(), &spec, "package.json", &desktop_policy, true, false);
    assert!(desktop_f
        .iter()
        .any(|f| f.rule == "UI_PHILOSOPHY_BROWSER_VERIFY_MISSING"));

    let headless_policy = UiPhilosophyPolicy {
        headless_host: true,
        ..desktop_policy
    };
    let headless_f =
        audit_ui_philosophy_contract(tmp.path(), &spec, "package.json", &headless_policy, true, false);
    assert!(
        headless_f.is_empty(),
        "expected headless_host=true to skip browser verify, got {headless_f:?}"
    );
}
