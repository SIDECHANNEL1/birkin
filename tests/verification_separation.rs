//! ADR-030 Pillar 3 regression tests (Phase 2 & Phase 4):
//! 1. `verification_separation` policy schema, defaults, example policy, and fail-closed static bounds
//! 2. Generator-Verifier role separation (`implementer` blocked on tests/lean/.birkin, `verifier` blocked on src/)
//! 3. Lean 4 SemantEq / ShadowBench semantic integrity auditing (tautology specs, trivial bypass, shadow pairs)
//! 4. Selective test-time parallel search activation (zero overhead on routine pass-1, active on retry/high-risk)

use birkin::config_utils::load_policy;
use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::models::{RuntimePolicy, VerificationSeparationPolicy};
use birkin::pre_tool_guard::evaluate_pre_tool_call_with_runtime_policy;
use birkin::prove::audit::strip_lean_comments;
use birkin::static_check::verify_static_with_plugins;
use birkin::verification_separation::{
    audit_lean_source_semantics, check_verification_separation_static,
    evaluate_separation_pre_tool, is_verification_surface_path, parse_separation_role,
    should_activate_parallel_search, SeparationRole,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn enabled_separation_policy() -> VerificationSeparationPolicy {
    VerificationSeparationPolicy {
        enforce_generator_verifier_separation: true,
        enforce_lean_semantic_audit: true,
        enforce_selective_parallel_search: true,
        max_parallel_candidates: 3,
        require_mutation_kill_floor: true,
        min_mutation_kill_rate: 0.80,
    }
}

fn minimal_valid_hermes_cfg() -> Value {
    json!({
        "model": { "provider": "custom", "default": "group/demo", "base_url": "http://127.0.0.1:3425/v1" },
        "providers": { "custom": { "base_url": "http://127.0.0.1:3425/v1", "api_key": "test-key", "models": { "group/demo": { "context_length": 128000 } } } },
        "fallback_providers": [],
        "compression": { "enabled": true, "threshold": 0.75, "target_ratio": 0.50 }
    })
}

#[test]
fn verification_separation_policy_defaults_example_and_static_bounds() {
    let def = RuntimePolicy::default();
    assert!(!def.verification_separation.enforce_generator_verifier_separation);
    assert!(!def.verification_separation.enforce_lean_semantic_audit);
    assert!(!def.verification_separation.enforce_selective_parallel_search);
    assert_eq!(def.verification_separation.max_parallel_candidates, 3);
    assert!(!def.verification_separation.require_mutation_kill_floor);
    assert!((def.verification_separation.min_mutation_kill_rate - 0.80).abs() < 1e-9);
    assert!(check_verification_separation_static(&def.verification_separation).is_empty());

    let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("birkin-policy.example.yaml");
    let loaded = load_policy(&example_path).expect("example policy must parse cleanly");
    assert!(loaded.verification_separation.enforce_generator_verifier_separation);
    assert!(loaded.verification_separation.enforce_lean_semantic_audit);
    assert!(loaded.verification_separation.enforce_selective_parallel_search);
    assert_eq!(loaded.verification_separation.max_parallel_candidates, 3);
    assert!(loaded.verification_separation.require_mutation_kill_floor);

    // Unknown fields fail closed.
    let tmp = TempDir::new().unwrap();
    let bad_yaml = tmp.path().join("bad-sep.yaml");
    fs::write(
        &bad_yaml,
        "version: 1\nverification_separation:\n  enforce_lean_semantic_audit: true\n  bogus_field: 1\n",
    )
    .unwrap();
    assert!(load_policy(&bad_yaml).unwrap_err().contains("unknown field"));

    // Out-of-range parallel candidates (1 and 5) fail static check.
    let mut bad_cand_low = enabled_separation_policy();
    bad_cand_low.max_parallel_candidates = 1;
    assert!(check_verification_separation_static(&bad_cand_low)
        .iter()
        .any(|f| f.rule == "POLICY_PARALLEL_CANDIDATES_INVALID"));

    let mut bad_cand_high = enabled_separation_policy();
    bad_cand_high.max_parallel_candidates = 5;
    assert!(check_verification_separation_static(&bad_cand_high)
        .iter()
        .any(|f| f.rule == "POLICY_PARALLEL_CANDIDATES_INVALID"));

    // Out-of-range mutation kill rate (0.49, 1.01, NaN) fails static check.
    for bad_rate in [0.49, 1.01, f64::NAN] {
        let mut p = enabled_separation_policy();
        p.min_mutation_kill_rate = bad_rate;
        assert!(
            check_verification_separation_static(&p)
                .iter()
                .any(|f| f.rule == "POLICY_MUTATION_KILL_RATE_INVALID"),
            "expected invalid mutation kill rate finding for {bad_rate}"
        );
    }

    // Valid policy passes verify_static_with_plugins; invalid fails with EXIT_STATIC.
    let cfg = minimal_valid_hermes_cfg();
    let ok_policy = RuntimePolicy {
        verification_separation: enabled_separation_policy(),
        ..Default::default()
    };
    let (code_ok, findings_ok) = verify_static_with_plugins(&cfg, &ok_policy, None, None, None);
    assert_eq!(code_ok, EXIT_PASS, "findings={findings_ok:?}");

    let bad_policy = RuntimePolicy {
        verification_separation: bad_cand_high,
        ..Default::default()
    };
    let (code_bad, findings_bad) = verify_static_with_plugins(&cfg, &bad_policy, None, None, None);
    assert_eq!(code_bad, EXIT_STATIC);
    assert!(findings_bad
        .iter()
        .any(|f| f.rule == "POLICY_PARALLEL_CANDIDATES_INVALID"));
}

#[test]
fn generator_verifier_role_separation_enforces_write_isolation() {
    assert_eq!(parse_separation_role(Some("implementer")), SeparationRole::Implementer);
    assert_eq!(parse_separation_role(Some("verifier")), SeparationRole::Verifier);
    assert_eq!(parse_separation_role(None), SeparationRole::Neutral);

    assert!(is_verification_surface_path(Path::new("tests/auth_test.rs")));
    assert!(is_verification_surface_path(Path::new("lean/BirkinSpec/Core.lean")));
    assert!(is_verification_surface_path(Path::new(".birkin/config.yaml")));
    assert!(is_verification_surface_path(Path::new("src/app.spec.ts")));
    assert!(!is_verification_surface_path(Path::new("src/service/auth.rs")));

    let policy = enabled_separation_policy();

    // Implementer blocked on tests, Lean specs, and MultiEdit touching tests; allowed on src/.
    let test_edit = json!({"path": "tests/auth.rs", "content": "fn t() {}"});
    let blk_impl = evaluate_separation_pre_tool("write_file", &test_edit, &policy, SeparationRole::Implementer)
        .expect("implementer must be blocked on tests/");
    assert_eq!(blk_impl.rule, "PRETOOL_VERIFICATION_SEPARATION_VIOLATION");

    let lean_edit = json!({"file_path": "lean/BirkinSpec/Foo.lean", "old_string": "a", "new_string": "b"});
    assert!(evaluate_separation_pre_tool("patch", &lean_edit, &policy, SeparationRole::Implementer).is_some());

    let multi_edit = json!({"edits": [
        {"path": "src/auth.rs", "old_string": "a", "new_string": "b"},
        {"path": ".birkin/config.yaml", "old_string": "a", "new_string": "b"}
    ]});
    assert!(evaluate_separation_pre_tool("MultiEdit", &multi_edit, &policy, SeparationRole::Implementer).is_some());

    let prod_edit = json!({"path": "src/auth.rs", "content": "pub fn login() {}"});
    assert!(evaluate_separation_pre_tool("write_file", &prod_edit, &policy, SeparationRole::Implementer).is_none());

    // Verifier blocked on production src/; allowed on tests/ and lean/.
    let blk_verif = evaluate_separation_pre_tool("write_file", &prod_edit, &policy, SeparationRole::Verifier)
        .expect("verifier must be blocked on src/");
    assert_eq!(blk_verif.rule, "PRETOOL_VERIFICATION_SEPARATION_VIOLATION");
    assert!(evaluate_separation_pre_tool("write_file", &test_edit, &policy, SeparationRole::Verifier).is_none());
    assert!(evaluate_separation_pre_tool("patch", &lean_edit, &policy, SeparationRole::Verifier).is_none());

    // Disabled policy or Neutral role never blocks.
    assert!(evaluate_separation_pre_tool("write_file", &test_edit, &VerificationSeparationPolicy::default(), SeparationRole::Implementer).is_none());
    assert!(evaluate_separation_pre_tool("write_file", &test_edit, &policy, SeparationRole::Neutral).is_none());

    // Runtime policy entry point remains allow when neutral.
    let rt = RuntimePolicy {
        verification_separation: policy,
        ..Default::default()
    };
    let dec = evaluate_pre_tool_call_with_runtime_policy("write_file", &prod_edit, None, None, &rt, false);
    assert!(!dec.is_blocked());
}

#[test]
fn lean_semantic_audit_catches_tautologies_trivial_bypasses_and_missing_shadow_pairs() {
    let tautology_src = strip_lean_comments(
        "theorem fake_spec (x : Nat) : x = x ↔ True := by simp\n\
         theorem trivial_true : True := by trivial\n\
         -- comment mentioning `: True := by trivial` must be ignored\n",
    );
    let findings = audit_lean_source_semantics("lean/Fake.lean", &tautology_src, false);
    assert!(
        findings.iter().any(|f| f.rule == "PROOF_SEMANTIC_TAUTOLOGY_SPEC"),
        "expected tautology finding, got: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.rule == "PROOF_SEMANTIC_TRIVIAL_BYPASS"),
        "expected trivial bypass finding, got: {findings:?}"
    );

    // ShadowBench negative-pair check flags boolean predicate modules with only `= true` theorems.
    let one_sided_src = strip_lean_comments(
        "def isSafe (x : Nat) : Bool := decide (x > 0)\n\
         theorem isSafe_one : isSafe 1 = true := by rfl\n",
    );
    let shadow_findings = audit_lean_source_semantics("lean/OneSided.lean", &one_sided_src, true);
    assert!(
        shadow_findings.iter().any(|f| f.rule == "PROOF_SHADOW_COUNTEREXAMPLE_MISSING"),
        "expected missing shadow counterexample finding, got: {shadow_findings:?}"
    );

    // Balanced module with both positive and negative theorems passes cleanly.
    let balanced_src = strip_lean_comments(
        "def isSafe (x : Nat) : Bool := decide (x > 0)\n\
         theorem isSafe_one : isSafe 1 = true := by rfl\n\
         theorem isSafe_zero : isSafe 0 = false := by rfl\n",
    );
    assert!(audit_lean_source_semantics("lean/Balanced.lean", &balanced_src, true).is_empty());
}

#[test]
fn selective_parallel_search_preserves_zero_overhead_on_routine_first_pass() {
    let policy = enabled_separation_policy();
    // Routine first-pass task stays single-path (zero overhead).
    assert!(!should_activate_parallel_search(&policy, 0, false));
    // Activates on retry after failure or on high-risk edit.
    assert!(should_activate_parallel_search(&policy, 1, false));
    assert!(should_activate_parallel_search(&policy, 0, true));
    // Disabled policy or out-of-range candidates never activate.
    assert!(!should_activate_parallel_search(&VerificationSeparationPolicy::default(), 2, true));
    let mut bad = policy;
    bad.max_parallel_candidates = 1;
    assert!(!should_activate_parallel_search(&bad, 2, true));
}
