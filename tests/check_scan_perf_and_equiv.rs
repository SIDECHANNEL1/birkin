//! Equivalence, parse-cache fail-closed, and timing regression tests for `run_project_sensors`.

use birkin::project_models::{
    load_project_spec, ForbiddenImportRule, LayerSpec, ProjectSpec, RegexRule,
};
use birkin::rust_ast_imports::{
    extract_rust_ast_imports_cached, resolve_parse_cache_path, ParseCacheMode, RustAstParseCache,
};
use birkin::sensors::run_project_sensors_with_cache_mode;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const EXPECTED_FINDINGS_JSON: &str = r#"[
  {
    "rule": "ARCH_LAYER_VIOLATION",
    "category": "architecture",
    "severity": "error",
    "file": "cmd/main.go",
    "line": 3,
    "message": "Layer 'core' (cmd/main.go) imports layer 'app' (internal/app) via `example.com/fx/internal/app`.",
    "remediation": "Layer 'core' may only depend on: none. Move shared types to a lower layer.",
    "details": {
      "import": "example.com/fx/internal/app",
      "source_layer": "core",
      "target_file": "internal/app",
      "target_layer": "app"
    }
  },
  {
    "rule": "INVARIANT_NON_ENGLISH_PROSE",
    "category": "invariant",
    "severity": "error",
    "file": "docs/note.md",
    "line": 1,
    "message": "Non-English prose detected in docs/note.md:1.",
    "remediation": "Keep repository documentation and inline comments in English (or exempt intentional multilingual test fixtures in invariants.prose_exempt_globs).",
    "details": {}
  },
  {
    "rule": "ARCH_LAYER_VIOLATION",
    "category": "architecture",
    "severity": "error",
    "file": "lean/Spec/Core.lean",
    "line": 1,
    "message": "Layer 'core' (lean/Spec/Core.lean) imports layer 'app' (lean/Spec/App.lean) via `Spec.App`.",
    "remediation": "Layer 'core' may only depend on: none. Move shared types to a lower layer.",
    "details": {
      "import": "Spec.App",
      "source_layer": "core",
      "target_file": "lean/Spec/App.lean",
      "target_layer": "app"
    }
  },
  {
    "rule": "ARCH_FILE_TOO_LARGE",
    "category": "architecture",
    "severity": "warning",
    "file": "src/big.rs",
    "line": 12,
    "message": "src/big.rs has 12 lines (budget: 10).",
    "remediation": "Split src/big.rs along cohesive responsibility boundaries or add a justified exemption in architecture.file_line_exemptions.",
    "details": {}
  },
  {
    "rule": "ARCH_FILE_TOO_LARGE",
    "category": "architecture",
    "severity": "warning",
    "file": "src/core.rs",
    "line": 13,
    "message": "src/core.rs has 13 lines (budget: 10).",
    "remediation": "Split src/core.rs along cohesive responsibility boundaries or add a justified exemption in architecture.file_line_exemptions.",
    "details": {}
  },
  {
    "rule": "ARCH_LAYER_VIOLATION",
    "category": "architecture",
    "severity": "error",
    "file": "src/core.rs",
    "line": 1,
    "message": "Layer 'core' (src/core.rs) imports layer 'app' (src/app.rs) via `crate::app::helper`.",
    "remediation": "Layer 'core' may only depend on: none. Move shared types to a lower layer.",
    "details": {
      "import": "crate::app::helper",
      "source_layer": "core",
      "target_file": "src/app.rs",
      "target_layer": "app"
    }
  },
  {
    "rule": "ARCH_LAYER_VIOLATION",
    "category": "architecture",
    "severity": "error",
    "file": "src/core.rs",
    "line": 2,
    "message": "Layer 'core' (src/core.rs) imports layer 'app' (src/app.rs) via `mod app`.",
    "remediation": "Layer 'core' may only depend on: none. Move shared types to a lower layer.",
    "details": {
      "import": "mod app",
      "source_layer": "core",
      "target_file": "src/app.rs",
      "target_layer": "app"
    }
  },
  {
    "rule": "ARCH_FORBIDDEN_IMPORT:no-net",
    "category": "architecture",
    "severity": "error",
    "file": "src/core.rs",
    "line": 3,
    "message": "No HTTP client in core. (found import `ureq::get`)",
    "remediation": "Remove ureq usage.",
    "details": {
      "import": "ureq::get",
      "rule_id": "no-net"
    }
  },
  {
    "rule": "ARCH_FORBIDDEN_IMPORT:no-net",
    "category": "architecture",
    "severity": "error",
    "file": "src/core.rs",
    "line": 5,
    "message": "No HTTP client in core. (found import `ureq::attr_check`)",
    "remediation": "Remove ureq usage.",
    "details": {
      "import": "ureq::attr_check",
      "rule_id": "no-net"
    }
  },
  {
    "rule": "ARCH_LAYER_VIOLATION",
    "category": "architecture",
    "severity": "error",
    "file": "src/core.rs",
    "line": 6,
    "message": "Layer 'core' (src/core.rs) imports layer 'app' (src/app.rs) via `crate::app::direct`.",
    "remediation": "Layer 'core' may only depend on: none. Move shared types to a lower layer.",
    "details": {
      "import": "crate::app::direct",
      "source_layer": "core",
      "target_file": "src/app.rs",
      "target_layer": "app"
    }
  },
  {
    "rule": "ARCH_FORBIDDEN_IMPORT:no-net",
    "category": "architecture",
    "severity": "error",
    "file": "src/core.rs",
    "line": 8,
    "message": "No HTTP client in core. (found import `ureq::post`)",
    "remediation": "Remove ureq usage.",
    "details": {
      "import": "ureq::post",
      "rule_id": "no-net"
    }
  },
  {
    "rule": "ARCH_FORBIDDEN_IMPORT:no-net",
    "category": "architecture",
    "severity": "error",
    "file": "src/core.rs",
    "line": 9,
    "message": "No HTTP client in core. (found import `ureq::macro_hit`)",
    "remediation": "Remove ureq usage.",
    "details": {
      "import": "ureq::macro_hit",
      "rule_id": "no-net"
    }
  },
  {
    "rule": "INVARIANT_SECRET_LEAK:GITHUB_PAT",
    "category": "invariant",
    "severity": "error",
    "file": "src/core.rs",
    "line": 4,
    "message": "Potential hardcoded secret (GITHUB_PAT) detected in src/core.rs:4.",
    "remediation": "Remove the secret immediately, rotate credentials if committed, and read from environment variables instead.",
    "details": {
      "secret_type": "GITHUB_PAT"
    }
  },
  {
    "rule": "INVARIANT_DEBUG_LEFTOVER:RUST_DBG_MACRO",
    "category": "invariant",
    "severity": "error",
    "file": "src/core.rs",
    "line": 10,
    "message": "Debug leftover (RUST_DBG_MACRO) in src/core.rs:10.",
    "remediation": "Remove debug breakpoints before committing.",
    "details": {}
  },
  {
    "rule": "INVARIANT_NON_ENGLISH_PROSE",
    "category": "invariant",
    "severity": "error",
    "file": "src/core.rs",
    "line": 11,
    "message": "Non-English prose detected in src/core.rs:11.",
    "remediation": "Keep repository documentation and inline comments in English (or exempt intentional multilingual test fixtures in invariants.prose_exempt_globs).",
    "details": {}
  },
  {
    "rule": "CUSTOM_REGEX:no-unwrap",
    "category": "invariant",
    "severity": "error",
    "file": "src/core.rs",
    "line": 7,
    "message": "Avoid unwrap().",
    "remediation": "Handle Result explicitly.",
    "details": {
      "rule_id": "no-unwrap"
    }
  },
  {
    "rule": "ARCH_LAYER_VIOLATION",
    "category": "architecture",
    "severity": "error",
    "file": "src/core_sub/child.rs",
    "line": 1,
    "message": "Layer 'core' (src/core_sub/child.rs) imports layer 'app' (src/app.rs) via `super::super::app::helper`.",
    "remediation": "Layer 'core' may only depend on: none. Move shared types to a lower layer.",
    "details": {
      "import": "super::super::app::helper",
      "source_layer": "core",
      "target_file": "src/app.rs",
      "target_layer": "app"
    }
  },
  {
    "rule": "ARCH_LAYER_VIOLATION",
    "category": "architecture",
    "severity": "error",
    "file": "src/py_core.py",
    "line": 1,
    "message": "Layer 'core' (src/py_core.py) imports layer 'app' (src/py_app.py) via `py_app`.",
    "remediation": "Layer 'core' may only depend on: none. Move shared types to a lower layer.",
    "details": {
      "import": "py_app",
      "source_layer": "core",
      "target_file": "src/py_app.py",
      "target_layer": "app"
    }
  },
  {
    "rule": "INVARIANT_DEBUG_LEFTOVER:PYTHON_BREAKPOINT",
    "category": "invariant",
    "severity": "error",
    "file": "src/py_core.py",
    "line": 2,
    "message": "Debug leftover (PYTHON_BREAKPOINT) in src/py_core.py:2.",
    "remediation": "Remove debug breakpoints before committing.",
    "details": {}
  },
  {
    "rule": "ARCH_LAYER_VIOLATION",
    "category": "architecture",
    "severity": "error",
    "file": "web/core.ts",
    "line": 1,
    "message": "Layer 'core' (web/core.ts) imports layer 'app' (web/app.ts) via `./app`.",
    "remediation": "Layer 'core' may only depend on: none. Move shared types to a lower layer.",
    "details": {
      "import": "./app",
      "source_layer": "core",
      "target_file": "web/app.ts",
      "target_layer": "app"
    }
  },
  {
    "rule": "INVARIANT_DEBUG_LEFTOVER:JS_DEBUGGER",
    "category": "invariant",
    "severity": "error",
    "file": "web/core.ts",
    "line": 2,
    "message": "Debug leftover (JS_DEBUGGER) in web/core.ts:2.",
    "remediation": "Remove debug breakpoints before committing.",
    "details": {}
  }
]"#;

fn build_fixture_spec() -> ProjectSpec {
    let mut spec = ProjectSpec::default();
    spec.project.name = "equiv-fixture".into();
    spec.architecture.max_file_lines = 10;
    spec.architecture.file_line_exemptions = vec!["src/big_exempt.rs".into()];
    spec.architecture.layers = vec![
        LayerSpec {
            name: "core".into(),
            paths: vec![
                "src/core.rs".into(),
                "src/core_sub/child.rs".into(),
                "src/py_core.py".into(),
                "cmd/main.go".into(),
                "web/core.ts".into(),
                "lean/Spec/Core.lean".into(),
            ],
            allowed_dependencies: vec![],
            remediation: String::new(),
        },
        LayerSpec {
            name: "app".into(),
            paths: vec![
                "src/app.rs".into(),
                "src/py_app.py".into(),
                "internal/app".into(),
                "web/app.ts".into(),
                "lean/Spec/App.lean".into(),
            ],
            allowed_dependencies: vec!["core".into()],
            remediation: String::new(),
        },
    ];
    spec.architecture.forbidden_imports = vec![ForbiddenImportRule {
        id: "no-net".into(),
        from_globs: vec!["src/core.rs".into()],
        forbid_patterns: vec!["ureq*".into()],
        message: "No HTTP client in core.".into(),
        remediation: "Remove ureq usage.".into(),
    }];
    spec.invariants.forbid_secrets = true;
    spec.invariants.secret_exempt_globs = vec!["tests/**".into()];
    spec.invariants.english_prose_only = true;
    spec.invariants.prose_exempt_globs = vec!["tests/**".into()];
    spec.invariants.forbid_debug_leftovers = true;
    spec.invariants.custom_regex_rules = vec![RegexRule {
        id: "no-unwrap".into(),
        globs: vec!["src/**/*.rs".into()],
        exclude_globs: vec!["src/excluded.rs".into()],
        pattern: r"\.unwrap\(\)".into(),
        severity: "error".into(),
        message: "Avoid unwrap().".into(),
        remediation: "Handle Result explicitly.".into(),
        examples_pass: vec!["x?".into()],
        examples_fail: vec!["x.unwrap()".into()],
    }];
    spec
}

fn write_fixture_tree(root: &Path) {
    for dir in ["src/core_sub", "cmd", "internal/app", "web", "lean/Spec", "docs", "tests"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(root.join("go.mod"), "module example.com/fx\n\ngo 1.23\n").unwrap();
    fs::write(root.join("lean/lakefile.toml"), "name = \"Spec\"\n").unwrap();
    fs::write(root.join("lean/Spec/App.lean"), "def a := 1\n").unwrap();
    fs::write(root.join("lean/Spec/Core.lean"), "import Spec.App\n").unwrap();
    fs::write(root.join("internal/app/app.go"), "package app\n").unwrap();
    fs::write(root.join("cmd/main.go"), "package main\nimport (\n\t\"example.com/fx/internal/app\"\n)\n").unwrap();
    fs::write(root.join("web/app.ts"), "export const a = 1;\n").unwrap();
    fs::write(root.join("web/core.ts"), "import { a } from './app';\ndebugger;\nexport const c = a;\n").unwrap();
    fs::write(root.join("src/py_app.py"), "X = 1\n").unwrap();
    fs::write(root.join("src/py_core.py"), "import py_app\nbreakpoint()\n").unwrap();
    fs::write(root.join("src/app.rs"), "pub fn helper() -> u32 { 1 }\npub fn direct() -> u32 { 2 }\n").unwrap();
    fs::write(
        root.join("src/core.rs"),
        format!(
            concat!(
                "use crate::app::helper;\n",
                "mod app;\n",
                "use ureq::get;\n",
                "const TOK: &str = \"{tok}\";\n",
                "#[cfg_attr(all(), ureq::attr_check)]\n",
                "pub fn f() {{ let _ = crate::app::direct();\n",
                "let _ = Some(1).unwrap();\n",
                "let _ = ureq::post(\"x\");\n",
                "let _ = vec![ureq::macro_hit];\n",
                "{dbg}(1); }}\n",
                "// 日本語コメント\n",
                "// ureq::ignored_comment()\n",
                "const IGN: &str = \"ureq::ignored_string\";\n",
            ),
            tok = concat!("ghp_", "012345678901234567890123456789012345"),
            dbg = concat!("db", "g!"),
        ),
    )
    .unwrap();
    fs::write(root.join("src/core_sub/child.rs"), "use super::super::app::helper;\npub fn c() { let _ = helper(); }\n").unwrap();
    fs::write(root.join("src/excluded.rs"), "pub fn ok() { let _ = Some(1).unwrap(); }\n").unwrap();
    fs::write(root.join("src/clean.rs"), "pub fn ok() -> u32 { 42 }\n").unwrap();
    fs::write(root.join("src/big.rs"), (0..12).map(|i| format!("pub const C{i}: u32 = {i};\n")).collect::<String>()).unwrap();
    fs::write(root.join("src/big_exempt.rs"), (0..12).map(|i| format!("pub const E{i}: u32 = {i};\n")).collect::<String>()).unwrap();
    fs::write(root.join("docs/note.md"), "日本語の説明\n").unwrap();
    fs::write(
        root.join("tests/exempt.rs"),
        format!("// 日本語\nconst T: &str = \"{}{}\";\n", "ghp_", "987654321098765432109876543210987654"),
    )
    .unwrap();
}

#[test]
fn sensor_equivalence_fixture_tree_is_byte_identical_cold_and_warm() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    write_fixture_tree(root);
    let cache_dir = TempDir::new().unwrap();
    let spec = build_fixture_spec();

    let (f_disabled, checked_disabled) =
        run_project_sensors_with_cache_mode(root, &spec, None, ParseCacheMode::Disabled);
    let json_disabled = serde_json::to_string_pretty(&f_disabled).unwrap();
    assert_eq!(json_disabled, EXPECTED_FINDINGS_JSON);

    let (f_cold, checked_cold) =
        run_project_sensors_with_cache_mode(root, &spec, None, ParseCacheMode::Dir(cache_dir.path()));
    assert_eq!(serde_json::to_string_pretty(&f_cold).unwrap(), EXPECTED_FINDINGS_JSON);
    assert_eq!(checked_cold, checked_disabled);

    for _ in 0..5 {
        let (f_warm, checked_warm) =
            run_project_sensors_with_cache_mode(root, &spec, None, ParseCacheMode::Dir(cache_dir.path()));
        assert_eq!(serde_json::to_string_pretty(&f_warm).unwrap(), EXPECTED_FINDINGS_JSON);
        assert_eq!(checked_warm, checked_disabled);
    }

    // Separate DAG-cycle check
    let mut cyc = ProjectSpec::default();
    cyc.architecture.layers = vec![
        LayerSpec { name: "a".into(), paths: vec!["src/a.rs".into()], allowed_dependencies: vec!["b".into()], remediation: String::new() },
        LayerSpec { name: "b".into(), paths: vec!["src/b.rs".into()], allowed_dependencies: vec!["a".into()], remediation: String::new() },
    ];
    let (cf, _) = run_project_sensors_with_cache_mode(root, &cyc, None, ParseCacheMode::Disabled);
    assert!(cf.iter().any(|f| f.rule == "ARCH_LAYER_DAG_CYCLE"), "cf={cf:?}");
}

#[test]
fn parse_cache_hits_on_unchanged_and_falls_back_on_stale_corrupt_or_fs_change() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let a_path = root.join("src/a.rs");
    let a_src = "use crate::b::secret;\npub fn f() -> u32 { secret() }\n";
    fs::write(&a_path, a_src).unwrap();

    // 1. Cold miss creates external cache file (outside repo root); repeat run hits cache.
    let cache_file = resolve_parse_cache_path(root, ParseCacheMode::Default).unwrap();
    assert!(!cache_file.starts_with(root), "cache must live outside repo root: {cache_file:?}");
    let mut cache = RustAstParseCache::load(root, ParseCacheMode::Default).unwrap();
    let (hits_cold, entry, was_hit) = extract_rust_ast_imports_cached(&a_path, root, "src/a.rs", a_src, Some(&cache));
    assert!(!was_hit && entry.is_some());
    cache.save_updates(entry.into_iter().collect());
    assert!(cache_file.is_file());
    assert!(!root.join(".birkin/cache/rust-ast-v1.json").exists());

    let cache2 = RustAstParseCache::load(root, ParseCacheMode::Default).unwrap();
    let (hits_warm, entry2, was_hit2) = extract_rust_ast_imports_cached(&a_path, root, "src/a.rs", a_src, Some(&cache2));
    assert!(was_hit2 && entry2.is_none());
    assert_eq!(hits_warm, hits_cold);
    assert_eq!(hits_warm[0].resolved_path, None);

    // 2. Creating target module src/b.rs without editing src/a.rs still resolves on cache hit!
    let mut spec = ProjectSpec::default();
    spec.project.exclude_globs = vec![]; // verify .birkin/cache is excluded regardless
    spec.architecture.layers = vec![
        LayerSpec { name: "a".into(), paths: vec!["src/a.rs".into()], allowed_dependencies: vec![], remediation: String::new() },
        LayerSpec { name: "b".into(), paths: vec!["src/b.rs".into()], allowed_dependencies: vec![], remediation: String::new() },
    ];
    fs::write(root.join("src/b.rs"), "pub fn secret() -> u32 { 7 }\n").unwrap();
    let (findings, checked) = run_project_sensors_with_cache_mode(root, &spec, None, ParseCacheMode::Default);
    assert!(findings.iter().any(|f| f.rule == "ARCH_LAYER_VIOLATION"), "findings={findings:?}");
    assert!(!checked.iter().any(|p| p.contains(".birkin/cache")), "checked={checked:?}");

    // 3. Editing src/a.rs invalidates hash and catches newly added violation.
    let a_new = "use crate::b::secret;\nuse ureq::get;\npub fn f() { let _ = (secret(), get(\"x\")); }\n";
    fs::write(&a_path, a_new).unwrap();
    spec.architecture.forbidden_imports = vec![ForbiddenImportRule {
        id: "no-ureq".into(),
        from_globs: vec!["src/a.rs".into()],
        forbid_patterns: vec!["ureq*".into()],
        message: "no ureq".into(),
        remediation: "remove ureq".into(),
    }];
    let (findings_edit, _) = run_project_sensors_with_cache_mode(root, &spec, None, ParseCacheMode::Default);
    assert!(findings_edit.iter().any(|f| f.rule == "ARCH_FORBIDDEN_IMPORT:no-ureq"));

    // 4. Corrupt JSON, wrong version, malformed entries, and tampered path/sha all fall back fail-closed.
    for bad_payload in [
        "{not valid json",
        r#"{"version": 999, "entries": {}}"#,
        r#"{"version": 1, "entries": {"src/a.rs": {"path": "src/wrong.rs", "content_sha256": "0000000000000000000000000000000000000000000000000000000000000000", "items": []}}}"#,
        r#"{"version": 1, "entries": {"src/a.rs": {"path": "src/a.rs", "content_sha256": "not-a-sha", "items": []}}}"#,
        r#"{"version": 1, "entries": {"src/a.rs": {"path": "src/a.rs", "content_sha256": "0000000000000000000000000000000000000000000000000000000000000000", "items": [{"line": 0, "kind": "path", "segments": ["x"]}]}}}"#,
    ] {
        fs::write(&cache_file, bad_payload).unwrap();
        let (f_bad, _) = run_project_sensors_with_cache_mode(root, &spec, None, ParseCacheMode::Default);
        assert!(f_bad.iter().any(|f| f.rule == "ARCH_LAYER_VIOLATION"), "payload={bad_payload}");
        assert!(f_bad.iter().any(|f| f.rule == "ARCH_FORBIDDEN_IMPORT:no-ureq"), "payload={bad_payload}");
    }
    if let Some(parent) = cache_file.parent() {
        let _ = fs::remove_dir_all(parent);
    }
}

fn timing_budget_scale() -> Option<f64> {
    if let Ok(skip) = std::env::var("BIRKIN_SKIP_TIMING_GUARD") {
        let low = skip.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes") {
            return None;
        }
    }
    if let Ok(raw) = std::env::var("BIRKIN_TIMING_BUDGET_SCALE") {
        let low = raw.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "0" | "skip" | "off") {
            return None;
        }
        if let Ok(val) = raw.trim().parse::<f64>() {
            if val.is_finite() && val > 0.0 {
                return Some(val);
            }
        }
    }
    Some(1.0)
}

#[test]
fn repo_scan_timing_guard_stays_within_budget() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (spec, _) = load_project_spec(repo_root, None).unwrap();
    let cache_dir = TempDir::new().unwrap();

    let t0 = Instant::now();
    let (cold_findings, cold_checked) =
        run_project_sensors_with_cache_mode(repo_root, &spec, None, ParseCacheMode::Dir(cache_dir.path()));
    let cold_elapsed = t0.elapsed();

    let t1 = Instant::now();
    let (warm_findings, warm_checked) =
        run_project_sensors_with_cache_mode(repo_root, &spec, None, ParseCacheMode::Dir(cache_dir.path()));
    let warm_elapsed = t1.elapsed();

    assert_eq!(cold_checked, warm_checked);
    assert_eq!(cold_findings, warm_findings);
    let Some(scale) = timing_budget_scale() else {
        return;
    };
    let cold_budget = Duration::from_secs_f64(10.0 * scale);
    let warm_budget = Duration::from_secs_f64(5.0 * scale);
    assert!(
        cold_elapsed < cold_budget,
        "cold repo scan regressed: took {:.3}s (budget: {:.3}s; set BIRKIN_TIMING_BUDGET_SCALE or BIRKIN_SKIP_TIMING_GUARD=1 on loaded runners)",
        cold_elapsed.as_secs_f64(),
        cold_budget.as_secs_f64()
    );
    assert!(
        warm_elapsed < warm_budget,
        "warm repo scan regressed: took {:.3}s (budget: {:.3}s; set BIRKIN_TIMING_BUDGET_SCALE or BIRKIN_SKIP_TIMING_GUARD=1 on loaded runners)",
        warm_elapsed.as_secs_f64(),
        warm_budget.as_secs_f64()
    );
}
