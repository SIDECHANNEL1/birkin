//! Multi-language import parser tests (Python, Go, Rust, Lean 4, TS/JS),
//! canonical verify timeout enforcement, and project auto-detection tests.

use birkin::imports_parser::extract_imports_for_file;
use birkin::project_init::detect_project_spec;
use birkin::project_models::{load_project_spec, ForbiddenImportRule, LayerSpec, ProjectSpec, VerifyCommand};
use birkin::sensors::run_project_sensors;
use birkin::verify::run_verify_commands;
use std::fs;
use std::path::Path;
use std::time::Instant;
use tempfile::TempDir;

#[test]
fn parsers_extract_python_go_rust_ts_and_lean_imports() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Python: relative + absolute + ignores comments & triple-quoted docstrings
    fs::create_dir_all(root.join("src/pkg")).unwrap();
    fs::write(root.join("src/pkg/__init__.py"), "").unwrap();
    fs::write(root.join("src/pkg/core.py"), "X = 1\n").unwrap();
    let py_app = root.join("src/pkg/app.py");
    fs::write(
        &py_app,
        "\"\"\"\nimport fake_docstring_mod\n\"\"\"\n# import fake_comment_mod\nfrom . import core\nimport pkg.core\n",
    )
    .unwrap();
    let py_edges = extract_imports_for_file(&py_app, root, None);
    let py_resolved: Vec<Option<&str>> = py_edges.iter().map(|e| e.resolved_path.as_deref()).collect();
    assert!(py_resolved.contains(&Some("src/pkg/core.py")), "py_edges={py_edges:?}");
    assert!(!py_edges.iter().any(|e| e.raw.contains("fake_")), "py_edges={py_edges:?}");

    // Go: local module vs stdlib
    fs::write(root.join("go.mod"), "module example.com/demo\n\ngo 1.23\n").unwrap();
    fs::create_dir_all(root.join("internal/core")).unwrap();
    fs::create_dir_all(root.join("cmd/app")).unwrap();
    let go_main = root.join("cmd/app/main.go");
    fs::write(
        &go_main,
        "package main\nimport (\n\t\"fmt\"\n\t\"example.com/demo/internal/core\"\n)\n",
    )
    .unwrap();
    let go_edges = extract_imports_for_file(&go_main, root, Some("example.com/demo"));
    assert!(go_edges.iter().any(|e| e.raw == "fmt" && e.resolved_path.is_none()));
    assert!(go_edges
        .iter()
        .any(|e| e.raw == "example.com/demo/internal/core" && e.resolved_path.as_deref() == Some("internal/core")));

    // TypeScript/JS: .js specifier resolving to .ts
    fs::create_dir_all(root.join("web/src")).unwrap();
    fs::write(root.join("web/src/util.ts"), "export const ok = 1;\n").unwrap();
    let ts_app = root.join("web/src/index.ts");
    fs::write(
        &ts_app,
        "// import { nope } from './util.js'\nimport { ok } from './util.js';\nimport external from 'lodash';\n",
    )
    .unwrap();
    let ts_edges = extract_imports_for_file(&ts_app, root, None);
    assert!(ts_edges
        .iter()
        .any(|e| e.raw == "./util.js" && e.resolved_path.as_deref() == Some("web/src/util.ts")));
    assert!(ts_edges.iter().any(|e| e.raw == "lodash" && e.resolved_path.is_none()));

    // Lean 4: handles `--` line comments and nested `/- /- ... -/ -/` block comments
    fs::create_dir_all(root.join("lean/Spec")).unwrap();
    fs::write(root.join("lean/lakefile.toml"), "name = \"Spec\"\n").unwrap();
    fs::write(root.join("lean/Spec/Core.lean"), "def x := 1\n").unwrap();
    fs::write(root.join("lean/Spec/Upper.lean"), "import Spec.Core\n").unwrap();
    let lean_core = root.join("lean/Spec/Core.lean");
    fs::write(
        &lean_core,
        concat!(
            "/- outer /- nested\n",
            "import Spec.FakeNested\n",
            "-/ still comment\n",
            "import Spec.FakeOuter\n",
            "-/\n",
            "-- import Spec.FakeLine\n",
            "public import Spec.Upper\n",
            "import Std.Data.HashMap\n"
        ),
    )
    .unwrap();
    let lean_edges = extract_imports_for_file(&lean_core, root, None);
    assert_eq!(lean_edges.len(), 2, "expected 2 lean imports, got {lean_edges:?}");
    assert_eq!(lean_edges[0].raw, "Spec.Upper");
    assert_eq!(lean_edges[0].resolved_path.as_deref(), Some("lean/Spec/Upper.lean"));
    assert_eq!(lean_edges[1].raw, "Std.Data.HashMap");
    assert_eq!(lean_edges[1].resolved_path, None);

    // Proof-of-Life: sensors enforce Lean 4 layer violations and forbidden imports
    let mut spec = ProjectSpec::default();
    spec.project.name = "lean-dag-test".into();
    spec.architecture.layers = vec![
        LayerSpec {
            name: "core".into(),
            paths: vec!["lean/Spec/Core.lean".into()],
            allowed_dependencies: vec![],
            remediation: String::new(),
        },
        LayerSpec {
            name: "upper".into(),
            paths: vec!["lean/Spec/Upper.lean".into()],
            allowed_dependencies: vec!["core".into()],
            remediation: String::new(),
        },
    ];
    spec.architecture.forbidden_imports = vec![ForbiddenImportRule {
        id: "no-std-hashmap".into(),
        from_globs: vec!["lean/Spec/Core.lean".into()],
        forbid_patterns: vec!["Std.Data.*".into()],
        message: "Keep Core dependency-free".into(),
        remediation: "Remove Std.Data import".into(),
    }];
    let (findings, _) = run_project_sensors(root, &spec, Some(&[lean_core]));
    let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"ARCH_LAYER_VIOLATION"), "missing Lean layer violation: {rules:?}");
    assert!(
        rules.contains(&"ARCH_FORBIDDEN_IMPORT:no-std-hashmap"),
        "missing Lean forbidden import: {rules:?}"
    );

    // Swift: modifiers, `@testable`, `@_spi(...)`, declaration imports, comments, strings, `#if canImport(...)`
    fs::create_dir_all(root.join("Sources/Core")).unwrap();
    fs::create_dir_all(root.join("Sources/Motor")).unwrap();
    fs::write(
        root.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Demo",
    targets: [
        .target(name: "Core"),
        .target(name: "Motor", dependencies: ["Core"]),
    ]
)
"#,
    )
    .unwrap();
    fs::write(root.join("Sources/Core/Types.swift"), "public struct CoreType {}\n").unwrap();
    let swift_motor = root.join("Sources/Motor/Engine.swift");
    fs::write(
        &swift_motor,
        concat!(
            "// import DecoyLine\n",
            "/* outer /* import DecoyNested */ import DecoyOuter */\n",
            "\"\"\"\nimport DecoyMultiline\n\"\"\"\n",
            "#\"import DecoyRaw\"#\n",
            "#if canImport(GhostMod)\n",
            "let hasGhost = true\n",
            "#endif\n",
            "import Foundation\n",
            "@testable import Core\n",
            "public import Motor\n",
            "@_spi(Internals) package import Core\n",
            "import struct Core.Types\n",
        ),
    )
    .unwrap();
    let swift_edges = extract_imports_for_file(&swift_motor, root, None);
    let swift_raws: Vec<&str> = swift_edges.iter().map(|e| e.raw.as_str()).collect();
    assert_eq!(
        swift_raws,
        vec!["Foundation", "Core", "Motor", "Core", "Core.Types"],
        "swift_edges={swift_edges:?}"
    );
    assert!(!swift_raws.iter().any(|r| r.contains("Decoy") || *r == "GhostMod"));
    assert_eq!(swift_edges[0].resolved_path, None);
    assert_eq!(swift_edges[1].resolved_path.as_deref(), Some("Sources/Core"));
    assert_eq!(swift_edges[2].resolved_path.as_deref(), Some("Sources/Motor"));
    assert_eq!(swift_edges[4].resolved_path.as_deref(), Some("Sources/Core"));
}

#[test]
fn verify_runner_enforces_timeout_and_captures_pass_fail() {
    let tmp = TempDir::new().unwrap();
    let mut spec = ProjectSpec::default();
    let (fail_cmd, hang_cmd) = if cfg!(windows) {
        ("echo boom 1>&2 & exit 2", "ping -n 10 127.0.0.1 >nul")
    } else {
        ("echo boom >&2; exit 2", "echo starting; sleep 10")
    };
    spec.verify.commands = vec![
        VerifyCommand {
            name: "pass-cmd".into(),
            cmd: "echo hello-pass".into(),
            kind: "test".into(),
            timeout_seconds: 5,
            diagnostics_format: None,
        },
        VerifyCommand {
            name: "fail-cmd".into(),
            cmd: fail_cmd.into(),
            kind: "lint".into(),
            timeout_seconds: 5,
            diagnostics_format: None,
        },
        VerifyCommand {
            name: "hang-cmd".into(),
            cmd: hang_cmd.into(),
            kind: "custom".into(),
            timeout_seconds: 1,
            diagnostics_format: None,
        },
    ];

    let started = Instant::now();
    let (findings, results) = run_verify_commands(tmp.path(), &spec);
    let elapsed = started.elapsed();

    assert!(
        elapsed.as_secs_f64() < 4.5,
        "expected hang-cmd to be killed promptly at ~1s, took {:.2}s",
        elapsed.as_secs_f64()
    );
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["status"], "PASS");
    assert_eq!(results[1]["status"], "FAIL");
    assert_eq!(results[1]["exit_code"], 2);
    assert_eq!(results[2]["status"], "TIMEOUT");
    assert_eq!(results[2]["exit_code"], 124);

    let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"ADMISSION_VERIFY_FAILED:fail-cmd"));
    assert!(rules.contains(&"ADMISSION_VERIFY_TIMEOUT:hang-cmd"));
}

#[test]
fn project_init_detects_polyglot_stacks() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::write(root.join("pyproject.toml"), "[tool.ruff]\n[tool.pytest]\n").unwrap();
    fs::write(root.join("go.mod"), "module example.com/x\n").unwrap();
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    fs::create_dir_all(root.join("lean")).unwrap();
    fs::write(root.join("lean/lakefile.toml"), "name = \"X\"\n").unwrap();
    fs::write(root.join("tsconfig.json"), "{}\n").unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"scripts":{"lint":"eslint .","test":"vitest"}}"#,
    )
    .unwrap();

    let spec = detect_project_spec(root);
    for lang in ["python", "go", "rust", "lean", "typescript"] {
        assert!(
            spec.project.languages.iter().any(|l| l == lang),
            "missing detected language {lang} in {:?}",
            spec.project.languages
        );
    }
    assert!(
        spec.verify
            .commands
            .iter()
            .any(|c| c.name == "lean-proofs" && c.cmd == "cd lean && lake build"),
        "expected `cd lean && lake build`, got {:?}",
        spec.verify.commands
    );
}

#[test]
fn rust_ast_extractor_catches_nested_use_qualified_paths_attrs_and_macros() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src/bridge")).unwrap();
    fs::create_dir_all(root.join("src/core")).unwrap();
    fs::write(root.join("src/core/mod.rs"), "pub struct Core;\n").unwrap();
    fs::write(root.join("src/bridge/params.rs"), "pub struct Params;\n").unwrap();

    let bridge_file = root.join("src/bridge/tools.rs");
    fs::write(
        &bridge_file,
        r#"
// ax_ng::ignored_in_comment()
use crate::core::{Core as RenamedCore};
use super::params::Params;

#[tauri::command]
pub fn run(state: tauri::State<'_, ()>) -> Option<String> {
    let _s = "ax_ng::ignored_in_string";
    let _o = ax_ng::CaptureOptions { max_depth: 2 };
    let _v = vec![objc2_app_kit::NSRunningApplication::current()];
    let _h = tauri::generate_handler![run];
    Option::Some(String::from("ok"))
}
"#,
    )
    .unwrap();

    let edges = extract_imports_for_file(&bridge_file, root, None);
    let raws: Vec<&str> = edges.iter().map(|e| e.raw.as_str()).collect();
    assert!(raws.contains(&"crate::core::Core"), "raws={raws:?}");
    assert!(
        edges
            .iter()
            .any(|e| e.raw == "super::params::Params"
                && e.resolved_path.as_deref() == Some("src/bridge/params.rs")),
        "edges={edges:?}"
    );
    assert!(raws.iter().any(|r| r.starts_with("tauri::command")), "raws={raws:?}");
    assert!(raws.iter().any(|r| r.starts_with("tauri::State")), "raws={raws:?}");
    assert!(raws.iter().any(|r| r.starts_with("ax_ng::CaptureOptions")), "raws={raws:?}");
    assert!(
        raws.iter().any(|r| r.starts_with("objc2_app_kit::NSRunningApplication")),
        "raws={raws:?}"
    );
    assert!(
        raws.iter().any(|r| r.starts_with("tauri::generate_handler")),
        "raws={raws:?}"
    );
    assert!(!raws.iter().any(|r| r.contains("ignored_in_")), "raws={raws:?}");
    assert!(!raws.iter().any(|r| r.starts_with("Option::") || r.starts_with("String::")), "raws={raws:?}");

    // Proof-of-Life: sensors reject fully-qualified forbidden paths even without `use`.
    let mut spec = ProjectSpec::default();
    spec.project.name = "rust-ast-pol".into();
    spec.architecture.layers = vec![
        LayerSpec {
            name: "core".into(),
            paths: vec!["src/core/**".into()],
            allowed_dependencies: vec![],
            remediation: String::new(),
        },
        LayerSpec {
            name: "bridge".into(),
            paths: vec!["src/bridge/**".into()],
            allowed_dependencies: vec![],
            remediation: "bridge cannot import core".into(),
        },
    ];
    spec.architecture.forbidden_imports = vec![ForbiddenImportRule {
        id: "no-os-in-bridge".into(),
        from_globs: vec!["src/bridge/**".into()],
        forbid_patterns: vec!["ax_ng*".into(), "objc2*".into(), "tauri*".into()],
        message: "No OS/Tauri dependencies in bridge.".into(),
        remediation: "Remove direct OS/Tauri references.".into(),
    }];
    let (findings, _) = run_project_sensors(root, &spec, Some(&[bridge_file]));
    let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"ARCH_LAYER_VIOLATION"), "rules={rules:?}");
    assert!(
        rules.contains(&"ARCH_FORBIDDEN_IMPORT:no-os-in-bridge"),
        "rules={rules:?}"
    );
}

#[test]
fn verify_runner_ingests_cargo_json_and_sarif_diagnostics_fail_closed() {
    use birkin::verify::{parse_cargo_json_diagnostics, parse_sarif_diagnostics};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let cargo_vc = VerifyCommand {
        name: "cargo-clippy".into(),
        cmd: "cargo clippy --message-format=json".into(),
        kind: "lint".into(),
        timeout_seconds: 30,
        diagnostics_format: Some("cargo_json".into()),
    };
    let cargo_ndjson = r#"{"reason":"compiler-artifact","target":{"name":"demo"}}
{"reason":"compiler-message","message":{"level":"error","message":"use of a disallowed type `ax_ng::CaptureOptions`","code":{"code":"clippy::disallowed_types"},"spans":[{"file_name":"src/mcp/bridge/tools.rs","line_start":42,"is_primary":true}],"children":[{"level":"help","message":"route AX access through GatewayClient"}]}}
{"reason":"compiler-message","message":{"level":"warning","message":"function `unused` is never used","code":{"code":"dead_code"},"spans":[{"file_name":"src/lib.rs","line_start":7,"is_primary":true}],"children":[]}}
"#;
    let cargo_findings = parse_cargo_json_diagnostics(cargo_ndjson, root, &cargo_vc);
    assert_eq!(cargo_findings.len(), 2, "cargo_findings={cargo_findings:?}");
    assert_eq!(cargo_findings[0].rule, "VERIFY_DIAG:cargo-clippy:clippy::disallowed_types");
    assert_eq!(cargo_findings[0].severity, "error");
    assert_eq!(cargo_findings[0].file.as_deref(), Some("src/mcp/bridge/tools.rs"));
    assert_eq!(cargo_findings[0].line, Some(42));
    assert_eq!(cargo_findings[0].remediation, "route AX access through GatewayClient");
    assert_eq!(cargo_findings[1].severity, "warning");

    let sarif_vc = VerifyCommand {
        name: "ruff-sarif".into(),
        cmd: "ruff check --output-format sarif".into(),
        kind: "lint".into(),
        timeout_seconds: 30,
        diagnostics_format: Some("sarif".into()),
    };
    let sarif_payload = r#"{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "ruff" } },
    "results": [
      {
        "ruleId": "F401",
        "level": "error",
        "message": { "text": "`os` imported but unused" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": "src/app.py" },
            "region": { "startLine": 3 }
          }
        }]
      },
      {
        "ruleId": "I001",
        "level": "note",
        "message": { "text": "informational note" }
      }
    ]
  }]
}"#;
    let sarif_findings = parse_sarif_diagnostics(sarif_payload, root, &sarif_vc).unwrap();
    assert_eq!(sarif_findings.len(), 1, "sarif_findings={sarif_findings:?}");
    assert_eq!(sarif_findings[0].rule, "VERIFY_DIAG:ruff-sarif:F401");
    assert_eq!(sarif_findings[0].severity, "error");
    assert_eq!(sarif_findings[0].file.as_deref(), Some("src/app.py"));
    assert_eq!(sarif_findings[0].line, Some(3));

    // Negative / fail-closed: malformed SARIF JSON returns Err and run_verify_commands emits ADMISSION_DIAG_PARSE_ERROR.
    assert!(parse_sarif_diagnostics("{not-json", root, &sarif_vc).is_err());

    let mut spec = ProjectSpec::default();
    spec.verify.commands = vec![VerifyCommand {
        name: "bad-sarif".into(),
        cmd: "echo '{not-json'".into(),
        kind: "lint".into(),
        timeout_seconds: 5,
        diagnostics_format: Some("sarif".into()),
    }];
    let (findings, results) = run_verify_commands(root, &spec);
    assert_eq!(results[0]["status"], "FAIL");
    assert!(
        findings.iter().any(|f| f.rule == "ADMISSION_DIAG_PARSE_ERROR:bad-sarif"),
        "findings={findings:?}"
    );
}

#[test]
fn boundary_rule_no_hermes_layer_in_core_blocks_imports_and_allows_prose() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (repo_spec, _) = load_project_spec(repo_root, None).expect("load repo .birkin/config.yaml");
    let rule = repo_spec
        .architecture
        .forbidden_imports
        .iter()
        .find(|r| r.id == "no-hermes-layer-in-core")
        .expect("missing no-hermes-layer-in-core rule in .birkin/config.yaml")
        .clone();

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();

    let mut spec = ProjectSpec::default();
    spec.project.name = "boundary-test".into();
    spec.architecture.forbidden_imports = vec![rule];

    // Negative (must fail): importing moved Hermes/runtime modules fails the boundary rule.
    let bad_file = root.join("src/bad_import.rs");
    fs::write(
        &bad_file,
        concat!(
            "use crate::hermes_plugin::render_hermes_plugin_yaml;\n",
            "use crate::live::verify_live;\n",
            "use crate::drift::verify_drift;\n",
            "use crate::model_sync::sync_provider_models;\n",
            "use super::drift;\n",
            "mod live;\n",
            "pub fn probe() {}\n",
        ),
    )
    .unwrap();
    let (bad_findings, _) = run_project_sensors(root, &spec, Some(&[bad_file]));
    let bad_hits: Vec<&str> = bad_findings
        .iter()
        .filter(|f| f.rule == "ARCH_FORBIDDEN_IMPORT:no-hermes-layer-in-core")
        .map(|f| f.message.as_str())
        .collect();
    assert_eq!(bad_hits.len(), 6, "expected 6 boundary violations, got {bad_findings:?}");
    assert!(bad_hits.iter().any(|m| m.contains("crate::hermes_plugin::render_hermes_plugin_yaml")));
    assert!(bad_hits.iter().any(|m| m.contains("crate::live::verify_live")));
    assert!(bad_hits.iter().any(|m| m.contains("crate::drift::verify_drift")));
    assert!(bad_hits.iter().any(|m| m.contains("crate::model_sync::sync_provider_models")));
    assert!(bad_hits.iter().any(|m| m.contains("super::drift")), "super:: paths must be caught: {bad_hits:?}");
    assert!(bad_hits.iter().any(|m| m.contains("mod live")), "mod declarations must be caught: {bad_hits:?}");

    // Positive (must pass): unrelated identifiers (`default_hermes_home`, `delivery`) and prose comments pass.
    let clean_file = root.join("src/clean_import.rs");
    fs::write(
        &clean_file,
        concat!(
            "// Comments mentioning live, drift, hermes_plugin, and delivery are prose, not imports.\n",
            "use crate::constants::default_hermes_home;\n",
            "use crate::contracts::delivery;\n",
            "use crate::fanout_kanban::resolve_hermes_bin;\n",
            "pub fn ok() { let _ = (default_hermes_home, resolve_hermes_bin, delivery::repo_has_remote); }\n",
        ),
    )
    .unwrap();
    let (clean_findings, _) = run_project_sensors(root, &spec, Some(&[clean_file]));
    assert!(
        clean_findings.is_empty(),
        "clean identifiers/prose must not trigger no-hermes-layer-in-core: {clean_findings:?}"
    );
}
