//! Round-2 regression suite covering fail-open manifest/lexer fixes, `for_layer_paths`,
//! anti-vacuity guards, receipt admission, and previously untested Swift classifier paths.

use birkin::cli::hook::detect_fragment_only_handoff;
use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::falsify::run_falsify;
use birkin::gate_audit::extract_verify_like_ci_commands;
use birkin::glob::CompiledGlobSet;
use birkin::ledger::{append_receipt, verify_receipts_for_current_state};
use birkin::loop_enforcement::{
    check_global_backend_floor_edit, is_test_source_path, production_subsystem,
};
use birkin::models::LoopEnforcementPolicy;
use birkin::project_models::{load_project_spec, ProjectSpec};
use birkin::sensors::surface::{audit_public_surface_tokens, is_public_surface_path};
use birkin::verification_separation::is_verification_surface_path;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C").arg(repo)
        .args(["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Birkin Test").env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Birkin Test").env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output().expect("run git");
    assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
}

fn run_birkin(repo: &Path, args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_birkin")).current_dir(repo).args(args).output().expect("run birkin");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("bad JSON from {:?} (exit={code}): {e}\nstdout:\n{stdout}\nstderr:\n{}", args, String::from_utf8_lossy(&out.stderr))
    });
    (code, parsed)
}

fn rules_of(v: &Value) -> Vec<String> {
    v["findings"].as_array().unwrap().iter().filter_map(|f| f["rule"].as_str().map(str::to_string)).collect()
}

fn mk_swift_fx(root: &Path, core: &str, motor: &str, ui: &str, mglob: &str, pkg: &str, uimp: &str) {
    fs::create_dir_all(root.join(".birkin")).unwrap();
    for d in [core, motor, ui] { fs::create_dir_all(root.join(d)).unwrap(); }
    fs::write(root.join("Package.swift"), pkg).unwrap();
    fs::write(root.join("AGENTS.md"), "# fx\n").unwrap();
    fs::write(root.join(format!("{core}/Types.swift")), "import Foundation\npublic struct CoreID {}\n").unwrap();
    fs::write(root.join(format!("{motor}/Engine.swift")), "import Core\npublic struct Engine {}\n").unwrap();
    fs::write(root.join(format!("{ui}/View.swift")), format!("import Core\nimport {uimp}\npublic struct View {{}}\n")).unwrap();
    fs::write(root.join(".birkin/config.yaml"), format!(
        "version: 1\nproject:\n  name: fx\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"{core}/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"{mglob}\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"{ui}/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"
    )).unwrap();
}

/// Kills regressions in F1..F4, F5, F5b, F6, F7, F8, F9 (each fail-open hole must fail check & prove).
#[test]
fn swift_fail_open_manifest_and_lexer_shapes_are_blocked() {
    let hdr = "// swift-tools-version: 6.0\nimport PackageDescription\n";
    struct FailOpenCase<'a>(&'a str, &'a str, &'a str, &'a str, &'a str, String, &'a str, &'a str);
    let cases = vec![
        FailOpenCase("F1_var_elem", "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**",
         format!("{hdr}let motor = Target.target(name: \"Motor\", dependencies: [\"Core\"])\nlet package = Package(name: \"D\", targets: [.target(name: \"Core\"), motor, .target(name: \"UI\", dependencies: [\"Core\"])])\n"), "Motor", "ARCH_LAYER_VIOLATION"),
        FailOpenCase("F2_append", "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**",
         format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])])\npackage.targets.append(.target(name: \"Motor\", dependencies: [\"Core\"]))\n"), "Motor", "ARCH_LAYER_VIOLATION"),
        FailOpenCase("F2b_pluseq", "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**",
         format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])])\npackage.targets += [.target(name: \"Motor\", dependencies: [\"Core\"])]\n"), "Motor", "ARCH_LAYER_VIOLATION"),
        FailOpenCase("F3_helper", "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**",
         format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .feature(\"Motor\"), .target(name: \"UI\", dependencies: [\"Core\"])])\n"), "Motor", "ARCH_SWIFTPM_MANIFEST_AMBIGUOUS"),
        FailOpenCase("F4_c99name", "Sources/Core", "Sources/Motor-Kit", "Sources/UI", "Sources/Motor-Kit/**",
         format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"Motor-Kit\"), .target(name: \"UI\")])\n"), "Motor_Kit", "ARCH_LAYER_VIOLATION"),
        FailOpenCase("F5_source", "Source/Core", "Source/Motor", "Source/UI", "Source/Motor/**",
         format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"Motor\"), .target(name: \"UI\")])\n"), "Motor", "ARCH_LAYER_VIOLATION"),
        FailOpenCase("F5b_mixed", "Source/Core", "Source/Motor", "Source/UI", "Source/Motor/**",
         format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\", path: \"Source/Core\"), .target(name: \"Motor\"), .target(name: \"UI\")])\n"), "Motor", "ARCH_LAYER_VIOLATION"),
        FailOpenCase("F6_glob", "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**/*",
         format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"Motor\"), .target(name: \"UI\")])\n"), "Motor", "ARCH_LAYER_VIOLATION"),
        FailOpenCase("F8_unicode", "Sources/Core", "Sources/Über", "Sources/UI", "Sources/Über/**",
         format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"Über\"), .target(name: \"UI\")])\n"), "Über", "ARCH_LAYER_VIOLATION"),
    ];
    for FailOpenCase(name, c, m, u, g, pkg, uimp, expected) in cases {
        let tmp = TempDir::new().unwrap();
        mk_swift_fx(tmp.path(), c, m, u, g, &pkg, uimp);
        let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "{name} check passed unexpectedly: {cj}");
        assert!(rules_of(&cj).contains(&expected.to_string()), "{name} missing {expected}: {cj}");
        let (pc, pj) = run_birkin(tmp.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
        assert_eq!(pc, EXIT_STATIC, "{name} prove passed unexpectedly: {pj}");
    }

    // F7: Package@swift-6.0.swift resolves Motor while keeping clean Core/UI unflagged.
    let tmp7 = TempDir::new().unwrap();
    let pkg_base = format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"UI\")])\n");
    let pkg_v6 = format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"Motor\"), .target(name: \"UI\")])\n");
    mk_swift_fx(tmp7.path(), "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**", &pkg_base, "Motor");
    fs::write(tmp7.path().join("Package@swift-6.0.swift"), pkg_v6).unwrap();
    let (c7, j7) = run_birkin(tmp7.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c7, EXIT_STATIC, "F7 check: {j7}");
    assert!(rules_of(&j7).contains(&"ARCH_LAYER_VIOLATION".to_string()), "F7 rules: {j7}");

    // F9: bare regex literal /"/ and unterminated single-line string before `import Motor`.
    let tmp9 = TempDir::new().unwrap();
    let pkg9 = format!("{hdr}let package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"Motor\"), .target(name: \"UI\")])\n");
    mk_swift_fx(tmp9.path(), "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**", &pkg9, "Motor");
    fs::write(tmp9.path().join("Sources/UI/View.swift"), "import Core\nlet q = /\"/\nlet bad = \"unterminated\nimport Motor\n").unwrap();
    let (c9, j9) = run_birkin(tmp9.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c9, EXIT_STATIC, "F9 check: {j9}");
    assert!(rules_of(&j9).contains(&"ARCH_LAYER_VIOLATION".to_string()), "F9 rules: {j9}");
}

/// Kills regressions removing any clause of the unresolved-import safety net (positive SDK + 4 negative modes).
#[test]
fn swift_unresolved_import_safety_net_allows_sdks_and_blocks_local_modules() {
    // Positive: Apple SDK / stdlib imports resolve to None without findings.
    let pos = TempDir::new().unwrap();
    let pkg = "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"P\", targets: [.target(name: \"Core\"), .target(name: \"App\", dependencies: [\"Core\"])])\n";
    fs::create_dir_all(pos.path().join(".birkin")).unwrap();
    fs::create_dir_all(pos.path().join("Sources/Core")).unwrap();
    fs::create_dir_all(pos.path().join("Sources/App")).unwrap();
    fs::write(pos.path().join("AGENTS.md"), "# p\n").unwrap();
    fs::write(pos.path().join("Package.swift"), pkg).unwrap();
    fs::write(pos.path().join("Sources/Core/C.swift"), "import Foundation\nimport Observation\n").unwrap();
    fs::write(pos.path().join("Sources/App/A.swift"), "import SwiftUI\nimport Core\n").unwrap();
    fs::write(pos.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: p\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: app\n      paths: [\"Sources/App/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n").unwrap();
    let (pc, pj) = run_birkin(pos.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(pc, EXIT_PASS, "SDK imports must pass cleanly: {pj}");
    assert!(pj["findings"].as_array().unwrap().is_empty(), "pj={pj}");

    // Negative 1: unparseable manifest + local directory Sources/Motor.
    let neg1 = TempDir::new().unwrap();
    mk_swift_fx(neg1.path(), "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**", "// broken manifest\nlet targets = makeTargets()\n", "Motor");
    let (c1, j1) = run_birkin(neg1.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c1, EXIT_STATIC);
    assert!(rules_of(&j1).contains(&"ARCH_SWIFT_IMPORT_UNRESOLVED".to_string()), "j1={j1}");
    let (p1, pj1) = run_birkin(neg1.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(p1, EXIT_STATIC);
    assert!(rules_of(&pj1).contains(&"PROOF_SWIFT_IMPORT_UNRESOLVED".to_string()), "pj1={pj1}");

    // Negative 2: declared dependency in target.dependencies not present in index.
    let neg2 = TempDir::new().unwrap();
    let pkg2 = "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\", \"MissingDep\"])])\n";
    mk_swift_fx(neg2.path(), "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**", pkg2, "MissingDep");
    let (c2, j2) = run_birkin(neg2.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c2, EXIT_STATIC);
    assert!(rules_of(&j2).contains(&"ARCH_SWIFT_IMPORT_UNRESOLVED".to_string()), "j2={j2}");

    // Negative 3: forbidden_imports-only config (no layers) matching unresolved module by path pattern.
    let neg3 = TempDir::new().unwrap();
    fs::create_dir_all(neg3.path().join(".birkin")).unwrap();
    fs::create_dir_all(neg3.path().join("Sources/App")).unwrap();
    fs::write(neg3.path().join("AGENTS.md"), "# f\n").unwrap();
    fs::write(neg3.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"F\", targets: [.target(name: \"App\")])\n").unwrap();
    fs::write(neg3.path().join("Sources/App/A.swift"), "import SecretMod\n").unwrap();
    fs::write(neg3.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: f\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  forbidden_imports:\n    - id: no-secret\n      from_globs: [\"Sources/App/**\"]\n      forbid_patterns: [\"Sources/SecretMod/**\"]\n      message: \"no secret\"\n      remediation: \"remove\"\n").unwrap();
    let (c3, j3) = run_birkin(neg3.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c3, EXIT_STATIC);
    assert!(rules_of(&j3).contains(&"ARCH_SWIFT_IMPORT_UNRESOLVED".to_string()), "j3={j3}");
}

/// Kills M4 and defect 2: `for_layer_paths` derives literal prefixes only, fixing TS & Go classification.
#[test]
fn for_layer_paths_derives_literal_prefixes_only_and_fixes_ts_and_go() {
    for pat in ["Sources/Foo/**", "Sources/Foo/*", "Sources/Foo/**/*.swift", "Sources/Foo/*.swift"] {
        let set = CompiledGlobSet::for_layer_paths(&[pat.to_string()]);
        assert!(set.is_match("Sources/Foo"), "{pat} must derive Sources/Foo");
    }
    assert!(CompiledGlobSet::for_layer_paths(&["Sources/Motor/**/*".into()]).is_match("Sources/Motor"));
    for pat in ["**/*.test.ts", "*/*.py", "**/*.swift", "*.ts"] {
        let set = CompiledGlobSet::for_layer_paths(&[pat.to_string()]);
        assert!(!set.is_match("src/core"), "{pat} must not match src/core");
        assert!(!set.is_match("Sources/Core"), "{pat} must not match Sources/Core");
        if pat != "*.ts" {
            assert!(!set.is_match("src/core/a.ts"), "{pat} must not match src/core/a.ts");
        }
    }

    // TS regression 1: `**/*.test.ts` listed FIRST must not swallow src/core -> src/ui violation.
    let ts1 = TempDir::new().unwrap();
    fs::create_dir_all(ts1.path().join(".birkin")).unwrap();
    fs::create_dir_all(ts1.path().join("src/core")).unwrap();
    fs::create_dir_all(ts1.path().join("src/ui")).unwrap();
    fs::write(ts1.path().join("AGENTS.md"), "# ts\n").unwrap();
    fs::write(ts1.path().join("src/core/a.ts"), "import { b } from \"../ui/b\";\nexport const a = b;\n").unwrap();
    fs::write(ts1.path().join("src/ui/b.ts"), "export const b = 1;\n").unwrap();
    fs::write(ts1.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: ts\n  languages: [typescript]\narchitecture:\n  layers:\n    - name: tests\n      paths: [\"**/*.test.ts\"]\n      allowed_dependencies: [core, ui]\n    - name: core\n      paths: [\"src/core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"src/ui/**\"]\n      allowed_dependencies: [core]\n").unwrap();
    let (tc1, tj1) = run_birkin(ts1.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(tc1, EXIT_STATIC, "ts_test_layer_first must fail: {tj1}");
    assert!(rules_of(&tj1).contains(&"ARCH_LAYER_VIOLATION".to_string()), "tj1={tj1}");

    // TS regression 2: `**/*.test.ts` listed LAST must not swallow unlayered lib/h.ts.
    let ts2 = TempDir::new().unwrap();
    fs::create_dir_all(ts2.path().join(".birkin")).unwrap();
    fs::create_dir_all(ts2.path().join("src/core")).unwrap();
    fs::create_dir_all(ts2.path().join("src/ui")).unwrap();
    fs::create_dir_all(ts2.path().join("lib")).unwrap();
    fs::write(ts2.path().join("AGENTS.md"), "# ts\n").unwrap();
    fs::create_dir_all(ts2.path().join("tests")).unwrap();
    fs::write(ts2.path().join("src/core/a.ts"), "export const a = 1;\n").unwrap();
    fs::write(ts2.path().join("src/ui/b.ts"), "import { a } from \"../core/a\";\nimport { h } from \"../../lib/h\";\nexport const b = a + h;\n").unwrap();
    fs::write(ts2.path().join("tests/b.test.ts"), "import { b } from \"../src/ui/b\";\nexport const t = b;\n").unwrap();
    fs::write(ts2.path().join("lib/h.ts"), "export const h = 1;\n").unwrap();
    fs::write(ts2.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: ts\n  languages: [typescript]\narchitecture:\n  layers:\n    - name: core\n      paths: [\"src/core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"src/ui/**\"]\n      allowed_dependencies: [core]\n    - name: tests\n      paths: [\"**/*.test.ts\"]\n      allowed_dependencies: [core, ui]\n").unwrap();
    let (tc2, tj2) = run_birkin(ts2.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(tc2, EXIT_PASS, "ts_test_layer_last must pass: {tj2}");

    // Go directory import classification: internal/core directory now matches `internal/core/**`.
    let go = TempDir::new().unwrap();
    fs::create_dir_all(go.path().join(".birkin")).unwrap();
    fs::create_dir_all(go.path().join("internal/core")).unwrap();
    fs::create_dir_all(go.path().join("cmd/app")).unwrap();
    fs::write(go.path().join("AGENTS.md"), "# go\n").unwrap();
    fs::write(go.path().join("go.mod"), "module example.com/m\n\ngo 1.22\n").unwrap();
    fs::write(go.path().join("internal/core/core.go"), "package core\n\nconst X = 1\n").unwrap();
    fs::write(go.path().join("cmd/app/main.go"), "package main\n\nimport \"example.com/m/internal/core\"\n\nfunc main() { _ = core.X }\n").unwrap();
    fs::write(go.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: go\n  languages: [go]\narchitecture:\n  layers:\n    - name: core\n      paths: [\"internal/core/**\"]\n      allowed_dependencies: []\n    - name: app\n      paths: [\"cmd/app/**\"]\n      allowed_dependencies: []\n").unwrap();
    let (gc, gj) = run_birkin(go.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(gc, EXIT_STATIC, "go_dir_imports must flag violation: {gj}");
    assert!(rules_of(&gj).contains(&"ARCH_LAYER_VIOLATION".to_string()), "gj={gj}");
}

/// Kills vacuity muting (Q1 intra-layer only, Q2 single-layer without forbidden_imports, M1 layered_code_files == 0).
#[test]
fn vacuity_guard_blocks_intra_layer_only_single_layer_and_zero_layered_files() {
    // Q1: intra-layer core -> core resolves (and stays in repoLayerEdges), 0 cross-layer edges -> PROOF_ARCH_NO_EDGES.
    let q1 = TempDir::new().unwrap();
    fs::create_dir_all(q1.path().join(".birkin")).unwrap();
    fs::create_dir_all(q1.path().join("Sources/Core/Kit")).unwrap();
    fs::create_dir_all(q1.path().join("Sources/Motor")).unwrap();
    fs::write(q1.path().join("AGENTS.md"), "# q1\n").unwrap();
    fs::write(q1.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"Q1\", targets: [.target(name: \"CoreKit\", path: \"Sources/Core/Kit\"), .target(name: \"Core\", dependencies: [\"CoreKit\"]), .target(name: \"Motor\")])\n").unwrap();
    fs::write(q1.path().join("Sources/Core/Kit/K.swift"), "public struct K {}\n").unwrap();
    fs::write(q1.path().join("Sources/Core/Types.swift"), "import CoreKit\n").unwrap();
    fs::write(q1.path().join("Sources/Motor/Engine.swift"), "import Foundation\n").unwrap();
    fs::write(q1.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: q1\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n").unwrap();
    let (q1c, q1j) = run_birkin(q1.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(q1c, EXIT_STATIC);
    assert!(rules_of(&q1j).contains(&"PROOF_ARCH_NO_EDGES".to_string()), "q1j={q1j}");
    let emit_q1 = q1.path().join("q1.lean");
    let (q1p, q1pj) = run_birkin(q1.path(), &["prove", "--json", "--no-receipt", "--no-cache", "--emit", emit_q1.to_str().unwrap()]);
    assert_eq!(q1p, EXIT_STATIC);
    assert_eq!(q1pj["architecture_dag_proved"], false);
    assert!(rules_of(&q1pj).contains(&"PROOF_ARCH_NO_EDGES".to_string()), "q1pj={q1pj}");
    assert!(fs::read_to_string(&emit_q1).unwrap().contains("srcLayer := \"core\", dstLayer := \"core\""));

    // Q2: single declared layer, no forbidden_imports -> PROOF_ARCH_NO_EDGES; adding active forbidden_imports passes.
    let q2 = TempDir::new().unwrap();
    fs::create_dir_all(q2.path().join(".birkin")).unwrap();
    fs::create_dir_all(q2.path().join("Sources/App")).unwrap();
    fs::write(q2.path().join("AGENTS.md"), "# q2\n").unwrap();
    fs::write(q2.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"Q2\", targets: [.target(name: \"App\")])\n").unwrap();
    fs::write(q2.path().join("Sources/App/App.swift"), "import Foundation\n").unwrap();
    fs::write(q2.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: q2\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: app\n      paths: [\"Sources/App/**\"]\n      allowed_dependencies: []\nproofs:\n  prove_architecture: true\n").unwrap();
    let (q2p, q2pj) = run_birkin(q2.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(q2p, EXIT_STATIC);
    assert_eq!(q2pj["architecture_dag_proved"], false);
    assert!(rules_of(&q2pj).contains(&"PROOF_ARCH_NO_EDGES".to_string()), "q2pj={q2pj}");

    fs::write(q2.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: q2\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: app\n      paths: [\"Sources/App/**\"]\n      allowed_dependencies: []\n  forbidden_imports:\n    - id: no-ui\n      from_globs: [\"Sources/App/**\"]\n      forbid_patterns: [\"SwiftUI\"]\n      message: \"no ui\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n").unwrap();
    let (q2ok, q2okj) = run_birkin(q2.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(q2ok, EXIT_PASS, "1 layer + active forbidden_imports should pass: {q2okj}");

    // M1: typo glob yields layered_code_files == 0 even when forbidden_imports produces a scoped fact.
    let m1 = TempDir::new().unwrap();
    fs::create_dir_all(m1.path().join(".birkin")).unwrap();
    fs::create_dir_all(m1.path().join("Sources/Core")).unwrap();
    fs::write(m1.path().join("AGENTS.md"), "# m1\n").unwrap();
    fs::write(m1.path().join("Sources/Core/Types.swift"), "import Foundation\n").unwrap();
    fs::write(m1.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: m1\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Source/Core/**\"]\n      allowed_dependencies: []\n  forbidden_imports:\n    - id: no-ui\n      from_globs: [\"Sources/Core/**\"]\n      forbid_patterns: [\"SwiftUI\"]\n      message: \"no ui\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n").unwrap();
    let (m1c, m1j) = run_birkin(m1.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(m1c, EXIT_STATIC);
    assert!(rules_of(&m1j).contains(&"PROOF_ARCH_NO_EDGES".to_string()), "m1j={m1j}");
}

/// Kills receipt admission bypasses (`meta.partial: true` on `check --files` and zero-edge `prove` receipts).
#[test]
fn receipt_verify_rejects_partial_check_and_vacuous_prove_receipts() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("Sources/Core")).unwrap();
    fs::create_dir_all(root.join("Sources/Motor")).unwrap();
    fs::write(root.join("AGENTS.md"), "# r\n").unwrap();
    fs::write(root.join("Sources/Core/Types.swift"), "import Foundation\n").unwrap();
    fs::write(root.join("Sources/Motor/Engine.swift"), "import Foundation\n").unwrap();
    fs::write(root.join(".birkin/config.yaml"), "version: 1\nproject:\n  name: r\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: false\n  state_machines:\n    - id: gate\n      states: [init, done]\n      initial: init\n      terminal: [done]\n      transitions:\n        - { from: init, to: done, label: finish }\n").unwrap();
    git(root, &["init", "-q"]);
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "init"]);

    let (fc, _) = run_birkin(root, &["check", "--json", "--no-receipt"]);
    assert_eq!(fc, EXIT_STATIC);
    let (pc, pj) = run_birkin(root, &["check", "--json", "--files", "Sources/Core/Types.swift"]);
    assert_eq!(pc, EXIT_PASS, "partial check on Core should pass: {pj}");
    let (pr, _) = run_birkin(root, &["prove", "--json"]);
    assert_eq!(pr, EXIT_PASS);
    let (rv_code, rv_json) = run_birkin(root, &["receipt", "verify", "--json", "--require", "check,prove"]);
    assert_eq!(rv_code, EXIT_STATIC, "partial check receipt must be rejected: {rv_json}");
    assert_eq!(rv_json["status"], "FAIL");
    assert!(rv_json["missing"].as_array().unwrap().contains(&json!("check")), "rv_json={rv_json}");

    // Even if a synthetic PASS prove receipt has cross_layer_edges_proved=0 under prove_architecture=true, reject it.
    let (mut spec, _) = load_project_spec(root, None).unwrap();
    spec.proofs.prove_architecture = true;
    let mut meta = Map::new();
    meta.insert("architecture_dag_proved".into(), json!(true));
    meta.insert("cross_layer_edges_proved".into(), json!(0));
    append_receipt(root, &spec, "prove", "cli", "PASS", 0, 5, &[], &[], meta).unwrap();
    let res = verify_receipts_for_current_state(root, &spec, &["prove".into()], false);
    assert_eq!(res["status"], "FAIL", "zero-cross-layer prove receipt must be rejected: {res}");
}

/// Kills M5: `check --files` on a Swift file must discover Package.swift and flag layer violations.
#[test]
fn check_files_resolves_swift_targets_via_discover() {
    let tmp = TempDir::new().unwrap();
    let pkg = "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"Motor\"), .target(name: \"UI\")])\n";
    mk_swift_fx(tmp.path(), "Sources/Core", "Sources/Motor", "Sources/UI", "Sources/Motor/**", pkg, "Motor");
    let (code, json) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt", "--files", "Sources/UI/View.swift"]);
    assert_eq!(code, EXIT_STATIC, "check --files must flag ui -> motor: {json}");
    let vio = json["findings"].as_array().unwrap().iter().find(|f| f["rule"] == "ARCH_LAYER_VIOLATION")
        .unwrap_or_else(|| panic!("expected ARCH_LAYER_VIOLATION in {json}"));
    assert_eq!(vio["details"]["target_layer"], "motor");
}

/// Kills M6, M7, and covers untested Swift registrations in loop_enforcement, verification_separation, surface, falsify, hook, gate_audit.
#[test]
fn swift_backend_stub_test_paths_containers_surface_falsify_hooks_and_gate_audit() {
    let policy = LoopEnforcementPolicy {
        enforce_loop_gates: true,
        enforce_global_backend_floor: true,
        ..Default::default()
    };
    let stub = check_global_backend_floor_edit(Path::new("Sources/Core/Engine.swift"), "func run() { fatalError(\"TODO: implement\") }\n", &policy);
    assert_eq!(stub.as_ref().map(|b| b.rule.as_str()), Some("PRETOOL_BACKEND_PROD_STUB"));
    assert!(check_global_backend_floor_edit(Path::new("Sources/Core/Engine.swift"), "func run() { fatalError(\"invariant broken\") }\n", &policy).is_none());
    assert!(check_global_backend_floor_edit(Path::new("Sources/Core/EngineTests.swift"), "func t() { fatalError(\"TODO\") }\n", &policy).is_none());

    assert!(is_test_source_path("Sources/Core/FooTests.swift"));
    assert!(is_test_source_path("Tests/CoreTests/FooTests.swift"));
    assert!(!is_test_source_path("Sources/Core/Types.swift"));
    assert!(is_verification_surface_path(Path::new("Sources/Core/FooTests.swift")));
    assert!(!is_verification_surface_path(Path::new("Sources/Core/Types.swift")));
    assert_eq!(production_subsystem("Sources/Core/Types.swift").as_deref(), Some("sources/core"));
    assert_eq!(production_subsystem("Sources/Motor/Engine.swift").as_deref(), Some("sources/motor"));

    assert!(is_public_surface_path("Package.swift"));
    let surf = TempDir::new().unwrap();
    fs::create_dir_all(surf.path().join(".build/checkouts/Dep")).unwrap();
    fs::create_dir_all(surf.path().join(".swiftpm/xcode")).unwrap();
    fs::write(surf.path().join(".build/checkouts/Dep/README.md"), "leak-token\n").unwrap();
    fs::write(surf.path().join(".swiftpm/README.md"), "leak-token\n").unwrap();
    fs::write(surf.path().join("Package.swift"), "// leak-token\n").unwrap();
    let mut sspec = ProjectSpec::default();
    sspec.project.exclude_globs = Vec::new();
    let sf = audit_public_surface_tokens(surf.path(), &sspec, &["leak-token".into()]);
    assert_eq!(sf.len(), 1, "expected only Package.swift, skipping .build/.swiftpm: {sf:?}");
    assert_eq!(sf[0].file.as_deref(), Some("Package.swift"));

    let fals = TempDir::new().unwrap();
    fs::create_dir_all(fals.path().join(".build")).unwrap();
    fs::create_dir_all(fals.path().join("Sources/Core")).unwrap();
    fs::write(fals.path().join(".build/ephemeral.txt"), "marker\n").unwrap();
    fs::write(fals.path().join("Sources/Core/A.swift"), "let token = \"MAGIC\"\n").unwrap();
    let mut fspec = ProjectSpec::default();
    fspec.proofs.falsify = Some(birkin::proof_models::FalsifySpec {
        verify_cmd: None,
        min_kill_rate_pct: 100, timeout_seconds: 10,
        targets: vec![birkin::proof_models::FalsifyTargetSpec {
            id: "t1".into(), file: "Sources/Core/A.swift".into(), find: "MAGIC".into(), replace: "BROKEN".into(), verify_cmd: None,
        }],
    });
    let fout = run_falsify(fals.path(), &fspec, Some("test ! -e .build && grep -q MAGIC Sources/Core/A.swift"), &[], 5, Some(100), Some(10));
    assert_eq!(fout.exit_code, EXIT_PASS, "falsify must skip .build: {fout:?}");

    assert!(detect_fragment_only_handoff("Updated Sources/Core/A.swift and Package.swift; swift test exit 0.", 1).is_none());
    assert!(detect_fragment_only_handoff("Updated `.swift` and `Package.swift`; `swift` passed.", 1).is_none());
    assert!(detect_fragment_only_handoff("Updated Sources/Core/File.", 1).is_some());
    assert!(detect_fragment_only_handoff("Updated module; swift build succeeded.", 1).is_some());

    let ga = TempDir::new().unwrap();
    fs::create_dir_all(ga.path().join(".github/workflows")).unwrap();
    fs::write(ga.path().join(".github/workflows/ci.yml"), "on: [push]\njobs:\n  b:\n    runs-on: macos-14\n    steps:\n      - run: swift package resolve\n      - run: swift package reset\n      - run: swift build\n      - run: swiftlint\n      - run: swiftformat --lint .\n").unwrap();
    let cmds: Vec<String> = extract_verify_like_ci_commands(ga.path()).into_iter().map(|(_, c)| c).collect();
    assert_eq!(cmds, vec!["swift build", "swiftlint", "swiftformat --lint ."]);
}
