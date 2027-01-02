//! Round-3 regression suite closing independent review defects D1 through D9.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::glob::CompiledGlobSet;
use birkin::ledger::{append_receipt, verify_receipts_for_current_state};
use birkin::project_models::load_project_spec;
use birkin::swift_lex::parse_swift_raw_imports;
use birkin::swiftpm::SwiftPackageIndex;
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

fn assert_prove_fails_with(repo: &Path, expected_rule: &str, emit_path: Option<&Path>) -> Value {
    let mut args = vec!["prove", "--json", "--no-receipt", "--no-cache"];
    let emit_s;
    if let Some(p) = emit_path {
        emit_s = p.to_string_lossy().into_owned();
        args.extend(["--emit", &emit_s]);
    }
    let (code, json) = run_birkin(repo, &args);
    let rules = rules_of(&json);
    assert!(rules.contains(&expected_rule.to_string()), "expected {expected_rule} in prove findings: {json}");
    if !rules.contains(&"PROOF_LEAN_TOOLCHAIN_MISSING".to_string()) {
        assert_eq!(code, EXIT_STATIC, "prove should exit EXIT_STATIC when Lean is present: {json}");
    } else {
        assert_ne!(code, EXIT_PASS, "prove must not pass: {json}");
    }
    json
}

fn write_swift_three_layer(root: &Path, motor_glob: &str, ui_src: &str, extra_config: &str) {
    fs::create_dir_all(root.join(".birkin")).unwrap();
    for d in ["Sources/Core", "Sources/Motor", "Sources/UI"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::write(root.join("AGENTS.md"), "# d\n").unwrap();
    fs::write(root.join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"D\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\"])])\n").unwrap();
    fs::write(root.join("Sources/Core/Types.swift"), "import Foundation\npublic struct CoreID {}\n").unwrap();
    fs::write(root.join("Sources/Motor/Engine.swift"), "import Core\npublic struct Engine {}\n").unwrap();
    fs::write(root.join("Sources/UI/View.swift"), ui_src).unwrap();
    fs::write(root.join(".birkin/config.yaml"), format!(
        "version: 1\nproject:\n  name: d\n  languages: [swift]\ntelemetry:\n  ledger_path: .birkin/ledger/test.jsonl\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"{motor_glob}\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\n{extra_config}proofs:\n  prove_architecture: true\n"
    )).unwrap();
}

/// D1: Wildcard before last literal directory (`**/Motor/**`, `Sources/Mo*/**`, etc.) must still match Swift/Go targets.
#[test]
fn d1_wildcard_before_target_dir_still_catches_swift_and_go_layer_violations() {
    for motor_glob in ["**/Motor/**", "Sources/Mo*/**", "**/Motor/*.swift", "Sources/Mo*/*.swift"] {
        let tmp = TempDir::new().unwrap();
        write_swift_three_layer(tmp.path(), motor_glob, "import Core\nimport Motor\n", "");
        let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "{motor_glob} check passed unexpectedly: {cj}");
        let vio = cj["findings"].as_array().unwrap().iter().find(|f| f["rule"] == "ARCH_LAYER_VIOLATION")
            .unwrap_or_else(|| panic!("{motor_glob} missing ARCH_LAYER_VIOLATION: {cj}"));
        assert_eq!(vio["details"]["target_layer"], "motor");
        assert_eq!(vio["details"]["target_file"], "Sources/Motor");

        let pj = assert_prove_fails_with(tmp.path(), "PROOF_ARCH_LAYER_VIOLATION", None);
        assert_eq!(pj["layer_edges_proved"], 3, "{motor_glob} prove edges: {pj}");
    }

    for go_glob in ["**/core/**", "internal/c*/**"] {
        let go = TempDir::new().unwrap();
        fs::create_dir_all(go.path().join(".birkin")).unwrap();
        fs::create_dir_all(go.path().join("internal/core")).unwrap();
        fs::create_dir_all(go.path().join("internal/ui")).unwrap();
        fs::write(go.path().join("AGENTS.md"), "# go\n").unwrap();
        fs::write(go.path().join("go.mod"), "module example.com/m\n\ngo 1.22\n").unwrap();
        fs::write(go.path().join("internal/core/c.go"), "package core\nconst X = 1\n").unwrap();
        fs::write(go.path().join("internal/ui/u.go"), "package ui\nimport \"example.com/m/internal/core\"\nvar _ = core.X\n").unwrap();
        fs::write(go.path().join(".birkin/config.yaml"), format!(
            "version: 1\nproject:\n  name: go-d1\n  languages: [go]\narchitecture:\n  layers:\n    - name: core\n      paths: [\"{go_glob}\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"internal/ui/**\"]\n      allowed_dependencies: []\nproofs:\n  prove_architecture: true\n"
        )).unwrap();
        let (cc, cj) = run_birkin(go.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "{go_glob} go check: {cj}");
        assert!(rules_of(&cj).contains(&"ARCH_LAYER_VIOLATION".to_string()), "{go_glob}: {cj}");
        assert_prove_fails_with(go.path(), "PROOF_ARCH_LAYER_VIOLATION", None);
    }
}

/// D2: Path-style forbidden_imports (`Sources/Motor/**`, `Sources/Motor/*`, `**/Motor/**`, `Sources/Mo*/**`) match Swift imports.
#[test]
fn d2_path_style_forbidden_patterns_match_swift_module_imports() {
    for pat in ["Sources/Motor/**", "Sources/Motor/*", "**/Motor/**", "Sources/Mo*/**"] {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join(".birkin")).unwrap();
        for d in ["Sources/Core", "Sources/Motor", "Sources/UI"] {
            fs::create_dir_all(tmp.path().join(d)).unwrap();
        }
        fs::write(tmp.path().join("AGENTS.md"), "# d2\n").unwrap();
        fs::write(tmp.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"D2\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\", \"Motor\"])])\n").unwrap();
        fs::write(tmp.path().join("Sources/Core/Types.swift"), "public struct CoreID {}\n").unwrap();
        fs::write(tmp.path().join("Sources/Motor/Engine.swift"), "import Core\n").unwrap();
        fs::write(tmp.path().join("Sources/UI/View.swift"), "import Core\nimport Motor\n").unwrap();
        fs::write(tmp.path().join(".birkin/config.yaml"), format!(
            "version: 1\nproject:\n  name: d2\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core, motor]\n  forbidden_imports:\n    - id: nomotor\n      from_globs: [\"Sources/UI/**\"]\n      forbid_patterns: [\"{pat}\"]\n      message: \"no motor\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n"
        )).unwrap();

        let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "{pat} check passed unexpectedly: {cj}");
        assert!(rules_of(&cj).contains(&"ARCH_FORBIDDEN_IMPORT:nomotor".to_string()), "{pat}: {cj}");

        let emit = tmp.path().join("d2.lean");
        assert_prove_fails_with(tmp.path(), "PROOF_FORBIDDEN_IMPORT:nomotor", Some(&emit));
        let lean_src = fs::read_to_string(&emit).unwrap();
        assert!(lean_src.contains("some ['S', 'o', 'u', 'r', 'c', 'e', 's', '/', 'M', 'o', 't', 'o', 'r']")
            || lean_src.contains("'M', 'o', 't', 'o', 'r'"), "lean should emit derived dir pattern for {pat}");
    }
}

/// D3: Multi-layer zero-edge DAG cannot be muted by forbidden_imports; forbidden-only empty from_globs is vacuous.
#[test]
fn d3_vacuity_not_muted_by_dummy_forbidden_and_blocks_empty_forbidden_only() {
    // Part 1: 3 layers with 0 cross-layer edges + dummy forbidden_imports rule.
    let tmp = TempDir::new().unwrap();
    let extra = "  forbidden_imports:\n    - id: never\n      from_globs: [\"Sources/**\"]\n      forbid_patterns: [\"NoSuchModuleEver\"]\n      message: \"never\"\n      remediation: \"none\"\n";
    write_swift_three_layer(tmp.path(), "Sources/Motor/**", "import Foundation\n", extra);
    fs::write(tmp.path().join("Sources/Motor/Engine.swift"), "import Foundation\n").unwrap();

    let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC, "multi-layer zero cross edges must fail check: {cj}");
    assert!(rules_of(&cj).contains(&"PROOF_ARCH_NO_EDGES".to_string()), "cj={cj}");

    let pj = assert_prove_fails_with(tmp.path(), "PROOF_ARCH_NO_EDGES", None);
    assert_eq!(pj["architecture_dag_proved"], false, "pj={pj}");

    git(tmp.path(), &["init", "-q"]);
    git(tmp.path(), &["add", "."]);
    git(tmp.path(), &["commit", "-qm", "init"]);
    let (spec, _) = load_project_spec(tmp.path(), None).unwrap();
    let mut meta = Map::new();
    meta.insert("architecture_dag_proved".into(), json!(true));
    meta.insert("cross_layer_edges_proved".into(), json!(0));
    meta.insert("forbidden_imports_proved".into(), json!(1));
    append_receipt(tmp.path(), &spec, "prove", "cli", "PASS", 0, 5, &[], &[], meta).unwrap();
    let rv = verify_receipts_for_current_state(tmp.path(), &spec, &["prove".into()], false);
    assert_eq!(rv["status"], "FAIL", "multi-layer zero-edge receipt must be rejected even with forbidden_imports_proved=1: {rv}");

    // Part 2: forbidden-only config with typo `Source/**` matching nothing.
    let fonly = TempDir::new().unwrap();
    fs::create_dir_all(fonly.path().join(".birkin")).unwrap();
    fs::create_dir_all(fonly.path().join("Sources/App")).unwrap();
    fs::write(fonly.path().join("AGENTS.md"), "# fonly\n").unwrap();
    fs::write(fonly.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"F\", targets: [.target(name: \"App\")])\n").unwrap();
    fs::write(fonly.path().join("Sources/App/A.swift"), "import XCTest\n").unwrap();
    fs::write(fonly.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: fonly\n  languages: [swift]\ntelemetry:\n  ledger_path: .birkin/ledger/test.jsonl\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  forbidden_imports:\n    - id: no-xctest\n      from_globs: [\"Source/**\"]\n      forbid_patterns: [\"XCTest\"]\n      message: \"no xctest\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n").unwrap();

    let (fc, fj) = run_birkin(fonly.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(fc, EXIT_STATIC, "forbidden-only matching nothing must fail check: {fj}");
    assert!(rules_of(&fj).contains(&"PROOF_ARCH_NO_EDGES".to_string()), "fj={fj}");
    assert_prove_fails_with(fonly.path(), "PROOF_ARCH_NO_EDGES", None);

    git(fonly.path(), &["init", "-q"]);
    git(fonly.path(), &["add", "."]);
    git(fonly.path(), &["commit", "-qm", "init"]);
    let (fspec, _) = load_project_spec(fonly.path(), None).unwrap();
    let mut fmeta = Map::new();
    fmeta.insert("forbidden_imports_proved".into(), json!(0));
    append_receipt(fonly.path(), &fspec, "prove", "cli", "PASS", 0, 5, &[], &[], fmeta).unwrap();
    let frv = verify_receipts_for_current_state(fonly.path(), &fspec, &["prove".into()], false);
    assert_eq!(frv["status"], "FAIL", "forbidden-only zero-facts receipt must be rejected: {frv}");
}

/// D4: Non-UTF-8 or unreadable Package.swift must emit manifest diagnostic instead of silent skip.
#[test]
fn d4_non_utf8_package_manifest_fails_closed() {
    let tmp = TempDir::new().unwrap();
    write_swift_three_layer(tmp.path(), "Sources/Motor/**", "import Core\n", "");
    fs::create_dir_all(tmp.path().join("Pkgs/Bad/Sources/BCore")).unwrap();
    fs::create_dir_all(tmp.path().join("Pkgs/Bad/Sources/BUI")).unwrap();
    fs::write(tmp.path().join("Pkgs/Bad/Package.swift"), b"// caf\xe9\nimport PackageDescription\nlet package = Package(name: \"Bad\", targets: [.target(name: \"BCore\"), .target(name: \"BUI\")])\n").unwrap();
    fs::write(tmp.path().join("Pkgs/Bad/Sources/BCore/C.swift"), "public struct C {}\n").unwrap();
    fs::write(tmp.path().join("Pkgs/Bad/Sources/BUI/U.swift"), "import BCore\n").unwrap();

    let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC, "non-UTF-8 Package.swift must fail check: {cj}");
    assert!(rules_of(&cj).contains(&"ARCH_SWIFTPM_MANIFEST_AMBIGUOUS".to_string()), "cj={cj}");
    assert_prove_fails_with(tmp.path(), "PROOF_SWIFTPM_MANIFEST_AMBIGUOUS", None);
}

/// D5: Bare-regex heuristic with unbalanced paren (`(a /2) + b /3`) must not swallow following imports.
#[test]
fn d5_bare_regex_heuristic_does_not_swallow_following_imports() {
    let src_nl = "import Core\nlet s = (a /2) + b /3\nimport Motor\n";
    assert_eq!(parse_swift_raw_imports(src_nl), vec![(1, "Core".into()), (3, "Motor".into())]);
    let src_semi = "import Core\nlet s = (a /2) + b /3; import Motor\n";
    assert_eq!(parse_swift_raw_imports(src_semi), vec![(1, "Core".into()), (2, "Motor".into())]);

    let tmp = TempDir::new().unwrap();
    write_swift_three_layer(tmp.path(), "Sources/Motor/**", src_nl, "");
    let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC, "check must catch import Motor after (a /2) + b /3: {cj}");
    assert!(rules_of(&cj).contains(&"ARCH_LAYER_VIOLATION".to_string()), "cj={cj}");
    assert_prove_fails_with(tmp.path(), "PROOF_ARCH_LAYER_VIOLATION", None);
}

/// D6: Non-UTF-8 `.swift` source must fail closed in both `check` and `prove` rather than being dropped by `prove`.
#[test]
fn d6_non_utf8_swift_source_fails_closed_in_both_check_and_prove() {
    for payload in [&b"// caf\xe9\nimport Core\nimport Motor\n"[..], &b"// caf\xe9\nimport Core\n"[..]] {
        let tmp = TempDir::new().unwrap();
        write_swift_three_layer(tmp.path(), "Sources/Motor/**", "", "");
        fs::write(tmp.path().join("Sources/UI/View.swift"), payload).unwrap();

        let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "check must reject non-UTF-8 swift source: {cj}");
        assert!(rules_of(&cj).contains(&"ARCH_CODE_FILE_UNREADABLE".to_string()), "cj={cj}");
        assert_prove_fails_with(tmp.path(), "PROOF_CODE_FILE_UNREADABLE", None);
    }
}

/// D7: Receipt admission must fail closed when vacuity metadata keys are absent or fallback-only.
#[test]
fn d7_receipt_verify_rejects_absent_vacuity_metadata() {
    let tmp = TempDir::new().unwrap();
    write_swift_three_layer(tmp.path(), "Sources/Motor/**", "import Core\n", "");
    git(tmp.path(), &["init", "-q"]);
    git(tmp.path(), &["add", "."]);
    git(tmp.path(), &["commit", "-qm", "init"]);
    let (spec, _) = load_project_spec(tmp.path(), None).unwrap();

    // 1. Empty meta (legacy receipt with absent keys)
    append_receipt(tmp.path(), &spec, "prove", "cli", "PASS", 0, 5, &[], &[], Map::new()).unwrap();
    assert_eq!(verify_receipts_for_current_state(tmp.path(), &spec, &["prove".into()], false)["status"], "FAIL");

    // 2. Only layer_edges_proved=2 without cross_layer_edges_proved or architecture_dag_proved
    let mut only_layer = Map::new();
    only_layer.insert("layer_edges_proved".into(), json!(2));
    append_receipt(tmp.path(), &spec, "prove", "cli", "PASS", 0, 5, &[], &[], only_layer).unwrap();
    assert_eq!(verify_receipts_for_current_state(tmp.path(), &spec, &["prove".into()], false)["status"], "FAIL");

    // 3. Valid full metadata passes
    let mut valid = Map::new();
    valid.insert("architecture_dag_proved".into(), json!(true));
    valid.insert("layer_edges_proved".into(), json!(2));
    valid.insert("cross_layer_edges_proved".into(), json!(2));
    append_receipt(tmp.path(), &spec, "prove", "cli", "PASS", 0, 5, &[], &[], valid).unwrap();
    assert_eq!(verify_receipts_for_current_state(tmp.path(), &spec, &["prove".into()], false)["status"], "PASS");
}

/// D8: Wildcard directory segments (`Sources/Lib*/**`, `internal/g*/**`) must not derive parent directory.
#[test]
fn d8_for_layer_paths_does_not_hijack_parent_directory() {
    let lib_set = CompiledGlobSet::for_layer_paths(&["Sources/Lib*/*.swift".into()]);
    assert!(lib_set.is_match("Sources/LibA"));
    assert!(!lib_set.is_match("Sources"));
    assert!(!lib_set.is_match("Sources/LibA/Foo.c"));

    let gen_set = CompiledGlobSet::for_layer_paths(&["internal/g*/*.go".into()]);
    assert!(gen_set.is_match("internal/gen"));
    assert!(!gen_set.is_match("internal"));
    assert!(!gen_set.is_match("internal/gen/a.c"));

    // End-to-end Swift (S10): `Sources/Lib*/**` must NOT hijack a target at `path: "Sources"` into `b`.
    let sw = TempDir::new().unwrap();
    fs::create_dir_all(sw.path().join(".birkin")).unwrap();
    fs::create_dir_all(sw.path().join("App")).unwrap();
    fs::create_dir_all(sw.path().join("CoreSrc")).unwrap();
    fs::create_dir_all(sw.path().join("Sources/LibA")).unwrap();
    fs::write(sw.path().join("AGENTS.md"), "# sw-d8\n").unwrap();
    fs::write(sw.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"D8\", targets: [.target(name: \"TopSources\", path: \"Sources\"), .target(name: \"CoreSrc\", path: \"CoreSrc\"), .target(name: \"LibA\", path: \"Sources/LibA\"), .target(name: \"App\", path: \"App\")])\n").unwrap();
    fs::write(sw.path().join("Sources/Top.swift"), "public struct Top {}\n").unwrap();
    fs::write(sw.path().join("CoreSrc/C.swift"), "public struct C {}\n").unwrap();
    fs::write(sw.path().join("Sources/LibA/L.swift"), "import CoreSrc\n").unwrap();
    fs::write(sw.path().join("App/A.swift"), "import TopSources\nimport CoreSrc\n").unwrap();
    fs::write(sw.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: sw-d8\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"CoreSrc/**\"]\n      allowed_dependencies: []\n    - name: b\n      paths: [\"Sources/Lib*/**\"]\n      allowed_dependencies: [core]\n    - name: a\n      paths: [\"App/**\"]\n      allowed_dependencies: [core]\n").unwrap();
    let (sc, sj) = run_birkin(sw.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(sc, EXIT_PASS, "swift parent dir Sources must not be hijacked into b: {sj}");
    assert!(sj["findings"].as_array().unwrap().is_empty(), "sj={sj}");

    // End-to-end Go: importing `example.com/m/internal` must NOT classify `internal` as `gen` (`internal/g*/**`).
    let go = TempDir::new().unwrap();
    fs::create_dir_all(go.path().join(".birkin")).unwrap();
    fs::create_dir_all(go.path().join("internal/gen")).unwrap();
    fs::create_dir_all(go.path().join("internal/ui")).unwrap();
    fs::write(go.path().join("AGENTS.md"), "# d8\n").unwrap();
    fs::write(go.path().join("go.mod"), "module example.com/m\n\ngo 1.22\n").unwrap();
    fs::write(go.path().join("internal/root.go"), "package internal\nconst R = 1\n").unwrap();
    fs::write(go.path().join("internal/gen/g.go"), "package gen\nconst G = 1\n").unwrap();
    fs::write(go.path().join("internal/ui/u.go"), "package ui\nimport (\n\t\"example.com/m/internal\"\n\t\"example.com/m/internal/gen\"\n)\nvar _ = internal.R + gen.G\n").unwrap();
    fs::write(go.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: go-d8\n  languages: [go]\narchitecture:\n  layers:\n    - name: gen\n      paths: [\"internal/g*/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"internal/ui/**\"]\n      allowed_dependencies: [gen]\n").unwrap();
    let (gc, gj) = run_birkin(go.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(gc, EXIT_PASS, "go parent dir must not be hijacked: {gj}");
    assert!(gj["findings"].as_array().unwrap().is_empty(), "gj={gj}");
}

/// D9 (Mutant E): Explicit `path:` pointing to missing directory must set `dir = None` and fail unresolved.
#[test]
fn d9_explicit_missing_target_dir_fails_closed_unresolved() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".birkin")).unwrap();
    fs::create_dir_all(tmp.path().join("Sources/Core")).unwrap();
    fs::create_dir_all(tmp.path().join("Sources/UI")).unwrap();
    fs::write(tmp.path().join("AGENTS.md"), "# d9\n").unwrap();
    fs::write(tmp.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"E\", targets: [.target(name: \"Core\"), .target(name: \"MissingMod\", path: \"Sources/MissingMod\"), .target(name: \"UI\", dependencies: [\"Core\", \"MissingMod\"])])\n").unwrap();
    fs::write(tmp.path().join("Sources/Core/C.swift"), "public struct C {}\n").unwrap();
    fs::write(tmp.path().join("Sources/UI/U.swift"), "import Core\nimport MissingMod\n").unwrap();
    fs::write(tmp.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: d9\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n").unwrap();

    let idx = SwiftPackageIndex::discover(tmp.path(), &CompiledGlobSet::new(&[]));
    assert_eq!(idx.module_dir("MissingMod"), None, "missing explicit dir must not resolve");
    let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC, "missing explicit dir import must fail check: {cj}");
    assert!(rules_of(&cj).contains(&"ARCH_SWIFT_IMPORT_UNRESOLVED".to_string()), "cj={cj}");
    assert_prove_fails_with(tmp.path(), "PROOF_SWIFT_IMPORT_UNRESOLVED", None);
}
