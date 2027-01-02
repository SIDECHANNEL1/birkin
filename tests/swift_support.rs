//! Integration and unit suite for Swift / SwiftPM support and `PROOF_ARCH_NO_EDGES`.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::gate_audit::extract_verify_like_ci_commands;
use birkin::guides::audit_guides;
use birkin::imports_parser::extract_imports_for_file;
use birkin::project_init::detect_project_spec;
use birkin::project_models::load_project_spec;
use birkin::prove::scan::extract_codebase_facts_with_cache_mode;
use birkin::prove::scan_cache::{
    resolve_prove_cache_path, ProveCacheMode, PROVE_IMPORT_CACHE_FILENAME,
};
use birkin::sensors::run_project_sensors;
use birkin::swiftpm::{parse_swift_raw_imports, SwiftManifestDiagKind, SwiftPackageIndex};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Birkin Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Birkin Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
}

fn run_birkin(repo: &Path, args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_birkin")).current_dir(repo).args(args).output().expect("run birkin");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("failed parsing JSON from `birkin {:?}` (exit={code}): {e}\nstdout:\n{stdout}\nstderr:\n{}", args, String::from_utf8_lossy(&out.stderr))
    });
    (code, parsed)
}

fn write_three_target_swift_repo(root: &Path, ui_imports_motor: bool, motor_path_expr: Option<&str>) {
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("Sources/Core")).unwrap();
    fs::create_dir_all(root.join("Sources/Motor")).unwrap();
    fs::create_dir_all(root.join("Sources/UI")).unwrap();
    let motor_arg = motor_path_expr.map_or_else(String::new, |expr| format!(", path: {expr}"));
    fs::write(
        root.join("Package.swift"),
        format!(
            "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(\n    name: \"OrganonDemo\",\n    targets: [\n        .target(name: \"Core\"),\n        .target(name: \"Motor\"{motor_arg}, dependencies: [\"Core\"]),\n        .target(name: \"UI\", dependencies: [\"Core\"]),\n    ]\n)\n"
        ),
    ).unwrap();
    fs::write(root.join("AGENTS.md"), "# Organon Demo\n").unwrap();
    fs::write(root.join("Sources/Core/Types.swift"), "import Foundation\npublic struct CoreID {}\n").unwrap();
    fs::write(root.join("Sources/Motor/Engine.swift"), "import Core\npublic struct Engine {}\n").unwrap();
    let ui_src = if ui_imports_motor { "import Core\nimport Motor\npublic struct View {}\n" } else { "import Core\npublic struct View {}\n" };
    fs::write(root.join("Sources/UI/View.swift"), ui_src).unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: organon-demo
  languages: [swift]
architecture:
  languages:
    swift:
      enabled: true
  layers:
    - name: core
      paths: ["Sources/Core/**"]
      allowed_dependencies: []
    - name: motor
      paths: ["Sources/Motor/**/*.swift"]
      allowed_dependencies: [core]
    - name: ui
      paths: ["Sources/UI/**"]
      allowed_dependencies: [core]
proofs:
  timeout_seconds: 120
  prove_architecture: true
"#,
    ).unwrap();
}

#[test]
fn swift_imports_extract_modules_modifiers_and_skip_comments_strings_and_canimport() {
    let fixture = concat!(
        "import Foundation\n",                                      // 1
        "@testable import Core\n",                                  // 2
        "public import Motor\n",                                    // 3
        "@_spi(Internals) package import Core\n",                   // 4
        "import struct Core.Types\n",                               // 5
        "import A; import B\n",                                     // 6
        "#if os(macOS)\nimport AppKit\n#endif\n",                   // 7-9
        "let quote = /\"/\nimport Motor\n",                         // 10-11 (bare regex literal)
        "// import DecoyLine\n",                                    // 12
        "/* outer /* import DecoyNested */ import DecoyOuter */\n", // 13
        "\"\"\"\nimport DecoyMultiline\n\"\"\"\n",                  // 14-16
        "#\"import DecoyRaw\"#\n",                                  // 17
        "\"\"\"\n\\(fn(\"/* tricky */\"))\nimport DecoyAfterInterp\n\"\"\"\n", // 18-21
        "let bad = \"unterminated\nimport Über\nimport Café\n",     // 22-24 (newline recovery + non-ASCII)
        "@_spi(\n  Internals\n)\nprivate import HiddenMod\n",       // 25-28
    );
    let raw_hits = parse_swift_raw_imports(fixture);
    assert_eq!(
        raw_hits,
        vec![
            (1, "Foundation".into()), (2, "Core".into()), (3, "Motor".into()),
            (4, "Core".into()), (5, "Core.Types".into()), (6, "A".into()),
            (6, "B".into()), (8, "AppKit".into()), (11, "Motor".into()),
            (23, "Über".into()), (24, "Café".into()), (28, "HiddenMod".into()),
        ],
        "raw_hits={raw_hits:?}"
    );
    assert!(!raw_hits.iter().any(|(_, m)| m.contains("Decoy")));

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("Sources/Core")).unwrap();
    fs::create_dir_all(root.join("Sources/Motor")).unwrap();
    fs::write(
        root.join("Package.swift"),
        "import PackageDescription\nlet package = Package(name: \"Test\", targets: [.target(name: \"Core\"), .target(name: \"Motor\")])\n",
    ).unwrap();
    let file = root.join("Sources/Motor/Test.swift");
    fs::write(&file, fixture).unwrap();
    let edges = extract_imports_for_file(&file, root, None);
    assert_eq!(edges.len(), 12, "edges={edges:?}");
    assert_eq!(edges[0].resolved_path, None);
    assert_eq!(edges[1].resolved_path.as_deref(), Some("Sources/Core"));
    assert_eq!(edges[2].resolved_path.as_deref(), Some("Sources/Motor"));
    assert_eq!(edges[4].resolved_path.as_deref(), Some("Sources/Core"));
}

#[test]
fn swiftpm_index_reads_targets_hoisted_arrays_paths_defaults_and_ambiguities() {
    let manifest = r#"// swift-tools-version: 6.0
import PackageDescription
let coreTargets: [Target] = [
    .target(name: "Core"),
    Target.target(name: "Custom", path: "Modules/Custom"),
]
let package = Package(
    name: "Demo",
    products: [.plugin(name: "BuildToolProduct", targets: ["BuildTool"])],
    targets: coreTargets + [
        .executableTarget(name: "App", dependencies: [.target(name: "Core")]),
        .testTarget(name: "CoreTests"),
        .plugin(name: "BuildTool", capability: .buildTool()),
        .target(name: "Motor-Kit"),
        .macro(name: "Macros"),
        .target(name: computedName),
        .target(name: "Interp", path: "Sources/\(sub)"),
    ]
)
"#;
    let index = SwiftPackageIndex::parse_manifest("Package.swift", manifest);
    assert_eq!(index.module_dir("Core"), Some("Sources/Core"));
    assert_eq!(index.module_dir("Custom"), Some("Modules/Custom"));
    assert_eq!(index.module_dir("App"), Some("Sources/App"));
    assert_eq!(index.module_dir("CoreTests"), Some("Tests/CoreTests"));
    assert_eq!(index.module_dir("BuildTool"), Some("Plugins/BuildTool"));
    assert_eq!(index.module_dir("Motor-Kit"), Some("Sources/Motor-Kit"));
    assert_eq!(index.module_dir("Motor_Kit"), Some("Sources/Motor-Kit"));
    assert_eq!(index.module_dir("Macros"), Some("Sources/Macros"));
    assert_eq!(index.module_dir("Interp"), None);
    assert!(!index.targets().iter().any(|t| t.name == "BuildToolProduct"), "products must not be indexed as targets: {:?}", index.targets());
    assert_eq!(index.targets().iter().filter(|t| t.name == "Core").count(), 1, "{:?}", index.targets());
    assert_eq!(index.targets().iter().filter(|t| t.name == "BuildTool").count(), 1, "{:?}", index.targets());
    let diags = index.diagnostics();
    assert!(diags.iter().any(|d| d.kind == SwiftManifestDiagKind::NonLiteralTargetName), "{diags:?}");
    assert!(
        diags.iter().any(|d| matches!(&d.kind, SwiftManifestDiagKind::NonLiteralTargetPath { target } if target == "Interp")),
        "{diags:?}"
    );
}

#[test]
fn swift_layer_violation_and_ambiguous_manifest_fail_check_and_prove() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    git(root, &["init", "-q"]);
    write_three_target_swift_repo(root, true, None);
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "initial"]);

    let (check_code, check_json) = run_birkin(root, &["check", "--json", "--no-receipt"]);
    assert_eq!(check_code, EXIT_STATIC, "check_json={check_json}");
    let check_findings = check_json["findings"].as_array().expect("findings array");
    let vio = check_findings.iter().find(|f| f["rule"] == "ARCH_LAYER_VIOLATION")
        .unwrap_or_else(|| panic!("expected ARCH_LAYER_VIOLATION in {check_findings:?}"));
    assert_eq!(vio["file"], "Sources/UI/View.swift");
    assert_eq!(vio["details"]["target_layer"], "motor");
    assert_eq!(vio["details"]["target_file"], "Sources/Motor");

    let (prove_code, prove_json) = run_birkin(root, &["prove", "--json", "--no-receipt"]);
    assert_eq!(prove_code, EXIT_STATIC, "prove_json={prove_json}");
    let prove_rules: Vec<&str> = prove_json["findings"].as_array().unwrap()
        .iter().filter_map(|f| f["rule"].as_str()).collect();
    assert!(prove_rules.contains(&"PROOF_ARCH_LAYER_VIOLATION"), "prove_rules={prove_rules:?}");
    assert!(prove_rules.contains(&"PROOF_KERNEL_REJECTED"), "prove_rules={prove_rules:?}");

    // Ambiguous manifest path must fail closed rather than silently passing.
    write_three_target_swift_repo(root, false, Some("motorPath"));
    let (amb_check_code, amb_check_json) = run_birkin(root, &["check", "--json", "--no-receipt"]);
    assert_eq!(amb_check_code, EXIT_STATIC, "amb_check_json={amb_check_json}");
    assert!(
        amb_check_json["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "ARCH_SWIFTPM_MANIFEST_AMBIGUOUS"),
        "amb_check_json={amb_check_json}"
    );
    let (amb_prove_code, amb_prove_json) = run_birkin(root, &["prove", "--json", "--no-receipt"]);
    assert_eq!(amb_prove_code, EXIT_STATIC, "amb_prove_json={amb_prove_json}");
    assert!(
        amb_prove_json["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "PROOF_SWIFTPM_MANIFEST_AMBIGUOUS"),
        "amb_prove_json={amb_prove_json}"
    );
}

#[test]
fn swift_clean_layers_pass_and_the_proof_is_not_vacuous() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    git(root, &["init", "-q"]);
    write_three_target_swift_repo(root, false, None);
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "initial"]);

    let (check_code, check_json) = run_birkin(root, &["check", "--json", "--no-receipt"]);
    assert_eq!(check_code, EXIT_PASS, "check_json={check_json}");
    assert_eq!(check_json["findings"].as_array().unwrap(), &Vec::<Value>::new());

    let emit_tmp = TempDir::new().unwrap();
    let emit_path = emit_tmp.path().join("obligation.lean");
    let emit_str = emit_path.to_string_lossy().into_owned();
    let (prove_code, prove_json) = run_birkin(root, &["prove", "--json", "--no-receipt", "--no-cache", "--emit", &emit_str]);
    assert_eq!(prove_code, EXIT_PASS, "prove_json={prove_json}");
    assert_eq!(prove_json["architecture_dag_proved"], true);
    let edges_proved = prove_json["layer_edges_proved"].as_u64().unwrap_or(0);
    assert!(edges_proved >= 2, "anti-vacuity: expected layer_edges_proved >= 2, got {edges_proved} ({prove_json})");
    assert_eq!(edges_proved, 2);
    assert!(
        prove_json["axioms_audited"].as_object().is_some_and(|m| m.contains_key("BirkinProof.repo_imports_respect_layers")),
        "missing repo_imports_respect_layers in axioms_audited: {prove_json}"
    );

    let emitted = fs::read_to_string(&emit_path).expect("emitted obligation.lean");
    assert!(emitted.contains("srcLayer := \"ui\", dstLayer := \"core\""), "emitted:\n{emitted}");
    assert!(emitted.contains("srcLayer := \"motor\", dstLayer := \"core\""), "emitted:\n{emitted}");
}

#[test]
fn swift_prove_cache_re_resolves_when_package_swift_changes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let cache_dir = TempDir::new().unwrap();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("Sources/Core")).unwrap();
    fs::create_dir_all(root.join("Sources/RestrictedCore")).unwrap();
    fs::create_dir_all(root.join("Sources/App")).unwrap();
    fs::write(root.join("Sources/Core/Core.swift"), "public struct Core {}\n").unwrap();
    fs::write(root.join("Sources/RestrictedCore/Core.swift"), "public struct Core {}\n").unwrap();
    fs::write(root.join("Sources/App/App.swift"), "import Core\npublic struct App {}\n").unwrap();
    fs::write(
        root.join("Package.swift"),
        "import PackageDescription\nlet package = Package(name: \"CacheDemo\", targets: [.target(name: \"Core\"), .target(name: \"App\", dependencies: [\"Core\"])])\n",
    ).unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: cache-demo
  languages: [swift]
architecture:
  languages:
    swift:
      enabled: true
  layers:
    - name: core
      paths: ["Sources/Core/**"]
      allowed_dependencies: []
    - name: restricted
      paths: ["Sources/RestrictedCore/**"]
      allowed_dependencies: []
    - name: app
      paths: ["Sources/App/**"]
      allowed_dependencies: [core]
proofs:
  prove_architecture: true
"#,
    ).unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    let (edges1, _, _, _, ce1) =
        extract_codebase_facts_with_cache_mode(root, &spec, ProveCacheMode::Dir(cache_dir.path()));
    assert_eq!(edges1.len(), 1, "edges1={edges1:?}");
    assert!(ce1.is_empty(), "ce1={ce1:?}");

    // Assert Swift import cache entry was written to disk (kills M2).
    let cache_file = resolve_prove_cache_path(root, ProveCacheMode::Dir(cache_dir.path()), PROVE_IMPORT_CACHE_FILENAME)
        .expect("cache file path");
    assert!(cache_file.is_file(), "expected import cache file at {}", cache_file.display());
    let mut cache_json: Value = serde_json::from_str(&fs::read_to_string(&cache_file).unwrap()).unwrap();
    assert_eq!(cache_json["entries"]["Sources/App/App.swift"]["payload"]["lang"], "swift");
    assert_eq!(cache_json["entries"]["Sources/App/App.swift"]["payload"]["items"][0]["target"], "Core");

    // Edit ONLY Package.swift without touching Sources/App/App.swift.
    fs::write(
        root.join("Package.swift"),
        "import PackageDescription\nlet package = Package(name: \"CacheDemo\", targets: [.target(name: \"Core\", path: \"Sources/RestrictedCore\"), .target(name: \"Restricted\", path: \"Sources/RestrictedCore\"), .target(name: \"App\", dependencies: [\"Core\"])])\n",
    ).unwrap();
    let (edges2, _, _, _, ce2) =
        extract_codebase_facts_with_cache_mode(root, &spec, ProveCacheMode::Dir(cache_dir.path()));
    assert_eq!(edges2.len(), 1, "edges2={edges2:?}");
    assert!(ce2.iter().any(|f| f.rule == "PROOF_ARCH_LAYER_VIOLATION"), "ce2={ce2:?}");

    // Prove run 2+ reads from the Swift import cache (mutate cached target without changing App.swift).
    fs::write(
        root.join("Package.swift"),
        "import PackageDescription\nlet package = Package(name: \"CacheDemo\", targets: [.target(name: \"Core\"), .target(name: \"Restricted\", path: \"Sources/RestrictedCore\"), .target(name: \"App\")])\n",
    ).unwrap();
    cache_json["entries"]["Sources/App/App.swift"]["payload"]["items"][0]["target"] = Value::String("Restricted".into());
    fs::write(&cache_file, serde_json::to_string_pretty(&cache_json).unwrap()).unwrap();
    let (edges3, _, _, _, ce3) =
        extract_codebase_facts_with_cache_mode(root, &spec, ProveCacheMode::Dir(cache_dir.path()));
    assert_eq!(edges3.len(), 1, "edges3={edges3:?}");
    assert!(ce3.iter().any(|f| f.rule == "PROOF_ARCH_LAYER_VIOLATION"), "expected cache hit read: {ce3:?}");
}

#[test]
fn declared_layers_with_no_edges_are_reported_across_languages_but_not_on_partial_file_hooks() {
    let tmp_swift = TempDir::new().unwrap();
    let sroot = tmp_swift.path();
    git(sroot, &["init", "-q"]);
    write_three_target_swift_repo(sroot, false, None);
    fs::remove_file(sroot.join("Package.swift")).unwrap();
    git(sroot, &["add", "."]);
    git(sroot, &["commit", "-q", "-m", "missing manifest"]);

    let (sc_code, sc_json) = run_birkin(sroot, &["check", "--json", "--no-receipt"]);
    assert_eq!(sc_code, EXIT_STATIC, "sc_json={sc_json}");
    assert!(sc_json["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "PROOF_ARCH_NO_EDGES"), "{sc_json}");

    let (sp_code, sp_json) = run_birkin(sroot, &["prove", "--json", "--no-receipt"]);
    assert_eq!(sp_code, EXIT_STATIC, "sp_json={sp_json}");
    assert_eq!(sp_json["architecture_dag_proved"], false);
    assert!(sp_json["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "PROOF_ARCH_NO_EDGES"), "{sp_json}");

    let tmp_py = TempDir::new().unwrap();
    let proot = tmp_py.path();
    git(proot, &["init", "-q"]);
    fs::create_dir_all(proot.join(".birkin")).unwrap();
    fs::create_dir_all(proot.join("src")).unwrap();
    fs::write(proot.join("AGENTS.md"), "# Py Demo\n").unwrap();
    fs::write(proot.join("src/core.py"), "X = 1\n").unwrap();
    fs::write(proot.join("src/app.py"), "Y = 2\n").unwrap();
    fs::write(
        proot.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: py-vacuous
  languages: [python]
architecture:
  languages:
    swift:
      enabled: true
  layers:
    - name: core
      paths: ["src/core.py"]
      allowed_dependencies: []
    - name: app
      paths: ["src/app.py"]
      allowed_dependencies: [core]
proofs:
  prove_architecture: true
"#,
    ).unwrap();
    git(proot, &["add", "."]);
    git(proot, &["commit", "-q", "-m", "vacuous py"]);

    let (pc_code, pc_json) = run_birkin(proot, &["check", "--json", "--no-receipt"]);
    assert_eq!(pc_code, EXIT_STATIC, "pc_json={pc_json}");
    assert!(pc_json["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "PROOF_ARCH_NO_EDGES"), "{pc_json}");
    let (pp_code, pp_json) = run_birkin(proot, &["prove", "--json", "--no-receipt"]);
    assert_eq!(pp_code, EXIT_STATIC, "pp_json={pp_json}");
    assert_eq!(pp_json["architecture_dag_proved"], false);
    assert!(pp_json["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "PROOF_ARCH_NO_EDGES"), "{pp_json}");

    // Negative regression: partial-file sensor run (post-edit / pre-commit) suppresses PROOF_ARCH_NO_EDGES.
    let tmp_hook = TempDir::new().unwrap();
    let hroot = tmp_hook.path();
    write_three_target_swift_repo(hroot, false, None);
    let (spec, _) = load_project_spec(hroot, None).unwrap();
    let core_file = hroot.join("Sources/Core/Types.swift");
    let (partial_findings, _) = run_project_sensors(hroot, &spec, Some(&[core_file]));
    assert!(!partial_findings.iter().any(|f| f.rule == "PROOF_ARCH_NO_EDGES"), "{partial_findings:?}");
}

#[test]
fn swift_language_is_accepted_detected_and_enforces_prose_secrets_and_ci_parity() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    fs::create_dir_all(root.join("Sources/Core")).unwrap();
    fs::create_dir_all(root.join("Tests/CoreTests")).unwrap();
    fs::write(root.join("AGENTS.md"), "# Init Demo\n").unwrap();
    fs::write(
        root.join("Package.swift"),
        "import PackageDescription\nlet package = Package(name: \"InitDemo\", targets: [.target(name: \"Core\")])\n",
    ).unwrap();
    fs::write(
        root.join(".github/workflows/ci.yml"),
        "on: [push]\njobs:\n  test:\n    runs-on: macos-14\n    steps:\n      - run: swift test\n",
    ).unwrap();

    let detected = detect_project_spec(root);
    assert!(detected.project.languages.iter().any(|l| l == "swift"), "{:?}", detected.project.languages);
    assert!(detected.validate().is_ok(), "{:?}", detected.validate());
    assert!(detected.verify.commands.iter().any(|c| c.name == "swift-build" && c.cmd == "swift build"), "{:?}", detected.verify.commands);
    assert!(detected.verify.commands.iter().any(|c| c.name == "swift-test" && c.cmd == "swift test"), "{:?}", detected.verify.commands);
    assert!(detected.project.exclude_globs.iter().any(|g| g == "**/.build/**"), "{:?}", detected.project.exclude_globs);
    assert!(
        detected.architecture.file_line_exemptions.iter().any(|g| g == "**/Tests/**")
            && detected.architecture.file_line_exemptions.iter().any(|g| g == "**/*Tests.swift"),
        "{:?}", detected.architecture.file_line_exemptions
    );

    let swift_src = root.join("Sources/Core/Leak.swift");
    fs::write(&swift_src, "// 日本語のコメント\nlet key = \"ghp_123456789012345678901234567890123456\"\n").unwrap();
    let swift_test_dir_only = root.join("Tests/CoreTests/Helper.swift");
    fs::write(&swift_test_dir_only, "let testKey = \"ghp_123456789012345678901234567890123456\"\n").unwrap();
    let swift_test_suffix_only = root.join("Sources/Core/InlineTests.swift");
    fs::write(&swift_test_suffix_only, "let inlineKey = \"ghp_123456789012345678901234567890123456\"\n").unwrap();

    let mut spec = detected;
    assert!(
        !spec.architecture.languages.swift.enabled,
        "detect_project_spec must leave architecture.languages.swift.enabled=false by default"
    );
    spec.architecture.languages.swift.enabled = true;
    spec.invariants.english_prose_only = true;
    spec.verify.commands.retain(|c| c.name != "swift-test");
    spec.verify.check_ci_parity = true;
    let (findings, _) = run_project_sensors(root, &spec, None);
    let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"INVARIANT_NON_ENGLISH_PROSE"), "rules={rules:?}");
    assert!(
        findings.iter().any(|f| f.rule.starts_with("INVARIANT_SECRET_LEAK:") && f.file.as_deref() == Some("Sources/Core/Leak.swift")),
        "{findings:?}"
    );
    assert!(
        !findings.iter().any(|f| f.rule.starts_with("INVARIANT_SECRET_LEAK:") && f.file.as_deref() == Some("Tests/CoreTests/Helper.swift")),
        "Tests/** must exempt Helper.swift: {findings:?}"
    );
    assert!(
        !findings.iter().any(|f| f.rule.starts_with("INVARIANT_SECRET_LEAK:") && f.file.as_deref() == Some("Sources/Core/InlineTests.swift")),
        "**/*Tests.swift must exempt InlineTests.swift: {findings:?}"
    );

    let verify_like = extract_verify_like_ci_commands(root);
    assert!(verify_like.iter().any(|(_, c)| c.contains("swift test")), "{verify_like:?}");
    let guide_findings = audit_guides(root, &spec, None);
    assert!(guide_findings.iter().any(|f| f.rule == "ADMISSION_CI_LOCAL_DRIFT"), "{guide_findings:?}");
}

#[test]
fn swift_flag_defaults_off_rejects_unknown_fields_and_is_inert_until_enabled() {
    use birkin::project_models::ProjectSpec;
    assert!(!ProjectSpec::default().swift_enabled());

    // Unknown fields under architecture.languages and architecture.languages.swift fail closed.
    for bad_cfg in [
        "version: 1\nproject:\n  name: bad1\narchitecture:\n  languages:\n    rust:\n      enabled: true\n",
        "version: 1\nproject:\n  name: bad2\narchitecture:\n  languages:\n    swift:\n      bogus: true\n",
    ] {
        let bad_tmp = TempDir::new().unwrap();
        fs::create_dir_all(bad_tmp.path().join(".birkin")).unwrap();
        fs::write(bad_tmp.path().join(".birkin/config.yaml"), bad_cfg).unwrap();
        let err = load_project_spec(bad_tmp.path(), None).unwrap_err();
        assert!(err.contains("unknown field"), "expected unknown field error, got: {err}");
    }

    // Pure Swift tree with deliberate layer violation + ambiguous Package.swift + secret + CJK comment:
    // flag off (omitted or false) produces exact pre-feature inert behavior; flag on catches them.
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    git(root, &["init", "-q"]);
    write_three_target_swift_repo(root, true, None);
    fs::write(
        root.join("Sources/UI/View.swift"),
        "// 日本語コメント\nimport Core\nimport Motor\nlet tok = \"ghp_123456789012345678901234567890123456\"\n",
    ).unwrap();
    let cfg_for = |flag_yaml: &str| format!(
        "version: 1\nproject:\n  name: flag-test\n  languages: [swift]\narchitecture:\n{flag_yaml}  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\ninvariants:\n  english_prose_only: true\n  forbid_secrets: true\nproofs:\n  timeout_seconds: 120\n  prove_architecture: true\n"
    );
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "init"]);

    for off_yaml in ["", "  languages:\n    swift:\n      enabled: false\n"] {
        fs::write(root.join(".birkin/config.yaml"), cfg_for(off_yaml)).unwrap();
        let (cc, cj) = run_birkin(root, &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_PASS, "flag off check must pass: {cj}");
        assert_eq!(cj["findings"].as_array().unwrap(), &Vec::<Value>::new());
        let (fc, fj) = run_birkin(root, &["check", "--json", "--no-receipt", "--files", "Sources/UI/View.swift"]);
        assert_eq!(fc, EXIT_PASS, "flag off check --files must pass: {fj}");
        assert_eq!(fj["findings"].as_array().unwrap(), &Vec::<Value>::new());
        let (pc, pj) = run_birkin(root, &["prove", "--json", "--no-receipt", "--no-cache"]);
        assert_eq!(pc, EXIT_PASS, "flag off prove must pass: {pj}");
        assert_eq!(pj["findings"].as_array().unwrap(), &Vec::<Value>::new());
        assert_eq!(pj["total_import_edges"], 0);
        assert_eq!(pj["layer_edges_proved"], 0);
        assert_eq!(pj["architecture_dag_proved"], true);
    }

    // Flip flag ON -> violation, secret, and non-English prose are all caught.
    fs::write(root.join(".birkin/config.yaml"), cfg_for("  languages:\n    swift:\n      enabled: true\n")).unwrap();
    let (cc_on, cj_on) = run_birkin(root, &["check", "--json", "--no-receipt"]);
    assert_eq!(cc_on, EXIT_STATIC, "flag on check must fail: {cj_on}");
    let rules_on: Vec<&str> = cj_on["findings"].as_array().unwrap().iter().filter_map(|f| f["rule"].as_str()).collect();
    assert!(rules_on.contains(&"ARCH_LAYER_VIOLATION"), "{cj_on}");
    assert!(rules_on.contains(&"INVARIANT_NON_ENGLISH_PROSE"), "{cj_on}");
    assert!(rules_on.iter().any(|r| r.starts_with("INVARIANT_SECRET_LEAK:")), "{cj_on}");
    let (pc_on, pj_on) = run_birkin(root, &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(pc_on, EXIT_STATIC, "flag on prove must fail: {pj_on}");
    let prove_rules: Vec<&str> = pj_on["findings"].as_array().unwrap().iter().filter_map(|f| f["rule"].as_str()).collect();
    assert!(prove_rules.contains(&"PROOF_ARCH_LAYER_VIOLATION"), "{pj_on}");

    // Mixed Rust + Swift tree: with Swift flag off, Rust proofs & edge counts match a Rust-only tree identically.
    let mix = TempDir::new().unwrap();
    let mroot = mix.path();
    fs::create_dir_all(mroot.join(".birkin")).unwrap();
    fs::create_dir_all(mroot.join("src/core")).unwrap();
    fs::create_dir_all(mroot.join("src/app")).unwrap();
    fs::create_dir_all(mroot.join("Sources/Core")).unwrap();
    fs::create_dir_all(mroot.join("Sources/Motor")).unwrap();
    fs::create_dir_all(mroot.join("Sources/UI")).unwrap();
    fs::write(mroot.join("AGENTS.md"), "# mixed\n").unwrap();
    fs::write(mroot.join("src/core/mod.rs"), "pub fn k() -> u8 { 1 }\n").unwrap();
    fs::write(mroot.join("src/app/mod.rs"), "use crate::core;\npub fn a() -> u8 { core::k() }\n").unwrap();
    fs::write(mroot.join("Package.swift"), "// broken manifest\nlet x = dynTargets()\n").unwrap();
    fs::write(mroot.join("Sources/Core/C.swift"), "public struct C {}\n").unwrap();
    fs::write(mroot.join("Sources/Motor/M.swift"), "import Core\n").unwrap();
    fs::write(mroot.join("Sources/UI/U.swift"), "import Core\nimport Motor\n").unwrap();
    fs::write(
        mroot.join(".birkin/config.yaml"),
        "version: 1\nproject:\n  name: mixed\n  languages: [rust]\narchitecture:\n  layers:\n    - name: r_core\n      paths: [\"src/core/**\"]\n      allowed_dependencies: []\n    - name: r_app\n      paths: [\"src/app/**\"]\n      allowed_dependencies: [r_core]\n    - name: s_core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: s_motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [s_core]\n    - name: s_ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [s_core]\nproofs:\n  timeout_seconds: 120\n  prove_architecture: true\n",
    ).unwrap();
    let (mc, mj) = run_birkin(mroot, &["check", "--json", "--no-receipt"]);
    assert_eq!(mc, EXIT_PASS, "mixed check with swift disabled must pass: {mj}");
    assert_eq!(mj["findings"].as_array().unwrap(), &Vec::<Value>::new());
    let (mp, mpj) = run_birkin(mroot, &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(mp, EXIT_PASS, "mixed prove with swift disabled must pass: {mpj}");
    assert_eq!(mpj["layer_edges_proved"], 1, "only Rust layer edge should be proved: {mpj}");

    // Compare directly against the exact same tree without any Swift files or Package.swift.
    fs::remove_file(mroot.join("Package.swift")).unwrap();
    fs::remove_dir_all(mroot.join("Sources")).unwrap();
    fs::write(
        mroot.join(".birkin/config.yaml"),
        "version: 1\nproject:\n  name: mixed\n  languages: [rust]\narchitecture:\n  layers:\n    - name: r_core\n      paths: [\"src/core/**\"]\n      allowed_dependencies: []\n    - name: r_app\n      paths: [\"src/app/**\"]\n      allowed_dependencies: [r_core]\nproofs:\n  timeout_seconds: 120\n  prove_architecture: true\n",
    ).unwrap();
    let (rc, rj) = run_birkin(mroot, &["check", "--json", "--no-receipt"]);
    assert_eq!(rc, mc);
    assert_eq!(rj["findings"], mj["findings"]);
    let (rp, rpj) = run_birkin(mroot, &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(rp, mp);
    for key in ["architecture_dag_proved", "layer_edges_proved", "total_import_edges", "forbidden_imports_proved", "theorems_proved", "findings"] {
        assert_eq!(mpj[key], rpj[key], "field {key} diverged between swift-off mixed tree and pure-rust tree");
    }
}
