//! Round-6 regression suite closing Round-4 (R4-D1..R4-D5) and Round-5 (#2, #3, #5) findings,
//! including isolated tests that kill every Round-2 and Round-3 Swift lexer reversion mutant.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::glob::derive_layer_dir_pattern;
use birkin::swift_lex::{parse_swift_raw_imports, swift_lex_errors};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn run_birkin_env(repo: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, Value) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_birkin"));
    cmd.current_dir(repo).args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run birkin");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "bad JSON from {args:?} (exit={code}): {e}\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, parsed)
}

fn run_birkin(repo: &Path, args: &[&str]) -> (i32, Value) {
    run_birkin_env(repo, args, &[])
}

fn rules_of(v: &Value) -> Vec<String> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule"].as_str().map(str::to_string))
        .collect()
}

fn write_files(root: &Path, files: &[(&str, &str)]) {
    for (rel, content) in files {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }
}

fn assert_check_and_prove_fail(repo: &Path, check_rule: &str, prove_rule: &str) {
    let (cc, cj) = run_birkin(repo, &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC, "check expected fail ({check_rule}): {cj}");
    assert!(
        rules_of(&cj).contains(&check_rule.to_string()),
        "missing {check_rule} in {cj}"
    );
    let (pc, pj) = run_birkin(repo, &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(pc, EXIT_STATIC, "prove expected fail ({prove_rule}): {pj}");
    assert!(
        rules_of(&pj).contains(&prove_rule.to_string()),
        "missing {prove_rule} in {pj}"
    );
}

fn assert_check_and_prove_pass(repo: &Path) {
    let (cc, cj) = run_birkin(repo, &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_PASS, "check expected pass: {cj}");
    assert!(cj["findings"].as_array().unwrap().is_empty(), "{cj}");
    let (pc, pj) = run_birkin(repo, &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(pc, EXIT_PASS, "prove expected pass: {pj}");
    assert_eq!(pj["architecture_dag_proved"], true, "{pj}");
}

fn two_target_swift_setup(root: &Path, ui_swift: &str) {
    write_files(
        root,
        &[
            ("AGENTS.md", "# s\n"),
            (
                "Package.swift",
                "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"App\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\", \"Motor\"])])\n",
            ),
            ("Sources/Core/Core.swift", "public struct C {}\n"),
            ("Sources/Motor/Motor.swift", "import Core\npublic struct M {}\n"),
            ("Sources/UI/UI.swift", ui_swift),
            (
                ".birkin/config.yaml",
                "version: 1\nproject:\n  name: sw\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n",
            ),
        ],
    );
}

fn mods_of(src: &str) -> Vec<String> {
    parse_swift_raw_imports(src)
        .into_iter()
        .map(|(_, m)| m)
        .collect()
}

fn git_init_and_commit(root: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git").current_dir(root).args(args).output().expect("git");
        assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    };
    run(&["init", "-q"]);
    run(&["config", "user.name", "Test"]);
    run(&["config", "user.email", "t@example.com"]);
    run(&["add", "-A"]);
    run(&["commit", "-q", "-m", "init"]);
}

/// R4-D1 & R4-D2: `path: "."` / `sources: ["."]` fail closed on shared dirs while clean disjoint `sources`/`exclude` pass.
#[test]
fn r4_d1_d2_shared_target_root_and_dot_sources() {
    let a1a = TempDir::new().unwrap();
    write_files(a1a.path(), &[
        ("AGENTS.md", "# a1a\n"),
        ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"A1a\", targets: [.target(name: \"Core\", path: \"Core\"), .target(name: \"Motor\", path: \".\", sources: [\".\"], dependencies: [\"Core\"]), .target(name: \"UI\", path: \"UI\", dependencies: [\"Core\"])])\n"),
        ("Core/C.swift", "public struct C {}\n"),
        ("Motor.swift", "import Core\n"),
        ("UI/U.swift", "import Core\nimport Motor\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: a1a\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"UI/**\"]\n      allowed_dependencies: [core]\n    - name: motor\n      paths: [\"Motor.swift\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(a1a.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION");

    let a1b = TempDir::new().unwrap();
    write_files(a1b.path(), &[
        ("AGENTS.md", "# a1b\n"),
        ("Package.swift", "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Root\", dependencies: [.package(path: \"Vendor/Lib\")], targets: [.target(name: \"UI\", dependencies: [.product(name: \"Lib\", package: \"Lib\")])])\n"),
        ("Vendor/Lib/Package.swift", "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Lib\", products: [.library(name: \"Lib\", targets: [\"Lib\"])], targets: [.target(name: \"Lib\", path: \".\", sources: [\".\"])])\n"),
        ("Vendor/Lib/Sub/A.swift", "public struct A {}\n"),
        ("Vendor/Lib/Other/B.swift", "public struct B {}\n"),
        ("Sources/UI/U.swift", "import Lib\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: a1b\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: lib_sub\n      paths: [\"Vendor/Lib/Sub/**\"]\n      allowed_dependencies: []\n    - name: lib_other\n      paths: [\"Vendor/Lib/Other/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [lib_sub]\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(a1b.path(), "ARCH_SWIFT_TARGET_SUBDIVIDED", "PROOF_SWIFT_TARGET_SUBDIVIDED");
    assert_check_and_prove_fail(a1b.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION");

    let a3 = TempDir::new().unwrap();
    write_files(a3.path(), &[
        ("AGENTS.md", "# a3\n"),
        ("Package.swift", "// swift-tools-version: 5.9\nimport PackageDescription\nlet src = [\"C.swift\"]\nlet package = Package(name: \"A3\", targets: [.target(name: \"Core\", path: \".\", sources: src), .target(name: \"UI\", dependencies: [\"Core\"])])\n"),
        ("C.swift", "public struct C {}\n"),
        ("Sources/UI/U.swift", "import Core\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: a3\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"C.swift\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: []\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(a3.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION");

    let a2a = TempDir::new().unwrap();
    write_files(a2a.path(), &[
        ("AGENTS.md", "# a2a\n"),
        ("Package.swift", "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"A2\", targets: [.target(name: \"Core\", path: \"Sources\", sources: [\"Core.swift\"]), .target(name: \"UI\", dependencies: [\"Core\"], path: \"Sources\", sources: [\"UI.swift\"])])\n"),
        ("Sources/Core.swift", "public struct C {}\n"),
        ("Sources/UI.swift", "import Core\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: a2a\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core.swift\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI.swift\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_pass(a2a.path());

    let a4 = TempDir::new().unwrap();
    write_files(a4.path(), &[
        ("AGENTS.md", "# a4\n"),
        ("Package.swift", "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Root\", dependencies: [.package(path: \"Vendor/Lib\")], targets: [.target(name: \"UI\", dependencies: [.product(name: \"Lib\", package: \"Lib\")])])\n"),
        ("Vendor/Lib/Package.swift", "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Lib\", products: [.library(name: \"Lib\", targets: [\"Lib\"])], targets: [.target(name: \"Lib\", path: \".\", exclude: [\"Vendor\"], sources: [\"Lib.swift\"])])\n"),
        ("Vendor/Lib/Lib.swift", "public struct L {}\n"),
        ("Vendor/Lib/Vendor/Skip.swift", "public struct S {}\n"),
        ("Sources/UI/U.swift", "import Lib\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: a4\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: lib\n      paths: [\"Vendor/Lib/Lib.swift\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [lib]\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_pass(a4.path());
}

/// R4-D3: Cross-language `*.json` / `*.py` extension globs do not derive false Go/Swift package dirs.
#[test]
fn r4_d3_cross_language_extension_glob_safety() {
    assert_eq!(derive_layer_dir_pattern("./sub/*.json"), None);
    assert_eq!(derive_layer_dir_pattern("internal/**/*.py"), None);
    assert_eq!(derive_layer_dir_pattern("Sources/Core/*.swift").as_deref(), Some("Sources/Core"));
    assert_eq!(derive_layer_dir_pattern("internal/pkg/*.go").as_deref(), Some("internal/pkg"));

    let ts = TempDir::new().unwrap();
    write_files(ts.path(), &[
        ("AGENTS.md", "# ts\n"),
        ("src/app/sub/data.json", "{}\n"),
        ("src/app/index.ts", "export const x = 1;\n"),
        ("src/lib/helper.ts", "import { x } from '../app/index';\nexport const y = x;\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: ts\n  languages: [typescript]\narchitecture:\n  layers:\n    - name: app\n      paths: [\"src/app/**\"]\n      allowed_dependencies: []\n    - name: lib\n      paths: [\"src/lib/**\"]\n      allowed_dependencies: [app]\n  forbidden_imports:\n    - id: no-app-json\n      from_globs: [\"src/lib/**\"]\n      forbid_patterns: [\"./sub/*.json\"]\n      message: no json\n      remediation: fix\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_pass(ts.path());

    let go = TempDir::new().unwrap();
    write_files(go.path(), &[
        ("AGENTS.md", "# go\n"),
        ("go.mod", "module example.com/app\ngo 1.22\n"),
        ("internal/secret/s.go", "package secret\nfunc K() int { return 1 }\n"),
        ("internal/secret/extra.py", "def k(): return 1\n"),
        ("cmd/main.go", "package main\nimport \"example.com/app/internal/secret\"\nfunc main() { _ = secret.K() }\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: gopy\n  languages: [go]\narchitecture:\n  layers:\n    - name: secret\n      paths: [\"internal/secret/**\"]\n      allowed_dependencies: []\n    - name: hijack\n      paths: [\"internal/**/*.py\"]\n      allowed_dependencies: [secret]\n    - name: cmd\n      paths: [\"cmd/**\"]\n      allowed_dependencies: []\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(go.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION");
}

/// R4-D5: Hoisted/lowercase/registry packages pass; hoisted excluded local packages and mutating manifests fail closed.
#[test]
fn r4_d5_manifest_hoisting_identity_and_mutations() {
    let clean = TempDir::new().unwrap();
    write_files(clean.path(), &[
        ("AGENTS.md", "# d1\n"),
        ("Package.swift", "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(\n  name: \"Root\",\n  dependencies: [.package(url: \"https://example.com/FooBar.git\", from: \"1.0.0\"), .package(id: \"acme.kit\", from: \"1.0.0\")],\n  targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\", .product(name: \"FooMod\", package: \"foobar\"), .product(name: \"Kit\", package: \"acme.kit\")])]\n)\n"),
        ("Sources/Core/C.swift", "public struct C {}\n"),
        ("Sources/UI/U.swift", "import Core\nimport FooMod\nimport Kit\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: d1\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_pass(clean.path());

    for (tag, pkg_swift) in [
        ("hoisted_excl", "// swift-tools-version: 5.9\nimport PackageDescription\nlet deps: [Package.Dependency] = [.package(path: \"Vendor/LocalLib\")]\nlet package = Package(name: \"R\", dependencies: deps, targets: [.target(name: \"UI\", dependencies: [\"Core\"])])\n"),
        ("replace_sub", "// swift-tools-version: 5.9\nimport PackageDescription\nvar ts: [Target] = [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])]\nts.replaceSubrange(1...1, with: [.target(name: \"UI\", dependencies: [\"Core\", \"Motor\"])])\nlet package = Package(name: \"R\", targets: ts)\n"),
        ("subscript_if", "// swift-tools-version: 5.9\nimport PackageDescription\nvar ts: [Target] = [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])]\nif true { ts[1] = .target(name: \"UI\", dependencies: [\"Core\", \"Motor\"]) }\nlet package = Package(name: \"R\", targets: ts)\n"),
    ] {
        let dir = TempDir::new().unwrap();
        write_files(dir.path(), &[
            ("AGENTS.md", "# d\n"),
            ("Package.swift", pkg_swift),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/Motor/M.swift", "import Core\n"),
            ("Sources/UI/U.swift", "import Motor\n"),
            (".birkin/config.yaml", "version: 1\nproject:\n  name: d\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
        ]);
        let (cc, cj) = run_birkin(dir.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "{tag} must fail check: {cj}");
        assert!(rules_of(&cj).contains(&"ARCH_SWIFTPM_MANIFEST_AMBIGUOUS".to_string()), "{tag}: {cj}");
        let (pc, pj) = run_birkin(dir.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
        assert_eq!(pc, EXIT_STATIC, "{tag} must fail prove: {pj}");
        assert!(rules_of(&pj).contains(&"PROOF_SWIFTPM_MANIFEST_AMBIGUOUS".to_string()), "{tag}: {pj}");
    }
}

/// Round-5 #2 & #3: Disabled Swift cannot mask vacuous Rust layers/rules, leaves receipts verifiable, and suppresses Swift policy leaks.
#[test]
fn round5_vacuity_bypass_receipt_and_policy_flag_isolation() {
    let dec = TempDir::new().unwrap();
    write_files(dec.path(), &[
        ("AGENTS.md", "# vac\n"),
        ("src/core/mod.rs", "pub fn k() -> u8 { 1 }\n"),
        ("src/app/mod.rs", "use crate::core;\npub fn a() -> u8 { core::k() }\n"),
        ("src/dead/decoy.swift", ""),
        ("src/rule_dead/decoy.swift", ""),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: vac\n  languages: [rust]\narchitecture:\n  layers:\n    - name: core\n      paths: [\"src/core/**\"]\n      allowed_dependencies: []\n    - name: app\n      paths: [\"src/app/**\"]\n      allowed_dependencies: [core]\n    - name: dead\n      paths: [\"src/dead/**\"]\n      allowed_dependencies: []\n  forbidden_imports:\n    - id: dead-rule\n      from_globs: [\"src/rule_dead/**\"]\n      forbid_patterns: [\"reqwest*\"]\n      message: m\n      remediation: r\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(dec.path(), "PROOF_ARCH_NO_EDGES", "PROOF_ARCH_NO_EDGES");

    let sw_rs = TempDir::new().unwrap();
    write_files(sw_rs.path(), &[
        ("AGENTS.md", "# mix\n"),
        ("src/core/mod.rs", "pub fn k() -> u8 { 1 }\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: swrs\n  languages: [swift]\narchitecture:\n  layers:\n    - name: core\n      paths: [\"src/core/**\"]\n      allowed_dependencies: []\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(sw_rs.path(), "PROOF_ARCH_NO_EDGES", "PROOF_ARCH_NO_EDGES");

    let sw_off = TempDir::new().unwrap();
    write_files(sw_off.path(), &[
        ("AGENTS.md", "# off\n"),
        ("Sources/UI/View.swift", "public func run() { fatalError(\"TODO: implement\") }\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: swoff\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: false\n  layers:\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: []\nproofs:\n  prove_architecture: true\n"),
    ]);
    git_init_and_commit(sw_off.path());
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("birkin-policy.example.yaml");
    let policy_str = policy_path.to_str().unwrap();
    let (cc, cj) = run_birkin_env(sw_off.path(), &["check", "--json"], &[("BIRKIN_POLICY_PATH", policy_str)]);
    assert_eq!(cc, EXIT_PASS, "swift.enabled=false must pass without BACKEND_PROD_STUB: {cj}");
    assert!(!rules_of(&cj).iter().any(|r| r == "BACKEND_PROD_STUB"), "{cj}");
    let (pc, pj) = run_birkin(sw_off.path(), &["prove", "--json", "--no-cache"]);
    assert_eq!(pc, EXIT_PASS, "swift.enabled=false prove must pass: {pj}");
    let (rc, rj) = run_birkin(sw_off.path(), &["receipt", "verify", "--json", "--require", "check,prove"]);
    assert_eq!(rc, EXIT_PASS, "receipt verify must pass when swift.enabled=false: {rj}");

    fs::write(
        sw_off.path().join(".birkin/config.yaml"),
        "version: 1\nproject:\n  name: swoff\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: []\nproofs:\n  prove_architecture: true\n",
    ).unwrap();
    let (cc_on, cj_on) = run_birkin_env(sw_off.path(), &["check", "--json", "--no-receipt"], &[("BIRKIN_POLICY_PATH", policy_str)]);
    assert_eq!(cc_on, EXIT_STATIC, "swift.enabled=true must emit BACKEND_PROD_STUB: {cj_on}");
    assert!(rules_of(&cj_on).iter().any(|r| r == "BACKEND_PROD_STUB"), "{cj_on}");
}

/// R4-D4 & Round-5 #5: Lexer constructs (C1..C4, L1..L6) and all 9 Round-2/3 reversion mutants (M1..M8).
#[test]
fn round4_round5_lexer_probes_and_mutant_guards() {
    let cases = [
        ("C1", "let re = /a\\/ / /**/\nimport Motor\n"),
        ("C2a", "import\n  Motor\n"),
        ("C2b", "import /* mid\ncomment */ Motor\n"),
        ("C3a", "let y = a/(b)\nimport Motor\nlet z = 6/(3)\n"),
        ("C3b", "let s = a/b + \"/\"\nimport Motor\nlet y = 6/(3)\n"),
        ("C4", "let re = #/\n[a\nb\n]\n/#\nimport Motor\n"),
        ("L1", "let ops: [(Int, Int) -> Int] = [+, /]\nimport Motor\nlet y = 6/(3)\n"),
        ("L2", "let re = #/\n  \\d+  # comment with /# inside\n/#\nimport Motor\n"),
        ("L3", "func `test /* edge case`() {}\nimport Motor\n"),
        ("L4", "@Mod.Attr import Motor\n"),
        ("M1", "let x = opt!/2; import Motor; let y = x/\n"),
        ("M2", "let s = (a /2); import Motor; let y = x/\n"),
        ("M3", "let x = a /2 /* \"\"\"\n*/\nimport Motor\n"),
        ("M4", "let bad = f(x; import Motor\n"),
        ("M5", "let slug = /[[:alnum:]_/-]+/; import Motor; let y = x/\n"),
        ("M6a", "let x = 6 / 3\nimport Motor\n"),
        ("M6b", "let re = /a / \"\"\"/\nimport Motor\n"),
        ("M7", "let re = #/\\/# \"\"\"\n/#\nimport Motor\n"),
        ("M8", "let re = #/\n[a-z\n/#\"\"\"\n]\n/#\nimport Motor\n"),
    ];
    for (tag, src) in cases {
        assert_eq!(mods_of(src), vec!["Motor"], "lexer probe {tag} failed");
    }

    assert!(swift_lex_errors("let re = #/unclosed\n").iter().any(|(_, k)| *k == "unterminated extended regex literal"));

    // End-to-end verification for L1..L4, L5 (lex error), and L6 (NUL past 4096 bytes).
    for (tag, ui_src, check_rule, prove_rule) in [
        ("L1", "let ops: [(Int, Int) -> Int] = [+, /]\nimport Motor\nlet y = 6/(3)\n", "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION"),
        ("L2", "let re = #/\n  \\d+ # ok /#\n/#\nimport Motor\n", "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION"),
        ("L3", "func `test /* edge case`() {}\nimport Motor\n", "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION"),
        ("L4", "@Mod.Attr import Motor\n", "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION"),
        ("L5", "let re = #/unclosed\n", "ARCH_SWIFT_LEX_ERROR", "PROOF_SWIFT_LEX_ERROR"),
    ] {
        let dir = TempDir::new().unwrap();
        two_target_swift_setup(dir.path(), ui_src);
        let (cc, cj) = run_birkin(dir.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "{tag} check: {cj}");
        assert!(rules_of(&cj).contains(&check_rule.to_string()), "{tag}: {cj}");
        let (pc, pj) = run_birkin(dir.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
        assert_eq!(pc, EXIT_STATIC, "{tag} prove: {pj}");
        assert!(rules_of(&pj).contains(&prove_rule.to_string()), "{tag}: {pj}");
    }

    let l6 = TempDir::new().unwrap();
    let pad = "a".repeat(5000);
    two_target_swift_setup(l6.path(), &format!("// {pad}\n\0import Motor\n"));
    let (cc, cj) = run_birkin(l6.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC, "L6 check: {cj}");
    assert!(rules_of(&cj).contains(&"ARCH_CODE_FILE_UNREADABLE".to_string()), "{cj}");
    let (pc, pj) = run_birkin(l6.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(pc, EXIT_STATIC, "L6 prove: {pj}");
    assert!(rules_of(&pj).contains(&"PROOF_CODE_FILE_UNREADABLE".to_string()), "{pj}");
}
