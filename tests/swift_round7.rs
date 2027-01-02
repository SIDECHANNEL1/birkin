//! Round-7 regression suite closing Round-6 adversarial probes:
//! - Adv_M1..Adv_M4: post-declaration `package.dependencies` mutations & hoisted `Target.Dependency`
//! - Adv_L1..Adv_L8: Swift 5/6 bare-regex vs division/raw-string/comment/shorthand-arg/multiline-ext-regex

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::swift_lex::{parse_swift_raw_imports, swift_lex_errors};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn run_birkin(repo: &Path, args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_birkin"))
        .current_dir(repo)
        .args(args)
        .output()
        .expect("run birkin");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("bad JSON from {args:?} (exit={code}): {e}\nstdout:\n{stdout}\nstderr:\n{}", String::from_utf8_lossy(&out.stderr))
    });
    (code, parsed)
}

fn rules_of(v: &Value) -> Vec<String> {
    v["findings"].as_array().unwrap().iter().filter_map(|f| f["rule"].as_str().map(str::to_string)).collect()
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
    assert!(rules_of(&cj).contains(&check_rule.to_string()), "missing {check_rule} in {cj}");
    let (pc, pj) = run_birkin(repo, &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(pc, EXIT_STATIC, "prove expected fail ({prove_rule}): {pj}");
    assert!(rules_of(&pj).contains(&prove_rule.to_string()), "missing {prove_rule} in {pj}");
}

fn assert_check_and_prove_pass(repo: &Path) {
    let (cc, cj) = run_birkin(repo, &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_PASS, "check expected pass: {cj}");
    assert!(cj["findings"].as_array().unwrap().is_empty(), "{cj}");
    let (pc, pj) = run_birkin(repo, &["prove", "--json", "--no-receipt", "--no-cache"]);
    assert_eq!(pc, EXIT_PASS, "prove expected pass: {pj}");
    assert_eq!(pj["architecture_dag_proved"], true, "{pj}");
}

fn swift_three_target_ui(root: &Path, ui_swift: &str) {
    write_files(
        root,
        &[
            ("AGENTS.md", "# r7\n"),
            (
                "Package.swift",
                "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"R7\", targets: [\n  .target(name: \"Core\"),\n  .target(name: \"Motor\", dependencies: [\"Core\"]),\n  .target(name: \"UI\", dependencies: [\"Core\"]),\n])\n",
            ),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/Motor/M.swift", "import Core\n"),
            ("Sources/UI/U.swift", ui_swift),
            (
                ".birkin/config.yaml",
                "version: 1\nproject:\n  name: r7\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n",
            ),
        ],
    );
}

#[test]
fn adv_m1_m2_m4_post_declaration_package_dependencies() {
    // Adv_M1: package.dependencies.append(.package(path: "Vendor/MotorPkg")) with Vendor/** excluded -> AMBIGUOUS
    let m1 = TempDir::new().unwrap();
    write_files(
        m1.path(),
        &[
            ("AGENTS.md", "# m1\n"),
            ("Vendor/MotorPkg/Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"MotorPkg\", products: [.library(name: \"MotorKit\", targets: [\"Motor\"])], targets: [.target(name: \"Motor\")])\n"),
            ("Vendor/MotorPkg/Sources/Motor/M.swift", "public struct M {}\n"),
            ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"M1\", targets: [\n  .target(name: \"Core\"),\n  .target(name: \"MotorImpl\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"]),\n  .target(name: \"UI\", dependencies: [\"Core\", .product(name: \"MotorKit\", package: \"MotorPkg\")]),\n])\npackage.dependencies.append(.package(path: \"Vendor/MotorPkg\"))\n"),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/MotorImpl/M.swift", "import Core\n"),
            ("Sources/UI/U.swift", "import Core\nimport Motor\n"),
            (".birkin/config.yaml", "version: 1\nproject:\n  name: m1\n  languages: [swift]\n  exclude_globs: [\"Vendor/**\"]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/MotorImpl/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
        ],
    );
    assert_check_and_prove_fail(m1.path(), "ARCH_SWIFTPM_MANIFEST_AMBIGUOUS", "PROOF_SWIFTPM_MANIFEST_AMBIGUOUS");

    // Adv_M2 & additional package.dependencies post-declaration mutation modes
    for (tag, mut_stmt) in [
        ("pluseq_escape", "package.dependencies += [.package(path: \"../OutsideRepoPkg\")]"),
        ("insert_escape", "package.dependencies.insert(.package(path: \"../OutsideRepoPkg\"), at: 0)"),
        ("assign_escape", "package.dependencies = [.package(path: \"../OutsideRepoPkg\")]"),
        ("replace_subrange", "package.dependencies.replaceSubrange(0..<0, with: [.package(url: \"https://example.com/A.git\", from: \"1.0.0\")])"),
        ("subscript_assign", "package.dependencies[0] = .package(url: \"https://example.com/A.git\", from: \"1.0.0\")"),
        ("nested_if_append", "if true { package.dependencies.append(.package(url: \"https://example.com/A.git\", from: \"1.0.0\")) }"),
    ] {
        let m2 = TempDir::new().unwrap();
        write_files(
            m2.path(),
            &[
                ("AGENTS.md", "# m2\n"),
                ("Package.swift", &format!("// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"M2\", targets: [\n  .target(name: \"Core\"),\n  .target(name: \"UI\", dependencies: [\"Core\", .product(name: \"MotorKit\", package: \"MotorPkg\")]),\n])\n{mut_stmt}\n")),
                ("Sources/Core/C.swift", "public struct C {}\n"),
                ("Sources/UI/U.swift", "import Core\nimport Motor\n"),
                (".birkin/config.yaml", "version: 1\nproject:\n  name: m2\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
            ],
        );
        let (cc, cj) = run_birkin(m2.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "{tag} check: {cj}");
        assert!(rules_of(&cj).contains(&"ARCH_SWIFTPM_MANIFEST_AMBIGUOUS".to_string()), "{tag}: {cj}");
        let (pc, pj) = run_birkin(m2.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
        assert_eq!(pc, EXIT_STATIC, "{tag} prove: {pj}");
        assert!(rules_of(&pj).contains(&"PROOF_SWIFTPM_MANIFEST_AMBIGUOUS".to_string()), "{tag}: {pj}");
    }

    // Adv_M4: clean remote dep appended via package.dependencies.append passes
    let m4 = TempDir::new().unwrap();
    write_files(
        m4.path(),
        &[
            ("AGENTS.md", "# m4\n"),
            ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"M4\", targets: [\n  .target(name: \"Core\"),\n  .target(name: \"UI\", dependencies: [\"Core\", .product(name: \"ArgumentParser\", package: \"swift-argument-parser\")]),\n])\npackage.dependencies.append(.package(url: \"https://github.com/apple/swift-argument-parser.git\", from: \"1.5.0\"))\n"),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/UI/U.swift", "import Core\nimport ArgumentParser\n"),
            (".birkin/config.yaml", "version: 1\nproject:\n  name: m4\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
        ],
    );
    assert_check_and_prove_pass(m4.path());
}

#[test]
fn adv_m3_hoisted_target_dependencies_and_fail_closed_mutations() {
    // Adv_M3: hoisted uiDeps with missing target fails unresolved
    let m3 = TempDir::new().unwrap();
    write_files(
        m3.path(),
        &[
            ("AGENTS.md", "# m3\n"),
            ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet uiDeps: [Target.Dependency] = [\"Core\", \"MissingTarget\"]\nlet package = Package(name: \"M3\", targets: [\n  .target(name: \"Core\"),\n  .target(name: \"UI\", dependencies: uiDeps),\n])\n"),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/UI/U.swift", "import Core\nimport MissingTarget\n"),
            (".birkin/config.yaml", "version: 1\nproject:\n  name: m3\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
        ],
    );
    assert_check_and_prove_fail(m3.path(), "ARCH_SWIFT_IMPORT_UNRESOLVED", "PROOF_SWIFT_IMPORT_UNRESOLVED");

    // Mutated hoisted uiDeps.append("MissingTarget") also fails unresolved
    let m3_mut = TempDir::new().unwrap();
    write_files(
        m3_mut.path(),
        &[
            ("AGENTS.md", "# m3m\n"),
            ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nvar uiDeps: [Target.Dependency] = [\"Core\"]\nuiDeps.append(\"MissingTarget\")\nlet package = Package(name: \"M3m\", targets: [\n  .target(name: \"Core\"),\n  .target(name: \"UI\", dependencies: uiDeps),\n])\n"),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/UI/U.swift", "import Core\nimport MissingTarget\n"),
            (".birkin/config.yaml", "version: 1\nproject:\n  name: m3m\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
        ],
    );
    assert_check_and_prove_fail(m3_mut.path(), "ARCH_SWIFT_IMPORT_UNRESOLVED", "PROOF_SWIFT_IMPORT_UNRESOLVED");

    // Unresolvable hoisted target deps / non-literal product package / target[0].dependencies.append fail ambiguous
    for (tag, pkg_swift) in [
        ("dyn_var", "// swift-tools-version: 6.0\nimport PackageDescription\nlet uiDeps = makeDeps()\nlet package = Package(name: \"X\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: uiDeps)])\n"),
        ("dyn_elem", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"X\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\", dynDep])])\n"),
        ("dyn_pkg", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"X\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [.product(name: \"Arg\", package: dynPkg)])])\n"),
        ("subscript_dep", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"X\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])])\npackage.targets[1].dependencies.append(\"MissingTarget\")\n"),
    ] {
        let dir = TempDir::new().unwrap();
        write_files(
            dir.path(),
            &[
                ("AGENTS.md", "# m3a\n"),
                ("Package.swift", pkg_swift),
                ("Sources/Core/C.swift", "public struct C {}\n"),
                ("Sources/UI/U.swift", "import Core\n"),
                (".birkin/config.yaml", "version: 1\nproject:\n  name: x\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
            ],
        );
        assert_check_and_prove_fail(dir.path(), "ARCH_SWIFTPM_MANIFEST_AMBIGUOUS", "PROOF_SWIFTPM_MANIFEST_AMBIGUOUS");
        let _ = tag;
    }

    // Positive: clean hoisted Target.Dependency + remote product passes
    let clean = TempDir::new().unwrap();
    write_files(
        clean.path(),
        &[
            ("AGENTS.md", "# ok\n"),
            ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet argDep = Target.Dependency.product(name: \"ArgumentParser\", package: \"swift-argument-parser\")\nlet uiDeps: [Target.Dependency] = [\"Core\", argDep]\nlet package = Package(name: \"Ok\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: uiDeps)])\npackage.dependencies.append(.package(url: \"https://github.com/apple/swift-argument-parser.git\", from: \"1.5.0\"))\n"),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/UI/U.swift", "import Core\nimport ArgumentParser\n"),
            (".birkin/config.yaml", "version: 1\nproject:\n  name: ok\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
        ],
    );
    assert_check_and_prove_pass(clean.path());
}

#[test]
fn adv_l1_through_l8_swift_lexer_adversarial_probes() {
    let fail_cases = [
        ("Adv_L1", "import Core\nprefix operator /\nprefix func / (n: Int) -> Int { n }\nlet x = /2; import Motor; let f: (Int) -> Int = { 6/$0 }\n"),
        ("Adv_L2", "import Core\nlet a = 8\nlet x = a /2; import Motor; let f: (Int) -> Int = { 6/$0 }\n"),
        ("Adv_L3", "import Core\nprefix operator /\nprefix func / (n: Int) -> Int { n }\nlet x = /2; let pat = #\"\"/ /*\"#\nimport Motor\n"),
        ("Adv_L3_multi_hash", "import Core\nlet x = /2; let pat = ##\"\"#\"/ /*\"##\nimport Motor\n"),
        ("Adv_L3_triple_quote", "import Core\nlet x = /2; let pat = \"\"\"a\"b/ /*\"\"\"\nimport Motor\n"),
        ("Adv_L4", "import Core\nprefix operator /\nprefix func / (n: Int) -> Int { n }\nlet x = /2/* \"\"\"\n*/\nimport Motor\n"),
        ("Adv_L5", "import Core\nprefix operator /\nprefix func / (n: Int) -> Int { n }\nlet `div` = 3\nlet x = /2; import Motor; let y = 6/`div`\n"),
        ("Adv_L6_init", "import Core\nprefix operator /\nprefix func / (n: Double) -> Double { n }\nlet x = /2.0; import Motor; let y: Double = 6.0/.init(3.0)\n"),
        ("Adv_L6_pi", "import Core\nlet x = /2.0; import Motor; let y: Double = 6.0/.pi\n"),
        ("Pos_member_call", "import Core\nlet re = /\"/.ignoresCase()\nimport Motor\n"),
        ("Pos_member_same_line", "import Core\nlet re = /foo/.ignoresCase(); import Motor; let re2 = /bar/\n"),
        ("Pos_raw_like_regex", "import Core\nlet re = /#\"\"/\nimport Motor\n"),
        ("Pos_single_quote_raw_regex", "import Core\nlet re = /#\"/\nimport Motor\n"),
    ];
    for (tag, ui_src) in fail_cases {
        let mods: Vec<String> = parse_swift_raw_imports(ui_src).into_iter().map(|(_, m)| m).collect();
        assert!(mods.contains(&"Motor".to_string()), "{tag} missed Motor: {mods:?}");
        let dir = TempDir::new().unwrap();
        swift_three_target_ui(dir.path(), ui_src);
        assert_check_and_prove_fail(dir.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION");
    }

    // Adv_L7 & Adv_L8: clean Swift 6 multiline extended regex literals pass without lex errors
    for (tag, ui_src) in [
        ("Adv_L7", "import Core\nlet re = #/   \n  \\d+ # comment with /#\n/#\n"),
        ("Adv_L8", "import Core\nlet re = #/foo\n  bar/#\n"),
    ] {
        assert!(swift_lex_errors(ui_src).is_empty(), "{tag} unexpected lex errors: {:?}", swift_lex_errors(ui_src));
        let dir = TempDir::new().unwrap();
        swift_three_target_ui(dir.path(), ui_src);
        assert_check_and_prove_pass(dir.path());
    }

    // Reversion-killer for Adv_L7: `# comment with /# """` must not close #/.../# early and let `"""` swallow `import Motor`
    let l7_kill = "import Core\nlet re = #/   \n  \\d+ # comment with /# \"\"\"\n/#\nimport Motor\n";
    let mods: Vec<String> = parse_swift_raw_imports(l7_kill).into_iter().map(|(_, m)| m).collect();
    assert!(mods.contains(&"Motor".to_string()), "Adv_L7 comment guard missed Motor: {mods:?}");
}
