//! Round-4 regression suite closing Round-2 review findings R2-D1 through R2-D6.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::glob::{expand_forbid_patterns, CompiledGlobSet};
use birkin::prove::lean::LEAN_PRELUDE;
use birkin::swift_lex::parse_swift_raw_imports;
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
        panic!("bad JSON from {:?} (exit={code}): {e}\nstdout:\n{stdout}\nstderr:\n{}", args, String::from_utf8_lossy(&out.stderr))
    });
    (code, parsed)
}

fn rules_of(v: &Value) -> Vec<String> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule"].as_str().map(str::to_string))
        .collect()
}

fn lean_char_list_lit(s: &str) -> String {
    if s.is_empty() {
        return "[]".into();
    }
    let items: Vec<String> = s
        .chars()
        .map(|ch| match ch {
            '\\' => "'\\\\'".into(),
            '\'' => "'\\''".into(),
            '\n' => "'\\n'".into(),
            '\r' => "'\\r'".into(),
            '\t' => "'\\t'".into(),
            c if c.is_ascii_graphic() || c == ' ' => format!("'{c}'"),
            c => format!("Char.ofNat {}", c as u32),
        })
        .collect();
    format!("[{}]", items.join(", "))
}

fn run_lean_eval(snippet: &str) -> Option<String> {
    let tmp = TempDir::new().unwrap();
    let lean_file = tmp.path().join("eval.lean");
    fs::write(&lean_file, format!("{LEAN_PRELUDE}\n{snippet}\nend BirkinProof\n")).unwrap();
    let out = match Command::new("lean").arg(&lean_file).output() {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => panic!("failed running lean: {e}"),
    };
    assert!(
        out.status.success(),
        "lean failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn assert_prove_fails_with(repo: &Path, expected_rule: &str) -> Value {
    let (code, json) = run_birkin(repo, &["prove", "--json", "--no-receipt", "--no-cache"]);
    let rules = rules_of(&json);
    assert!(rules.contains(&expected_rule.to_string()), "expected {expected_rule} in {json}");
    if !rules.contains(&"PROOF_LEAN_TOOLCHAIN_MISSING".to_string()) {
        assert_eq!(code, EXIT_STATIC, "prove should fail with EXIT_STATIC: {json}");
    } else {
        assert_ne!(code, EXIT_PASS);
    }
    json
}

/// R2-D1: `forbid_patterns` must not strip leading `./` so TS/JS relative forbidden imports match.
#[test]
fn r2_d1_forbid_patterns_preserves_leading_dot_slash_for_ts_relative_imports() {
    let set = CompiledGlobSet::for_forbid_patterns(&["./secret*".into()]);
    assert!(set.is_match("./secret"));
    assert!(!set.is_match("secret"));
    assert!(!set.is_match("."));

    let dir_set = CompiledGlobSet::for_forbid_patterns(&["./dir/**".into()]);
    assert!(dir_set.is_match("./dir"));
    assert!(dir_set.is_match("./dir/sub"));
    assert!(!dir_set.is_match("."));

    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".birkin")).unwrap();
    fs::create_dir_all(tmp.path().join("src/core")).unwrap();
    fs::create_dir_all(tmp.path().join("src/app")).unwrap();
    fs::write(tmp.path().join("AGENTS.md"), "# ts\n").unwrap();
    fs::write(tmp.path().join("src/core/c.ts"), "export const c = 1;\n").unwrap();
    fs::write(tmp.path().join("src/app/secret.ts"), "export const s = 2;\n").unwrap();
    fs::write(tmp.path().join("src/app/page.ts"), "import { c } from \"../core/c\";\nimport { s } from \"./secret\";\nexport const p = c + s;\n").unwrap();
    fs::write(tmp.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: r2d1\n  languages: [typescript]\narchitecture:\n  layers:\n    - name: core\n      paths: [\"src/core/**\"]\n      allowed_dependencies: []\n    - name: app\n      paths: [\"src/app/**\"]\n      allowed_dependencies: [core]\n  forbidden_imports:\n    - id: no-local-secret\n      from_globs: [\"src/app/**\"]\n      forbid_patterns: [\"./secret*\"]\n      message: \"no local secret\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n").unwrap();

    let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC, "check must catch ./secret*: {cj}");
    assert!(rules_of(&cj).contains(&"ARCH_FORBIDDEN_IMPORT:no-local-secret".to_string()), "cj={cj}");

    let pj = assert_prove_fails_with(tmp.path(), "PROOF_FORBIDDEN_IMPORT:no-local-secret");
    if !rules_of(&pj).contains(&"PROOF_LEAN_TOOLCHAIN_MISSING".to_string()) {
        assert!(rules_of(&pj).contains(&"PROOF_KERNEL_REJECTED".to_string()), "Lean kernel must also reject ./secret*: {pj}");
    }
}

/// R2-D2: Rust `CompiledGlobSet::for_forbid_patterns` and Lean `forbidGlobMatchChars` implement the exact same language.
#[test]
fn r2_d2_rust_and_lean_forbid_patterns_agree_across_starstar_charclass_and_slash() {
    // 1. Pin exact shared semantics between Rust and Lean across diverse patterns and strings.
    let pattern_sets: Vec<Vec<&str>> = vec![
        vec!["./secret*"],
        vec!["Sources/*Motor/**"],
        vec!["**/Motor/**"],
        vec!["Sources/[Mm]otor/**"],
        vec!["Sources/[!0-9]otor/**"],
        vec!["pkg/[^a-z]*/**"],
        vec!["Sources/Motor/*"],
        vec!["a/**/b/?"],
        vec!["bad[z-a]*", "ureq*"],
        vec!["broken/[unclosed"],
        vec!["./dir/**"],
    ];
    let candidates = [
        "./secret", "secret", "./secret/x", ".", "./dir", "./dir/a",
        "Motor", "xMotor", "Sources/Motor", "Sources/motor", "Sources/9otor",
        "Sources/Nested/SafeMotor", "Sources/SafeMotor", "Sources/Motor/A.swift",
        "Sources/Motor/Sub/A.swift", "pkg/1x", "pkg/ax", "pkg/1x/foo",
        "a/b/c", "a/x/y/b/z", "a/b/zz", "ureq::get", "broken/[unclosed",
    ];
    let mut lean_checks = String::new();
    let mut expected_bools = Vec::new();
    for (pi, raw_pats) in pattern_sets.iter().enumerate() {
        let pats_owned: Vec<String> = raw_pats.iter().map(|s| s.to_string()).collect();
        let rust_set = CompiledGlobSet::for_forbid_patterns(&pats_owned);
        let expanded = expand_forbid_patterns(&pats_owned);
        let lean_pats: Vec<String> = expanded.iter().map(|p| lean_char_list_lit(p)).collect();
        let lean_pats_lit = format!("[{}]", lean_pats.join(", "));
        for (ci, &cand) in candidates.iter().enumerate() {
            let rust_res = rust_set.is_match(cand);
            expected_bools.push((pi, ci, raw_pats, cand, rust_res));
            lean_checks.push_str(&format!(
                "#eval (\"p{pi}_c{ci}\", matchesAnyForbidGlobChars {lean_pats_lit} {})\n",
                lean_char_list_lit(cand)
            ));
        }
    }
    if let Some(stdout) = run_lean_eval(&lean_checks) {
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), expected_bools.len(), "stdout:\n{stdout}");
        for (line, (pi, ci, raw_pats, cand, rust_res)) in lines.iter().zip(expected_bools.iter()) {
            let expected_line = format!("(\"p{pi}_c{ci}\", {rust_res})");
            assert_eq!(*line, expected_line, "Rust/Lean divergence for {raw_pats:?} on {cand:?}");
        }
    }

    // 2. P4b: `Sources/*Motor/**` with `Sources/Nested/SafeMotor` passes BOTH check and prove.
    let p4b = TempDir::new().unwrap();
    fs::create_dir_all(p4b.path().join(".birkin")).unwrap();
    fs::create_dir_all(p4b.path().join("Sources/Core")).unwrap();
    fs::create_dir_all(p4b.path().join("Sources/Nested/SafeMotor")).unwrap();
    fs::create_dir_all(p4b.path().join("Sources/UI")).unwrap();
    fs::write(p4b.path().join("AGENTS.md"), "# p4b\n").unwrap();
    fs::write(p4b.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"P4b\", targets: [.target(name: \"Core\"), .target(name: \"SafeMotor\", path: \"Sources/Nested/SafeMotor\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\", \"SafeMotor\"])])\n").unwrap();
    fs::write(p4b.path().join("Sources/Core/C.swift"), "public struct C {}\n").unwrap();
    fs::write(p4b.path().join("Sources/Nested/SafeMotor/M.swift"), "import Core\n").unwrap();
    fs::write(p4b.path().join("Sources/UI/U.swift"), "import Core\nimport SafeMotor\n").unwrap();
    fs::write(p4b.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: p4b\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: safe_motor\n      paths: [\"Sources/Nested/SafeMotor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core, safe_motor]\n  forbidden_imports:\n    - id: nomotor\n      from_globs: [\"Sources/UI/**\"]\n      forbid_patterns: [\"Sources/*Motor/**\"]\n      message: \"no motor\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n").unwrap();
    let (c4b, j4b) = run_birkin(p4b.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c4b, EXIT_PASS, "P4b check should pass: {j4b}");
    let (p4bc, p4bj) = run_birkin(p4b.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
    if !rules_of(&p4bj).contains(&"PROOF_LEAN_TOOLCHAIN_MISSING".to_string()) {
        assert_eq!(p4bc, EXIT_PASS, "P4b prove must agree with check and pass: {p4bj}");
    }

    // 3. P4c (`**/Motor/**` on top-level `Motor`) and P4d (`Sources/[Mm]otor/**`) fail both Rust and Lean kernel.
    for (name, path_arg, pat) in [("P4c", "Motor", "**/Motor/**"), ("P4d", "Sources/Motor", "Sources/[Mm]otor/**")] {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join(".birkin")).unwrap();
        fs::create_dir_all(tmp.path().join("Sources/Core")).unwrap();
        fs::create_dir_all(tmp.path().join(path_arg)).unwrap();
        fs::create_dir_all(tmp.path().join("Sources/UI")).unwrap();
        fs::write(tmp.path().join("AGENTS.md"), "# p4\n").unwrap();
        fs::write(tmp.path().join("Package.swift"), format!("// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"{name}\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", path: \"{path_arg}\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\", \"Motor\"])])\n")).unwrap();
        fs::write(tmp.path().join("Sources/Core/C.swift"), "public struct C {}\n").unwrap();
        fs::write(tmp.path().join(format!("{path_arg}/M.swift")), "import Core\n").unwrap();
        fs::write(tmp.path().join("Sources/UI/U.swift"), "import Core\nimport Motor\n").unwrap();
        fs::write(tmp.path().join(".birkin/config.yaml"), format!("version: 1\nproject:\n  name: p4\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"{path_arg}/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core, motor]\n  forbidden_imports:\n    - id: nomotor\n      from_globs: [\"Sources/UI/**\"]\n      forbid_patterns: [\"{pat}\"]\n      message: \"no motor\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n")).unwrap();
        let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "{name} check: {cj}");
        assert!(rules_of(&cj).contains(&"ARCH_FORBIDDEN_IMPORT:nomotor".to_string()), "{name}: {cj}");
        let pj = assert_prove_fails_with(tmp.path(), "PROOF_FORBIDDEN_IMPORT:nomotor");
        if !rules_of(&pj).contains(&"PROOF_LEAN_TOOLCHAIN_MISSING".to_string()) {
            assert!(rules_of(&pj).contains(&"PROOF_KERNEL_REJECTED".to_string()), "{name} Lean kernel must reject: {pj}");
        }
    }
}

/// R2-D3: Subdivided SwiftPM target (`Sources/App/Core/**` + `Sources/App/UI/**`) fails closed.
#[test]
fn r2_d3_subdivided_swiftpm_target_fails_closed_in_check_files_and_prove() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".birkin")).unwrap();
    for d in ["Sources/Base", "Sources/App/Core", "Sources/App/UI", "Sources/Tool"] {
        fs::create_dir_all(tmp.path().join(d)).unwrap();
    }
    fs::write(tmp.path().join("AGENTS.md"), "# p3a\n").unwrap();
    fs::write(tmp.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"P3a\", targets: [.target(name: \"Base\"), .target(name: \"App\", dependencies: [\"Base\"]), .target(name: \"Tool\", dependencies: [\"Base\", \"App\"])])\n").unwrap();
    fs::write(tmp.path().join("Sources/Base/B.swift"), "public struct B {}\n").unwrap();
    fs::write(tmp.path().join("Sources/App/Core/C.swift"), "import Base\n").unwrap();
    fs::write(tmp.path().join("Sources/App/UI/U.swift"), "import Base\n").unwrap();
    fs::write(tmp.path().join("Sources/Tool/T.swift"), "import Base\nimport App\n").unwrap();
    fs::write(tmp.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: p3a\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: base\n      paths: [\"Sources/Base/**\"]\n      allowed_dependencies: []\n    - name: app_core\n      paths: [\"Sources/App/Core/**\"]\n      allowed_dependencies: [base]\n    - name: app_ui\n      paths: [\"Sources/App/UI/**\"]\n      allowed_dependencies: [base, app_core]\n    - name: tool\n      paths: [\"Sources/Tool/**\"]\n      allowed_dependencies: [base]\nproofs:\n  prove_architecture: true\n").unwrap();

    let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC, "check must reject subdivided target: {cj}");
    assert!(rules_of(&cj).contains(&"ARCH_SWIFT_TARGET_SUBDIVIDED".to_string()), "cj={cj}");

    let (fc, fj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt", "--files", "Sources/Tool/T.swift"]);
    assert_eq!(fc, EXIT_STATIC, "check --files must reject importing subdivided target: {fj}");
    assert!(rules_of(&fj).contains(&"ARCH_SWIFT_TARGET_SUBDIVIDED".to_string()), "fj={fj}");

    assert_prove_fails_with(tmp.path(), "PROOF_SWIFT_TARGET_SUBDIVIDED");
}

/// R2-D4: Force-unwrap division `opt!/2` and `;` recovery never swallow subsequent `import`s.
#[test]
fn r2_d4_force_unwrap_division_and_semicolon_do_not_swallow_imports() {
    let cases = [
        ("P1a", "import Core\nlet half = opt!/2 // compute half /* see note\nimport Motor\n"),
        ("P1b", "import Core\nlet half = opt!/2; import Motor // compute half\n"),
        ("P1c", "import Core\nlet msg = \"\"\"\n\\(opt!/2) // half\n\"\"\"\nimport Motor\n"),
        ("P1d", "import Core\nlet s = (opt!/2) + 6 / 3; import Motor\n"),
        ("P1e_no_bang", "import Core\nlet s = (a /2) + 6 / 3; import Motor\n"),
    ];
    for (name, src) in cases {
        let parsed = parse_swift_raw_imports(src);
        assert!(parsed.iter().any(|(_, m)| m == "Motor"), "{name} missed Motor: {parsed:?}");

        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join(".birkin")).unwrap();
        for d in ["Sources/Core", "Sources/Motor", "Sources/UI"] {
            fs::create_dir_all(tmp.path().join(d)).unwrap();
        }
        fs::write(tmp.path().join("AGENTS.md"), "# d4\n").unwrap();
        fs::write(tmp.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"D4\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\"])])\n").unwrap();
        fs::write(tmp.path().join("Sources/Core/C.swift"), "public struct C {}\n").unwrap();
        fs::write(tmp.path().join("Sources/Motor/M.swift"), "import Core\n").unwrap();
        fs::write(tmp.path().join("Sources/UI/U.swift"), src).unwrap();
        fs::write(tmp.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: d4\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n").unwrap();

        let (cc, cj) = run_birkin(tmp.path(), &["check", "--json", "--no-receipt"]);
        assert_eq!(cc, EXIT_STATIC, "{name} check: {cj}");
        assert!(rules_of(&cj).contains(&"ARCH_LAYER_VIOLATION".to_string()), "{name}: {cj}");
        assert_prove_fails_with(tmp.path(), "PROOF_ARCH_LAYER_VIOLATION");
    }
    // Positive: valid bare regex before import still works without confusion.
    assert_eq!(parse_swift_raw_imports("let re = /foo\\//; import Core\n"), vec![(1, "Core".into())]);
}

/// R2-D5: `if` blocks, computed `var` before `package.targets = ...`, and local `.package(path:)` fail closed.
#[test]
fn r2_d5_manifest_if_blocks_computed_var_and_local_packages_do_not_fail_open() {
    let setup_base = |root: &Path, pkg: &str, cfg_extra: &str| {
        fs::create_dir_all(root.join(".birkin")).unwrap();
        for d in ["Sources/Core", "Sources/MotorImpl", "Sources/UI"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(root.join("AGENTS.md"), "# d5\n").unwrap();
        fs::write(root.join("Package.swift"), pkg).unwrap();
        fs::write(root.join("Sources/Core/C.swift"), "public struct C {}\n").unwrap();
        fs::write(root.join("Sources/MotorImpl/M.swift"), "import Core\n").unwrap();
        fs::write(root.join("Sources/UI/U.swift"), "import Core\nimport Motor\n").unwrap();
        fs::write(root.join(".birkin/config.yaml"), format!("version: 1\nproject:\n  name: d5\n  languages: [swift]\n{cfg_extra}architecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/MotorImpl/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n")).unwrap();
    };

    // P2a: `if true { targets.append(...) }` must emit manifest ambiguity instead of dropping target.
    let p2a = TempDir::new().unwrap();
    setup_base(p2a.path(), "// swift-tools-version: 6.0\nimport PackageDescription\nvar targets: [Target] = [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])]\nif true {\n    targets.append(.target(name: \"Motor\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"]))\n}\nlet package = Package(name: \"P2a\", targets: targets)\n", "");
    let (c2a, j2a) = run_birkin(p2a.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c2a, EXIT_STATIC, "P2a check: {j2a}");
    assert!(rules_of(&j2a).contains(&"ARCH_SWIFTPM_MANIFEST_AMBIGUOUS".to_string()), "j2a={j2a}");
    assert_prove_fails_with(p2a.path(), "PROOF_SWIFTPM_MANIFEST_AMBIGUOUS");

    // P2b: computed `var isCI: Bool { false }` before `package.targets = [...]` must not steal `=` or emit false duplicates.
    let p2b = TempDir::new().unwrap();
    setup_base(p2b.path(), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"P2b\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])])\nvar isCI: Bool { false }\npackage.targets = [.target(name: \"Core\"), .target(name: \"Motor\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\"])]\n", "");
    let (c2b, j2b) = run_birkin(p2b.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c2b, EXIT_STATIC, "P2b check: {j2b}");
    assert_eq!(rules_of(&j2b), vec!["ARCH_LAYER_VIOLATION".to_string()], "j2b={j2b}");
    assert_prove_fails_with(p2b.path(), "PROOF_ARCH_LAYER_VIOLATION");

    // P2c: local `.package(name: "Motor", path: "Vendor/MotorPkg")` excluded by `exclude_globs` must fail unresolved.
    let p2c = TempDir::new().unwrap();
    fs::create_dir_all(p2c.path().join("Vendor/MotorPkg/Sources/Motor")).unwrap();
    fs::write(p2c.path().join("Vendor/MotorPkg/Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"MotorPkg\", products: [.library(name: \"Motor\", targets: [\"Motor\"])], targets: [.target(name: \"Motor\")])\n").unwrap();
    fs::write(p2c.path().join("Vendor/MotorPkg/Sources/Motor/M.swift"), "public struct M {}\n").unwrap();
    setup_base(p2c.path(), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"P2c\", dependencies: [.package(name: \"Motor\", path: \"Vendor/MotorPkg\")], targets: [.target(name: \"Core\"), .target(name: \"MotorImpl\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\", \"Motor\"])])\n", "  exclude_globs: [\"Vendor/**\"]\n");
    let (c2c, j2c) = run_birkin(p2c.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c2c, EXIT_STATIC, "P2c check: {j2c}");
    assert!(rules_of(&j2c).contains(&"ARCH_SWIFT_IMPORT_UNRESOLVED".to_string()), "j2c={j2c}");
    assert_prove_fails_with(p2c.path(), "PROOF_SWIFT_IMPORT_UNRESOLVED");

    // P2d: local `.package(name: "MotorPkg", path: "Vendor/MotorPkg")` + `.product(name: "Motor", package: "MotorPkg")` excluded.
    let p2d = TempDir::new().unwrap();
    setup_base(p2d.path(), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"P2d\", dependencies: [.package(name: \"MotorPkg\", path: \"Vendor/MotorPkg\")], targets: [.target(name: \"Core\"), .target(name: \"MotorImpl\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\", .product(name: \"Motor\", package: \"MotorPkg\")])])\n", "  exclude_globs: [\"Vendor/**\"]\n");
    let (c2d, j2d) = run_birkin(p2d.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c2d, EXIT_STATIC, "P2d check: {j2d}");
    assert!(rules_of(&j2d).contains(&"ARCH_SWIFT_IMPORT_UNRESOLVED".to_string()), "j2d={j2d}");
    assert_prove_fails_with(p2d.path(), "PROOF_SWIFT_IMPORT_UNRESOLVED");

    // Positive: genuine remote `.package(url: ...)` with `.product(...)` still passes.
    let rem = TempDir::new().unwrap();
    fs::create_dir_all(rem.path().join(".birkin")).unwrap();
    for d in ["Sources/Core", "Sources/UI"] { fs::create_dir_all(rem.path().join(d)).unwrap(); }
    fs::write(rem.path().join("AGENTS.md"), "# rem\n").unwrap();
    fs::write(rem.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"Rem\", dependencies: [.package(url: \"https://github.com/example/RemotePkg.git\", from: \"1.0.0\")], targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\", .product(name: \"RemoteLib\", package: \"RemotePkg\")])])\n").unwrap();
    fs::write(rem.path().join("Sources/Core/C.swift"), "public struct C {}\n").unwrap();
    fs::write(rem.path().join("Sources/UI/U.swift"), "import Core\nimport RemoteLib\n").unwrap();
    fs::write(rem.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: rem\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n").unwrap();
    let (rc, rj) = run_birkin(rem.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(rc, EXIT_PASS, "remote .product dep must pass: {rj}");
}

/// R2-D6: Dead per-layer and per-rule globs must fail with `PROOF_ARCH_NO_EDGES`.
#[test]
fn r2_d6_dead_per_layer_and_per_rule_globs_are_not_masked_by_other_matches() {
    // P5b: 1 dead layer (`Source/Motor/**` typo) alongside 2 active layers with cross-layer edge.
    let p5b = TempDir::new().unwrap();
    fs::create_dir_all(p5b.path().join(".birkin")).unwrap();
    for d in ["Sources/Core", "Sources/Motor", "Sources/UI"] { fs::create_dir_all(p5b.path().join(d)).unwrap(); }
    fs::write(p5b.path().join("AGENTS.md"), "# p5b\n").unwrap();
    fs::write(p5b.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"P5b\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\", \"Motor\"])])\n").unwrap();
    fs::write(p5b.path().join("Sources/Core/C.swift"), "public struct C {}\n").unwrap();
    fs::write(p5b.path().join("Sources/Motor/M.swift"), "import Core\n").unwrap();
    fs::write(p5b.path().join("Sources/UI/U.swift"), "import Core\nimport Motor\n").unwrap();
    fs::write(p5b.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: p5b\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Source/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n").unwrap();
    let (c5b, j5b) = run_birkin(p5b.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c5b, EXIT_STATIC, "P5b check: {j5b}");
    assert!(rules_of(&j5b).contains(&"PROOF_ARCH_NO_EDGES".to_string()), "j5b={j5b}");
    assert_prove_fails_with(p5b.path(), "PROOF_ARCH_NO_EDGES");

    // P5c: 1 dead forbidden_imports rule (`Source/UI/**` typo) alongside 1 active rule.
    let p5c = TempDir::new().unwrap();
    fs::create_dir_all(p5c.path().join(".birkin")).unwrap();
    for d in ["Sources/Core", "Sources/UI"] { fs::create_dir_all(p5c.path().join(d)).unwrap(); }
    fs::write(p5c.path().join("AGENTS.md"), "# p5c\n").unwrap();
    fs::write(p5c.path().join("Package.swift"), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"P5c\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])])\n").unwrap();
    fs::write(p5c.path().join("Sources/Core/C.swift"), "import Foundation\n").unwrap();
    fs::write(p5c.path().join("Sources/UI/U.swift"), "import Core\nimport XCTest\n").unwrap();
    fs::write(p5c.path().join(".birkin/config.yaml"), "version: 1\nproject:\n  name: p5c\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\n  forbidden_imports:\n    - id: core-no-swiftui\n      from_globs: [\"Sources/Core/**\"]\n      forbid_patterns: [\"SwiftUI\"]\n      message: \"no swiftui\"\n      remediation: \"remove\"\n    - id: ui-no-xctest\n      from_globs: [\"Source/UI/**\"]\n      forbid_patterns: [\"XCTest\"]\n      message: \"no xctest\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n").unwrap();
    let (c5c, j5c) = run_birkin(p5c.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(c5c, EXIT_STATIC, "P5c check: {j5c}");
    assert!(rules_of(&j5c).contains(&"PROOF_ARCH_NO_EDGES".to_string()), "j5c={j5c}");
    assert_prove_fails_with(p5c.path(), "PROOF_ARCH_NO_EDGES");
}
