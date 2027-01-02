//! Round-5 regression suite closing Round-3 review findings R3-D1 through R3-D6.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::glob::{derive_layer_dir_pattern, expand_forbid_patterns, match_glob, CompiledGlobSet};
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
        if let Some(parent) = p.parent() { fs::create_dir_all(parent).unwrap(); }
        fs::write(p, content).unwrap();
    }
}

fn assert_check_and_prove_fail(repo: &Path, check_rule: &str, prove_rule: &str, expect_kernel_reject: bool) {
    let (cc, cj) = run_birkin(repo, &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC, "check expected fail ({check_rule}): {cj}");
    assert!(rules_of(&cj).contains(&check_rule.to_string()), "missing {check_rule} in {cj}");
    let (pc, pj) = run_birkin(repo, &["prove", "--json", "--no-receipt", "--no-cache"]);
    let pr = rules_of(&pj);
    assert!(pr.contains(&prove_rule.to_string()), "missing {prove_rule} in {pj}");
    if !pr.contains(&"PROOF_LEAN_TOOLCHAIN_MISSING".to_string()) {
        assert_eq!(pc, EXIT_STATIC, "prove expected EXIT_STATIC: {pj}");
        if expect_kernel_reject {
            assert!(pr.contains(&"PROOF_KERNEL_REJECTED".to_string()), "expected PROOF_KERNEL_REJECTED: {pj}");
        }
    } else {
        assert_ne!(pc, EXIT_PASS);
    }
}

fn assert_check_and_prove_pass(repo: &Path) {
    let (cc, cj) = run_birkin(repo, &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_PASS, "check expected PASS: {cj}");
    let (pc, pj) = run_birkin(repo, &["prove", "--json", "--no-receipt", "--no-cache"]);
    if !rules_of(&pj).contains(&"PROOF_LEAN_TOOLCHAIN_MISSING".to_string()) {
        assert_eq!(pc, EXIT_PASS, "prove expected PASS: {pj}");
    }
}

fn lean_char_list_lit(s: &str) -> String {
    if s.is_empty() { return "[]".into(); }
    let items: Vec<String> = s.chars().map(|ch| match ch {
        '\\' => "'\\\\'".into(), '\'' => "'\\''".into(), '\n' => "'\\n'".into(),
        '\r' => "'\\r'".into(), '\t' => "'\\t'".into(),
        c if c.is_ascii_graphic() || c == ' ' => format!("'{c}'"),
        c => format!("Char.ofNat {}", c as u32),
    }).collect();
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
    assert!(out.status.success(), "lean failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// R3-D1: Targets normalized to `"."` (`path: "."`, `path: "../.."`) enforce layers, subdivision, and deps.
#[test]
fn r3_d1_swiftpm_dot_path_targets_enforce_layers_subdivision_and_missing_deps() {
    // H1a: `path: ".", sources: ["Sources/Motor"]`
    let h1a = TempDir::new().unwrap();
    write_files(h1a.path(), &[
        ("AGENTS.md", "# h1a\n"),
        ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H1a\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", path: \".\", sources: [\"Sources/Motor\"], dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\"])])\n"),
        ("Sources/Core/C.swift", "public struct C {}\n"),
        ("Sources/Motor/M.swift", "import Core\n"),
        ("Sources/UI/U.swift", "import Core\nimport Motor\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: h1a\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(h1a.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION", true);
    let (fc, fj) = run_birkin(h1a.path(), &["check", "--json", "--no-receipt", "--files", "Sources/UI/U.swift"]);
    assert_eq!(fc, EXIT_STATIC, "H1a --files: {fj}");
    assert!(rules_of(&fj).contains(&"ARCH_LAYER_VIOLATION".to_string()), "fj={fj}");

    // H1b: `path: "."` without `sources:` arg (`Motor.swift` at repo root)
    let h1b = TempDir::new().unwrap();
    write_files(h1b.path(), &[
        ("AGENTS.md", "# h1b\n"),
        ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H1b\", targets: [.target(name: \"Core\", path: \"Core\"), .target(name: \"Motor\", path: \".\", dependencies: [\"Core\"]), .target(name: \"UI\", path: \"UI\", dependencies: [\"Core\"])])\n"),
        ("Core/C.swift", "public struct C {}\n"),
        ("Motor.swift", "import Core\n"),
        ("UI/U.swift", "import Core\nimport Motor\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: h1b\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"UI/**\"]\n      allowed_dependencies: [core]\n    - name: motor\n      paths: [\"*.swift\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(h1b.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION", true);

    // H1c: Subpackage `path: "../.."` subdivided across AppCore/AppUI + MissingDep + disallowed import
    let h1c = TempDir::new().unwrap();
    write_files(h1c.path(), &[
        ("AGENTS.md", "# h1c\n"),
        ("Pkgs/Root/Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H1c\", targets: [.target(name: \"Base\", path: \"../../Sources/Base\"), .target(name: \"App\", path: \"../..\", dependencies: [\"Base\", \"MissingDep\"]), .target(name: \"Tool\", path: \"../../Sources/Tool\", dependencies: [\"Base\"])])\n"),
        ("Sources/Base/B.swift", "public struct B {}\n"),
        ("AppCore/C.swift", "import Base\nimport MissingDep\n"),
        ("AppUI/U.swift", "import Base\n"),
        ("Sources/Tool/T.swift", "import Base\nimport App\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: h1c\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: base\n      paths: [\"Sources/Base/**\"]\n      allowed_dependencies: []\n    - name: app_core\n      paths: [\"AppCore/**\"]\n      allowed_dependencies: [base]\n    - name: app_ui\n      paths: [\"AppUI/**\"]\n      allowed_dependencies: [base, app_core]\n    - name: tool\n      paths: [\"Sources/Tool/**\"]\n      allowed_dependencies: [base]\nproofs:\n  prove_architecture: true\n"),
    ]);
    let (cc, cj) = run_birkin(h1c.path(), &["check", "--json", "--no-receipt"]);
    assert_eq!(cc, EXIT_STATIC);
    for rule in ["ARCH_SWIFT_TARGET_SUBDIVIDED", "ARCH_SWIFT_IMPORT_UNRESOLVED", "ARCH_LAYER_VIOLATION"] {
        assert!(rules_of(&cj).contains(&rule.to_string()), "missing {rule} in {cj}");
    }
    let (_, pj) = run_birkin(h1c.path(), &["prove", "--json", "--no-receipt", "--no-cache"]);
    for rule in ["PROOF_SWIFT_TARGET_SUBDIVIDED", "PROOF_SWIFT_IMPORT_UNRESOLVED", "PROOF_ARCH_LAYER_VIOLATION"] {
        assert!(rules_of(&pj).contains(&rule.to_string()), "missing {rule} in {pj}");
    }
}

/// R3-D2: `derive_dir_pattern` only derives from whole-dir/whole-ext leaves (`*`, `**`, `*.<ext>`).
#[test]
fn r3_d2_derive_dir_pattern_blocks_partial_leaf_hijack_and_forbid_false_positives() {
    for pat in ["internal/**/*_gen.go", "internal/core/pub_*.go", "./sub/secret*", "Sources/Core/Secret*", "Sources/Foo/*.test.ts"] {
        assert_eq!(derive_layer_dir_pattern(pat), None, "{pat} must not derive parent dir");
    }
    assert_eq!(expand_forbid_patterns(&["./sub/secret*".into()]), vec!["./sub/secret*"]);
    assert_eq!(derive_layer_dir_pattern("Sources/Foo/*.swift"), Some("Sources/Foo".into()));
    assert_eq!(derive_layer_dir_pattern("Sources/Foo/**"), Some("Sources/Foo".into()));

    // H2a_v3: Go carved subfile layer `internal/core/pub_*.go` must not hijack `internal/core`
    let h2a3 = TempDir::new().unwrap();
    write_files(h2a3.path(), &[
        ("AGENTS.md", "# h2a3\n"),
        ("go.mod", "module example.com/m\ngo 1.22\n"),
        ("internal/core/pub_types.go", "package core\nconst Pub = 1\n"),
        ("internal/core/secret_db.go", "package core\nconst SecretDB = 2\n"),
        ("internal/ui/u.go", "package ui\nimport \"example.com/m/internal/core\"\nvar _ = core.SecretDB\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: h2a3\n  languages: [go]\narchitecture:\n  layers:\n    - name: core_pub\n      paths: [\"internal/core/pub_*.go\"]\n      allowed_dependencies: []\n    - name: core_secret\n      paths: [\"internal/core/**\"]\n      allowed_dependencies: [core_pub]\n    - name: ui\n      paths: [\"internal/ui/**\"]\n      allowed_dependencies: [core_pub]\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(h2a3.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION", true);

    // H2a_v4: Go `internal/**/*_gen.go` must not hijack `internal` from `internal/*.go`
    let h2a4 = TempDir::new().unwrap();
    write_files(h2a4.path(), &[
        ("AGENTS.md", "# h2a4\n"),
        ("go.mod", "module example.com/m\ngo 1.22\n"),
        ("internal/root.go", "package internal\nconst Secret = 42\n"),
        ("internal/sub/x_gen.go", "package sub\nconst Gen = 1\n"),
        ("internal/ui/u.go", "package ui\nimport \"example.com/m/internal\"\nvar _ = internal.Secret\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: h2a4\n  languages: [go]\narchitecture:\n  layers:\n    - name: gen\n      paths: [\"internal/**/*_gen.go\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"internal/ui/**\"]\n      allowed_dependencies: [gen]\n    - name: internal_root\n      paths: [\"internal/*.go\"]\n      allowed_dependencies: []\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_fail(h2a4.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION", true);

    // H2b: TS `./sub/secret*` must not reject `import { ok } from "./sub"`
    let h2b = TempDir::new().unwrap();
    write_files(h2b.path(), &[
        ("AGENTS.md", "# h2b\n"),
        ("src/core/c.ts", "export const c = 1;\n"),
        ("src/app/sub/index.ts", "export const ok = 2;\n"),
        ("src/app/sub/secret.ts", "export const sec = 3;\n"),
        ("src/app/page.ts", "import { c } from \"../core/c\";\nimport { ok } from \"./sub\";\nexport const p = c + ok;\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: h2b\n  languages: [typescript]\narchitecture:\n  layers:\n    - name: core\n      paths: [\"src/core/**\"]\n      allowed_dependencies: []\n    - name: app\n      paths: [\"src/app/**\"]\n      allowed_dependencies: [core]\n  forbidden_imports:\n    - id: no-sub-secret\n      from_globs: [\"src/app/**\"]\n      forbid_patterns: [\"./sub/secret*\"]\n      message: \"no sub secret\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_pass(h2b.path());

    // H2c: Swift `Sources/Core/Secret*` must not reject `import Core`
    let h2c = TempDir::new().unwrap();
    write_files(h2c.path(), &[
        ("AGENTS.md", "# h2c\n"),
        ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H2c\", targets: [.target(name: \"Core\", path: \"Sources/Core\"), .target(name: \"Secret\", path: \"Sources/Core/SecretImpl\"), .target(name: \"UI\", dependencies: [\"Core\"])])\n"),
        ("Sources/Core/C.swift", "public struct C {}\n"),
        ("Sources/Core/SecretImpl/S.swift", "import Core\n"),
        ("Sources/UI/U.swift", "import Core\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: h2c\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: secret\n      paths: [\"Sources/Core/SecretImpl/**\"]\n      allowed_dependencies: [core]\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\n  forbidden_imports:\n    - id: no-secret\n      from_globs: [\"Sources/UI/**\"]\n      forbid_patterns: [\"Sources/Core/Secret*\"]\n      message: \"no secret\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_pass(h2c.path());
}

/// R3-D3: Rust/Lean `forbid_patterns` equivalence for `&`/`~` in `[...]`, plus `**` + `[...]` in layer/exclude globs.
#[test]
fn r3_d3_rust_lean_equivalence_on_ampersand_tilde_and_starstar_charclass() {
    let pattern_sets: Vec<Vec<&str>> = vec![
        vec!["[M&&N]otor"], vec!["[!M&&N]otor"], vec!["[M~~M]otor"], vec!["[!M~~N]otor"],
        vec!["[a-z&&[^e]]*"], vec!["Sources/[Mm]otor/**"], vec!["Sources/[!0-9]otor/**"],
    ];
    let candidates = [
        "Motor", "Notor", "&otor", "~otor", "Xotor", "a", "e", "^otor",
        "Sources/Motor", "Sources/motor", "Sources/9otor", "Sources/Motor/M.swift",
    ];
    let (mut lean_checks, mut expected) = (String::new(), Vec::new());
    for (pi, raw_pats) in pattern_sets.iter().enumerate() {
        let owned: Vec<String> = raw_pats.iter().map(|s| s.to_string()).collect();
        let rust_set = CompiledGlobSet::for_forbid_patterns(&owned);
        let lean_pats: Vec<String> = expand_forbid_patterns(&owned).iter().map(|p| lean_char_list_lit(p)).collect();
        let lit = format!("[{}]", lean_pats.join(", "));
        for (ci, &cand) in candidates.iter().enumerate() {
            expected.push((pi, ci, raw_pats, cand, rust_set.is_match(cand)));
            lean_checks.push_str(&format!("#eval (\"p{pi}_c{ci}\", matchesAnyForbidGlobChars {lit} {})\n", lean_char_list_lit(cand)));
        }
    }
    if let Some(stdout) = run_lean_eval(&lean_checks) {
        for (line, (pi, ci, pats, cand, rust_res)) in stdout.lines().zip(expected.iter()) {
            assert_eq!(line, format!("(\"p{pi}_c{ci}\", {rust_res})"), "mismatch for {pats:?} on {cand:?}");
        }
    }

    // End-to-end H3a_1 ([M&&N]otor) and H3a_3 ([M~~M]otor) reject in both Rust and Lean; H3a_2 ([!M&&N]otor) passes both.
    for (pat, should_fail) in [("[M&&N]otor", true), ("[M~~M]otor", true), ("[!M&&N]otor", false)] {
        let tmp = TempDir::new().unwrap();
        write_files(tmp.path(), &[
            ("AGENTS.md", "# h3a\n"),
            ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H3a\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\", \"Motor\"])])\n"),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/Motor/M.swift", "import Core\n"),
            ("Sources/UI/U.swift", "import Core\nimport Motor\n"),
            (".birkin/config.yaml", &format!("version: 1\nproject:\n  name: h3a\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core, motor]\n  forbidden_imports:\n    - id: nomotor\n      from_globs: [\"Sources/UI/**\"]\n      forbid_patterns: [\"{pat}\"]\n      message: \"no motor\"\n      remediation: \"remove\"\nproofs:\n  prove_architecture: true\n")),
        ]);
        if should_fail {
            assert_check_and_prove_fail(tmp.path(), "ARCH_FORBIDDEN_IMPORT:nomotor", "PROOF_FORBIDDEN_IMPORT:nomotor", true);
        } else {
            assert_check_and_prove_pass(tmp.path());
        }
    }

    // H3b: `[...]` in layer/exclude globs works even when `**` is present
    assert!(match_glob("Sources/Motor/M.swift", "Sources/[Mm]otor/**"));
    assert!(!match_glob("Sources/Xotor/M.swift", "Sources/[Mm]otor/**"));
    let h3b = TempDir::new().unwrap();
    write_files(h3b.path(), &[
        ("AGENTS.md", "# h3b\n"),
        ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H3b\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\"])])\n"),
        ("Sources/Core/C.swift", "public struct C {}\n"),
        ("Sources/Motor/M.swift", "import Core\n"),
        ("Sources/UI/U.swift", "import Core\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: h3b\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/[Mm]otor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
    ]);
    assert_check_and_prove_pass(h3b.path());
}

/// R3-D4: Swift 6 POSIX/nested-class bare regex, escaped `\/` extended regex, and prefix `/2` never swallow `import`.
#[test]
fn r3_d4_swift_lexer_extracts_imports_after_swift6_regex_and_prefix_slash() {
    let cases = [
        ("H4a_posix", "import Core\nlet slug = /[[:alnum:]_/-]+/; import Motor; let half = 6 / 3\n"),
        ("H4b_ext_esc", "import Core\nlet re = #/\\/#/*/#\nimport Motor\n"),
        ("H4c_prefix", "import Core\nprefix operator /\nprefix func / (n: Int) -> Int { n }\nlet x = /2; import Motor; let y = 6 / 3\n"),
        ("H4c_unspaced", "import Core\nlet x = a /2; import Motor; let y = 6 / 3\n"),
    ];
    for (name, src) in cases {
        let parsed = parse_swift_raw_imports(src);
        assert!(parsed.iter().any(|(_, m)| m == "Motor"), "{name} missed Motor: {parsed:?}");
        let tmp = TempDir::new().unwrap();
        write_files(tmp.path(), &[
            ("AGENTS.md", "# h4\n"),
            ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H4\", targets: [.target(name: \"Core\"), .target(name: \"Motor\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\"])])\n"),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/Motor/M.swift", "import Core\n"),
            ("Sources/UI/U.swift", src),
            (".birkin/config.yaml", "version: 1\nproject:\n  name: h4\n  languages: [swift]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/Motor/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n"),
        ]);
        assert_check_and_prove_fail(tmp.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION", true);
    }
    assert_eq!(parse_swift_raw_imports("let re = /a / b/; import Core\n"), vec![(1, "Core".into())]);
    assert_eq!(parse_swift_raw_imports("let re = #/[a/#b]/#; import Core\n"), vec![(1, "Core".into())]);
}

/// R3-D5: Manifest var reassignments, `.insert(...)`, `if` reassignments, and excluded local packages fail closed.
#[test]
fn r3_d5_manifest_reassignments_insert_and_excluded_local_packages() {
    let base_files = |root: &Path, pkg: &str, cfg_extra: &str| {
        write_files(root, &[
            ("AGENTS.md", "# h5\n"),
            ("Package.swift", pkg),
            ("Sources/Core/C.swift", "public struct C {}\n"),
            ("Sources/MotorImpl/M.swift", "import Core\n"),
            ("Sources/UI/U.swift", "import Core\nimport Motor\n"),
            (".birkin/config.yaml", &format!("version: 1\nproject:\n  name: h5\n  languages: [swift]\n{cfg_extra}architecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: core\n      paths: [\"Sources/Core/**\"]\n      allowed_dependencies: []\n    - name: motor\n      paths: [\"Sources/MotorImpl/**\"]\n      allowed_dependencies: [core]\n    - name: ui\n      paths: [\"Sources/UI/**\"]\n      allowed_dependencies: [core]\nproofs:\n  prove_architecture: true\n")),
        ]);
    };

    // H5a: top-level `targets = targets + [...]`
    let h5a = TempDir::new().unwrap();
    base_files(h5a.path(), "// swift-tools-version: 6.0\nimport PackageDescription\nvar targets: [Target] = [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])]\ntargets = targets + [.target(name: \"Motor\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"])]\nlet package = Package(name: \"H5a\", targets: targets)\n", "");
    assert_check_and_prove_fail(h5a.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION", true);

    // H5b: `package.targets.insert(..., at: 0)` and `targets.insert(...)`
    for pkg in [
        "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H5b\", targets: [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])])\npackage.targets.insert(.target(name: \"Motor\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"]), at: 0)\n",
        "// swift-tools-version: 6.0\nimport PackageDescription\nvar targets: [Target] = [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])]\ntargets.insert(.target(name: \"Motor\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"]), at: 0)\nlet package = Package(name: \"H5b2\", targets: targets)\n",
    ] {
        let h5b = TempDir::new().unwrap();
        base_files(h5b.path(), pkg, "");
        assert_check_and_prove_fail(h5b.path(), "ARCH_LAYER_VIOLATION", "PROOF_ARCH_LAYER_VIOLATION", true);
    }

    // H5c: `if true { targets = targets + [motor] }`
    let h5c = TempDir::new().unwrap();
    base_files(h5c.path(), "// swift-tools-version: 6.0\nimport PackageDescription\nlet motor = Target.target(name: \"Motor\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"])\nvar targets: [Target] = [.target(name: \"Core\"), .target(name: \"UI\", dependencies: [\"Core\"])]\nif true {\n    targets = targets + [motor]\n}\nlet package = Package(name: \"H5c\", targets: targets)\n", "");
    assert_check_and_prove_fail(h5c.path(), "ARCH_SWIFTPM_MANIFEST_AMBIGUOUS", "PROOF_SWIFTPM_MANIFEST_AMBIGUOUS", false);

    // H5d: Excluded local `.package(path: "Vendor/MotorPkg")` imported transitively via Core
    let h5d = TempDir::new().unwrap();
    write_files(h5d.path(), &[
        ("Vendor/MotorPkg/Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"MotorPkg\", products: [.library(name: \"Motor\", targets: [\"Motor\"])], targets: [.target(name: \"Motor\")])\n"),
        ("Vendor/MotorPkg/Sources/Motor/M.swift", "public struct M {}\n"),
    ]);
    base_files(h5d.path(), "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H5d\", dependencies: [.package(path: \"Vendor/MotorPkg\")], targets: [.target(name: \"Core\", dependencies: [.product(name: \"Motor\", package: \"MotorPkg\")]), .target(name: \"MotorImpl\", path: \"Sources/MotorImpl\", dependencies: [\"Core\"]), .target(name: \"UI\", dependencies: [\"Core\"])])\n", "  exclude_globs: [\"Vendor/**\"]\n");
    assert_check_and_prove_fail(h5d.path(), "ARCH_SWIFT_IMPORT_UNRESOLVED", "PROOF_SWIFT_IMPORT_UNRESOLVED", false);
}

/// R3-D6: `check --files` catches subdivided targets under catch-all layers and respects `exclude_globs`.
#[test]
fn r3_d6_check_files_catches_subdivided_catch_all_target_and_respects_exclude_globs() {
    let setup = |root: &Path, exclude_line: &str| {
        write_files(root, &[
            ("AGENTS.md", "# h6\n"),
            ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H6\", targets: [.target(name: \"Base\"), .target(name: \"App\", dependencies: [\"Base\"]), .target(name: \"Tool\", dependencies: [\"Base\", \"App\"])])\n"),
            ("Sources/Base/B.swift", "public struct B {}\n"),
            ("Sources/App/Core/C.swift", "import Base\n"),
            ("Sources/App/UI/U.swift", "import Base\n"),
            ("Sources/Tool/T.swift", "import Base\nimport App\n"),
            (".birkin/config.yaml", &format!("version: 1\nproject:\n  name: h6\n  languages: [swift]\n{exclude_line}architecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: base\n      paths: [\"Sources/Base/**\"]\n      allowed_dependencies: []\n    - name: app_ui\n      paths: [\"Sources/App/UI/**\"]\n      allowed_dependencies: [base, app_core]\n    - name: app_core\n      paths: [\"Sources/App/**\"]\n      allowed_dependencies: [base]\n    - name: tool\n      paths: [\"Sources/Tool/**\"]\n      allowed_dependencies: [base, app_core]\nproofs:\n  prove_architecture: true\n")),
        ]);
    };

    let h6 = TempDir::new().unwrap();
    setup(h6.path(), "");
    let (fc, fj) = run_birkin(h6.path(), &["check", "--json", "--no-receipt", "--files", "Sources/Tool/T.swift"]);
    assert_eq!(fc, EXIT_STATIC, "check --files must catch subdivided catch-all target: {fj}");
    assert!(rules_of(&fj).contains(&"ARCH_SWIFT_TARGET_SUBDIVIDED".to_string()), "fj={fj}");
    assert_check_and_prove_fail(h6.path(), "ARCH_SWIFT_TARGET_SUBDIVIDED", "PROOF_SWIFT_TARGET_SUBDIVIDED", false);

    // When `Sources/App/UI/**` is excluded via exclude_globs (with an active app_ui sibling or removed layer),
    // `subdivided_imported_target_finding` must honor exclude_globs just like full check.
    let excl = TempDir::new().unwrap();
    write_files(excl.path(), &[
        ("AGENTS.md", "# h6-excl\n"),
        ("Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"H6Excl\", targets: [.target(name: \"Base\"), .target(name: \"App\", dependencies: [\"Base\"]), .target(name: \"Tool\", dependencies: [\"Base\", \"App\"])])\n"),
        ("Sources/Base/B.swift", "public struct B {}\n"),
        ("Sources/App/Core/C.swift", "import Base\n"),
        ("Sources/App/Ignored/U.swift", "import Base\n"),
        ("Sources/Tool/T.swift", "import Base\nimport App\n"),
        (".birkin/config.yaml", "version: 1\nproject:\n  name: h6-excl\n  languages: [swift]\n  exclude_globs: [\"Sources/App/Ignored/**\"]\narchitecture:\n  languages:\n    swift:\n      enabled: true\n  layers:\n    - name: base\n      paths: [\"Sources/Base/**\"]\n      allowed_dependencies: []\n    - name: app_ignored\n      paths: [\"Sources/App/Ignored/**\"]\n      allowed_dependencies: [base]\n    - name: app_core\n      paths: [\"Sources/App/**\"]\n      allowed_dependencies: [base]\n    - name: tool\n      paths: [\"Sources/Tool/**\"]\n      allowed_dependencies: [base, app_core]\n"),
    ]);
    // Note: without vacuity/dead-layer check firing on partial `--files`, check `--files` must NOT flag App as subdivided
    let (ec, ej) = run_birkin(excl.path(), &["check", "--json", "--no-receipt", "--files", "Sources/Tool/T.swift"]);
    assert_eq!(ec, EXIT_PASS, "check --files must honor exclude_globs: {ej}");
}
