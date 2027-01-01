//! Positive and negative (Proof-of-Life) tests for:
//! - Audit false-PASS fix (`proofs.status == WARN` when 0 passing prove receipts)
//! - Unbound spec detection (`PROOF_UNBOUND_SPEC`, `PROOF_BINDING_MISSING`, `PROOF_PARITY_FAILED`)
//! - Native Rust mutation-testing gate (`birkin falsify` kill vs. vacuous survive)
//! - Pre-tool weakening guards (`.birkin/config.yaml` proof toggles and `.lean` shortcuts)
//! - Precompiled prelude `.olean` + content-addressed proof cache (`--no-cache` bypass)

use birkin::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use birkin::falsify::run_falsify;
use birkin::guides::build_readiness_scorecard;
use birkin::hooks::render_hermes_plugin_init_py;
use birkin::ledger::{append_receipt, read_receipts, resolve_ledger_path};
use birkin::pre_tool_guard::evaluate_pre_tool_call;
use birkin::project_models::load_project_spec;
use birkin::proof_models::{LeanProjectSpec, ProofsSpec};
use birkin::prove::run_prove_with_options;
use birkin::prove::cache::{
    audit_lean_project_bindings, detect_lean_version_in, hash_lean_project_inputs,
};
use serde_json::{json, Map};
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use tempfile::TempDir;

static ENV_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

struct EnvGuard {
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    fn set(vars: &[(&'static str, Option<&Path>)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for (k, v) in vars {
            saved.push((*k, std::env::var_os(k)));
            match v {
                Some(p) => std::env::set_var(k, p),
                None => std::env::remove_var(k),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..) {
            match prev {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn git_init_commit(root: &Path) {
    for args in [
        &["init", "-q"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_AUTHOR_NAME", "Birkin Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Birkin Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?} failed");
    }
}

#[test]
fn audit_scorecard_never_reports_pass_with_zero_prove_receipts() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/core.py"), "X = 1\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: audit-proof-check
  languages: [python]
architecture:
  layers:
    - name: core
      paths: ["src/core.py"]
      allowed_dependencies: []
proofs:
  prove_architecture: true
telemetry:
  enabled: true
  ledger_path: .birkin/ledger/test.jsonl
"#,
    )
    .unwrap();
    git_init_commit(root);

    let (spec, _) = load_project_spec(root, None).unwrap();
    let entries0 = read_receipts(&resolve_ledger_path(root, &spec));
    let sc0 = build_readiness_scorecard(root, &spec, &[], &[], &entries0);
    assert_eq!(sc0["proofs"]["passing_prove_receipts"], 0);
    assert_eq!(
        sc0["proofs"]["status"], "WARN",
        "must not report PASS with 0 prove receipts"
    );

    append_receipt(
        root,
        &spec,
        "prove",
        "cli",
        "PASS",
        EXIT_PASS,
        10,
        &[],
        &["src/core.py".into()],
        Map::new(),
    )
    .unwrap();
    let entries1 = read_receipts(&resolve_ledger_path(root, &spec));
    let sc1 = build_readiness_scorecard(root, &spec, &[], &[], &entries1);
    assert_eq!(sc1["proofs"]["passing_prove_receipts"], 1);
    assert_eq!(sc1["proofs"]["status"], "PASS");
}

#[test]
fn pre_tool_guard_blocks_proof_weakening_and_lean_shortcuts() {
    // Negative: weakening require_zero_sorry in block, flow mapping, and quoted key forms
    for snippet in [
        "proofs:\n  require_zero_sorry: false\n",
        "proofs: { require_zero_sorry: false }\n",
        "proofs: { a: true, \"prove_architecture\": false }\n",
    ] {
        let d1 = evaluate_pre_tool_call(
            "patch",
            &json!({
                "path": "/repo/.birkin/config.yaml",
                "new_string": snippet
            }),
            None,
            None,
            &[],
        );
        assert!(d1.is_blocked(), "must block weakening snippet: {snippet}");
        assert_eq!(d1.rule.as_deref(), Some("PRETOOL_BIRKIN_PROOF_WEAKENING"));
    }

    // Positive: valid proof-setting edit to .birkin/config.yaml must be allowed
    let ok_spec = evaluate_pre_tool_call(
        "patch",
        &json!({
            "path": "/repo/.birkin/config.yaml",
            "new_string": "proofs:\n  require_zero_sorry: true\n"
        }),
        None,
        None,
        &[],
    );
    assert!(!ok_spec.is_blocked(), "valid require_zero_sorry: true must be allowed");

    // Negative: partial Edit changing only `true` -> `false` on an existing config must be blocked
    let spec_tmp = TempDir::new().unwrap();
    let cfg_path = spec_tmp.path().join(".birkin").join("config.yaml");
    fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
    fs::write(&cfg_path, "version: 1\nproofs:\n  require_zero_sorry: true\n").unwrap();
    let partial_edit = evaluate_pre_tool_call(
        "patch",
        &json!({
            "path": cfg_path.to_string_lossy(),
            "old_string": "true",
            "new_string": "false"
        }),
        None,
        None,
        &[],
    );
    assert!(partial_edit.is_blocked(), "partial Edit flipping true->false must be blocked");
    assert_eq!(partial_edit.rule.as_deref(), Some("PRETOOL_BIRKIN_PROOF_WEAKENING"));

    // Negative: empty-replacement Edit deleting `require_bound_specs: true` must be blocked
    fs::write(&cfg_path, "version: 1\nproofs:\n  require_bound_specs: true\n").unwrap();
    let del_bound = evaluate_pre_tool_call(
        "patch",
        &json!({
            "path": cfg_path.to_string_lossy(),
            "old_string": "  require_bound_specs: true\n",
            "new_string": ""
        }),
        None,
        None,
        &[],
    );
    assert!(del_bound.is_blocked(), "deleting require_bound_specs: true must be blocked");
    assert_eq!(del_bound.rule.as_deref(), Some("PRETOOL_BIRKIN_PROOF_WEAKENING"));

    // Negative: partial Edit splicing `sorry` into existing .lean file (`imp` -> `orry`) must be blocked
    let lean_path = spec_tmp.path().join("Proof.lean");
    fs::write(&lean_path, "theorem t : True := by simp\n").unwrap();
    let splice_sorry = evaluate_pre_tool_call(
        "patch",
        &json!({
            "path": lean_path.to_string_lossy(),
            "old_string": "imp",
            "new_string": "orry"
        }),
        None,
        None,
        &[],
    );
    assert!(splice_sorry.is_blocked(), "partial Edit producing `by sorry` must be blocked");
    assert_eq!(splice_sorry.rule.as_deref(), Some("PRETOOL_LEAN_PROOF_SHORTCUT"));

    // Negative: inserting sorry / native_decide / custom axiom into .lean
    for snippet in [
        "theorem t : True := by sorry\n",
        "theorem t : 1 = 1 := by native_decide\n",
        "axiom fake : False\n",
    ] {
        let d = evaluate_pre_tool_call(
            "write_file",
            &json!({ "path": "/repo/proofs/Spec.lean", "content": snippet }),
            None,
            None,
            &[],
        );
        assert!(d.is_blocked(), "must block Lean shortcut: {snippet}");
        assert_eq!(d.rule.as_deref(), Some("PRETOOL_LEAN_PROOF_SHORTCUT"));
    }

    // Positive: comments mentioning sorry/axiom in .lean are allowed
    let ok = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/repo/proofs/Spec.lean",
            "content": "-- Zero sorry and no custom axiom allowed\ntheorem t : 1 + 1 = 2 := by decide\n"
        }),
        None,
        None,
        &[],
    );
    assert!(!ok.is_blocked(), "comment mentioning sorry should pass: {ok:?}");
}

#[test]
fn falsify_kills_real_mutants_and_catches_vacuous_tests() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::write(
        root.join("guard.py"),
        "def allow(url: str) -> bool:\n    return url.startswith('https://fantia.jp/')\n",
    )
    .unwrap();
    fs::write(
        root.join("test_strong.py"),
        "from guard import allow\nassert allow('https://fantia.jp/p') is True\nassert allow('http://fantia.jp/p') is False\n",
    )
    .unwrap();
    fs::write(root.join("test_vacuous.py"), "assert True\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: falsify-demo
  languages: [python]
proofs:
  prove_architecture: false
  falsify:
    verify_cmd: "python3 test_strong.py"
    min_kill_rate_pct: 100
    targets:
      - id: weaken-https-to-http
        file: guard.py
        find: "https://fantia.jp/"
        replace: "http://fantia.jp/"
"#,
    )
    .unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    // Positive: strong test kills the mutant (100% kill rate)
    let strong = run_falsify(root, &spec, None, &[], 10, None, Some(30));
    assert_eq!(strong.exit_code, EXIT_PASS, "findings={:?}", strong.findings);
    assert_eq!(strong.killed, 1);
    assert_eq!(strong.survived, 0);
    assert_eq!(strong.kill_rate_pct, 100);

    // Negative (Proof-of-Life): vacuous test lets mutant survive -> FAIL
    let vacuous = run_falsify(root, &spec, Some("python3 test_vacuous.py"), &[], 10, None, Some(30));
    assert_eq!(vacuous.exit_code, EXIT_STATIC);
    assert_eq!(vacuous.survived, 1);
    assert!(vacuous
        .findings
        .iter()
        .any(|f| f.rule == "FALSIFY_MUTANT_SURVIVED"));
    // Verify live source file was never modified
    let live_src = fs::read_to_string(root.join("guard.py")).unwrap();
    assert!(live_src.contains("https://fantia.jp/"));
}

#[test]
fn prove_uses_precompiled_prelude_and_content_addressed_cache() {
    let _lock = ENV_MUTEX.get_or_init(|| Mutex::new(())).lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    if detect_lean_version_in(root).is_none() {
        return;
    }
    let cache_dir = TempDir::new().unwrap();
    let _env = EnvGuard::set(&[
        ("BIRKIN_CACHE_DIR", Some(cache_dir.path())),
        ("BIRKIN_NO_CACHE", None),
    ]);

    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/a.py"), "A = 1\n").unwrap();
    fs::write(root.join("src/b.py"), "from src.a import A\nB = A\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: cache-demo
  languages: [python]
architecture:
  layers:
    - name: core
      paths: ["src/a.py"]
      allowed_dependencies: []
    - name: app
      paths: ["src/b.py"]
      allowed_dependencies: [core]
proofs:
  prove_architecture: true
"#,
    )
    .unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    // Cold verify (--no-cache) must bypass both result and prelude caches
    let cold = run_prove_with_options(root, &spec, None, true, false);
    assert_eq!(cold.exit_code, EXIT_PASS, "cold findings={:?}", cold.findings);
    assert_eq!(cold.cache_hits, 0);
    assert!(!cold.prelude_cached);

    // Warm verify: first populates empty hermetic cache, second hits both
    let populate = run_prove_with_options(root, &spec, None, true, true);
    assert_eq!(populate.exit_code, EXIT_PASS);
    assert_eq!(populate.cache_hits, 0, "first cached run must populate fresh cache");
    let warm = run_prove_with_options(root, &spec, None, true, true);
    assert_eq!(warm.exit_code, EXIT_PASS);
    assert!(warm.cache_hits >= 1, "expected proof cache hit on second run");
    assert!(warm.prelude_cached, "expected prelude cache hit on second run");
}

#[test]
fn hermes_plugin_pre_verify_handles_dirty_cwd_and_fail_closed_exceptions() {
    let rendered = render_hermes_plugin_init_py("/usr/local/bin/birkin");
    // v0.8.3 invokes the resolved git binary instead of a bare `git` name.
    assert!(rendered.contains("[git_bin, \"-C\", str(cwd_root), \"status\", \"--porcelain\"]"));
    assert!(rendered.contains("executable git binary not found"));
    assert!(rendered.contains("git status failed"));
    assert!(rendered.contains("git status inspection failed"));
    assert!(rendered.contains("Birkin pre-complete hook failed"));
}

#[test]
fn falsify_enforces_workspace_bounds_target_baselines_and_min_kill_rate() {
    let outside = TempDir::new().unwrap();
    let outside_file = outside.path().join("external.py");
    fs::write(&outside_file, "X = (1 === 1)\n").unwrap();

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::write(root.join("app.py"), "A = 1\nB = 2\n").unwrap();
    fs::write(root.join("check_a.py"), "import app\nassert app.A == 1\n").unwrap();
    fs::write(root.join("always_fail.py"), "raise SystemExit(1)\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: falsify-bounds
  languages: [python]
proofs:
  prove_architecture: false
  falsify:
    verify_cmd: "python3 check_a.py"
    min_kill_rate_pct: 50
    targets:
      - id: kill-a
        file: app.py
        find: "A = 1"
        replace: "A = 9"
      - id: survive-b
        file: app.py
        find: "B = 2"
        replace: "B = 9"
"#,
    )
    .unwrap();

    let (mut spec, _) = load_project_spec(root, None).unwrap();
    // 1/2 killed = 50% meets min_kill_rate_pct=50 -> PASS with warning finding
    let half_ok = run_falsify(root, &spec, None, &[], 10, None, Some(30));
    assert_eq!(half_ok.exit_code, EXIT_PASS, "findings={:?}", half_ok.findings);
    assert_eq!(half_ok.kill_rate_pct, 50);
    assert!(
        half_ok
            .findings
            .iter()
            .any(|f| f.rule == "FALSIFY_MUTANT_SURVIVED" && f.severity == "warning"),
        "passing run must still report survivor warning: {:?}",
        half_ok.findings
    );
    assert!(half_ok
        .findings
        .iter()
        .all(|f| f.rule != "FALSIFY_MUTANT_SURVIVED" || f.severity == "warning"));

    // Same mutants with min_kill_rate=100 -> FAIL with error finding
    let strict_fail = run_falsify(root, &spec, None, &[], 10, Some(100), Some(30));
    assert_eq!(strict_fail.exit_code, EXIT_STATIC);
    assert!(strict_fail
        .findings
        .iter()
        .any(|f| f.rule == "FALSIFY_MUTANT_SURVIVED" && f.severity == "error"));

    // Out-of-range overrides (including max_mutants=0) rejected before execution
    assert_eq!(run_falsify(root, &spec, None, &[], 10, Some(101), Some(30)).exit_code, EXIT_TOOL_ERROR);
    assert_eq!(run_falsify(root, &spec, None, &[], 10, Some(50), Some(0)).exit_code, EXIT_TOOL_ERROR);
    assert_eq!(run_falsify(root, &spec, None, &[], 0, Some(50), Some(30)).exit_code, EXIT_TOOL_ERROR);

    // CLI --json mode returns structured JSON error on invalid overrides
    let cli_out = Command::new(env!("CARGO_BIN_EXE_birkin"))
        .args(["falsify", &root.to_string_lossy(), "--json", "--timeout", "0"])
        .output()
        .unwrap();
    assert_eq!(cli_out.status.code(), Some(EXIT_TOOL_ERROR));
    let cli_json: serde_json::Value = serde_json::from_slice(&cli_out.stdout)
        .expect("invalid override with --json must emit valid JSON on stdout");
    assert_eq!(cli_json["status"], "FAIL");
    assert_eq!(cli_json["exit_code"], EXIT_TOOL_ERROR);

    // External CLI path rejected without touching external file
    let ext = run_falsify(root, &spec, Some("python3 check_a.py"), std::slice::from_ref(&outside_file), 5, None, Some(30));
    assert_eq!(ext.exit_code, EXIT_STATIC);
    assert!(ext.findings.iter().any(|f| f.rule == "FALSIFY_TARGET_OUTSIDE_WORKSPACE"));
    assert_eq!(fs::read_to_string(&outside_file).unwrap(), "X = (1 === 1)\n");

    // Target-specific failing baseline command must fail baseline instead of counting as killed
    spec.proofs.falsify.as_mut().unwrap().targets[0].verify_cmd = Some("python3 always_fail.py".into());
    let bad_base = run_falsify(root, &spec, None, &[], 10, None, Some(30));
    assert_eq!(bad_base.exit_code, EXIT_STATIC);
    assert!(!bad_base.baseline_passed);
    assert!(bad_base.findings.iter().any(|f| f.rule == "FALSIFY_BASELINE_FAILED"));
}

#[test]
fn bindings_audit_validation_and_cache_safety_checks() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("lean")).unwrap();
    // Local path require in lakefile.toml (bare or quoted key) must conservatively disable caching
    for toml in [
        "name = \"demo\"\n[[require]]\nname = \"ext\"\npath = \"../ext\"\n",
        "name = \"demo\"\n[[require]]\nname = \"ext\"\n\"path\" = \"../ext\"\n",
        "name = \"demo\"\n[[\"require\"]]\nname = \"ext\"\n'path' = \"../ext\"\n",
    ] {
        fs::write(root.join("lean/lakefile.toml"), toml).unwrap();
        assert!(
            hash_lean_project_inputs(&root.join("lean"), &[], &[], true, true, 4096, "Lean 4.24.0")
                .is_none(),
            "quoted/bare path require must disable cache: {toml}"
        );
    }

    // Blank parity_cmd rejected by ProofsSpec::validate and treated as unbound by audit
    let mut ps = ProofsSpec::default();
    ps.lean_projects.push(LeanProjectSpec {
        name: "spec".into(),
        dir: "lean".into(),
        modules: vec![],
        theorems: vec![],
        bindings: vec![".".into()],
        parity_cmd: Some("   ".into()),
        allow_abstract: false,
    });
    assert!(ps.validate().is_err());

    // Directory binding "." must fail with PROOF_BINDING_MISSING
    let f = audit_lean_project_bindings(root, &ps.lean_projects[0], true, 5);
    assert!(f.iter().any(|x| x.rule == "PROOF_BINDING_MISSING"));

    // Hanging parity command must time out cleanly instead of hanging forever
    let slow_lp = LeanProjectSpec {
        name: "slow".into(),
        dir: "lean".into(),
        modules: vec![],
        theorems: vec![],
        bindings: vec![],
        parity_cmd: Some(
            if cfg!(windows) {
                "python3 -c __import__('time').sleep(10)"
            } else {
                "python3 -c \"import time; time.sleep(10)\""
            }
            .into(),
        ),
        allow_abstract: false,
    };
    let tf = audit_lean_project_bindings(root, &slow_lp, true, 1);
    assert!(tf.iter().any(|x| x.rule == "PROOF_PARITY_TIMEOUT:slow"));

    // Shell exiting immediately while a background helper keeps stdout open must still time out
    #[cfg(unix)]
    {
        let t_start = std::time::Instant::now();
        let bg_lp = LeanProjectSpec {
            name: "bgpipe".into(),
            dir: "lean".into(),
            modules: vec![],
            theorems: vec![],
            bindings: vec![],
            parity_cmd: Some("sleep 15 &".into()),
            allow_abstract: false,
        };
        let bf = audit_lean_project_bindings(root, &bg_lp, true, 1);
        assert!(bf.iter().any(|x| x.rule == "PROOF_PARITY_TIMEOUT:bgpipe"), "bf={bf:?}");
        assert!(
            t_start.elapsed().as_secs() < 6,
            "background-pipe timeout must not wait for 15s sleeper"
        );
    }
}

#[cfg(unix)]
#[test]
fn falsify_rejects_relocated_relative_symlink_climbing_past_repo_root() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("app.py"), "A = 1\n").unwrap();
    fs::write(root.join("check.py"), "import app\nassert app.A == 1\n").unwrap();
    // Relative symlink climbing out to `/` (derived from actual parent depth) and re-entering live repo path
    let canon_app = fs::canonicalize(root.join("app.py")).unwrap();
    let canon_sub = fs::canonicalize(root.join("sub")).unwrap();
    let depth = canon_sub.components().filter(|c| matches!(c, std::path::Component::Normal(_))).count();
    let up = vec![".."; depth].join("/");
    let escape_target = format!("{up}{}", canon_app.to_string_lossy());
    let link_path = root.join("sub/escape_link.py");
    std::os::unix::fs::symlink(&escape_target, &link_path).unwrap();
    assert_eq!(fs::canonicalize(&link_path).unwrap(), canon_app, "live symlink must resolve to canon_app");
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: symlink-escape
  languages: [python]
proofs:
  prove_architecture: false
  falsify:
    verify_cmd: "python3 check.py"
    targets:
      - id: mut-a
        file: app.py
        find: "A = 1"
        replace: "A = 9"
"#,
    )
    .unwrap();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let res = run_falsify(root, &spec, None, &[], 5, None, Some(20));
    assert_eq!(res.exit_code, EXIT_TOOL_ERROR);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule == "FALSIFY_WORKSPACE_IO_ERROR" && f.message.contains("escapes repository root")),
        "expected symlink escape rejection, got {:?}",
        res.findings
    );
}
