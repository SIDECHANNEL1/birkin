//! Proof-of-Life integration tests ensuring cached Lean project proofs
//! re-audit `spec-coverage.yaml` on every cache hit (content corruption, lost
//! theorem claims, presence->absence, and absence->presence).

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::project_models::ProjectSpec;
use birkin::proof_models::LeanProjectSpec;
use birkin::prove::audit::verify_lean_project_with_cache;
use birkin::prove::coverage::COVERAGE_FILENAME;
use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use tempfile::TempDir;

static ENV_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

struct EnvGuard {
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    fn set(vars: &[(&'static str, Option<OsString>)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for (k, v) in vars {
            saved.push((*k, env::var_os(k)));
            match v {
                Some(val) => env::set_var(k, val),
                None => env::remove_var(k),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..) {
            match prev {
                Some(v) => env::set_var(k, v),
                None => env::remove_var(k),
            }
        }
    }
}

#[cfg(unix)]
fn install_fake_lean_and_lake(bin_dir: &Path, lake_log: &Path, axiom_output: &str) {
    use std::os::unix::fs::PermissionsExt;

    let lean_path = bin_dir.join("lean");
    fs::write(&lean_path, "#!/bin/sh\necho 'Lean (version 4.24.0, fake)'\n").unwrap();
    fs::set_permissions(&lean_path, fs::Permissions::from_mode(0o755)).unwrap();

    let lake_path = bin_dir.join("lake");
    let escaped_out = axiom_output.replace('\'', "'\\''");
    let script = format!(
        "#!/bin/sh\necho \"$@\" >> '{}'\nif [ \"$1\" = \"build\" ]; then\n  exit 0\nfi\nprintf '%s\\n' '{}'\n",
        lake_log.display(),
        escaped_out
    );
    fs::write(&lake_path, script).unwrap();
    fs::set_permissions(&lake_path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(windows)]
fn install_fake_lean_and_lake(bin_dir: &Path, lake_log: &Path, axiom_output: &str) {
    let lean_path = bin_dir.join("lean.cmd");
    fs::write(&lean_path, "@echo off\r\necho Lean (version 4.24.0, fake)\r\n").unwrap();

    let lake_path = bin_dir.join("lake.cmd");
    let mut lines = String::from("@echo off\r\n");
    lines.push_str(&format!("echo %*>> \"{}\"\r\n", lake_log.display()));
    lines.push_str("if \"%1\"==\"build\" exit /b 0\r\n");
    for line in axiom_output.lines() {
        lines.push_str(&format!("echo {line}\r\n"));
    }
    fs::write(&lake_path, lines).unwrap();
}

fn prepended_path(bin_dir: &Path) -> OsString {
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(existing) = env::var_os("PATH") {
        paths.extend(env::split_paths(&existing));
    }
    env::join_paths(paths).unwrap()
}

fn make_project(root: &Path, theorem: &str) -> (LeanProjectSpec, ProjectSpec) {
    let lean_dir = root.join("lean");
    fs::create_dir_all(&lean_dir).unwrap();
    fs::write(
        lean_dir.join("lakefile.toml"),
        "name = \"demo\"\nversion = \"0.1.0\"\n\n[[lean_lib]]\nname = \"Mod\"\n",
    )
    .unwrap();
    fs::write(lean_dir.join("Mod.lean"), "theorem demo_eq : 1 = 1 := rfl\n").unwrap();

    let lp = LeanProjectSpec {
        name: "demo".into(),
        dir: "lean".into(),
        modules: vec!["Mod".into()],
        theorems: vec![theorem.into()],
        bindings: vec![],
        parity_cmd: None,
        allow_abstract: true,
    };
    let mut spec = ProjectSpec::default();
    spec.proofs.prove_architecture = false;
    spec.proofs.require_zero_sorry = true;
    spec.proofs.require_standard_axioms_only = true;
    spec.proofs.timeout_seconds = 15;
    (lp, spec)
}

fn lake_invocations(lake_log: &Path) -> usize {
    fs::read_to_string(lake_log)
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

#[test]
fn cached_proof_re_audits_broken_and_lost_claim_coverage() {
    let _lock = ENV_MUTEX.get_or_init(|| Mutex::new(())).lock().unwrap();
    let repo = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let bin = TempDir::new().unwrap();
    let log_dir = TempDir::new().unwrap();
    let lake_log = log_dir.path().join("lake.log");

    install_fake_lean_and_lake(bin.path(), &lake_log, "'T.a' depends on axioms: [propext]");
    let _env = EnvGuard::set(&[
        ("PATH", Some(prepended_path(bin.path()))),
        ("BIRKIN_CACHE_DIR", Some(cache.path().as_os_str().to_owned())),
        ("BIRKIN_NO_CACHE", None),
    ]);

    let (lp, spec) = make_project(repo.path(), "T.a");
    let cov_path = repo.path().join("lean").join(COVERAGE_FILENAME);
    let valid_cov = "allowed_axioms: [propext]\nsurfaces:\n  - name: S\n    status: proven\n    axioms: [propext]\n    theorems: [T.a]\n";
    fs::write(&cov_path, valid_cov).unwrap();

    // Cold run populates cache.
    let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
    let (code, findings, meta) =
        verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
    assert_eq!(code, EXIT_PASS, "cold findings: {findings:?}");
    assert_eq!(meta["cached"], false);
    let count_after_cold = lake_invocations(&lake_log);
    assert!(count_after_cold >= 1, "expected fake lake to run on cold pass");

    // Warm run with unchanged valid coverage hits cache without invoking lake.
    let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
    let (code, findings, meta) =
        verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
    assert_eq!(code, EXIT_PASS, "warm findings: {findings:?}");
    assert_eq!(meta["cached"], true);
    assert_eq!(lake_invocations(&lake_log), count_after_cold);

    // Corrupt coverage with an unknown key: cached run must fail closed.
    fs::write(
        &cov_path,
        "allowed_axioms: [propext]\nbogus_unknown_key: true\nsurfaces:\n  - name: S\n    status: proven\n    axioms: [propext]\n    theorems: [T.a]\n",
    )
    .unwrap();
    let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
    let (code, findings, meta) =
        verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
    assert_eq!(code, EXIT_STATIC, "expected FAIL for broken coverage, got findings: {findings:?}");
    assert_eq!(meta["status"], "FAIL");
    assert_eq!(meta["cached"], false);
    assert!(
        findings.iter().any(|f| f.rule == "PROOF_COVERAGE_INVALID"),
        "expected PROOF_COVERAGE_INVALID, got {findings:?}"
    );
    assert_eq!(lake_invocations(&lake_log), count_after_cold);

    // Valid YAML that drops the theorem claim: cached run must fail closed.
    fs::write(
        &cov_path,
        "allowed_axioms: [propext]\nsurfaces:\n  - name: S\n    status: proven\n    axioms: [propext]\n    theorems: []\n",
    )
    .unwrap();
    let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
    let (code, findings, meta) =
        verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
    assert_eq!(code, EXIT_STATIC, "expected FAIL for unclaimed theorem, got findings: {findings:?}");
    assert_eq!(meta["status"], "FAIL");
    assert!(
        findings
            .iter()
            .any(|f| f.rule == "PROOF_COVERAGE_UNCLAIMED_THEOREM" && f.message.contains("T.a")),
        "expected PROOF_COVERAGE_UNCLAIMED_THEOREM mentioning T.a, got {findings:?}"
    );
    assert_eq!(lake_invocations(&lake_log), count_after_cold);

    // Restore valid coverage: cache hit succeeds again without re-running lake.
    fs::write(&cov_path, valid_cov).unwrap();
    let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
    let (code, findings, meta) =
        verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
    assert_eq!(code, EXIT_PASS, "restored findings: {findings:?}");
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(meta["cached"], true);
    assert_eq!(lake_invocations(&lake_log), count_after_cold);
}

#[test]
fn cached_proof_re_audits_coverage_removal_and_addition() {
    let _lock = ENV_MUTEX.get_or_init(|| Mutex::new(())).lock().unwrap();

    // Case 1: presence -> absence invalidates assumed-axiom allowance.
    {
        let repo = TempDir::new().unwrap();
        let cache = TempDir::new().unwrap();
        let bin = TempDir::new().unwrap();
        let log_dir = TempDir::new().unwrap();
        let lake_log = log_dir.path().join("lake.log");

        install_fake_lean_and_lake(
            bin.path(),
            &lake_log,
            "'T.assumed' depends on axioms: [propext, customAx]",
        );
        let _env = EnvGuard::set(&[
            ("PATH", Some(prepended_path(bin.path()))),
            ("BIRKIN_CACHE_DIR", Some(cache.path().as_os_str().to_owned())),
            ("BIRKIN_NO_CACHE", None),
        ]);

        let (lp, spec) = make_project(repo.path(), "T.assumed");
        let cov_path = repo.path().join("lean").join(COVERAGE_FILENAME);
        fs::write(
            &cov_path,
            "allowed_axioms: [propext, customAx]\nsurfaces:\n  - name: A\n    status: assumed\n    reason: External oracle assumption\n    axioms: [customAx]\n    theorems: [T.assumed]\n",
        )
        .unwrap();

        let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
        let (code, findings, meta) =
            verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
        assert_eq!(code, EXIT_PASS, "cold findings: {findings:?}");
        assert_eq!(meta["cached"], false);
        let count_after_cold = lake_invocations(&lake_log);

        let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
        let (code, findings, meta) =
            verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
        assert_eq!(code, EXIT_PASS, "warm findings: {findings:?}");
        assert_eq!(meta["cached"], true);
        assert_eq!(lake_invocations(&lake_log), count_after_cold);

        // Delete coverage file: cached run falls back to STANDARD_AXIOMS and rejects customAx.
        fs::remove_file(&cov_path).unwrap();
        let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
        let (code, findings, meta) =
            verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
        assert_eq!(code, EXIT_STATIC, "expected FAIL after deleting coverage, got {findings:?}");
        assert_eq!(meta["status"], "FAIL");
        assert_eq!(meta["cached"], false);
        let forbidden = findings
            .iter()
            .find(|f| f.rule == "PROOF_FORBIDDEN_AXIOM")
            .unwrap_or_else(|| panic!("expected PROOF_FORBIDDEN_AXIOM, got {findings:?}"));
        assert!(
            forbidden.remediation.contains("PROOF_CUSTOM_AXIOM_DECL"),
            "remediation should warn about PROOF_CUSTOM_AXIOM_DECL: {}",
            forbidden.remediation
        );
        assert_eq!(lake_invocations(&lake_log), count_after_cold);
    }

    // Case 2: absence -> presence enforces newly introduced coverage file.
    {
        let repo = TempDir::new().unwrap();
        let cache = TempDir::new().unwrap();
        let bin = TempDir::new().unwrap();
        let log_dir = TempDir::new().unwrap();
        let lake_log = log_dir.path().join("lake.log");

        install_fake_lean_and_lake(bin.path(), &lake_log, "'T.std' depends on axioms: [propext]");
        let _env = EnvGuard::set(&[
            ("PATH", Some(prepended_path(bin.path()))),
            ("BIRKIN_CACHE_DIR", Some(cache.path().as_os_str().to_owned())),
            ("BIRKIN_NO_CACHE", None),
        ]);

        let (lp, spec) = make_project(repo.path(), "T.std");
        let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
        let (code, findings, meta) =
            verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
        assert_eq!(code, EXIT_PASS, "cold findings: {findings:?}");
        assert_eq!(meta["cached"], false);
        let count_after_cold = lake_invocations(&lake_log);

        let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
        let (code, findings, meta) =
            verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
        assert_eq!(code, EXIT_PASS, "warm findings: {findings:?}");
        assert_eq!(meta["cached"], true);
        assert_eq!(lake_invocations(&lake_log), count_after_cold);

        // Add coverage file that omits T.std: cached run must fail closed.
        let cov_path = repo.path().join("lean").join(COVERAGE_FILENAME);
        fs::write(
            &cov_path,
            "allowed_axioms: [propext]\nsurfaces:\n  - name: S\n    status: proven\n    axioms: [propext]\n    theorems: []\n",
        )
        .unwrap();
        let (mut ax, mut th) = (BTreeMap::new(), Vec::new());
        let (code, findings, meta) =
            verify_lean_project_with_cache(repo.path(), &lp, &spec, &mut ax, &mut th, true);
        assert_eq!(code, EXIT_STATIC, "expected FAIL after adding incomplete coverage, got {findings:?}");
        assert_eq!(meta["status"], "FAIL");
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "PROOF_COVERAGE_UNCLAIMED_THEOREM" && f.message.contains("T.std")),
            "expected PROOF_COVERAGE_UNCLAIMED_THEOREM mentioning T.std, got {findings:?}"
        );
        assert_eq!(lake_invocations(&lake_log), count_after_cold);
    }
}
