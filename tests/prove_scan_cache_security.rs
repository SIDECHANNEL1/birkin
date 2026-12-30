//! Security and fail-closed fallback tests for external `birkin prove` scan caches.

use birkin::config_utils::sha256_hex;
use birkin::project_models::{ForbiddenImportRule, LayerSpec, ProjectSpec};
use birkin::prove_scan::{
    audit_lean_project_sources_with_cache, extract_codebase_facts_with_cache_mode,
    LeanSourceAuditOptions,
};
use birkin::prove_scan_cache::{
    is_default_cache_outside_repo, resolve_prove_cache_path, ProveCacheMode,
    LEAN_AUDIT_CACHE_FILENAME, PROVE_IMPORT_CACHE_FILENAME,
};
use serde_json::json;
use std::env;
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

fn git_in(dir: &Path, empty_cfg: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Birkin Test")
        .env("GIT_COMMITTER_NAME", "Birkin Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn default_audit_opts() -> LeanSourceAuditOptions {
    LeanSourceAuditOptions {
        require_zero_sorry: true,
        require_standard_axioms_only: true,
        check_semantic_integrity: true,
        require_shadow_pairs: false,
    }
}

fn make_rust_layer_spec() -> ProjectSpec {
    let mut spec = ProjectSpec::default();
    spec.project.exclude_globs = vec![".git/**".into(), "**/.git/**".into()];
    spec.architecture.layers = vec![
        LayerSpec {
            name: "a".into(),
            paths: vec!["src/a.rs".into()],
            allowed_dependencies: vec![],
            remediation: String::new(),
        },
        LayerSpec {
            name: "b".into(),
            paths: vec!["src/b.rs".into()],
            allowed_dependencies: vec![],
            remediation: String::new(),
        },
    ];
    spec.architecture.forbidden_imports = vec![ForbiddenImportRule {
        id: "no-ureq".into(),
        from_globs: vec!["src/a.rs".into()],
        forbid_patterns: vec!["ureq*".into()],
        message: "no ureq".into(),
        remediation: "remove ureq".into(),
    }];
    spec
}

#[test]
fn refuses_in_worktree_and_symlinked_cache_paths() {
    let _lock = ENV_MUTEX.get_or_init(|| Mutex::new(())).lock().unwrap();
    let wt = TempDir::new().unwrap();
    let ext = TempDir::new().unwrap();
    let empty_cfg = ext.path().join("gitconfig");
    fs::write(&empty_cfg, "").unwrap();

    git_in(wt.path(), &empty_cfg, &["init", "-q"]);
    let sub = wt.path().join("packages/sub");
    fs::create_dir_all(sub.join("lean")).unwrap();
    fs::create_dir_all(sub.join("src")).unwrap();
    fs::create_dir_all(sub.join(".birkin/cache")).unwrap();
    fs::create_dir_all(wt.path().join("other_dir")).unwrap();

    let bad_lean = "axiom forged_cheat : False\ntheorem bad : 1 = 1 := by sorry\n";
    let bad_rs = "use crate::b::secret;\nuse ureq::get;\npub fn f() { let _ = (secret(), get(\"x\")); }\n";
    fs::write(sub.join("lean/Bad.lean"), bad_lean).unwrap();
    fs::write(sub.join("src/a.rs"), bad_rs).unwrap();
    fs::write(sub.join("src/b.rs"), "pub fn secret() -> u32 { 1 }\n").unwrap();

    // Commit forged in-tree caches attempting to suppress findings.
    let forged_audit = json!({
        "version": 1,
        "tool_version": env!("CARGO_PKG_VERSION"),
        "entries": {
            "07:lean/Bad.lean": {
                "path": "lean/Bad.lean",
                "flags": 7,
                "content_sha256": sha256_hex(bad_lean.as_bytes()),
                "findings": []
            }
        }
    });
    fs::write(
        sub.join(".birkin/cache").join(LEAN_AUDIT_CACHE_FILENAME),
        serde_json::to_string_pretty(&forged_audit).unwrap(),
    )
    .unwrap();
    let forged_imports = json!({
        "version": 1,
        "tool_version": env!("CARGO_PKG_VERSION"),
        "file_set_sha256": "0".repeat(64),
        "entries": {
            "src/a.rs": {
                "path": "src/a.rs",
                "content_sha256": sha256_hex(bad_rs.as_bytes()),
                "edges": []
            }
        }
    });
    fs::write(
        sub.join(".birkin/cache").join(PROVE_IMPORT_CACHE_FILENAME),
        serde_json::to_string_pretty(&forged_imports).unwrap(),
    )
    .unwrap();
    git_in(wt.path(), &empty_cfg, &["add", "."]);
    git_in(wt.path(), &empty_cfg, &["commit", "-q", "-m", "forged caches"]);

    // In-tree and sibling-in-worktree dirs must be refused.
    assert_eq!(
        resolve_prove_cache_path(&sub, ProveCacheMode::Dir(&sub.join(".birkin/cache")), LEAN_AUDIT_CACHE_FILENAME),
        None
    );
    assert_eq!(
        resolve_prove_cache_path(&sub, ProveCacheMode::Dir(&wt.path().join("other_dir")), PROVE_IMPORT_CACHE_FILENAME),
        None
    );

    // BIRKIN_CACHE_DIR pointing inside enclosing worktree must be refused.
    {
        let _env = EnvGuard::set(&[
            ("BIRKIN_CACHE_DIR", Some(wt.path().join("other_dir").as_os_str().to_owned())),
            ("BIRKIN_NO_CACHE", None),
        ]);
        assert!(!is_default_cache_outside_repo(&sub));
        assert_eq!(
            resolve_prove_cache_path(&sub, ProveCacheMode::Default, LEAN_AUDIT_CACHE_FILENAME),
            None
        );
    }

    // Symlinked cache file and symlinked parent directory pointing into worktree must be refused.
    #[cfg(unix)]
    {
        let sym_file = ext.path().join(LEAN_AUDIT_CACHE_FILENAME);
        std::os::unix::fs::symlink(
            sub.join(".birkin/cache").join(LEAN_AUDIT_CACHE_FILENAME),
            &sym_file,
        )
        .unwrap();
        assert_eq!(
            resolve_prove_cache_path(&sub, ProveCacheMode::Dir(ext.path()), LEAN_AUDIT_CACHE_FILENAME),
            None
        );

        let sym_dir = ext.path().join("linked_into_wt");
        std::os::unix::fs::symlink(wt.path().join("other_dir"), &sym_dir).unwrap();
        assert_eq!(
            resolve_prove_cache_path(&sub, ProveCacheMode::Dir(&sym_dir), PROVE_IMPORT_CACHE_FILENAME),
            None
        );
    }

    // Forged committed caches must never suppress real audit or import violations.
    let _env = EnvGuard::set(&[
        ("BIRKIN_CACHE_DIR", Some(ext.path().join("real-cache").as_os_str().to_owned())),
        ("BIRKIN_NO_CACHE", None),
    ]);
    assert!(is_default_cache_outside_repo(&sub));
    let lean_findings = audit_lean_project_sources_with_cache(
        &sub,
        &sub.join("lean"),
        default_audit_opts(),
        ProveCacheMode::Default,
    );
    assert!(lean_findings.iter().any(|f| f.rule == "PROOF_LEAN_SORRY"), "{lean_findings:?}");
    assert!(lean_findings.iter().any(|f| f.rule == "PROOF_CUSTOM_AXIOM_DECL"), "{lean_findings:?}");

    let spec = make_rust_layer_spec();
    let (_, _, _, _, import_findings) =
        extract_codebase_facts_with_cache_mode(&sub, &spec, ProveCacheMode::Default);
    assert!(import_findings.iter().any(|f| f.rule == "PROOF_ARCH_LAYER_VIOLATION"), "{import_findings:?}");
    assert!(import_findings.iter().any(|f| f.rule == "PROOF_FORBIDDEN_IMPORT:no-ureq"), "{import_findings:?}");
}

#[test]
fn lean_audit_cache_falls_back_on_stale_and_corrupt_entries() {
    let repo = TempDir::new().unwrap();
    let cache_dir = TempDir::new().unwrap();
    let lean_dir = repo.path().join("lean");
    fs::create_dir_all(&lean_dir).unwrap();
    let target = lean_dir.join("Main.lean");
    fs::write(&target, "theorem ok : 1 = 1 := rfl\n").unwrap();

    let opts = default_audit_opts();
    let cache_file = cache_dir.path().join(LEAN_AUDIT_CACHE_FILENAME);

    // Populate external cache on clean file.
    let clean = audit_lean_project_sources_with_cache(
        repo.path(), &lean_dir, opts, ProveCacheMode::Dir(cache_dir.path()),
    );
    assert!(clean.is_empty());
    assert!(cache_file.is_file());

    // Edit file to add sorry + axiom: stale SHA must trigger real re-audit.
    let dirty_src = "axiom cheat : False\ntheorem broken : 1 = 1 := by sorry\n";
    fs::write(&target, dirty_src).unwrap();
    let sha = sha256_hex(dirty_src.as_bytes());
    let flags = opts.flags_mask();
    let stale_hit = audit_lean_project_sources_with_cache(
        repo.path(), &lean_dir, opts, ProveCacheMode::Dir(cache_dir.path()),
    );
    assert!(stale_hit.iter().any(|f| f.rule == "PROOF_LEAN_SORRY"));
    assert!(stale_hit.iter().any(|f| f.rule == "PROOF_CUSTOM_AXIOM_DECL"));

    // Corrupt / stale / tampered payloads must all fall back to a real audit.
    let ver = env!("CARGO_PKG_VERSION");
    let bad_payloads = vec![
        "{broken".to_string(),
        format!(r#"{{"version": 999, "tool_version": "{ver}", "entries": {{}}}}"#),
        format!(r#"{{"version": 1, "tool_version": "0.0.0-old", "entries": {{"{flags:02x}:lean/Main.lean": {{"path": "lean/Main.lean", "flags": {flags}, "content_sha256": "{sha}", "findings": []}}}}}}"#),
        format!(r#"{{"version": 1, "tool_version": "{ver}", "unknown_key": true, "entries": {{}}}}"#),
        format!(r#"{{"version": 1, "tool_version": "{ver}", "entries": {{"{flags:02x}:lean/Wrong.lean": {{"path": "lean/Main.lean", "flags": {flags}, "content_sha256": "{sha}", "findings": []}}}}}}"#),
        format!(r#"{{"version": 1, "tool_version": "{ver}", "entries": {{"{flags:02x}:lean/Main.lean": {{"path": "lean/Main.lean", "flags": {flags}, "content_sha256": "not-a-sha", "findings": []}}}}}}"#),
        format!(r#"{{"version": 1, "tool_version": "{ver}", "entries": {{"{flags:02x}:lean/Main.lean": {{"path": "lean/Main.lean", "flags": {flags}, "content_sha256": "{sha}", "findings": [{{"rule": "PROOF_LEAN_SORRY", "category": "proof", "severity": "error", "file": "lean/Main.lean", "line": 0, "message": "x", "remediation": "y"}}]}}}}}}"#),
    ];
    for payload in bad_payloads {
        fs::write(&cache_file, &payload).unwrap();
        let findings = audit_lean_project_sources_with_cache(
            repo.path(), &lean_dir, opts, ProveCacheMode::Dir(cache_dir.path()),
        );
        assert!(findings.iter().any(|f| f.rule == "PROOF_LEAN_SORRY"), "payload={payload}");
        assert!(findings.iter().any(|f| f.rule == "PROOF_CUSTOM_AXIOM_DECL"), "payload={payload}");
    }
}

#[test]
fn import_cache_falls_back_on_stale_corrupt_and_new_target_file() {
    let repo = TempDir::new().unwrap();
    let cache_dir = TempDir::new().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    let a_src = "use crate::b::secret;\nuse ureq::get;\npub fn f() { let _ = (secret(), get(\"x\")); }\n";
    fs::write(repo.path().join("src/a.rs"), a_src).unwrap();

    let spec = make_rust_layer_spec();
    let cache_file = cache_dir.path().join(PROVE_IMPORT_CACHE_FILENAME);

    // Populate cache when src/b.rs does not yet exist.
    let (edges1, _, _, _, findings1) =
        extract_codebase_facts_with_cache_mode(repo.path(), &spec, ProveCacheMode::Dir(cache_dir.path()));
    assert!(edges1.is_empty());
    assert!(findings1.iter().any(|f| f.rule == "PROOF_FORBIDDEN_IMPORT:no-ureq"));
    assert!(cache_file.is_file());

    // Add src/b.rs without touching src/a.rs: file_set_sha256 must invalidate cache.
    fs::write(repo.path().join("src/b.rs"), "pub fn secret() -> u32 { 7 }\n").unwrap();
    let (edges2, _, _, _, findings2) =
        extract_codebase_facts_with_cache_mode(repo.path(), &spec, ProveCacheMode::Dir(cache_dir.path()));
    assert!(!edges2.is_empty(), "expected resolved layer edge after adding src/b.rs");
    assert!(findings2.iter().any(|f| f.rule == "PROOF_ARCH_LAYER_VIOLATION"));
    assert!(findings2.iter().any(|f| f.rule == "PROOF_FORBIDDEN_IMPORT:no-ureq"));

    // Corrupt, wrong version, stale tool_version, and invalid entry all fall back fail-closed.
    let sha = sha256_hex(a_src.as_bytes());
    let ver = env!("CARGO_PKG_VERSION");
    let zeros = "0".repeat(64);
    let bad_payloads = vec![
        "{not json".to_string(),
        format!(r#"{{"version": 999, "tool_version": "{ver}", "file_set_sha256": "{zeros}", "entries": {{}}}}"#),
        format!(r#"{{"version": 1, "tool_version": "0.0.0-old", "file_set_sha256": "{zeros}", "entries": {{}}}}"#),
        format!(r#"{{"version": 1, "tool_version": "{ver}", "file_set_sha256": "{zeros}", "entries": {{"src/a.rs": {{"path": "src/a.rs", "content_sha256": "{sha}", "edges": [{{"line": 0, "raw": "x", "resolved_path": null}}]}}}}}}"#),
    ];
    for payload in bad_payloads {
        fs::write(&cache_file, &payload).unwrap();
        let (_, _, _, _, findings) =
            extract_codebase_facts_with_cache_mode(repo.path(), &spec, ProveCacheMode::Dir(cache_dir.path()));
        assert!(findings.iter().any(|f| f.rule == "PROOF_ARCH_LAYER_VIOLATION"), "payload={payload}");
        assert!(findings.iter().any(|f| f.rule == "PROOF_FORBIDDEN_IMPORT:no-ureq"), "payload={payload}");
    }
}
