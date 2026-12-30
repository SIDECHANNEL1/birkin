//! Security tests ensuring the Rust AST parse cache stays outside Git worktrees
//! and cannot be forged by committed in-tree cache files or nested projects.

use birkin::config_utils::sha256_hex;
use birkin::ledger::repo_slug;
use birkin::project_models::load_project_spec;
use birkin::rust_ast_imports::{resolve_parse_cache_path, ParseCacheMode, RustAstParseCache};
use birkin::sensors::run_project_sensors_with_cache_mode;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_birkin");

const TEST_CONFIG: &str = r#"version: 1
project:
  name: cache-sec-fixture
  languages: [rust]
orientation:
  entry_docs: [AGENTS.md]
  required_docs: [README.md]
  verify_markdown_links: true
  require_committed_spec: true
architecture:
  layers:
    - name: core
      paths: ["src/core.rs"]
      allowed_dependencies: []
    - name: app
      paths: ["src/app.rs"]
      allowed_dependencies: ["core"]
  forbidden_imports:
    - id: no-net
      from_globs: ["src/core.rs"]
      forbid_patterns: ["ureq*"]
      message: "No HTTP client in core."
      remediation: "Remove ureq usage."
verify:
  check_ci_parity: false
telemetry:
  enabled: false
"#;

const VIOLATING_CORE_RS: &str =
    "use crate::app::helper;\nuse ureq::get;\npub fn f() { let _ = (helper(), get(\"x\")); }\n";

fn git_in(dir: &Path, empty_cfg: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "commit.gpgsign=false"])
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

fn write_project_files(project_dir: &Path) {
    fs::create_dir_all(project_dir.join(".birkin/cache")).unwrap();
    fs::create_dir_all(project_dir.join("src")).unwrap();
    fs::write(project_dir.join(".birkin/config.yaml"), TEST_CONFIG).unwrap();
    fs::write(project_dir.join("AGENTS.md"), "# AGENTS\n\nLast reviewed: 2026-12-30\n").unwrap();
    fs::write(project_dir.join("README.md"), "# Fixture\n").unwrap();
    fs::write(project_dir.join("src/app.rs"), "pub fn helper() -> u32 { 1 }\n").unwrap();
    fs::write(project_dir.join("src/core.rs"), VIOLATING_CORE_RS).unwrap();

    let forged = json!({
        "version": 1,
        "entries": {
            "src/core.rs": {
                "path": "src/core.rs",
                "content_sha256": sha256_hex(VIOLATING_CORE_RS.as_bytes()),
                "items": []
            }
        }
    });
    fs::write(
        project_dir.join(".birkin/cache/rust-ast-v1.json"),
        serde_json::to_string_pretty(&forged).unwrap(),
    )
    .unwrap();
}

fn cleanup_parse_cache(cache_path: Option<PathBuf>) {
    if let Some(p) = cache_path {
        if let Some(parent) = p.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }
}

fn assert_both_violations_in_json(val: &Value) {
    let findings = val["findings"].as_array().expect("findings array");
    assert!(
        findings.iter().any(|f| f["rule"] == "ARCH_LAYER_VIOLATION"),
        "expected ARCH_LAYER_VIOLATION in {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f["rule"] == "ARCH_FORBIDDEN_IMPORT:no-net"),
        "expected ARCH_FORBIDDEN_IMPORT:no-net in {findings:?}"
    );
}

#[test]
fn committed_forged_cache_in_repo_is_ignored_and_cannot_suppress_findings() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let empty_cfg = tmp.path().join("empty.gitconfig");
    let ext_cache = TempDir::new().unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(&empty_cfg, "").unwrap();

    git_in(&repo, &empty_cfg, &["init", "-q", "-b", "main"]);
    fs::write(repo.join(".gitignore"), ".birkin/cache/\n").unwrap();
    write_project_files(&repo);
    git_in(&repo, &empty_cfg, &["add", "."]);
    git_in(&repo, &empty_cfg, &["add", "-f", ".birkin/cache/rust-ast-v1.json"]);
    git_in(&repo, &empty_cfg, &["commit", "-qm", "commit forged parse cache"]);

    let (spec, _) = load_project_spec(&repo, None).unwrap();
    let resolved = resolve_parse_cache_path(&repo, ParseCacheMode::Default);
    assert!(
        resolved.as_ref().is_some_and(|p| !p.starts_with(&repo)),
        "cache path must be outside repo: {resolved:?}"
    );
    let (findings, _) = run_project_sensors_with_cache_mode(&repo, &spec, None, ParseCacheMode::Default);
    assert!(findings.iter().any(|f| f.rule == "ARCH_LAYER_VIOLATION"), "findings={findings:?}");
    assert!(findings.iter().any(|f| f.rule == "ARCH_FORBIDDEN_IMPORT:no-net"), "findings={findings:?}");
    cleanup_parse_cache(resolved);

    let out = Command::new(BIN)
        .args(["check", "--no-receipt", "--json"])
        .current_dir(&repo)
        .env("BIRKIN_CACHE_DIR", ext_cache.path())
        .env("GIT_CONFIG_GLOBAL", &empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("BIRKIN_PARSE_CACHE_DIR")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_both_violations_in_json(&val);
}

#[test]
fn nested_project_uses_enclosing_worktree_and_refuses_in_tree_cache() {
    let tmp = TempDir::new().unwrap();
    let wt = tmp.path().join("worktree");
    let sub = wt.join("packages/sub");
    let empty_cfg = tmp.path().join("empty.gitconfig");
    let ext_cache = TempDir::new().unwrap();
    fs::create_dir_all(&sub).unwrap();
    fs::write(&empty_cfg, "").unwrap();

    git_in(&wt, &empty_cfg, &["init", "-q", "-b", "main"]);
    write_project_files(&sub);
    assert!(!sub.join(".git").exists());
    git_in(&wt, &empty_cfg, &["add", "."]);
    git_in(&wt, &empty_cfg, &["add", "-f", "packages/sub/.birkin/cache/rust-ast-v1.json"]);
    git_in(&wt, &empty_cfg, &["commit", "-qm", "commit nested forged cache"]);

    let wt_canon = fs::canonicalize(&wt).unwrap();
    let resolved = resolve_parse_cache_path(&sub, ParseCacheMode::Default).unwrap();
    assert!(!resolved.starts_with(&wt_canon), "cache must be outside worktree: {resolved:?}");
    let expected_slug = repo_slug(&wt_canon);
    assert!(
        resolved.to_string_lossy().contains(&expected_slug),
        "expected enclosing worktree slug '{expected_slug}' in {resolved:?}"
    );

    // Explicitly refuse any cache dir inside the project or enclosing worktree.
    assert!(resolve_parse_cache_path(&sub, ParseCacheMode::Dir(&sub.join(".birkin/cache"))).is_none());
    assert!(RustAstParseCache::load(&sub, ParseCacheMode::Dir(&sub.join(".birkin/cache"))).is_none());
    let sibling = wt.join("sibling_cache");
    fs::create_dir_all(&sibling).unwrap();
    assert!(resolve_parse_cache_path(&sub, ParseCacheMode::Dir(&sibling)).is_none());

    #[cfg(unix)]
    {
        let link = tmp.path().join("link-to-in-tree-cache");
        std::os::unix::fs::symlink(sub.join(".birkin/cache"), &link).unwrap();
        assert!(resolve_parse_cache_path(&sub, ParseCacheMode::Dir(&link)).is_none());
        assert!(RustAstParseCache::load(&sub, ParseCacheMode::Dir(&link)).is_none());
    }

    let (spec, _) = load_project_spec(&sub, None).unwrap();
    let (findings, _) = run_project_sensors_with_cache_mode(&sub, &spec, None, ParseCacheMode::Default);
    assert!(findings.iter().any(|f| f.rule == "ARCH_LAYER_VIOLATION"), "findings={findings:?}");
    assert!(findings.iter().any(|f| f.rule == "ARCH_FORBIDDEN_IMPORT:no-net"), "findings={findings:?}");
    cleanup_parse_cache(Some(resolved));

    // CLI with BIRKIN_PARSE_CACHE_DIR pointing inside the worktree refuses it and still reports findings.
    let out_in_tree = Command::new(BIN)
        .args(["check", "--no-receipt", "--json"])
        .current_dir(&sub)
        .env("BIRKIN_PARSE_CACHE_DIR", sub.join(".birkin/cache"))
        .env("BIRKIN_CACHE_DIR", ext_cache.path())
        .env("GIT_CONFIG_GLOBAL", &empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .unwrap();
    assert_eq!(out_in_tree.status.code(), Some(1));
    assert_both_violations_in_json(&serde_json::from_slice(&out_in_tree.stdout).unwrap());

    // CLI without HOME/USERPROFILE/BIRKIN_CACHE_DIR falls back to temp dir outside the worktree.
    let out_no_home = Command::new(BIN)
        .args(["check", "--no-receipt", "--json"])
        .current_dir(&sub)
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .env_remove("BIRKIN_CACHE_DIR")
        .env_remove("BIRKIN_PARSE_CACHE_DIR")
        .env("GIT_CONFIG_GLOBAL", &empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .unwrap();
    assert_eq!(out_no_home.status.code(), Some(1));
    assert_both_violations_in_json(&serde_json::from_slice(&out_no_home.stdout).unwrap());
}
