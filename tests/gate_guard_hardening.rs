//! Hardening tests covering protected-path list reductions, merge net diffs,
//! synthetic PR merge commits, subdirectory projects, and intermediate-dir overlaps.

use birkin::contracts::plan::{
    validate_plan_document_with_protected_paths,
    verify_plan_dispatch_checked_with_protected_paths,
};
use birkin::workflow_models::{PlanDocument, PlanTaskSpec, PlanVerificationSpec};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_birkin");
const VALID_TRAILER: &str =
    "Gate-Change-Justification: Approve intentional protected gate configuration change";
const BASE_GLOBS: &[&str] = &[
    ".birkin/config.yaml",
    "lean/spec-coverage.yaml",
    ".github/workflows/**",
    "tests/**/expected*.json",
];

fn make_config(protected: Option<&[&str]>) -> String {
    let mut cfg = String::from(
        "version: 1\n\
         project:\n\
         \x20 name: gate-hardening\n\
         \x20 languages: [rust]\n\
         orientation:\n\
         \x20 entry_docs: [AGENTS.md]\n\
         \x20 required_docs: [README.md]\n\
         \x20 verify_markdown_links: true\n\
         \x20 require_committed_spec: true\n\
         verify:\n\
         \x20 check_ci_parity: false\n\
         telemetry:\n\
         \x20 enabled: false\n\
         workflow:\n\
         \x20 enabled_contracts: [plan]\n",
    );
    match protected {
        None => {}
        Some([]) => cfg.push_str("  protected_paths: []\n"),
        Some(globs) => {
            cfg.push_str("  protected_paths:\n");
            for g in globs {
                cfg.push_str(&format!("    - \"{g}\"\n"));
            }
        }
    }
    cfg
}

struct HardeningRepo {
    temp: TempDir,
    root: PathBuf,
    remote: PathBuf,
}

impl HardeningRepo {
    fn new(config: &str, subdir: Option<&str>) -> Self {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("repo");
        let remote = temp.path().join("remote.git");
        let project_dir = subdir.map_or_else(|| root.clone(), |s| root.join(s));
        for sub in [".birkin", "lean", "src", ".github/workflows"] {
            fs::create_dir_all(project_dir.join(sub)).unwrap();
        }
        fs::write(temp.path().join("empty.gitconfig"), "").unwrap();

        let repo = Self { temp, root, remote };
        let init_bare = repo
            .git_cmd(&["init", "-q", "--bare", repo.remote.to_str().unwrap()])
            .current_dir(repo.temp.path())
            .output()
            .unwrap();
        assert!(init_bare.status.success());

        repo.git(&["init", "-q", "-b", "main"]);
        fs::write(project_dir.join(".birkin/config.yaml"), config).unwrap();
        fs::write(
            project_dir.join("AGENTS.md"),
            "# AGENTS\n\nLast reviewed: 2026-12-30\n",
        )
        .unwrap();
        fs::write(project_dir.join("README.md"), "# Demo\n").unwrap();
        fs::write(project_dir.join("lean/spec-coverage.yaml"), "allowed_axioms: [propext]\n")
            .unwrap();
        fs::write(project_dir.join(".github/workflows/ci.yml"), "name: CI\non: [push]\n").unwrap();
        fs::write(project_dir.join("src/lib.rs"), "pub fn value() -> u32 { 1 }\n").unwrap();
        repo.git(&["add", "."]);
        repo.git(&["commit", "-qm", "initial"]);
        repo.git(&["remote", "add", "origin", repo.remote.to_str().unwrap()]);
        repo.git(&["push", "-q", "origin", "main"]);
        repo
    }

    fn git_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        cmd.args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(&self.root)
            .env("GIT_CONFIG_GLOBAL", self.temp.path().join("empty.gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "Birkin Test")
            .env("GIT_COMMITTER_NAME", "Birkin Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE");
        cmd
    }

    fn git(&self, args: &[&str]) -> String {
        let out = self.git_cmd(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim_end().to_string()
    }

    fn run_birkin_in(&self, dir: &Path, args: &[&str]) -> Output {
        Command::new(BIN)
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", self.temp.path().join("empty.gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .unwrap()
    }

    fn check_json_in(&self, dir: &Path, expected_code: i32) -> Value {
        let out = self.run_birkin_in(dir, &["check", "--no-receipt", "--json"]);
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code, expected_code, "stdout={stdout}\nstderr={stderr}");
        serde_json::from_str(&stdout).unwrap()
    }

    fn check_json(&self, expected_code: i32) -> Value {
        self.check_json_in(&self.root, expected_code)
    }
}

fn make_plan(allowed_paths: Vec<&str>, constraints: Vec<&str>) -> PlanDocument {
    PlanDocument {
        version: 1,
        intent: "implement".into(),
        outcome: "Update tests.".into(),
        non_goals: vec![],
        constraints: constraints.into_iter().map(String::from).collect(),
        evidence: vec!["src/lib.rs".into()],
        questions: vec![],
        tasks: vec![PlanTaskSpec {
            id: "t1".into(),
            title: "Task 1".into(),
            context: "Test context.".into(),
            expected_behavior: "Expected behavior.".into(),
            status: "ready".into(),
            depends_on: vec![],
            allowed_paths: allowed_paths.into_iter().map(String::from).collect(),
            forbidden_paths: vec![],
            verification_output_paths: vec![],
            checkout_root: None,
            acceptance: vec!["Checks pass.".into()],
            verification: vec![PlanVerificationSpec {
                method: "cargo test".into(),
                expected: "exit 0".into(),
            }],
            stop_conditions: vec!["Unexpected failure.".into()],
            owner: "implementation".into(),
            completion_evidence: vec![],
        }],
    }
}

#[test]
fn protected_paths_reduction_and_emptying_fails_closed_unless_justified() {
    let base_cfg = make_config(Some(BASE_GLOBS));
    let three_cfg = make_config(Some(&[
        ".birkin/config.yaml",
        "lean/spec-coverage.yaml",
        "tests/**/expected*.json",
    ]));
    let two_cfg = make_config(Some(&[".birkin/config.yaml", "lean/spec-coverage.yaml"]));
    let repo = HardeningRepo::new(&base_cfg, None);
    repo.git(&["checkout", "-qb", "feature/reduce"]);

    // 1. Removing the key entirely without trailer -> PROTECTED_PATHS_REDUCED naming all 4 globs
    fs::write(repo.root.join(".birkin/config.yaml"), make_config(None)).unwrap();
    repo.git(&["add", ".birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: drop protected_paths"]);
    let v = repo.check_json(1);
    let reduced = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "PROTECTED_PATHS_REDUCED")
        .expect("expected PROTECTED_PATHS_REDUCED when key removed");
    let msg = reduced["message"].as_str().unwrap_or("");
    for glob in BASE_GLOBS {
        assert!(msg.contains(glob), "missing {glob} in message: {msg}");
    }

    // 2. Setting protected_paths: [] without trailer -> PROTECTED_PATHS_REDUCED
    fs::write(repo.root.join(".birkin/config.yaml"), make_config(Some(&[]))).unwrap();
    repo.git(&["add", ".birkin/config.yaml"]);
    repo.git(&["commit", "--amend", "-qm", "chore: empty protected_paths"]);
    let v = repo.check_json(1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "PROTECTED_PATHS_REDUCED"));

    // 3. Removing a single glob without trailer -> PROTECTED_PATHS_REDUCED naming it
    fs::write(repo.root.join(".birkin/config.yaml"), &three_cfg).unwrap();
    repo.git(&["add", ".birkin/config.yaml"]);
    repo.git(&["commit", "--amend", "-qm", "chore: drop workflows glob"]);
    let v = repo.check_json(1);
    let reduced = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "PROTECTED_PATHS_REDUCED")
        .expect("expected PROTECTED_PATHS_REDUCED for single glob removal");
    assert!(reduced["message"].as_str().unwrap_or("").contains(".github/workflows/**"));

    // 4. Earlier justified edit to config.yaml must NOT justify a later unjustified removal
    repo.git(&["reset", "-q", "--hard", "origin/main"]);
    fs::write(repo.root.join(".birkin/config.yaml"), format!("{base_cfg}# comment\n")).unwrap();
    repo.git(&["add", ".birkin/config.yaml"]);
    repo.git(&["commit", "-qm", &format!("chore: comment config\n\n{VALID_TRAILER}")]);
    fs::write(repo.root.join(".birkin/config.yaml"), &three_cfg).unwrap();
    repo.git(&["add", ".birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: quietly drop workflows glob"]);
    let v = repo.check_json(1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "PROTECTED_PATHS_REDUCED"));

    // 5. Amending the reducing commit with a valid trailer -> PASS
    repo.git(&["commit", "--amend", "-qm", &format!("chore: drop workflows glob\n\n{VALID_TRAILER}")]);
    assert_eq!(repo.check_json(0)["status"], "PASS");

    // 6. Uncommitted working-tree removal of a remaining glob -> PROTECTED_PATHS_REDUCED
    fs::write(repo.root.join(".birkin/config.yaml"), &two_cfg).unwrap();
    let v = repo.check_json(1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["rule"] == "PROTECTED_PATHS_REDUCED"
            && f["details"]["source"] == "working_tree"
            && f["message"].as_str().unwrap_or("").contains("tests/**/expected*.json")
    }));

    // 7. Repo that never had workflow.protected_paths stays a clean no-op
    let noop_repo = HardeningRepo::new(&make_config(None), None);
    let v = noop_repo.check_json(0);
    assert_eq!(v["status"], "PASS");
    assert!(!v["findings"].as_array().unwrap().iter().any(|f| {
        f["rule"] == "PROTECTED_PATHS_REDUCED" || f["rule"] == "PROTECTED_PATH_UNCHECKED"
    }));
}

#[test]
fn merge_ours_reverting_protected_change_is_caught_by_net_diff() {
    let repo = HardeningRepo::new(&make_config(Some(BASE_GLOBS)), None);
    repo.git(&["checkout", "-qb", "feature/ours-revert"]);

    repo.git(&["checkout", "-q", "main"]);
    fs::write(repo.root.join(".github/workflows/ci.yml"), "name: CI\non: [push, pull_request]\n")
        .unwrap();
    repo.git(&["add", ".github/workflows/ci.yml"]);
    repo.git(&["commit", "-qm", "ci: trigger on pull_request"]);
    repo.git(&["push", "-q", "origin", "main"]);

    // Unrelated commit with a valid trailer plus -s ours merge must not hide the revert
    repo.git(&["checkout", "-q", "feature/ours-revert"]);
    fs::write(repo.root.join("src/lib.rs"), "pub fn value() -> u32 { 42 }\n").unwrap();
    repo.git(&["add", "src/lib.rs"]);
    repo.git(&["commit", "-qm", &format!("feat: unrelated change\n\n{VALID_TRAILER}")]);
    repo.git(&["merge", "-s", "ours", "-qm", "Merge origin/main (ours)", "origin/main"]);

    assert_eq!(repo.git(&["diff-tree", "--no-commit-id", "--name-only", "-r", "-c", "HEAD"]), "");
    assert_eq!(
        repo.git(&["diff", "--name-only", "origin/main..HEAD"]),
        ".github/workflows/ci.yml\nsrc/lib.rs"
    );
    let v = repo.check_json(1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["rule"] == "PROTECTED_PATH_MODIFIED"
            && f["file"] == ".github/workflows/ci.yml"
            && f["details"]["source"] == "net_diff"
    }));
}

#[test]
fn synthetic_pr_merge_commit_without_trailer_passes_when_legitimate_and_fails_when_unjustified() {
    let base_cfg = make_config(Some(BASE_GLOBS));
    // Case A: Both main and PR edit .birkin/config.yaml; PR commit has valid trailer; merge has none
    let repo = HardeningRepo::new(&base_cfg, None);
    repo.git(&["checkout", "-qb", "feature/pr-config"]);
    fs::write(repo.root.join(".birkin/config.yaml"), format!("{base_cfg}# PR comment line\n"))
        .unwrap();
    repo.git(&["add", ".birkin/config.yaml"]);
    repo.git(&["commit", "-qm", &format!("chore: document config in PR\n\n{VALID_TRAILER}")]);

    repo.git(&["checkout", "-q", "main"]);
    fs::write(repo.root.join(".birkin/config.yaml"), format!("# Main header comment\n{base_cfg}"))
        .unwrap();
    repo.git(&["add", ".birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: header comment on main"]);
    repo.git(&["push", "-q", "origin", "main"]);

    repo.git(&["checkout", "-q", "--detach", "origin/main"]);
    repo.git(&["merge", "--no-ff", "-qm", "Merge pull request #99 from test/feature", "feature/pr-config"]);
    assert_eq!(
        repo.git(&["diff-tree", "--no-commit-id", "--name-only", "-r", "-c", "HEAD"]),
        ".birkin/config.yaml"
    );
    assert_eq!(repo.check_json(0)["status"], "PASS");

    // Case B: PR touches only src/lib.rs while main touched .github/workflows/ci.yml
    let repo_b = HardeningRepo::new(&base_cfg, None);
    repo_b.git(&["checkout", "-qb", "feature/pr-src"]);
    fs::write(repo_b.root.join("src/lib.rs"), "pub fn value() -> u32 { 2 }\n").unwrap();
    repo_b.git(&["add", "src/lib.rs"]);
    repo_b.git(&["commit", "-qm", "feat: update value"]);
    repo_b.git(&["checkout", "-q", "main"]);
    fs::write(repo_b.root.join(".github/workflows/ci.yml"), "name: CI\non: [push, workflow_dispatch]\n")
        .unwrap();
    repo_b.git(&["add", ".github/workflows/ci.yml"]);
    repo_b.git(&["commit", "-qm", "ci: add workflow_dispatch"]);
    repo_b.git(&["push", "-q", "origin", "main"]);
    repo_b.git(&["checkout", "-q", "--detach", "origin/main"]);
    repo_b.git(&["merge", "--no-ff", "-qm", "Merge pull request #100 from test/src", "feature/pr-src"]);
    assert_eq!(repo_b.check_json(0)["status"], "PASS");

    // Case C: PR genuinely edits .github/workflows/ci.yml without trailer; merge commit has none
    let repo_c = HardeningRepo::new(&base_cfg, None);
    repo_c.git(&["checkout", "-qb", "feature/pr-unjustified"]);
    fs::write(repo_c.root.join(".github/workflows/ci.yml"), "name: CI\non: []\n").unwrap();
    repo_c.git(&["add", ".github/workflows/ci.yml"]);
    repo_c.git(&["commit", "-qm", "ci: disable triggers"]);
    repo_c.git(&["checkout", "-q", "--detach", "origin/main"]);
    repo_c.git(&["merge", "--no-ff", "-qm", "Merge pull request #101 from test/bad", "feature/pr-unjustified"]);
    let v = repo_c.check_json(1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["rule"] == "PROTECTED_PATH_MODIFIED" && f["file"] == ".github/workflows/ci.yml"
    }));
}

#[test]
fn subdir_project_strips_git_prefix_and_ignores_external_paths() {
    let base_cfg = make_config(Some(BASE_GLOBS));
    let repo = HardeningRepo::new(&base_cfg, Some("pkg"));
    let pkg_dir = repo.root.join("pkg");
    let other_dir = repo.root.join("other/.birkin");
    fs::create_dir_all(&other_dir).unwrap();
    fs::write(other_dir.join("config.yaml"), "external: 1\n").unwrap();
    repo.git(&["add", "other/.birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: add external config"]);
    repo.git(&["push", "-q", "origin", "main"]);
    repo.git(&["checkout", "-qb", "feature/subdir"]);

    // 1. External .birkin/config.yaml committed and dirty is ignored by pkg/
    fs::write(other_dir.join("config.yaml"), "external: 2\n").unwrap();
    repo.git(&["add", "other/.birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: update external config"]);
    fs::write(other_dir.join("config.yaml"), "external: 3\n").unwrap();
    assert_eq!(repo.check_json_in(&pkg_dir, 0)["status"], "PASS");

    // 2. Dirty edit inside pkg/.birkin/config.yaml fails with project-relative path
    fs::write(pkg_dir.join(".birkin/config.yaml"), format!("{base_cfg}# subdir edit\n")).unwrap();
    let v = repo.check_json_in(&pkg_dir, 1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["rule"] == "PROTECTED_PATH_MODIFIED"
            && f["file"] == ".birkin/config.yaml"
            && f["details"]["source"] == "working_tree"
    }));

    // 3. Commit without trailer fails with project-relative path
    repo.git(&["add", "pkg/.birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: edit pkg config"]);
    let v = repo.check_json_in(&pkg_dir, 1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["rule"] == "PROTECTED_PATH_MODIFIED"
            && f["file"] == ".birkin/config.yaml"
            && f["details"]["source"] == "commit"
    }));

    // 4. Amend with valid trailer passes
    repo.git(&["commit", "--amend", "-qm", &format!("chore: edit pkg config\n\n{VALID_TRAILER}")]);
    assert_eq!(repo.check_json_in(&pkg_dir, 0)["status"], "PASS");

    // 5. Emptying protected_paths inside pkg/.birkin/config.yaml without trailer fails
    fs::write(pkg_dir.join(".birkin/config.yaml"), make_config(None)).unwrap();
    repo.git(&["add", "pkg/.birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: empty pkg protected_paths"]);
    let v = repo.check_json_in(&pkg_dir, 1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "PROTECTED_PATHS_REDUCED"));
}

#[test]
fn plan_allowed_paths_detects_intermediate_directory_overlap() {
    let globs = vec!["tests/*/fixtures/expected*.json".to_string()];
    let p_bad = make_plan(vec!["tests/unit/"], vec!["Keep minimal."]);
    let out = validate_plan_document_with_protected_paths(&p_bad, &globs);
    assert!(!out.valid);
    assert!(out
        .findings
        .iter()
        .any(|f| f.rule == "PLAN_PROTECTED_PATH" && f.message.contains("tests/unit/")));
    let (_, dispatch_ok, dispatch_errs) =
        verify_plan_dispatch_checked_with_protected_paths(&p_bad, "t1", &globs).unwrap();
    assert!(!dispatch_ok);
    assert!(dispatch_errs.iter().any(|e| e.contains("tests/unit/")));

    assert!(validate_plan_document_with_protected_paths(&make_plan(vec!["tests/unit/"], vec![VALID_TRAILER]), &globs).valid);
    assert!(validate_plan_document_with_protected_paths(&make_plan(vec!["src/unit/"], vec!["Keep minimal."]), &globs).valid);

    let globs_rec = vec!["tests/*/fixtures/**/expected*.json".to_string()];
    assert!(!validate_plan_document_with_protected_paths(&make_plan(vec!["tests/unit/"], vec!["Keep minimal."]), &globs_rec).valid);
    assert!(validate_plan_document_with_protected_paths(&make_plan(vec!["tests/unit/other/"], vec!["Keep minimal."]), &globs_rec).valid);

    let globs_sib = vec!["tests/unit_extra/expected.json".to_string()];
    assert!(validate_plan_document_with_protected_paths(&make_plan(vec!["tests/unit/"], vec!["Keep minimal."]), &globs_sib).valid);
}

#[test]
fn subdir_project_enforces_protected_paths_with_diff_relative_enabled() {
    let base_cfg = make_config(Some(BASE_GLOBS));
    let repo = HardeningRepo::new(&base_cfg, Some("pkg"));
    repo.git(&["config", "diff.relative", "true"]);
    let pkg_dir = repo.root.join("pkg");
    let other_dir = repo.root.join("other/.birkin");
    fs::create_dir_all(&other_dir).unwrap();
    fs::write(other_dir.join("config.yaml"), "external: 1\n").unwrap();
    repo.git(&["add", "other/.birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: add external config"]);
    repo.git(&["push", "-q", "origin", "main"]);
    repo.git(&["checkout", "-qb", "feature/subdir-relative"]);

    // 1. External .birkin/config.yaml changes remain ignored in pkg/.
    fs::write(other_dir.join("config.yaml"), "external: 2\n").unwrap();
    repo.git(&["add", "other/.birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: update external config"]);
    assert_eq!(repo.check_json_in(&pkg_dir, 0)["status"], "PASS");

    // 2. Committed edit inside pkg/.birkin/config.yaml without trailer is caught via --no-relative log.
    fs::write(pkg_dir.join(".birkin/config.yaml"), format!("{base_cfg}# subdir relative edit\n")).unwrap();
    repo.git(&["add", "pkg/.birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: edit pkg config"]);
    let v = repo.check_json_in(&pkg_dir, 1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["rule"] == "PROTECTED_PATH_MODIFIED"
            && f["file"] == ".birkin/config.yaml"
            && f["details"]["source"] == "commit"
    }));

    // 3. Amending with a valid trailer passes.
    repo.git(&["commit", "--amend", "-qm", &format!("chore: edit pkg config\n\n{VALID_TRAILER}")]);
    assert_eq!(repo.check_json_in(&pkg_dir, 0)["status"], "PASS");

    // 4. Net-diff revert via merge -s ours is caught via --no-relative diff.
    repo.git(&["checkout", "-q", "main"]);
    fs::write(pkg_dir.join(".github/workflows/ci.yml"), "name: CI\non: [push, pull_request]\n").unwrap();
    repo.git(&["add", "pkg/.github/workflows/ci.yml"]);
    repo.git(&["commit", "-qm", "ci: trigger on pull_request in pkg"]);
    repo.git(&["push", "-q", "origin", "main"]);

    repo.git(&["checkout", "-q", "feature/subdir-relative"]);
    fs::write(pkg_dir.join("src/lib.rs"), "pub fn value() -> u32 { 42 }\n").unwrap();
    repo.git(&["add", "pkg/src/lib.rs"]);
    repo.git(&["commit", "-qm", &format!("feat: unrelated pkg change\n\n{VALID_TRAILER}")]);
    repo.git(&["merge", "-s", "ours", "-qm", "Merge origin/main (ours)", "origin/main"]);

    let v = repo.check_json_in(&pkg_dir, 1);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["rule"] == "PROTECTED_PATH_MODIFIED"
            && f["file"] == ".github/workflows/ci.yml"
            && f["details"]["source"] == "net_diff"
    }));
}
