//! Plan-admission and end-to-end Git change-set tests for `workflow.protected_paths`.

use birkin::contracts::plan::{
    validate_plan_document_with_protected_paths,
    verify_plan_dispatch_checked_with_protected_paths,
};
use birkin::workflow_models::{PlanDocument, PlanTaskSpec, PlanVerificationSpec};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_birkin");
const VALID_TRAILER: &str = "Gate-Change-Justification: Add protected gate guard rule and verify coverage";

fn protected_globs() -> Vec<String> {
    vec![
        ".birkin/config.yaml".into(),
        "lean/spec-coverage.yaml".into(),
        ".github/workflows/**".into(),
        "tests/**/expected*.json".into(),
    ]
}

fn make_plan(allowed_paths: Vec<&str>, outcome: &str, constraints: Vec<&str>) -> PlanDocument {
    PlanDocument {
        version: 1,
        intent: "implement".into(),
        outcome: outcome.into(),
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
fn plan_validation_rejects_unjustified_protected_paths_and_admits_justified() {
    let globs = protected_globs();

    // 1. Exact protected path without trailer -> rejected with PLAN_PROTECTED_PATH naming path
    let p_missing = make_plan(vec![".birkin/config.yaml"], "Update config.", vec!["Keep minimal."]);
    let out = validate_plan_document_with_protected_paths(&p_missing, &globs);
    assert!(!out.valid);
    assert!(out
        .findings
        .iter()
        .any(|f| f.rule == "PLAN_PROTECTED_PATH" && f.message.contains(".birkin/config.yaml")));
    let (_, dispatch_ok, dispatch_errs) =
        verify_plan_dispatch_checked_with_protected_paths(&p_missing, "t1", &globs).unwrap();
    assert!(!dispatch_ok);
    assert!(dispatch_errs.iter().any(|e| e.contains(".birkin/config.yaml")));

    // 2. Protected directory with too-short trailer -> rejected naming offending directory
    let p_short = make_plan(
        vec![".github/workflows/"],
        "Adjust CI.",
        vec!["Gate-Change-Justification: too short reason"],
    );
    let out = validate_plan_document_with_protected_paths(&p_short, &globs);
    assert!(!out.valid);
    assert!(out.findings.iter().any(|f| {
        f.rule == "PLAN_PROTECTED_PATH"
            && f.message.contains(".github/workflows/")
            && f.message.contains("too short")
    }));

    // 3. Valid trailer in constraints -> admitted
    let p_ok_constraints = make_plan(
        vec!["lean/spec-coverage.yaml"],
        "Sync coverage claims.",
        vec![VALID_TRAILER],
    );
    let out = validate_plan_document_with_protected_paths(&p_ok_constraints, &globs);
    assert!(out.valid, "unexpected errors: {:?}", out.errors);
    let (_, dispatch_ok, dispatch_errs) =
        verify_plan_dispatch_checked_with_protected_paths(&p_ok_constraints, "t1", &globs).unwrap();
    assert!(dispatch_ok, "unexpected dispatch errors: {dispatch_errs:?}");

    // 4. Valid trailer in outcome -> admitted
    let outcome = format!("Update golden fixture.\n{VALID_TRAILER}");
    let p_ok_outcome = make_plan(
        vec!["tests/sub/expected_out.json"],
        &outcome,
        vec!["Keep changes minimal."],
    );
    let out = validate_plan_document_with_protected_paths(&p_ok_outcome, &globs);
    assert!(out.valid, "unexpected errors: {:?}", out.errors);

    // 5. Non-protected path without trailer -> admitted
    let p_normal = make_plan(vec!["src/lib.rs"], "Refactor helper.", vec!["No gate edits."]);
    let out = validate_plan_document_with_protected_paths(&p_normal, &globs);
    assert!(out.valid, "unexpected errors: {:?}", out.errors);
}

struct GateTestRepo {
    temp: TempDir,
    root: PathBuf,
    remote: PathBuf,
}

const TEST_CONFIG: &str = r#"version: 1
project:
  name: gate-guard-demo
  languages: [rust]
orientation:
  entry_docs: [AGENTS.md]
  required_docs: [README.md]
  verify_markdown_links: true
  require_committed_spec: true
verify:
  check_ci_parity: false
telemetry:
  enabled: false
workflow:
  enabled_contracts: [plan]
  protected_paths:
    - ".birkin/config.yaml"
    - "lean/spec-coverage.yaml"
    - ".github/workflows/**"
    - "tests/**/expected*.json"
"#;

impl GateTestRepo {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("repo");
        let remote = temp.path().join("remote.git");
        fs::create_dir_all(root.join(".birkin")).unwrap();
        fs::create_dir_all(root.join("lean")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(temp.path().join("empty.gitconfig"), "").unwrap();

        let repo = Self { temp, root, remote };
        let init_bare = repo
            .git_cmd(&["init", "-q", "--bare", repo.remote.to_str().unwrap()])
            .current_dir(repo.temp.path())
            .output()
            .unwrap();
        assert!(init_bare.status.success());

        repo.git(&["init", "-q", "-b", "main"]);
        fs::write(repo.root.join(".birkin/config.yaml"), TEST_CONFIG).unwrap();
        fs::write(repo.root.join("AGENTS.md"), "# AGENTS\n\nLast reviewed: 2026-12-30\n").unwrap();
        fs::write(repo.root.join("README.md"), "# Demo\n").unwrap();
        fs::write(repo.root.join("lean/spec-coverage.yaml"), "allowed_axioms: [propext]\n").unwrap();
        fs::write(repo.root.join("src/lib.rs"), "pub fn value() -> u32 { 1 }\n").unwrap();
        repo.git(&["add", "."]);
        repo.git(&["commit", "-qm", "initial"]);
        repo.git(&["remote", "add", "origin", repo.remote.to_str().unwrap()]);
        repo.git(&["push", "-q", "origin", "main"]);
        repo.git(&["checkout", "-qb", "feature/test-guard"]);
        repo
    }

    fn git_cmd_in(&self, dir: &std::path::Path, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        cmd.args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(dir)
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

    fn git_cmd(&self, args: &[&str]) -> Command {
        self.git_cmd_in(&self.root, args)
    }

    fn git_in(&self, dir: &std::path::Path, args: &[&str]) -> String {
        let out = self.git_cmd_in(dir, args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim_end().to_string()
    }

    fn git(&self, args: &[&str]) -> String {
        self.git_in(&self.root, args)
    }

    fn run_birkin_in(&self, dir: &std::path::Path, args: &[&str]) -> Output {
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

    fn run_birkin(&self, args: &[&str]) -> Output {
        self.run_birkin_in(&self.root, args)
    }

    fn check_json_in(&self, dir: &std::path::Path, expected_code: i32) -> Value {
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

#[test]
fn gate_guard_enforces_trailer_on_commits_deletions_working_tree_and_plan_cli() {
    let repo = GateTestRepo::new();

    // 1. Clean repo passes
    let v = repo.check_json(0);
    assert_eq!(v["status"], "PASS");

    // 2. Uncommitted edit to .birkin/config.yaml fails
    let updated_cfg = format!("{TEST_CONFIG}# harmless comment\n");
    fs::write(repo.root.join(".birkin/config.yaml"), &updated_cfg).unwrap();
    let v = repo.check_json(1);
    let finding = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "PROTECTED_PATH_MODIFIED")
        .expect("expected PROTECTED_PATH_MODIFIED finding");
    assert_eq!(finding["severity"], "error");
    assert_eq!(finding["file"], ".birkin/config.yaml");
    assert!(!finding["remediation"].as_str().unwrap_or("").is_empty());

    // 3. Committed edit without trailer fails
    repo.git(&["add", ".birkin/config.yaml"]);
    repo.git(&["commit", "-qm", "chore: edit config"]);
    let v = repo.check_json(1);
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule"] == "PROTECTED_PATH_MODIFIED" && f["file"] == ".birkin/config.yaml"));

    // 4. Amended commit with too-short trailer fails
    repo.git(&[
        "commit",
        "--amend",
        "-qm",
        "chore: edit config\n\nGate-Change-Justification: too short",
    ]);
    let v = repo.check_json(1);
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule"] == "PROTECTED_PATH_MODIFIED"
            && f["details"]["trailer_status"] == "too_short"));

    // 5. Amended commit with valid trailer passes
    repo.git(&[
        "commit",
        "--amend",
        "-qm",
        &format!("chore: edit config\n\n{VALID_TRAILER}"),
    ]);
    let v = repo.check_json(0);
    assert_eq!(v["status"], "PASS");

    // 6. Subsequent commit editing non-protected file without trailer still passes
    fs::write(repo.root.join("src/lib.rs"), "pub fn value() -> u32 { 2 }\n").unwrap();
    repo.git(&["add", "src/lib.rs"]);
    repo.git(&["commit", "-qm", "feat: bump value"]);
    let v = repo.check_json(0);
    assert_eq!(v["status"], "PASS");

    // 7. Subsequent commit deleting lean/spec-coverage.yaml without trailer fails
    repo.git(&["rm", "-q", "lean/spec-coverage.yaml"]);
    repo.git(&["commit", "-qm", "chore: remove coverage file"]);
    let v = repo.check_json(1);
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule"] == "PROTECTED_PATH_MODIFIED" && f["file"] == "lean/spec-coverage.yaml"));

    // 8. Amending deletion commit with valid trailer passes
    repo.git(&[
        "commit",
        "--amend",
        "-qm",
        &format!("chore: remove coverage file\n\n{VALID_TRAILER}"),
    ]);
    let v = repo.check_json(0);
    assert_eq!(v["status"], "PASS");

    // 9. Plan CLI rejects task touching .birkin/config.yaml without trailer and admits with trailer
    let plan_bad = repo.temp.path().join("plan-bad.json");
    let plan_good = repo.temp.path().join("plan-good.json");
    let base_plan = |constraints: Vec<&str>| {
        json!({
            "version": 1,
            "intent": "implement",
            "outcome": "Adjust protected config.",
            "non_goals": [],
            "constraints": constraints,
            "evidence": ["src/lib.rs"],
            "questions": [],
            "tasks": [{
                "id": "t1",
                "title": "Edit config",
                "context": "Demo context",
                "expected_behavior": "Updates config",
                "status": "ready",
                "depends_on": [],
                "allowed_paths": [".birkin/config.yaml"],
                "forbidden_paths": [],
                "acceptance": ["Config valid"],
                "verification": [{"method": "cargo test", "expected": "exit 0"}],
                "stop_conditions": ["Failure"],
                "owner": "impl",
                "completion_evidence": []
            }]
        })
    };
    fs::write(&plan_bad, base_plan(vec!["Stay minimal."]).to_string()).unwrap();
    fs::write(&plan_good, base_plan(vec![VALID_TRAILER]).to_string()).unwrap();

    let out_bad = repo.run_birkin(&[
        "plan",
        "verify",
        plan_bad.to_str().unwrap(),
        "--no-receipt",
        "--json",
    ]);
    assert_eq!(out_bad.status.code(), Some(1));
    let val_bad: Value = serde_json::from_slice(&out_bad.stdout).unwrap();
    assert!(val_bad["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule"] == "PLAN_PROTECTED_PATH" && f["file"] == ".birkin/config.yaml"));

    let out_good = repo.run_birkin(&[
        "plan",
        "verify",
        plan_good.to_str().unwrap(),
        "--no-receipt",
        "--json",
    ]);
    assert_eq!(out_good.status.code(), Some(0));
    let val_good: Value = serde_json::from_slice(&out_good.stdout).unwrap();
    assert_eq!(val_good["valid"], true);
}

#[test]
fn gate_guard_warns_on_shallow_clone_with_no_merge_base() {
    let repo = GateTestRepo::new();
    fs::write(repo.root.join("src/lib.rs"), "pub fn value() -> u32 { 2 }\n").unwrap();
    repo.git(&["add", "src/lib.rs"]);
    repo.git(&["commit", "-qm", "feat: first commit on branch"]);
    fs::write(repo.root.join("src/lib.rs"), "pub fn value() -> u32 { 3 }\n").unwrap();
    repo.git(&["add", "src/lib.rs"]);
    repo.git(&["commit", "-qm", "feat: second commit on branch"]);
    repo.git(&["push", "-q", "origin", "feature/test-guard"]);

    let shallow = repo.temp.path().join("shallow");
    repo.git_in(
        repo.temp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--depth",
            "1",
            "--branch",
            "feature/test-guard",
            repo.remote.to_str().unwrap(),
            shallow.to_str().unwrap(),
        ],
    );
    repo.git_in(
        &shallow,
        &[
            "fetch",
            "-q",
            "--depth",
            "1",
            "origin",
            "+refs/heads/main:refs/remotes/origin/main",
        ],
    );
    assert_eq!(
        repo.git_in(&shallow, &["rev-parse", "--is-shallow-repository"]),
        "true"
    );
    let mb = repo
        .git_cmd_in(&shallow, &["merge-base", "origin/main", "HEAD"])
        .output()
        .unwrap();
    assert!(!mb.status.success(), "expected no merge-base in shallow clone");

    let v = repo.check_json_in(&shallow, 0);
    assert_eq!(v["status"], "PASS");
    let finding = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "PROTECTED_PATH_UNCHECKED")
        .expect("expected PROTECTED_PATH_UNCHECKED warning");
    assert_eq!(finding["category"], "workflow");
    assert_eq!(finding["severity"], "warning");
    assert_eq!(finding["details"]["reason"], "shallow_clone_no_merge_base");
    let msg = finding["message"].as_str().unwrap_or("");
    assert!(msg.contains("shallow clone"), "unexpected message: {msg}");
    assert!(msg.contains("merge base"), "unexpected message: {msg}");
}

#[test]
fn gate_guard_warns_on_detached_checkout_with_no_base_ref() {
    let repo = GateTestRepo::new();
    repo.git(&["tag", "v0.1.0"]);
    repo.git(&["checkout", "-q", "--detach", "v0.1.0"]);
    repo.git(&["branch", "-D", "main"]);
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);

    let v = repo.check_json(0);
    assert_eq!(v["status"], "PASS");
    let finding = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "PROTECTED_PATH_UNCHECKED")
        .expect("expected PROTECTED_PATH_UNCHECKED warning");
    assert_eq!(finding["category"], "workflow");
    assert_eq!(finding["severity"], "warning");
    assert_eq!(finding["details"]["reason"], "no_base_ref");
    let msg = finding["message"].as_str().unwrap_or("");
    assert!(msg.contains("no base ref"), "unexpected message: {msg}");
}

#[test]
fn gate_guard_enforces_protected_paths_in_full_clone() {
    let repo = GateTestRepo::new();
    repo.git(&["push", "-q", "origin", "feature/test-guard"]);

    let full = repo.temp.path().join("full");
    repo.git_in(
        repo.temp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--branch",
            "feature/test-guard",
            repo.remote.to_str().unwrap(),
            full.to_str().unwrap(),
        ],
    );
    assert_eq!(
        repo.git_in(&full, &["rev-parse", "--is-shallow-repository"]),
        "false"
    );
    assert!(
        !repo
            .git_cmd_in(&full, &["rev-parse", "--verify", "--quiet", "refs/heads/main"])
            .output()
            .unwrap()
            .status
            .success(),
        "full clone on feature branch should not have local main"
    );
    assert!(
        repo.git_cmd_in(&full, &["merge-base", "origin/main", "HEAD"])
            .output()
            .unwrap()
            .status
            .success(),
        "full clone must resolve merge-base against origin/main"
    );

    fs::create_dir_all(full.join(".github/workflows")).unwrap();
    fs::write(full.join(".github/workflows/ci.yml"), "name: CI\n").unwrap();
    repo.git_in(&full, &["add", ".github/workflows/ci.yml"]);
    repo.git_in(&full, &["commit", "-qm", "ci: touch protected workflow"]);

    let v = repo.check_json_in(&full, 1);
    let findings = v["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| {
        f["rule"] == "PROTECTED_PATH_MODIFIED"
            && f["file"] == ".github/workflows/ci.yml"
            && f["details"]["source"] == "commit"
            && f["details"]["trailer_status"] == "missing"
    }));
    assert!(!findings
        .iter()
        .any(|f| f["rule"] == "PROTECTED_PATH_UNCHECKED"));

    repo.git_in(
        &full,
        &[
            "commit",
            "--amend",
            "-qm",
            &format!("ci: touch protected workflow\n\n{VALID_TRAILER}"),
        ],
    );
    let v = repo.check_json_in(&full, 0);
    assert_eq!(v["status"], "PASS");
    let findings = v["findings"].as_array().unwrap();
    assert!(!findings.iter().any(|f| {
        f["rule"] == "PROTECTED_PATH_MODIFIED" || f["rule"] == "PROTECTED_PATH_UNCHECKED"
    }));
}
