//! Integration tests for fail-closed agent-loop enforcement gates:
//! 1. Uninitialized Git repo edit guard (`PRETOOL_UNINITIALIZED_BIRKIN_REPO`)
//! 2. Parent orchestration breadth guard (`PRETOOL_ORCHESTRATION_REQUIRED`)
//! 3. Global UI anti-slop and native dialog guards (pre-tool + repo audit)
//! 4. Global backend production-floor guards (pre-tool + repo audit)
//! 5. Post-edit, pre-complete, and pre-tool CLI hooks on unspecced Git repos
//! 6. Static policy admission (`verify_static_with_plugins` / `check_loop_enforcement_static`)
//! 7. Rendered Hermes plugin syntax check and delegation marker interop with Rust guards

use birkin::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use birkin::sidechannel::hermes_plugin::{render_hermes_plugin_init_py, render_hermes_plugin_yaml};
use birkin::loop_enforcement::{
    audit_global_backend_floor_repo, audit_global_ui_anti_slop_repo,
    check_global_backend_floor_edit, check_global_ui_anti_slop_edit,
    check_loop_enforcement_static, check_orchestration_gate, check_uninitialized_repo_edit,
    sha256_prefix16,
};
use birkin::models::RuntimePolicy;
use birkin::pre_tool_guard::{evaluate_pre_tool_call_with_runtime_policy, PreToolDecision};
use birkin::project_models::ProjectSpec;
use birkin::static_check::verify_static_with_plugins;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn enabled_loop_policy() -> RuntimePolicy {
    let mut policy = RuntimePolicy::default();
    policy.loop_enforcement.enforce_loop_gates = true;
    policy
}

fn make_git_repo(root: &Path, initialized: bool) {
    fs::create_dir_all(root.join(".git")).unwrap();
    if initialized {
        fs::create_dir_all(root.join(".birkin")).unwrap();
        fs::write(root.join(".birkin/config.yaml"), "version: 1\nproject:\n  name: demo\n  languages: [rust]\n").unwrap();
    }
}

fn write_args(path: &Path, content: &str) -> Value { json!({ "path": path.to_string_lossy().into_owned(), "content": content }) }

fn eval_write(path: &Path, content: &str, sid: Option<&str>, state_dir: &Path, policy: &RuntimePolicy) -> PreToolDecision {
    evaluate_pre_tool_call_with_runtime_policy("write_file", &write_args(path, content), sid, Some(state_dir), policy, false)
}

fn write_temp_policy_yaml(dir: &Path) -> PathBuf {
    let path = dir.join("birkin-policy.yaml");
    fs::write(&path, "version: 1\nui_philosophy:\n  enforce_global_ui_philosophy: true\n  forbid_ai_slop_ui: true\n  forbid_native_dialogs: true\nloop_enforcement:\n  enforce_loop_gates: true\n  require_birkin_spec_on_edit: true\n  enforce_orchestration_gate: true\n  max_inline_edit_files: 3\n  max_inline_subsystems: 2\n  enforce_global_backend_floor: true\n  require_plugin_loop_hooks: true\n").unwrap();
    path
}

fn minimal_valid_hermes_cfg() -> Value {
    json!({
        "model": { "provider": "custom", "default": "group/demo", "base_url": "http://127.0.0.1:3425/v1" },
        "providers": { "custom": { "base_url": "http://127.0.0.1:3425/v1", "api_key": "test-key", "models": { "group/demo": { "context_length": 128000 } } } },
        "fallback_providers": [], "compression": { "enabled": true, "threshold": 0.75, "target_ratio": 0.50 }
    })
}

fn assert_contains_all(haystack: &str, needles: &[&str], label: &str) {
    for needle in needles { assert!(haystack.contains(needle), "expected `{needle}` in {label}, got:\n{haystack}"); }
}

#[test]
fn uninitialized_repo_gate_blocks_production_edits_and_allows_bootstrap_or_initialized() {
    let tmp = TempDir::new().unwrap();
    let (unspecced, initialized, state_dir) = (
        tmp.path().join("unspecced"),
        tmp.path().join("initialized"),
        tmp.path().join("state"),
    );
    make_git_repo(&unspecced, false);
    make_git_repo(&initialized, true);
    let policy = enabled_loop_policy();

    // Negative: editing production code in an unspecced Git repo blocks.
    let prod = unspecced.join("src/app.rs");
    let direct = check_uninitialized_repo_edit(&prod, &policy.loop_enforcement)
        .expect("expected PRETOOL_UNINITIALIZED_BIRKIN_REPO");
    assert_eq!(direct.rule, "PRETOOL_UNINITIALIZED_BIRKIN_REPO");

    let blocked = eval_write(&prod, "pub fn answer() -> u32 { 42 }\n", Some("parent-uninit"), &state_dir, &policy);
    assert!(blocked.is_blocked());
    assert_eq!(blocked.rule.as_deref(), Some("PRETOOL_UNINITIALIZED_BIRKIN_REPO"));

    // Positive: bootstrap, plan, and orientation files remain editable in unspecced repos.
    for rel in [".birkin/config.yaml", "plans/demo/plan.json", "AGENTS.md"] {
        let d = eval_write(&unspecced.join(rel), "version: 1\n", Some("parent-uninit"), &state_dir, &policy);
        assert!(!d.is_blocked(), "expected `{rel}` allowed, got {d:?}");
    }

    // Positive: production edit inside an initialized Git repo is allowed.
    let ok = eval_write(&initialized.join("src/app.rs"), "pub fn answer() -> u32 { 42 }\n", Some("parent-uninit"), &state_dir, &policy);
    assert!(!ok.is_blocked(), "expected initialized repo edit allowed, got {ok:?}");
}

#[test]
fn orchestration_gate_enforces_file_and_subsystem_budgets_with_exemptions() {
    let tmp = TempDir::new().unwrap();
    let (repo, state_dir) = (tmp.path().join("repo"), tmp.path().join("state"));
    make_git_repo(&repo, true);

    let mut policy = enabled_loop_policy();
    policy.loop_enforcement.max_inline_edit_files = 3;
    policy.loop_enforcement.max_inline_subsystems = 2;

    // Negative (file budget): first 3 production files allowed; 4th file blocks.
    for rel in ["src/a.rs", "src/b.rs", "src/c.rs"] {
        let d = eval_write(&repo.join(rel), "pub fn ok() {}\n", Some("parent-files"), &state_dir, &policy);
        assert!(!d.is_blocked(), "expected `{rel}` allowed, got {d:?}");
    }
    let fourth = eval_write(&repo.join("src/d.rs"), "pub fn extra() {}\n", Some("parent-files"), &state_dir, &policy);
    assert!(fourth.is_blocked());
    assert_eq!(fourth.rule.as_deref(), Some("PRETOOL_ORCHESTRATION_REQUIRED"));

    // Negative (subsystem budget): 2nd distinct production subsystem blocks.
    assert!(!eval_write(&repo.join("src/auth/login.rs"), "pub fn login() {}\n", Some("parent-subs"), &state_dir, &policy).is_blocked());
    let second_sub = eval_write(&repo.join("src/billing/charge.rs"), "pub fn charge() {}\n", Some("parent-subs"), &state_dir, &policy);
    assert!(second_sub.is_blocked());
    assert_eq!(second_sub.rule.as_deref(), Some("PRETOOL_ORCHESTRATION_REQUIRED"));

    // Positive: single production subsystem paired with tests/ stays allowed.
    for rel in ["src/auth/login.rs", "tests/auth_test.rs"] {
        let d = eval_write(&repo.join(rel), "pub fn tested() {}\n", Some("parent-tdd"), &state_dir, &policy);
        assert!(!d.is_blocked(), "expected TDD pair `{rel}` allowed, got {d:?}");
    }

    // Positive: subagent sessions are exempt across files and subsystems.
    for sid in ["subagent-worker-1", "sa-0-abcdef12"] {
        for rel in ["src/auth/login.rs", "src/billing/charge.rs", "src/a.rs", "src/b.rs"] {
            let b = check_orchestration_gate(&repo.join(rel), Some(sid), Some(&state_dir), &policy.loop_enforcement);
            assert!(b.is_none(), "expected subagent `{sid}` allowed on `{rel}`, got {b:?}");
        }
    }

    // Positive: delegation marker file unblocks cross-subsystem edits for that parent session.
    let delegated_sid = "parent-with-marker";
    fs::create_dir_all(&state_dir).unwrap();
    let marker = state_dir.join(format!("birkin-loop-orch-{}.json", sha256_prefix16(delegated_sid)));
    fs::write(&marker, r#"{"delegated": true, "tool": "delegate_task"}"#).unwrap();
    for rel in ["src/auth/login.rs", "src/billing/charge.rs"] {
        let b = check_orchestration_gate(&repo.join(rel), Some(delegated_sid), Some(&state_dir), &policy.loop_enforcement);
        assert!(b.is_none(), "expected delegation marker to allow `{rel}`, got {b:?}");
    }

    // Positive: repo containing plans/feat/plan.json unblocks parent multi-subsystem edits.
    let planned_repo = tmp.path().join("planned");
    make_git_repo(&planned_repo, true);
    fs::create_dir_all(planned_repo.join("plans/feat")).unwrap();
    fs::write(planned_repo.join("plans/feat/plan.json"), r#"{"version":1}"#).unwrap();
    for rel in ["src/auth/login.rs", "src/billing/charge.rs", "src/a.rs", "src/b.rs"] {
        let b = check_orchestration_gate(&planned_repo.join(rel), Some("parent-planned"), Some(&state_dir), &policy.loop_enforcement);
        assert!(b.is_none(), "expected plan.json to allow `{rel}`, got {b:?}");
    }
}

#[test]
fn global_ui_anti_slop_blocks_slop_and_allows_valid_components() {
    let policy = enabled_loop_policy();
    let ui = &policy.ui_philosophy;

    // Negative pre-tool checks: circle status dots, neon gradient buttons, native dialogs.
    for (file, content, expected_rule) in [
        ("src/Status.svelte", r#"<span class="w-2 h-2 rounded-full bg-emerald-500"></span>"#, "PRETOOL_UI_SLOP_CIRCLE_INDICATOR"),
        ("src/Health.tsx", r#"export const Dot = () => <span className="animate-pulse rounded-full bg-green-400" />;"#, "PRETOOL_UI_SLOP_CIRCLE_INDICATOR"),
        ("src/Save.svelte", r#"<button class="bg-gradient-to-r from-purple-500 to-pink-500">Save</button>"#, "PRETOOL_UI_SLOP_GRADIENT_BUTTON"),
        ("src/Actions.tsx", r#"export function rm() { if (window.confirm("ok?")) return true; return false; }"#, "PRETOOL_UI_NATIVE_DIALOG"),
    ] {
        let hit = check_global_ui_anti_slop_edit(Path::new(file), content, ui)
            .unwrap_or_else(|| panic!("expected `{expected_rule}` on `{file}`"));
        assert_eq!(hit.rule, expected_rule, "wrong rule for `{file}`");
    }

    // Positive pre-tool checks: progress bars, avatars, flat design-system buttons.
    for (file, content) in [
        ("src/Progress.svelte", r#"<div class="h-2 w-full rounded-full bg-emerald-500"></div>"#),
        ("src/Avatar.tsx", r#"export const Avatar = () => <img className="w-10 h-10 rounded-full" alt="User" />;"#),
        ("src/Button.svelte", r#"<button class="bg-surface text-primary border border-muted rounded-md px-3 py-1.5">Save</button>"#),
    ] {
        let res = check_global_ui_anti_slop_edit(Path::new(file), content, ui);
        assert!(res.is_none(), "expected clean UI `{file}` allowed, got {res:?}");
    }

    // Repo audit: emits UI_GLOBAL_SLOP_CIRCLE_INDICATOR and UI_GLOBAL_SLOP_GRADIENT_BUTTON.
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("web")).unwrap();
    fs::write(
        tmp.path().join("web/Bad.svelte"),
        "<span class=\"w-2 h-2 rounded-full bg-emerald-500\"></span>\n<button class=\"bg-gradient-to-r from-purple-500 to-pink-500\">Save</button>\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("web/Good.tsx"),
        "export const Good = () => (<div><div className=\"h-2 w-full rounded-full bg-emerald-500\" /><img className=\"w-10 h-10 rounded-full\" alt=\"User\" /><button className=\"bg-surface text-primary px-3 py-1\">Save</button></div>);\n",
    )
    .unwrap();

    let findings = audit_global_ui_anti_slop_repo(tmp.path(), &ProjectSpec::default(), ui);
    assert!(findings.iter().any(|f| f.rule == "UI_GLOBAL_SLOP_CIRCLE_INDICATOR"), "got {findings:?}");
    assert!(findings.iter().any(|f| f.rule == "UI_GLOBAL_SLOP_GRADIENT_BUTTON"), "got {findings:?}");
    assert!(!findings.iter().any(|f| f.file.as_deref() == Some("web/Good.tsx")), "got {findings:?}");
}

#[test]
fn global_backend_floor_blocks_stubs_and_zero_timeout_http_and_allows_tests_and_timeouts() {
    let policy = enabled_loop_policy();
    let lp = &policy.loop_enforcement;

    // Negative pre-tool checks: production stubs and zero-timeout HTTP clients.
    for (file, content, expected_rule) in [
        ("src/service.rs", "pub fn handle() { todo!() }\n", "PRETOOL_BACKEND_PROD_STUB"),
        ("src/service.rs", "pub fn handle() { unimplemented!() }\n", "PRETOOL_BACKEND_PROD_STUB"),
        ("app/worker.py", "def run():\n    raise NotImplementedError\n", "PRETOOL_BACKEND_PROD_STUB"),
        ("pkg/client.go", "func fetch(url string) { _, _ = http.Get(url) }\n", "PRETOOL_BACKEND_HTTP_NO_TIMEOUT"),
        ("pkg/client.go", "func mk() *http.Client { return &http.Client{} }\n", "PRETOOL_BACKEND_HTTP_NO_TIMEOUT"),
        ("app/client.py", "def fetch(url):\n    return requests.get(url)\n", "PRETOOL_BACKEND_HTTP_NO_TIMEOUT"),
    ] {
        let hit = check_global_backend_floor_edit(Path::new(file), content, lp)
            .unwrap_or_else(|| panic!("expected `{expected_rule}` on `{file}`"));
        assert_eq!(hit.rule, expected_rule, "wrong rule for `{file}`");
    }

    // Positive pre-tool checks: test files, Rust #[cfg(test)] sections, timeout-configured HTTP.
    for (file, content) in [
        ("tests/sample_test.rs", "fn t() { todo!() }\n"),
        ("pkg/client_test.go", "func TestFetch() { _, _ = http.Get(url) }\n"),
        ("tests/test_api.py", "def test_stub():\n    requests.get(url)\n    raise NotImplementedError\n"),
        ("src/clean.rs", "pub fn ok() -> u32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    fn helper() { todo!() }\n}\n"),
        ("app/client.py", "def fetch(url):\n    return requests.get(url, timeout=10)\n"),
    ] {
        let res = check_global_backend_floor_edit(Path::new(file), content, lp);
        assert!(res.is_none(), "expected `{file}` allowed, got {res:?}");
    }

    // Repo audit: emits BACKEND_PROD_STUB and BACKEND_HTTP_NO_TIMEOUT only for production files.
    let tmp = TempDir::new().unwrap();
    for dir in ["src", "pkg", "tests"] {
        fs::create_dir_all(tmp.path().join(dir)).unwrap();
    }
    fs::write(tmp.path().join("src/bad.rs"), "pub fn f() { todo!() }\n").unwrap();
    fs::write(tmp.path().join("pkg/bad.go"), "package pkg\nfunc f(u string) { _, _ = http.Get(u) }\n").unwrap();
    fs::write(tmp.path().join("tests/sample_test.rs"), "#[test]\nfn ok() { todo!() }\n").unwrap();

    let findings = audit_global_backend_floor_repo(tmp.path(), &ProjectSpec::default(), lp);
    assert!(findings.iter().any(|f| f.rule == "BACKEND_PROD_STUB"), "got {findings:?}");
    assert!(findings.iter().any(|f| f.rule == "BACKEND_HTTP_NO_TIMEOUT"), "got {findings:?}");
    assert!(!findings.iter().any(|f| f.file.as_deref() == Some("tests/sample_test.rs")), "got {findings:?}");
}

#[test]
fn cli_hooks_enforce_unspecced_repo_ui_and_backend_gates() {
    let tmp = TempDir::new().unwrap();
    let policy_path = write_temp_policy_yaml(tmp.path());
    let repo = tmp.path().join("unspecced_cli_repo");
    make_git_repo(&repo, false);
    fs::create_dir_all(repo.join("web")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    let svelte_file = repo.join("web/Status.svelte");
    let py_file = repo.join("src/client.py");
    fs::write(&svelte_file, r#"<span class="w-2 h-2 rounded-full bg-emerald-500"></span>"#).unwrap();
    fs::write(&py_file, "def fetch(url):\n    return requests.get(url)\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_birkin");
    let expected = ["UNINITIALIZED_BIRKIN_REPO", "UI_GLOBAL_SLOP_CIRCLE_INDICATOR", "BACKEND_HTTP_NO_TIMEOUT"];

    // 1. post-edit hook on unspecced repo files blocks and surfaces spec + UI + backend findings.
    let post_edit = Command::new(bin).args(["hook", "post-edit", "--block-on-error", "--files"]).arg(&svelte_file).arg(&py_file)
        .env("BIRKIN_POLICY_PATH", &policy_path).env_remove("HERMES_SUBAGENT").output().unwrap();
    assert!(!post_edit.status.success(), "expected post-edit non-zero exit");
    let post_out = format!("{}\n{}", String::from_utf8_lossy(&post_edit.stdout), String::from_utf8_lossy(&post_edit.stderr));
    assert_contains_all(&post_out, &expected, "post-edit output");

    // 2. pre-complete hook on unspecced repo blocks and surfaces spec + UI + backend findings.
    let pre_complete = Command::new(bin).args(["hook", "pre-complete"]).arg(&repo)
        .env("BIRKIN_POLICY_PATH", &policy_path).env_remove("HERMES_SUBAGENT").output().unwrap();
    assert!(!pre_complete.status.success(), "expected pre-complete non-zero exit");
    let complete_out = format!("{}\n{}", String::from_utf8_lossy(&pre_complete.stdout), String::from_utf8_lossy(&pre_complete.stderr));
    assert_contains_all(&complete_out, &expected, "pre-complete output");

    // 3. pre-tool hook blocks production edit with PRETOOL_UNINITIALIZED_BIRKIN_REPO and allows .birkin/config.yaml.
    let prod_args = write_args(&repo.join("src/new.rs"), "pub fn x() {}\n").to_string();
    let pre_tool_block = Command::new(bin).args(["hook", "pre-tool", "--tool", "write_file", "--args", &prod_args, "--policy"])
        .arg(&policy_path).env_remove("HERMES_SUBAGENT").output().unwrap();
    assert!(!pre_tool_block.status.success(), "expected pre-tool non-zero exit");
    assert_contains_all(&String::from_utf8_lossy(&pre_tool_block.stdout), &["PRETOOL_UNINITIALIZED_BIRKIN_REPO"], "pre-tool stdout");

    let boot_args = write_args(&repo.join(".birkin/config.yaml"), "version: 1\n").to_string();
    let pre_tool_ok = Command::new(bin).args(["hook", "pre-tool", "--tool", "write_file", "--args", &boot_args, "--policy"])
        .arg(&policy_path).env_remove("HERMES_SUBAGENT").output().unwrap();
    assert!(pre_tool_ok.status.success(), "expected pre-tool exit 0 on bootstrap file");
}

#[test]
fn static_check_validates_loop_enforcement_bounds_and_plugin_hooks() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    fs::create_dir_all(plugins_dir.join("birkin")).unwrap();
    fs::write(plugins_dir.join("birkin/plugin.yaml"), "name: birkin\nprovides_hooks:\n  - pre_tool_call\n").unwrap();
    let mut bad_policy = enabled_loop_policy();
    bad_policy.loop_enforcement.max_inline_edit_files = 0;
    bad_policy.loop_enforcement.max_inline_subsystems = 1;
    let expected_rules = ["POLICY_LOOP_MAX_FILES_INVALID", "POLICY_LOOP_MAX_SUBSYSTEMS_INVALID", "POLICY_LOOP_PLUGIN_HOOK_MISSING"];
    let direct = check_loop_enforcement_static(&bad_policy.loop_enforcement, Some(&plugins_dir));
    for rule in expected_rules { assert!(direct.iter().any(|f| f.rule == rule), "missing `{rule}` in {direct:?}"); }
    let cfg = minimal_valid_hermes_cfg();
    let (code, findings) = verify_static_with_plugins(&cfg, &bad_policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    for rule in expected_rules { assert!(findings.iter().any(|f| f.rule == rule), "missing `{rule}` in {findings:?}"); }
    fs::write(plugins_dir.join("birkin/plugin.yaml"), render_hermes_plugin_yaml()).unwrap();
    let good_policy = enabled_loop_policy();
    assert!(check_loop_enforcement_static(&good_policy.loop_enforcement, Some(&plugins_dir)).is_empty());
    let (ok_code, ok_findings) = verify_static_with_plugins(&cfg, &good_policy, None, None, Some(&plugins_dir));
    assert_eq!(ok_code, EXIT_PASS, "expected EXIT_PASS, got {ok_findings:?}");
    assert!(!ok_findings.iter().any(|f| f.rule.starts_with("POLICY_LOOP_")), "got {ok_findings:?}");
}

#[test]
fn hermes_plugin_delegation_marker_interops_with_rust_orchestration_gate() {
    let tmp = TempDir::new().unwrap();
    let (state_dir, repo) = (tmp.path().join("state"), tmp.path().join("repo"));
    fs::create_dir_all(&state_dir).unwrap();
    make_git_repo(&repo, true);

    let plugin_path = tmp.path().join("birkin_plugin.py");
    fs::write(&plugin_path, render_hermes_plugin_init_py("birkin")).unwrap();

    let sid = "parent-interop-1";
    let digest = sha256_prefix16(sid);
    let driver = r#"
import ast, importlib.util, json, sys
from pathlib import Path

plugin_path, state_dir, sid, digest = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
ast.parse(plugin_path.read_text(encoding="utf-8"))
spec = importlib.util.spec_from_file_location("birkin_plugin_interop", plugin_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.on_post_tool_call(tool_name="delegate_task", session_id=sid)

marker = state_dir / f"birkin-loop-orch-{digest}.json"
assert marker.is_file(), f"missing marker {marker}"
data = json.loads(marker.read_text(encoding="utf-8"))
assert data.get("delegated") is True and data.get("tool") == "delegate_task", f"unexpected {data!r}"
"#;

    let python = if cfg!(windows) { "python" } else { "python3" };
    let out = Command::new(python)
        .args(["-c", driver, &plugin_path.to_string_lossy(), &state_dir.to_string_lossy(), sid, &digest])
        .env("TMPDIR", &state_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "Python interop failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let marker_path = state_dir.join(format!("birkin-loop-orch-{digest}.json"));
    assert!(marker_path.is_file(), "marker missing at {}", marker_path.display());

    // Confirm Rust check_orchestration_gate allows cross-subsystem edits for the delegated session.
    let policy = enabled_loop_policy();
    for rel in ["src/auth/login.rs", "src/billing/charge.rs"] {
        let block = check_orchestration_gate(&repo.join(rel), Some(sid), Some(&state_dir), &policy.loop_enforcement);
        assert!(block.is_none(), "expected marker to allow `{rel}`, got {block:?}");
    }

    // Control: a non-delegated parent session in the same state_dir still blocks on the 2nd subsystem.
    assert!(check_orchestration_gate(&repo.join("src/auth/login.rs"), Some("parent-interop-ctrl"), Some(&state_dir), &policy.loop_enforcement).is_none());
    let ctrl = check_orchestration_gate(&repo.join("src/billing/charge.rs"), Some("parent-interop-ctrl"), Some(&state_dir), &policy.loop_enforcement)
        .expect("expected control parent session to block on 2nd subsystem");
    assert_eq!(ctrl.rule, "PRETOOL_ORCHESTRATION_REQUIRED");
}

#[test]
fn review_regressions_traversal_path_scoping_baseline_multiedit_and_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let policy = enabled_loop_policy();
    let state_dir = tmp.path().join("state");

    // 1. Path `..` traversal (`/repo/.birkin/../src/app.rs`) must still be blocked by Gate A.
    let unspecced = tmp.path().join("unspecced_trav");
    make_git_repo(&unspecced, false);
    let trav_hit = check_uninitialized_repo_edit(&unspecced.join(".birkin/../src/app.rs"), &policy.loop_enforcement)
        .expect("expected traversal path blocked by Gate A");
    assert_eq!(trav_hit.rule, "PRETOOL_UNINITIALIZED_BIRKIN_REPO");

    // 2. Repo under `/.../test/shop/src/app.tsx` is still checked by Gate C (not falsely exempted).
    let shop = tmp.path().join("test").join("shop");
    make_git_repo(&shop, true);
    let ui_hit = check_global_ui_anti_slop_edit(
        &shop.join("src/app.tsx"), r#"export const S = () => <span className="w-2 h-2 rounded-full bg-emerald-500" />;"#, &policy.ui_philosophy,
    ).expect("expected Gate C block for repo located under /test/shop");
    assert_eq!(ui_hit.rule, "PRETOOL_UI_SLOP_CIRCLE_INDICATOR");

    // 3. Non-Birkin repo `src/sensors.rs` with `todo!()` must be blocked by Gate D (pre-tool + audit).
    let other_repo = tmp.path().join("other_repo");
    make_git_repo(&other_repo, true);
    fs::create_dir_all(other_repo.join("src")).unwrap();
    let other_sensors = other_repo.join("src/sensors.rs");
    fs::write(&other_sensors, "pub fn scan() { todo!() }\n").unwrap();
    assert_eq!(check_global_backend_floor_edit(&other_sensors, "pub fn scan() { todo!() }\n", &policy.loop_enforcement).unwrap().rule, "PRETOOL_BACKEND_PROD_STUB");
    assert!(audit_global_backend_floor_repo(&other_repo, &ProjectSpec::default(), &policy.loop_enforcement).iter().any(|f| f.rule == "BACKEND_PROD_STUB"));

    // 4. Partial `patch` fixing 1 of 2 `todo!()` stubs is allowed; adding a new `todo!()` is blocked.
    let legacy = other_repo.join("src/legacy.rs");
    fs::write(&legacy, "pub fn a() { todo!() }\npub fn b() { todo!() }\n").unwrap();
    let fix_one = evaluate_pre_tool_call_with_runtime_policy(
        "patch", &json!({ "path": legacy.to_string_lossy(), "old_string": "pub fn a() { todo!() }", "new_string": "pub fn a() {}" }),
        Some("subagent-patch"), Some(&state_dir), &policy, false,
    );
    assert!(!fix_one.is_blocked(), "fixing 1 of 2 stubs must be allowed, got {fix_one:?}");
    let add_one = evaluate_pre_tool_call_with_runtime_policy(
        "patch", &json!({ "path": legacy.to_string_lossy(), "old_string": "pub fn b() { todo!() }", "new_string": "pub fn b() { todo!() }\npub fn c() { todo!() }" }),
        Some("subagent-patch"), Some(&state_dir), &policy, false,
    );
    assert_eq!(add_one.rule.as_deref(), Some("PRETOOL_BACKEND_PROD_STUB"));

    // 5. `MultiEdit` adding `todo!()` or neon gradient button is blocked.
    let multi_rs = evaluate_pre_tool_call_with_runtime_policy(
        "MultiEdit", &json!({ "file_path": other_repo.join("src/m.rs").to_string_lossy(), "edits": [{ "new_string": "pub fn f() { todo!() }\n" }] }),
        Some("subagent-multi"), Some(&state_dir), &policy, false,
    );
    assert_eq!(multi_rs.rule.as_deref(), Some("PRETOOL_BACKEND_PROD_STUB"));
    let multi_ui = evaluate_pre_tool_call_with_runtime_policy(
        "MultiEdit", &json!({ "edits": [{ "file_path": shop.join("src/Btn.tsx").to_string_lossy(), "new_string": "<button className=\"bg-gradient-to-r from-purple-500 to-pink-500\">Go</button>" }] }),
        Some("subagent-multi"), Some(&state_dir), &policy, false,
    );
    assert_eq!(multi_ui.rule.as_deref(), Some("PRETOOL_UI_SLOP_GRADIENT_BUTTON"));
}

#[test]
fn review_regressions_cli_fail_closed_opt_out_and_plugin_marker_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_birkin");
    let repo = tmp.path().join("unspecced_optout");
    make_git_repo(&repo, false);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();

    // 6. Malformed explicit `--policy` fails closed with EXIT_TOOL_ERROR.
    let bad_policy = tmp.path().join("bad-policy.yaml");
    fs::write(&bad_policy, "loop_enforcement: [unterminated\n").unwrap();
    let pre_tool = Command::new(bin)
        .args(["hook", "pre-tool", "--tool", "write_file", "--args", &write_args(&repo.join("src/a.rs"), "pub fn a() {}").to_string(), "--policy"])
        .arg(&bad_policy).env_remove("HERMES_SUBAGENT").output().unwrap();
    assert_eq!(pre_tool.status.code(), Some(EXIT_TOOL_ERROR), "expected EXIT_TOOL_ERROR, got {:?}", pre_tool.status);

    // 7. `birkin hook pre-complete` on unspecced Git repo with `enforce_loop_gates: false` exits 0.
    let opt_out = tmp.path().join("optout-policy.yaml");
    fs::write(&opt_out, "version: 1\nloop_enforcement:\n  enforce_loop_gates: false\n").unwrap();
    let pre_complete = Command::new(bin)
        .args(["hook", "pre-complete"]).arg(&repo)
        .env("BIRKIN_POLICY_PATH", &opt_out).env_remove("HERMES_SUBAGENT").output().unwrap();
    assert_eq!(pre_complete.status.code(), Some(EXIT_PASS), "expected EXIT_PASS, stderr: {}", String::from_utf8_lossy(&pre_complete.stderr));

    // Gate B fallback state dir persists across calls when `--state-dir` is omitted.
    let hermes_home = tmp.path().join("hermes_home");
    let init_repo = tmp.path().join("init_fallback");
    make_git_repo(&init_repo, true);
    let enabled_yaml = write_temp_policy_yaml(tmp.path());
    let first = Command::new(bin)
        .args(["hook", "pre-tool", "--tool", "write_file", "--session-id", "parent-nostate", "--policy"]).arg(&enabled_yaml)
        .args(["--args", &write_args(&init_repo.join("src/auth/a.rs"), "pub fn a() {}").to_string()])
        .env("HERMES_HOME", &hermes_home).env_remove("HERMES_SUBAGENT").output().unwrap();
    assert_eq!(first.status.code(), Some(EXIT_PASS));
    let second = Command::new(bin)
        .args(["hook", "pre-tool", "--tool", "write_file", "--session-id", "parent-nostate", "--policy"]).arg(&enabled_yaml)
        .args(["--args", &write_args(&init_repo.join("src/billing/b.rs"), "pub fn b() {}").to_string()])
        .env("HERMES_HOME", &hermes_home).env_remove("HERMES_SUBAGENT").output().unwrap();
    assert_eq!(second.status.code(), Some(EXIT_STATIC), "expected Gate B block without --state-dir");

    // 8. Python plugin skips marker on failed `delegate_task` and deletes marker on `on_session_end`.
    let state_dir = tmp.path().join("plugin_state");
    fs::create_dir_all(&state_dir).unwrap();
    let plugin_path = tmp.path().join("birkin_plugin_lifecycle.py");
    fs::write(&plugin_path, render_hermes_plugin_init_py("birkin")).unwrap();
    let (sid_fail, sid_end) = ("parent-fail-1", "parent-end-1");
    let driver = r#"
import importlib.util, sys
from pathlib import Path
plugin_path, state_dir, sid_fail, d_fail, sid_end, d_end = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
spec = importlib.util.spec_from_file_location("birkin_plugin_lc", plugin_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.on_post_tool_call(tool_name="delegate_task", result={"error": "rejected"}, session_id=sid_fail)
assert not (state_dir / f"birkin-loop-orch-{d_fail}.json").exists(), "marker written on failed delegate_task"
mod.on_post_tool_call(tool_name="delegate_task", result={"ok": True}, session_id=sid_end)
m = state_dir / f"birkin-loop-orch-{d_end}.json"
assert m.is_file(), "marker missing after successful delegate_task"
mod.on_session_end(session_id=sid_end)
assert not m.exists(), "marker not removed by on_session_end"
"#;
    let python = if cfg!(windows) { "python" } else { "python3" };
    let out = Command::new(python)
        .args(["-c", driver, &plugin_path.to_string_lossy(), &state_dir.to_string_lossy(), sid_fail, &sha256_prefix16(sid_fail), sid_end, &sha256_prefix16(sid_end)])
        .env("TMPDIR", &state_dir).output().unwrap();
    assert!(out.status.success(), "plugin lifecycle check failed:\n{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn review_regressions_pr16_optout_flags_symlinks_staged_budget_and_inline_stubs() {
    let tmp = TempDir::new().unwrap();
    let policy = enabled_loop_policy();
    let state_dir = tmp.path().join("state");
    let bin = env!("CARGO_BIN_EXE_birkin");

    // 1. Unspecced opt-out repo skips default receipts only; explicit --require-clean / --require-pr-converged / BIRKIN_REQUIRE_PR_LOOP still run.
    let git_repo = tmp.path().join("real_unspecced");
    fs::create_dir_all(git_repo.join("src")).unwrap();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(&git_repo).status().unwrap().success());
    fs::write(git_repo.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    let opt_out = tmp.path().join("optout-explicit.yaml");
    fs::write(&opt_out, "version: 1\nloop_enforcement:\n  enforce_loop_gates: false\n").unwrap();
    let run_pc = |extra: &[&str], env_loop: bool| {
        let mut cmd = Command::new(bin);
        cmd.args(["hook", "pre-complete"]).arg(&git_repo).args(extra).env("BIRKIN_POLICY_PATH", &opt_out).env_remove("HERMES_SUBAGENT");
        if env_loop { cmd.env("BIRKIN_REQUIRE_PR_LOOP", "1"); } else { cmd.env_remove("BIRKIN_REQUIRE_PR_LOOP"); }
        cmd.output().unwrap()
    };
    assert_eq!(run_pc(&[], false).status.code(), Some(EXIT_PASS));
    assert_eq!(run_pc(&["--require-clean"], false).status.code(), Some(EXIT_STATIC));
    assert!(Command::new("git").args(["add", "src/lib.rs"]).current_dir(&git_repo).status().unwrap().success());
    assert!(Command::new("git").args(["-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "init"]).current_dir(&git_repo).status().unwrap().success());
    assert_eq!(run_pc(&["--require-clean"], false).status.code(), Some(EXIT_PASS));
    assert_eq!(run_pc(&["--require-pr-converged"], false).status.code(), Some(EXIT_STATIC));
    assert_eq!(run_pc(&[], true).status.code(), Some(EXIT_STATIC));

    // 2. Existing symlink components resolve before `..` collapse; non-existent traversal remains protected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let (outside, sym_unspec, sym_init) = (tmp.path().join("outside"), tmp.path().join("sym_unspec"), tmp.path().join("sym_init"));
        fs::create_dir_all(&outside).unwrap();
        make_git_repo(&sym_unspec, false);
        fs::create_dir_all(sym_unspec.join("src")).unwrap();
        symlink(sym_unspec.join("src"), outside.join("link_src")).unwrap();
        assert_eq!(check_uninitialized_repo_edit(&outside.join("link_src/../app.rs"), &policy.loop_enforcement).unwrap().rule, "PRETOOL_UNINITIALIZED_BIRKIN_REPO");
        assert_eq!(check_uninitialized_repo_edit(&outside.join("link_src/missing/../../app.rs"), &policy.loop_enforcement).unwrap().rule, "PRETOOL_UNINITIALIZED_BIRKIN_REPO");
        make_git_repo(&sym_init, true);
        fs::create_dir_all(sym_init.join("src/auth")).unwrap();
        fs::create_dir_all(sym_init.join("src/billing")).unwrap();
        symlink(sym_init.join("src/auth"), outside.join("link_auth")).unwrap();
        assert!(!eval_write(&outside.join("link_auth/a.rs"), "pub fn a() {}\n", Some("parent-sym"), &state_dir, &policy).is_blocked());
        assert_eq!(eval_write(&outside.join("link_auth/../billing/b.rs"), "pub fn b() {}\n", Some("parent-sym"), &state_dir, &policy).rule.as_deref(), Some("PRETOOL_ORCHESTRATION_REQUIRED"));
    }

    // 3. Rejected edits and rejected MultiEdits never mutate or exhaust Gate B budget.
    let staged_repo = tmp.path().join("staged_repo");
    make_git_repo(&staged_repo, true);
    fs::create_dir_all(staged_repo.join("src/auth")).unwrap();
    for name in ["a.rs", "b.rs", "c.rs"] {
        assert_eq!(eval_write(&staged_repo.join("src/auth").join(name), "pub fn f() { todo!() }\n", Some("parent-staged-stub"), &state_dir, &policy).rule.as_deref(), Some("PRETOOL_BACKEND_PROD_STUB"));
    }
    assert!(!eval_write(&staged_repo.join("src/auth/d.rs"), "pub fn d() {}\n", Some("parent-staged-stub"), &state_dir, &policy).is_blocked());
    let multi_reject = evaluate_pre_tool_call_with_runtime_policy(
        "MultiEdit", &json!({ "edits": [
            { "file_path": staged_repo.join("src/auth/m1.rs").to_string_lossy(), "new_string": "pub fn ok() {}\n" },
            { "file_path": staged_repo.join("src/auth/m2.rs").to_string_lossy(), "new_string": "pub fn bad() { todo!() }\n" }
        ]}), Some("parent-staged-multi"), Some(&state_dir), &policy, false,
    );
    assert_eq!(multi_reject.rule.as_deref(), Some("PRETOOL_BACKEND_PROD_STUB"));
    assert!(!eval_write(&staged_repo.join("src/billing/clean.rs"), "pub fn ok() {}\n", Some("parent-staged-multi"), &state_dir, &policy).is_blocked());
    let multi_sub = evaluate_pre_tool_call_with_runtime_policy(
        "MultiEdit", &json!({ "edits": [
            { "file_path": staged_repo.join("src/auth/s1.rs").to_string_lossy(), "new_string": "pub fn a() {}\n" },
            { "file_path": staged_repo.join("src/billing/s2.rs").to_string_lossy(), "new_string": "pub fn b() {}\n" }
        ]}), Some("parent-staged-sub"), Some(&state_dir), &policy, false,
    );
    assert_eq!(multi_sub.rule.as_deref(), Some("PRETOOL_ORCHESTRATION_REQUIRED"));
    assert!(!eval_write(&staged_repo.join("src/payments/p1.rs"), "pub fn p() {}\n", Some("parent-staged-sub"), &state_dir, &policy).is_blocked());

    // 4. Per-occurrence stub counting catches adding a second `todo!()` on the same line and still allows removing one.
    let inline = staged_repo.join("src/auth/inline.rs");
    fs::write(&inline, "pub fn a() { todo!() } pub fn b() {}\n").unwrap();
    let add_same_line = evaluate_pre_tool_call_with_runtime_policy(
        "patch", &json!({ "path": inline.to_string_lossy(), "old_string": "pub fn b() {}", "new_string": "pub fn b() { todo!() }" }),
        Some("subagent-inline"), Some(&state_dir), &policy, false,
    );
    assert_eq!(add_same_line.rule.as_deref(), Some("PRETOOL_BACKEND_PROD_STUB"));
    fs::write(&inline, "pub fn a() { todo!() } pub fn b() { todo!() }\n").unwrap();
    let rm_same_line = evaluate_pre_tool_call_with_runtime_policy(
        "patch", &json!({ "path": inline.to_string_lossy(), "old_string": "pub fn b() { todo!() }", "new_string": "pub fn b() {}" }),
        Some("subagent-inline"), Some(&state_dir), &policy, false,
    );
    assert!(!rm_same_line.is_blocked(), "removing 1 of 2 same-line stubs must pass, got {rm_same_line:?}");
}
