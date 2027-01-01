//! Tests for fail-closed gate integrity, runtime guard policy invariants, pre-tool guards,
//! and pre-complete --auto-proofs.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::guides::audit_guides;
use birkin::models::RuntimePolicy;
use birkin::project_models::{load_project_spec, ProjectSpec};
use birkin::static_check::verify_static;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;

#[test]
fn gate_audit_blocks_disabled_ci_parity_and_empty_ui_gate() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    fs::create_dir_all(root.join("app")).unwrap();
    fs::write(
        root.join(".github/workflows/ci.yml"),
        "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm run typecheck\n",
    )
    .unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"web-demo","dependencies":{"next":"16.0.0","react":"19.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        root.join("app/page.tsx"),
        "export default function Page() { return <main>ok</main>; }\n",
    )
    .unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: web-demo
  languages: [typescript]
verify:
  commands: []
  check_ci_parity: false
"#,
    )
    .unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    let findings = audit_guides(root, &spec, None);
    assert!(
        findings.iter().any(|f| f.rule == "ADMISSION_CI_PARITY_DISABLED"),
        "expected ADMISSION_CI_PARITY_DISABLED, got {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.rule == "UI_EMPTY_DESIGN_GATE"),
        "expected UI_EMPTY_DESIGN_GATE, got {findings:?}"
    );

    // Fix both: enable check_ci_parity, mirror CI verify, and add design-system doc + UI verify
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs/DESIGN_SYSTEM.md"), "# Design System\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: web-demo
  languages: [typescript]
orientation:
  required_docs: [docs/DESIGN_SYSTEM.md]
verify:
  commands:
    - name: typecheck
      cmd: "npm run typecheck"
      kind: lint
    - name: verify-ui
      cmd: "npm run verify:ui"
      kind: test
  check_ci_parity: true
"#,
    )
    .unwrap();
    let (spec2, _) = load_project_spec(root, None).unwrap();
    let findings2 = audit_guides(root, &spec2, None);
    assert!(
        !findings2
            .iter()
            .any(|f| f.rule == "ADMISSION_CI_PARITY_DISABLED" || f.rule == "UI_EMPTY_DESIGN_GATE"),
        "expected gate integrity findings cleared, got {findings2:?}"
    );
}

#[test]
fn runtime_guards_policy_enforces_plugin_verify_on_stop_and_approvals_deny() {
    let mut policy = RuntimePolicy::default();
    policy.runtime_guards.require_birkin_plugin_enabled = true;
    policy.runtime_guards.require_verify_on_stop = true;
    policy.runtime_guards.forbid_approvals_deny_patterns = vec!["sfltool*".into()];

    let bad_cfg = json!({
        "model": {
            "provider": "custom",
            "default": "group/lvmh",
            "base_url": "http://127.0.0.1:3425/v1"
        },
        "providers": {
            "custom": {
                "base_url": "http://127.0.0.1:3425/v1",
                "api_key": "test-key",
                "models": { "group/lvmh": { "context_length": 128000 } }
            }
        },
        "fallback_providers": [],
        "compression": { "enabled": true, "threshold": 0.75, "target_ratio": 0.50 },
        "agent": { "verify_on_stop": false },
        "plugins": { "enabled": ["other"] },
        "approvals": { "deny": ["sfltool*"] }
    });
    let (code, findings) = verify_static(&bad_cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings.iter().any(|f| f.rule == "POLICY_BIRKIN_PLUGIN_DISABLED"));
    assert!(findings.iter().any(|f| f.rule == "POLICY_VERIFY_ON_STOP_DISABLED"));
    assert!(findings.iter().any(|f| f.rule == "POLICY_FORBIDDEN_APPROVALS_DENY"));

    let mut good_cfg = bad_cfg;
    good_cfg["agent"]["verify_on_stop"] = json!(true);
    good_cfg["plugins"]["enabled"] = json!(["birkin"]);
    good_cfg["approvals"]["deny"] = json!([]);
    let (code_ok, findings_ok) = verify_static(&good_cfg, &policy, None, None);
    assert_eq!(code_ok, EXIT_PASS, "expected pass, got {findings_ok:?}");
}

fn run_pre_tool(
    bin: &str,
    tool: &str,
    payload: &Value,
    session_id: &str,
    state_dir: &std::path::Path,
    policy_path: &std::path::Path,
) -> (i32, String) {
    let mut child = Command::new(bin)
        .args([
            "hook",
            "pre-tool",
            "--tool",
            tool,
            "--json-stdin",
            "--session-id",
            session_id,
            "--state-dir",
            &state_dir.to_string_lossy(),
            "--policy",
            &policy_path.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

#[test]
fn pre_tool_cli_blocks_auth_storms_deploy_overlays_gate_weakening_and_public_host_leaks() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    fs::write(
        root.join(".github/workflows/ci.yml"),
        "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n",
    )
    .unwrap();
    let policy_path = root.join("policy.yaml");
    fs::write(
        &policy_path,
        "version: 1\nruntime_guards:\n  forbid_public_surface_tokens:\n    - \"internal-vps-secret\"\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_birkin");

    // 1. Auth stderr suppression blocked
    let (c1, o1) = run_pre_tool(
        bin,
        "terminal",
        &json!({"command": "sfltool dumpbtm 2>/dev/null"}),
        "sess-1",
        &state_dir,
        &policy_path,
    );
    assert_eq!(c1, EXIT_STATIC);
    assert!(o1.contains("PRETOOL_AUTH_STDERR_SUPPRESSED"), "got {o1}");

    // 2. Uncached dumpbtm blocked; first cached allowed; second cached in same session blocked
    let (c2, o2) = run_pre_tool(
        bin,
        "terminal",
        &json!({"command": "sfltool dumpbtm"}),
        "sess-1",
        &state_dir,
        &policy_path,
    );
    assert_eq!(c2, EXIT_STATIC);
    assert!(o2.contains("PRETOOL_AUTH_UNCACHED_DUMPBTM"), "got {o2}");

    let (c3, _) = run_pre_tool(
        bin,
        "terminal",
        &json!({"command": "sfltool dumpbtm > /tmp/btm.txt"}),
        "sess-1",
        &state_dir,
        &policy_path,
    );
    assert_eq!(c3, EXIT_PASS);

    let (c4, o4) = run_pre_tool(
        bin,
        "terminal",
        &json!({"command": "sfltool dumpbtm > /tmp/btm2.txt"}),
        "sess-1",
        &state_dir,
        &policy_path,
    );
    assert_eq!(c4, EXIT_STATIC);
    assert!(o4.contains("PRETOOL_AUTH_REPEAT_BLOCKED"), "got {o4}");

    // 3. git archive | ssh tar overlay blocked; tar without COPYFILE_DISABLE=1 blocked
    let (c5, o5) = run_pre_tool(
        bin,
        "terminal",
        &json!({"command": "git archive HEAD | ssh prod 'tar -xf -'"}),
        "sess-1",
        &state_dir,
        &policy_path,
    );
    assert_eq!(c5, EXIT_STATIC);
    assert!(o5.contains("PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY"), "got {o5}");

    let (c6, o6) = run_pre_tool(
        bin,
        "terminal",
        &json!({"command": "tar -czf - dist | ssh prod 'tar -xzf -'"}),
        "sess-1",
        &state_dir,
        &policy_path,
    );
    assert_eq!(c6, EXIT_STATIC);
    assert!(o6.contains("PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY"), "got {o6}");

    let (c7, _) = run_pre_tool(
        bin,
        "terminal",
        &json!({"command": "COPYFILE_DISABLE=1 tar -czf - dist | ssh prod 'tar -xzf -'"}),
        "sess-1",
        &state_dir,
        &policy_path,
    );
    assert_eq!(c7, EXIT_PASS);

    // 4. Weakening check_ci_parity blocked
    let spec_path = root.join(".birkin/config.yaml");
    let (c8, o8) = run_pre_tool(
        bin,
        "patch",
        &json!({"path": spec_path.to_string_lossy(), "new_string": "  check_ci_parity: false\n"}),
        "sess-1",
        &state_dir,
        &policy_path,
    );
    assert_eq!(c8, EXIT_STATIC);
    assert!(o8.contains("PRETOOL_BIRKIN_GATE_WEAKENING"), "got {o8}");

    // 5. Public surface internal host token blocked
    let (c9, o9) = run_pre_tool(
        bin,
        "write_file",
        &json!({"path": root.join("app/layout.tsx").to_string_lossy(), "content": "<title>internal-vps-secret</title>"}),
        "sess-1",
        &state_dir,
        &policy_path,
    );
    assert_eq!(c9, EXIT_STATIC);
    assert!(o9.contains("PRETOOL_INTERNAL_HOST_EXPOSURE"), "got {o9}");
}

#[test]
fn pre_complete_auto_proofs_requires_prove_receipt() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    let mut spec = ProjectSpec::default();
    spec.project.name = "proof-demo".into();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: proof-demo
  languages: [rust]
proofs:
  state_machines:
    - id: gate
      states: [init, done]
      initial: init
      terminal: [done]
      transitions:
        - { from: init, to: done, label: finish }
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_birkin");
    let out = Command::new(bin)
        .args([
            "hook",
            "pre-complete",
            &root.to_string_lossy(),
            "--require",
            "check",
            "--auto-proofs",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(EXIT_STATIC));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("prove"),
        "expected auto-proofs to require prove receipt, got: {stderr}"
    );
    assert!(
        stderr.contains("self-contained"),
        "expected F10 self-contained handoff contract in pre-complete bounce, got: {stderr}"
    );
}
