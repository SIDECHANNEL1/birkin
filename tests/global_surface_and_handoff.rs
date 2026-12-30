//! Pass/fail tests for built-in global Birkin sensors and hooks:
//! - F09: `UI_NATIVE_BROWSER_DIALOG` (Web/UI/Tauri/Electron frontend sources)
//! - F08: `PUBLIC_SURFACE_FORBIDDEN_TOKEN` (global birkin-policy.yaml enforcement in check/audit)
//! - F07: `PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY` (git archive tar overlay & macOS tar -c without COPYFILE_DISABLE=1)
//! - F10: `pre_verify` / `pre-complete` self-contained handoff contract & fragment detection

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::gate_audit::{audit_public_surface_tokens, audit_ui_native_dialogs};
use birkin::cli::hook::{detect_fragment_only_handoff, SELF_CONTAINED_HANDOFF_CONTRACT};
use birkin::hooks::render_hermes_plugin_init_py;
use birkin::pre_tool_guard::evaluate_pre_tool_call_with_os;
use birkin::project_models::load_project_spec;
use serde_json::json;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;

#[test]
fn ui_native_browser_dialog_sensor_blocks_and_allows_clean_frontend() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src-tauri")).unwrap();
    fs::create_dir_all(root.join("src/components")).unwrap();
    fs::create_dir_all(root.join("public")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs/DESIGN_SYSTEM.md"), "# Design System\n").unwrap();
    fs::write(root.join("src-tauri/tauri.conf.json"), r#"{"productName":"Demo"}"#).unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        "version: 1\nproject:\n  name: tauri-demo\n  languages: [typescript]\norientation:\n  required_docs: [docs/DESIGN_SYSTEM.md]\nverify:\n  commands:\n    - name: verify-ui\n      cmd: \"echo ok\"\n      kind: test\n",
    )
    .unwrap();
    // Violating frontend sources (no custom_regex_rules declared!)
    fs::write(
        root.join("src/components/DeleteButton.tsx"),
        "export function DeleteButton() {\n  const onDelete = () => {\n    if (window.confirm('Delete item?')) {\n      alert('Deleted');\n      prompt('Reason?');\n    }\n  };\n  return <button onClick={onDelete}>Delete</button>;\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("public/index.html"),
        "<!-- window.alert('commented') -->\n<button onclick=\"confirm('Sure?')\">Go</button>\n",
    )
    .unwrap();
    // Test file using confirm/alert must be ignored
    fs::write(
        root.join("tests/delete.test.tsx"),
        "window.confirm('fixture');\nalert('fixture');\n",
    )
    .unwrap();
    // Clean source with comments, string literals, method calls, and function decl must pass
    fs::write(
        root.join("src/components/SafeModal.tsx"),
        "// Do not call window.alert() or confirm() here\n/* prompt('ignored') */\nexport function confirm(msg: string) { return msg.length > 0; }\nexport function SafeModal({ dialog }: { dialog: { confirm: (m: string) => void } }) {\n  const hint = \"Never call window.confirm() or alert()\";\n  dialog.confirm(hint);\n  return <div>{hint}</div>;\n}\n",
    )
    .unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    let findings = audit_ui_native_dialogs(root, &spec, "Tauri manifest 'src-tauri/tauri.conf.json'");
    assert_eq!(findings.len(), 4, "expected 4 dialog findings, got {findings:?}");
    assert!(findings.iter().all(|f| f.rule == "UI_NATIVE_BROWSER_DIALOG"));
    assert!(findings.iter().any(|f| f.file.as_deref() == Some("src/components/DeleteButton.tsx")));
    assert!(findings.iter().any(|f| f.file.as_deref() == Some("public/index.html")));

    let bin = env!("CARGO_BIN_EXE_birkin");
    let hermes_home = TempDir::new().unwrap();
    let check_fail = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["check", &root.to_string_lossy(), "--no-receipt"])
        .output()
        .unwrap();
    assert_eq!(check_fail.status.code(), Some(EXIT_STATIC));
    assert!(
        String::from_utf8_lossy(&check_fail.stdout).contains("UI_NATIVE_BROWSER_DIALOG"),
        "stdout={}",
        String::from_utf8_lossy(&check_fail.stdout)
    );

    // Fix offending files -> passes with zero UI_NATIVE_BROWSER_DIALOG findings
    fs::write(
        root.join("src/components/DeleteButton.tsx"),
        "export function DeleteButton({ onConfirm }: { onConfirm: () => void }) {\n  return <button onClick={onConfirm}>Delete</button>;\n}\n",
    )
    .unwrap();
    fs::write(root.join("public/index.html"), "<button id=\"go\">Go</button>\n").unwrap();
    let check_pass = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["check", &root.to_string_lossy(), "--no-receipt"])
        .output()
        .unwrap();
    assert_eq!(
        check_pass.status.code(),
        Some(EXIT_PASS),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&check_pass.stdout),
        String::from_utf8_lossy(&check_pass.stderr)
    );
}

#[test]
fn public_surface_forbidden_token_sensor_enforced_from_global_policy() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("app")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs/DESIGN_SYSTEM.md"), "# Design System\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        "version: 1\nproject:\n  name: public-demo\n  languages: [typescript]\norientation:\n  required_docs: [docs/DESIGN_SYSTEM.md]\nverify:\n  commands:\n    - name: verify-ui\n      cmd: \"echo ok\"\n      kind: test\n",
    )
    .unwrap();
    fs::write(root.join("README.md"), "# Demo\nHosted on internal-edge-alias.\n").unwrap();
    fs::write(
        root.join("app/page.tsx"),
        "export default function Page() { return <main>INTERNAL-EDGE-ALIAS</main>; }\n",
    )
    .unwrap();
    fs::write(root.join("tests/fixture.ts"), "export const h = 'internal-edge-alias';\n").unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    let direct = audit_public_surface_tokens(root, &spec, &["internal-edge-alias".into()]);
    assert_eq!(direct.len(), 2, "expected README + app/page.tsx findings, got {direct:?}");
    assert!(direct.iter().all(|f| f.rule == "PUBLIC_SURFACE_FORBIDDEN_TOKEN"));

    // Verify end-to-end via global birkin-policy.yaml in HERMES_HOME for both check and audit
    let hermes_home = TempDir::new().unwrap();
    fs::write(
        hermes_home.path().join("birkin-policy.yaml"),
        "version: 1\nruntime_guards:\n  forbid_public_surface_tokens:\n    - \"internal-edge-alias\"\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_birkin");
    for subcmd in ["check", "audit"] {
        let mut cmd = Command::new(bin);
        cmd.env("HERMES_HOME", hermes_home.path());
        if subcmd == "check" {
            cmd.args(["check", &root.to_string_lossy(), "--no-receipt"]);
        } else {
            cmd.args(["audit", &root.to_string_lossy()]);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(EXIT_STATIC), "{subcmd} should fail");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("PUBLIC_SURFACE_FORBIDDEN_TOKEN"),
            "{subcmd} stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Remove token from public surfaces (leaving only tests/fixture.ts) -> passes
    fs::write(root.join("README.md"), "# Demo\nManaged operations console.\n").unwrap();
    fs::write(
        root.join("app/page.tsx"),
        "export default function Page() { return <main>Operations Console</main>; }\n",
    )
    .unwrap();
    let clean = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["check", &root.to_string_lossy(), "--no-receipt"])
        .output()
        .unwrap();
    assert_eq!(
        clean.status.code(),
        Some(EXIT_PASS),
        "stdout={}",
        String::from_utf8_lossy(&clean.stdout)
    );

    // Fail-closed: invalid global policy YAML fails check
    fs::write(
        hermes_home.path().join("birkin-policy.yaml"),
        "version: 1\nunknown_key: true\n",
    )
    .unwrap();
    let invalid_policy = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["check", &root.to_string_lossy(), "--no-receipt"])
        .output()
        .unwrap();
    assert_eq!(invalid_policy.status.code(), Some(EXIT_STATIC));
    assert!(
        String::from_utf8_lossy(&invalid_policy.stdout).contains("PUBLIC_SURFACE_FORBIDDEN_TOKEN"),
        "stdout={}",
        String::from_utf8_lossy(&invalid_policy.stdout)
    );
}

#[test]
fn pre_tool_unsafe_deploy_tar_overlay_blocks_git_archive_and_macos_tar_create() {
    // 1. git archive | ssh tar overlay blocked on all OSes
    for cmd in [
        "git archive HEAD | ssh prod 'tar -xf -'",
        "git archive main | ssh deploy@host 'cd /srv/app && tar xf -'",
    ] {
        let dec = evaluate_pre_tool_call_with_os(
            "terminal",
            &json!({"command": cmd}),
            None,
            None,
            &[],
            false,
        );
        assert!(dec.is_blocked(), "expected block for {cmd}");
        assert_eq!(dec.rule.as_deref(), Some("PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY"));
    }

    // 2. macOS tar -c without COPYFILE_DISABLE=1 blocked
    for cmd in [
        "tar -czf release.tar.gz dist/",
        "tar cf out.tar src/",
        "tar --create -f out.tar src/",
        "tar -c -f out.tar src/",
    ] {
        let dec = evaluate_pre_tool_call_with_os(
            "terminal",
            &json!({"command": cmd}),
            None,
            None,
            &[],
            true,
        );
        assert!(dec.is_blocked(), "expected macOS block for {cmd}");
        assert_eq!(dec.rule.as_deref(), Some("PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY"));
    }

    // 3. Allowed cases: COPYFILE_DISABLE=1, tar -x -C (uppercase C), tar -t, git pull, Linux local tar -c
    for (cmd, is_macos) in [
        ("COPYFILE_DISABLE=1 tar -czf release.tar.gz dist/", true),
        ("COPYFILE_DISABLE=1 tar -czf - dist | ssh prod 'tar -xzf -'", true),
        ("tar -xf archive.tar -C /tmp", true),
        ("tar -tf archive.tar", true),
        ("git fetch origin && git pull --ff-only origin main", true),
        ("tar -czf release.tar.gz dist/", false),
    ] {
        let dec = evaluate_pre_tool_call_with_os(
            "terminal",
            &json!({"command": cmd}),
            None,
            None,
            &[],
            is_macos,
        );
        assert!(!dec.is_blocked(), "expected allow for {cmd} (is_macos={is_macos}), got {dec:?}");
    }
}

#[test]
fn pre_complete_and_pre_verify_enforce_self_contained_handoff_contract() {
    let py = render_hermes_plugin_init_py("/usr/local/bin/birkin");
    assert!(py.contains("final_response"));
    assert!(py.contains("--response-stdin"));
    assert!(py.contains("MANDATORY SELF-CONTAINED HANDOFF (F10)"));

    // Unit-level pass/fail on fragment detector
    assert!(detect_fragment_only_handoff("Standalone verification also passed.", 1).is_some());
    assert!(detect_fragment_only_handoff("単独検証も通過しました。", 1).is_some());
    assert!(detect_fragment_only_handoff("Done.", 0).is_some());
    assert!(detect_fragment_only_handoff("Verified, looks good now.", 1).is_some());

    let self_contained = concat!(
        "Changed files:\n",
        "- src/gate_audit.rs: added UI_NATIVE_BROWSER_DIALOG and PUBLIC_SURFACE_FORBIDDEN_TOKEN\n",
        "- src/pre_tool_guard.rs: added PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY\n",
        "Commit: abc1234\n",
        "Verification:\n",
        "- cargo test (exit 0)\n",
        "- birkin prove (exit 0)\n"
    );
    assert!(detect_fragment_only_handoff(self_contained, 1).is_none());

    // CLI --response-only + --response-stdin pass/fail
    let bin = env!("CARGO_BIN_EXE_birkin");
    let mut bad = Command::new(bin)
        .args(["hook", "pre-complete", "--response-only", "--attempt", "1", "--response-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad.stdin
        .as_mut()
        .unwrap()
        .write_all(b"Standalone verification also passed.")
        .unwrap();
    let bad_out = bad.wait_with_output().unwrap();
    assert_eq!(bad_out.status.code(), Some(EXIT_STATIC));
    let bad_err = String::from_utf8_lossy(&bad_out.stderr);
    assert!(bad_err.contains("PRE_COMPLETE_FRAGMENT_HANDOFF"), "stderr={bad_err}");
    assert!(bad_err.contains(SELF_CONTAINED_HANDOFF_CONTRACT), "stderr={bad_err}");

    let mut good = Command::new(bin)
        .args(["hook", "pre-complete", "--response-only", "--attempt", "1", "--response-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    good.stdin
        .as_mut()
        .unwrap()
        .write_all(self_contained.as_bytes())
        .unwrap();
    let good_out = good.wait_with_output().unwrap();
    assert_eq!(
        good_out.status.code(),
        Some(EXIT_PASS),
        "stderr={}",
        String::from_utf8_lossy(&good_out.stderr)
    );
}
