//! End-to-end tests for global Lean-backed PR delivery workflow and EN+JA self-hosted typography gates.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::contracts::delivery::{eval_delivery, KernelDeliveryRequest};
use birkin::models::RuntimeGuardsPolicy;
use birkin::pre_tool_guard::evaluate_pre_tool_call_with_policy;
use birkin::project_models::load_project_spec;
use birkin::sensors::typography::{audit_web_ui_typography, eval_typography, KernelTypographyRequest};
use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git invocation");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn lean_kernel_delivery_admit_proves_pr_workflow_invariants() {
    let base = KernelDeliveryRequest {
        action: "commit".into(),
        pr_required: true,
        is_protected_branch: true,
        is_feature_branch: false,
        has_remote: true,
        has_commits: true,
        is_merge_commit: false,
        clean_tree: true,
        receipts_verified: true,
        remote_head_matches: true,
        pr_exists: true,
        pr_head_matches: true,
        merged_via_pr: false,
    };
    let v_commit_prot = eval_delivery(&base).unwrap();
    assert!(!v_commit_prot.admitted);
    assert!(v_commit_prot
        .reasons
        .iter()
        .any(|r| r.contains("DELIVERY_PROTECTED_COMMIT")));

    let v_commit_feat = eval_delivery(&KernelDeliveryRequest {
        is_protected_branch: false,
        is_feature_branch: true,
        ..base.clone()
    })
    .unwrap();
    assert!(v_commit_feat.admitted);

    let v_push_prot = eval_delivery(&KernelDeliveryRequest {
        action: "push".into(),
        ..base.clone()
    })
    .unwrap();
    assert!(!v_push_prot.admitted);
    assert!(v_push_prot
        .reasons
        .iter()
        .any(|r| r.contains("DELIVERY_PROTECTED_PUSH")));

    let v_push_no_receipts = eval_delivery(&KernelDeliveryRequest {
        action: "push".into(),
        is_protected_branch: false,
        is_feature_branch: true,
        receipts_verified: false,
        ..base.clone()
    })
    .unwrap();
    assert!(!v_push_no_receipts.admitted);
    assert!(v_push_no_receipts
        .reasons
        .iter()
        .any(|r| r.contains("DELIVERY_RECEIPTS_MISSING")));

    let v_complete_no_pr = eval_delivery(&KernelDeliveryRequest {
        action: "complete".into(),
        is_protected_branch: false,
        is_feature_branch: true,
        pr_exists: false,
        pr_head_matches: false,
        ..base.clone()
    })
    .unwrap();
    assert!(!v_complete_no_pr.admitted);
    assert!(v_complete_no_pr
        .reasons
        .iter()
        .any(|r| r.contains("DELIVERY_PR_MISSING")));

    let v_complete_pr_ok = eval_delivery(&KernelDeliveryRequest {
        action: "complete".into(),
        is_protected_branch: false,
        is_feature_branch: true,
        ..base.clone()
    })
    .unwrap();
    assert!(v_complete_pr_ok.admitted);

    let v_complete_merged_ok = eval_delivery(&KernelDeliveryRequest {
        action: "complete".into(),
        merged_via_pr: true,
        ..base
    })
    .unwrap();
    assert!(v_complete_merged_ok.admitted);
}

#[test]
fn pre_tool_and_git_hooks_enforce_global_pr_workflow() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let remote_dir = TempDir::new().unwrap();
    git(remote_dir.path(), &["init", "--bare"]);
    git(root, &["init", "-b", "main"]);
    git(root, &["config", "user.name", "Test"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    git(
        root,
        &[
            "remote",
            "add",
            "origin",
            &remote_dir.path().to_string_lossy(),
        ],
    );
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        "version: 1\nproject:\n  name: pr-demo\n  languages: [rust]\nverify:\n  commands:\n    - name: ok\n      cmd: \"echo ok\"\n      kind: test\n",
    )
    .unwrap();
    fs::write(root.join("README.md"), "# Demo\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "initial"]);

    let guards = RuntimeGuardsPolicy {
        require_pr_workflow: true,
        protected_branches: vec!["main".into(), "master".into()],
        ..RuntimeGuardsPolicy::default()
    };

    // Explicit and implicit pushes to main are blocked
    let d1 = evaluate_pre_tool_call_with_policy(
        "terminal",
        &json!({"command": "git push origin main"}),
        None,
        None,
        &guards,
        false,
    );
    assert!(d1.is_blocked());
    assert_eq!(d1.rule.as_deref(), Some("PRETOOL_DIRECT_DEFAULT_BRANCH_PUSH"));

    let d2 = evaluate_pre_tool_call_with_policy(
        "terminal",
        &json!({"command": "git push", "workdir": root.to_string_lossy()}),
        None,
        None,
        &guards,
        false,
    );
    assert!(d2.is_blocked());
    assert_eq!(d2.rule.as_deref(), Some("PRETOOL_DIRECT_DEFAULT_BRANCH_PUSH"));

    // Feature branch push is allowed by pre-tool
    let d3 = evaluate_pre_tool_call_with_policy(
        "terminal",
        &json!({"command": "git push -u origin feat/my-pr"}),
        None,
        None,
        &guards,
        false,
    );
    assert!(!d3.is_blocked(), "feature push should be allowed: {d3:?}");

    // Weakening policy or delivery_mode is blocked
    let d4 = evaluate_pre_tool_call_with_policy(
        "patch",
        &json!({"path": "/tmp/birkin-policy.yaml", "new_string": "require_pr_workflow: false"}),
        None,
        None,
        &guards,
        false,
    );
    assert!(d4.is_blocked());
    assert_eq!(d4.rule.as_deref(), Some("PRETOOL_BIRKIN_GATE_WEAKENING"));

    // CLI pre-push hook blocks direct push to main via stdin refspec
    let hermes_home = TempDir::new().unwrap();
    fs::write(
        hermes_home.path().join("birkin-policy.yaml"),
        "version: 1\nruntime_guards:\n  require_pr_workflow: true\n",
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_birkin");
    let mut child = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["hook", "pre-push", &root.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"refs/heads/main 1111111 refs/heads/main 0000000\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(EXIT_STATIC));
    assert!(String::from_utf8_lossy(&out.stderr).contains("DELIVERY_PROTECTED_PUSH"));

    // On a feature branch with passing clean receipts for exact pushed SHA, pre-push passes
    git(root, &["checkout", "-b", "feat/demo"]);
    let head_sha = String::from_utf8(
        Command::new("git")
            .current_dir(root)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    let chk = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["check", &root.to_string_lossy(), "--run-verify"])
        .output()
        .unwrap();
    assert_eq!(chk.status.code(), Some(EXIT_PASS));

    // Pushing an unverified commit SHA fails even though HEAD has passing receipts
    let mut child_bad_sha = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["hook", "pre-push", &root.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child_bad_sha
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"refs/heads/feat/other deadbeefdeadbeefdeadbeefdeadbeefdeadbeef refs/heads/feat/other 0000000\n")
        .unwrap();
    let out_bad_sha = child_bad_sha.wait_with_output().unwrap();
    assert_eq!(out_bad_sha.status.code(), Some(EXIT_STATIC));
    assert!(String::from_utf8_lossy(&out_bad_sha.stderr).contains("DELIVERY_RECEIPTS_MISSING"));

    // Pushing the exact verified commit SHA passes
    let mut child2 = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["hook", "pre-push", &root.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child2
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("refs/heads/feat/demo {head_sha} refs/heads/feat/demo 0000000\n").as_bytes())
        .unwrap();
    let out2 = child2.wait_with_output().unwrap();
    assert_eq!(
        out2.status.code(),
        Some(EXIT_PASS),
        "stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // Even when checked out on protected `main`, pushing a tag pointing to a verified commit passes,
    // while pushing an unverified tag or mixing `refs/heads/main` with a tag fails closed.
    git(root, &["checkout", "main"]);
    let main_sha = String::from_utf8(
        Command::new("git")
            .current_dir(root)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    git(root, &["tag", "-a", "v1.0.0", "-m", "release v1.0.0"]);
    let tag_sha = String::from_utf8(
        Command::new("git")
            .current_dir(root)
            .args(["rev-parse", "refs/tags/v1.0.0"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert_ne!(tag_sha, main_sha, "annotated tag must have distinct object SHA");

    let mut tag_ok = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["hook", "pre-push", &root.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tag_ok
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("refs/tags/v1.0.0 {tag_sha} refs/tags/v1.0.0 0000000\n").as_bytes())
        .unwrap();
    let out_tag_ok = tag_ok.wait_with_output().unwrap();
    assert_eq!(
        out_tag_ok.status.code(),
        Some(EXIT_PASS),
        "annotated tag on verified commit should pass pre-push; stderr={}",
        String::from_utf8_lossy(&out_tag_ok.stderr)
    );

    let mut tag_unverified = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["hook", "pre-push", &root.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tag_unverified
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"refs/tags/v0.0.1 deadbeefdeadbeefdeadbeefdeadbeefdeadbeef refs/tags/v0.0.1 0000000\n")
        .unwrap();
    let out_tag_unverified = tag_unverified.wait_with_output().unwrap();
    assert_eq!(out_tag_unverified.status.code(), Some(EXIT_STATIC));
    assert!(String::from_utf8_lossy(&out_tag_unverified.stderr).contains("DELIVERY_RECEIPTS_MISSING"));

    let mut tag_plus_main = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["hook", "pre-push", &root.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tag_plus_main
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            format!(
                "refs/heads/main {main_sha} refs/heads/main 0000000\nrefs/tags/v1.0.0 {tag_sha} refs/tags/v1.0.0 0000000\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let out_tag_plus_main = tag_plus_main.wait_with_output().unwrap();
    assert_eq!(out_tag_plus_main.status.code(), Some(EXIT_STATIC));
    assert!(String::from_utf8_lossy(&out_tag_plus_main.stderr).contains("DELIVERY_PROTECTED_PUSH"));
    git(root, &["checkout", "feat/demo"]);

    // Configured remote.origin.push mapping feature branch to main is blocked by pre-tool guard
    git(root, &["config", "remote.origin.push", "refs/heads/feat/demo:refs/heads/main"]);
    let d_cfg_push = evaluate_pre_tool_call_with_policy(
        "terminal",
        &json!({"command": "git push origin", "workdir": root.to_string_lossy()}),
        None,
        None,
        &guards,
        false,
    );
    assert!(d_cfg_push.is_blocked());
    assert_eq!(d_cfg_push.rule.as_deref(), Some("PRETOOL_DIRECT_DEFAULT_BRANCH_PUSH"));

    // Repo without .birkin/config.yaml still enforces global pre-commit delivery policy on main
    let no_spec_tmp = TempDir::new().unwrap();
    let no_spec = no_spec_tmp.path();
    git(no_spec, &["init", "-b", "main"]);
    git(no_spec, &["config", "user.name", "Test"]);
    git(no_spec, &["config", "user.email", "test@example.com"]);
    git(no_spec, &["config", "commit.gpgsign", "false"]);
    git(no_spec, &["remote", "add", "origin", &remote_dir.path().to_string_lossy()]);
    fs::write(no_spec.join("init.txt"), "init\n").unwrap();
    git(no_spec, &["add", "init.txt"]);
    git(no_spec, &["commit", "-m", "initial"]);
    fs::write(no_spec.join("a.txt"), "hello\n").unwrap();
    git(no_spec, &["add", "a.txt"]);
    let pc_out = Command::new(bin)
        .env("HERMES_HOME", hermes_home.path())
        .args(["hook", "pre-commit", &no_spec.to_string_lossy()])
        .output()
        .unwrap();
    assert_eq!(pc_out.status.code(), Some(EXIT_STATIC));
    assert!(String::from_utf8_lossy(&pc_out.stderr).contains("DELIVERY_PROTECTED_COMMIT"));

    // Marker-only broken pre-push hook is refused by installer
    let broken_hook = no_spec.join(".git/hooks/pre-push");
    fs::write(&broken_hook, "#!/bin/sh\n# birkin-managed-pre-push\n").unwrap();
    assert!(birkin::contracts::delivery::install_git_pre_push_hook(no_spec).is_err());

    // Explicit missing BIRKIN_POLICY_PATH fails closed (non-zero)
    let missing_pol = Command::new(bin)
        .env("BIRKIN_POLICY_PATH", root.join("does-not-exist.yaml"))
        .args(["delivery", "verify", "--repo", &root.to_string_lossy(), "--action", "commit", "--no-receipt"])
        .output()
        .unwrap();
    assert_ne!(missing_pol.status.code(), Some(EXIT_PASS));
}

#[test]
fn lean_kernel_and_sensor_enforce_self_hosted_en_ja_fonts() {
    let v_missing_jp = eval_typography(&KernelTypographyRequest {
        is_web_ui_repo: true,
        require_self_hosted: true,
        require_latin_font: true,
        require_japanese_font: true,
        has_self_hosted_latin: true,
        has_self_hosted_japanese: false,
        has_font_import_in_entry: true,
        external_font_cdn_count: 0,
        body_palt_count: 0,
    })
    .unwrap();
    assert!(!v_missing_jp.admitted);
    assert!(v_missing_jp
        .reasons
        .iter()
        .any(|r| r.contains("UI_SELF_HOSTED_JAPANESE_FONT_MISSING")));

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("app")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs/DESIGN_SYSTEM.md"), "# Design\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        "version: 1\nproject:\n  name: web-font-demo\n  languages: [typescript]\norientation:\n  required_docs: [docs/DESIGN_SYSTEM.md]\nverify:\n  commands:\n    - name: verify-ui\n      cmd: \"echo ok\"\n      kind: test\n",
    )
    .unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"web-font-demo","dependencies":{"next":"16.0.0","react":"19.0.0","@fontsource-variable/inter":"^5.3.0"}}"#,
    )
    .unwrap();
    fs::write(
        root.join("app/globals.css"),
        "@import \"@fontsource-variable/inter\";\n@import url('https://fonts.googleapis.com/css2?family=Inter');\nbody {\n  font-feature-settings: \"palt\" 1;\n}\n",
    )
    .unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    let findings = audit_web_ui_typography(
        root,
        &spec,
        true,
        &["latin".into(), "japanese".into()],
    );
    assert!(
        findings.iter().any(|f| f.rule == "UI_EXTERNAL_FONT_CDN"),
        "expected UI_EXTERNAL_FONT_CDN, got {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.rule == "UI_BODY_PALT_FORBIDDEN"),
        "expected UI_BODY_PALT_FORBIDDEN, got {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.rule == "UI_SELF_HOSTED_JAPANESE_FONT_MISSING"),
        "expected UI_SELF_HOSTED_JAPANESE_FONT_MISSING, got {findings:?}"
    );

    // Adjacent heading rule must NOT mask body palt violation, and package.json-only JP font must NOT pass without CSS import
    fs::write(
        root.join("package.json"),
        r#"{"name":"web-font-demo","dependencies":{"next":"16.0.0","react":"19.0.0","@fontsource-variable/inter":"^5.3.0","@fontsource/ibm-plex-sans-jp":"^5.3.1"}}"#,
    )
    .unwrap();
    fs::write(
        root.join("app/globals.css"),
        "@import \"@fontsource-variable/inter\";\nh1 { color: red; }\nbody {\n  font-feature-settings: \"palt\" 1;\n}\n",
    )
    .unwrap();
    let masked = audit_web_ui_typography(
        root,
        &spec,
        true,
        &["latin".into(), "japanese".into()],
    );
    assert!(
        masked.iter().any(|f| f.rule == "UI_BODY_PALT_FORBIDDEN"),
        "adjacent h1 must not suppress body palt: {masked:?}"
    );
    assert!(
        masked
            .iter()
            .any(|f| f.rule == "UI_SELF_HOSTED_JAPANESE_FONT_MISSING"),
        "package.json JP font without CSS import must fail: {masked:?}"
    );

    // Broken @font-face referencing missing local asset must NOT count as loaded
    fs::write(
        root.join("app/globals.css"),
        "@font-face { font-family: 'CustomLatin'; src: url('/fonts/missing.woff2') format('woff2'); }\n@font-face { font-family: 'CustomJP'; src: url('/fonts/missing-jp.woff2') format('woff2'); }\n",
    )
    .unwrap();
    let broken_local = audit_web_ui_typography(
        root,
        &spec,
        true,
        &["latin".into(), "japanese".into()],
    );
    assert!(
        broken_local
            .iter()
            .any(|f| f.rule == "UI_SELF_HOSTED_LATIN_FONT_MISSING"),
        "missing local woff2 must not satisfy Latin font: {broken_local:?}"
    );
    assert!(
        broken_local
            .iter()
            .any(|f| f.rule == "UI_SELF_HOSTED_JAPANESE_FONT_MISSING"),
        "missing local JP woff2 must not satisfy JP font: {broken_local:?}"
    );

    // Existing local @font-face assets pass
    fs::create_dir_all(root.join("public/fonts")).unwrap();
    fs::write(root.join("public/fonts/ui.woff2"), b"wOF2").unwrap();
    fs::write(root.join("public/fonts/ui-jp.woff2"), b"wOF2").unwrap();
    fs::write(
        root.join("app/globals.css"),
        "@font-face { font-family: 'CustomLatin'; src: url('/fonts/ui.woff2') format('woff2'); }\n@font-face { font-family: 'CustomJP'; src: url('/fonts/ui-jp.woff2') format('woff2'); }\n",
    )
    .unwrap();
    let valid_local = audit_web_ui_typography(
        root,
        &spec,
        true,
        &["latin".into(), "japanese".into()],
    );
    assert!(valid_local.is_empty(), "valid local @font-face should pass: {valid_local:?}");

    // Fix: self-host EN + JA @fontsource fonts, remove CDN, restrict palt to headings
    fs::write(
        root.join("app/globals.css"),
        "@import \"@fontsource-variable/inter\";\n@import \"@fontsource/ibm-plex-sans-jp/400.css\";\n@import \"@fontsource/ibm-plex-sans-jp/500.css\";\n@import \"@fontsource/ibm-plex-sans-jp/700.css\";\nh1, h2, h3 {\n  font-feature-settings: \"palt\" 1;\n}\n",
    )
    .unwrap();
    let clean = audit_web_ui_typography(
        root,
        &spec,
        true,
        &["latin".into(), "japanese".into()],
    );
    assert!(clean.is_empty(), "expected clean typography audit, got {clean:?}");
}
