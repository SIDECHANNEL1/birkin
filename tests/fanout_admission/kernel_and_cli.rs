use crate::common::{
    find_python3_abs, run_birkin_with_policy, workspace_kernel_bin, write_test_policy,
};
use birkin::contracts::fanout::DELEGATE_RUNTIME_ENV;
use birkin::lean_kernel::{
    collect_trusted_kernel_candidates, select_compatible_kernel_from,
    select_compatible_kernel_observed, KernelProbeOutcome, DEFAULT_KERNEL_PROBE_TIMEOUT,
};
use serde_json::{json, Value};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[cfg(unix)]
fn sh_quote(raw: &str) -> String { format!("'{}'", raw.replace('\'', r"'\''")) }

#[cfg(unix)]
fn write_unix_executable_via_sh(path: &Path, body: &str) {
    let st = std::process::Command::new("/bin/sh")
        .args(["-c", "printf '%s' \"$2\" > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .arg(body)
        .status()
        .expect("materialize executable via /bin/sh");
    assert!(st.success(), "failed materializing {}", path.display());
    let md = fs::metadata(path).unwrap();
    assert!(md.is_file() && (md.permissions().mode() & 0o111 != 0));
}

fn write_py_executable(dir: &Path, stem: &str, py_code: &str) -> std::path::PathBuf {
    let py = find_python3_abs();
    let script_py = dir.join(format!("{stem}.py"));
    fs::write(&script_py, py_code).unwrap();
    #[cfg(not(unix))]
    {
        let cmd_path = dir.join(format!("{stem}.cmd"));
        fs::write(&cmd_path, format!("@echo off\r\n\"{}\" \"{}\" %*\r\n", py.display(), script_py.display())).unwrap();
        cmd_path
    }
    #[cfg(unix)]
    {
        let sh_path = dir.join(stem);
        let body = format!("#!/bin/sh\nexec {} {} \"$@\" || exit 127\n", sh_quote(&py.to_string_lossy()), sh_quote(&script_py.to_string_lossy()));
        write_unix_executable_via_sh(&sh_path, &body);
        sh_path
    }
}

fn write_stalled_probe_executable(dir: &Path, stem: &str) -> std::path::PathBuf {
    #[cfg(not(unix))]
    {
        let py = find_python3_abs();
        let script_py = dir.join(format!("{stem}.py"));
        fs::write(&script_py, "import sys\nsys.stdin.read()\n").unwrap();
        let cmd_path = dir.join(format!("{stem}.cmd"));
        fs::write(&cmd_path, format!("@echo off\r\n\"{}\" -S \"{}\" %*\r\n", py.display(), script_py.display())).unwrap();
        cmd_path
    }
    #[cfg(unix)]
    {
        let sh_path = dir.join(stem);
        write_unix_executable_via_sh(&sh_path, "#!/bin/sh\nwhile IFS= read -r _; do :; done\n");
        sh_path
    }
}

#[test]
fn kernel_compatibility_selection_diagnostics_override_and_no_retry_on_rejection() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());

    let stale_kernel = write_py_executable(
        tmp.path(),
        "stale-birkin-kernel",
        r#"import json, sys
def handle(line):
    req = json.loads(line)
    op = req.get("op")
    if op == "info":
        return {"ok": True, "kernel": "birkin-kernel", "kernel_version": "0.8.2", "contract_version": 1}
    return {"ok": False, "error": f"unknown kernel operation '{op}'"}
if "--serve" in sys.argv:
    for ln in sys.stdin:
        if ln.strip():
            print(json.dumps(handle(ln.strip())), flush=True)
else:
    raw = sys.stdin.read().strip()
    if raw:
        resp = handle(raw)
        print(json.dumps(resp))
        sys.exit(0 if resp.get("ok") else 2)
"#,
    );

    let real_kernel = workspace_kernel_bin();
    assert!(real_kernel.is_file(), "workspace birkin-kernel must exist");

    let stale_only_err = select_compatible_kernel_from(None, std::slice::from_ref(&stale_kernel), &[], Some("fanout_admit"))
        .expect_err("stale sibling without matching build must fail closed");
    assert!(
        stale_only_err.contains(stale_kernel.to_string_lossy().as_ref())
            && stale_only_err.contains("fanout_admit"),
        "expected path and op in diagnostic, got: {stale_only_err}"
    );

    let selected = select_compatible_kernel_from(None, &[stale_kernel.clone(), real_kernel.clone()], &[], Some("fanout_admit"))
        .expect("matching workspace kernel should be selected over stale sibling");
    assert_eq!(selected.selected_bin, real_kernel);
    assert!(selected.supported_ops.iter().any(|s| s == "fanout_admit"));

    let override_err = select_compatible_kernel_from(Some(&stale_kernel), std::slice::from_ref(&real_kernel), &[], Some("fanout_admit"))
        .expect_err("explicit stale BIRKIN_KERNEL_BIN must never fall back");
    assert!(override_err.contains(stale_kernel.to_string_lossy().as_ref()));

    let rt_ok = json!({
        "session_id": "p_r1", "active_count": 0, "pending_count": 0,
        "is_child_or_worker": false, "runtime_state_observed": true, "request_id": "req-r1"
    })
    .to_string();
    let stale_str = stale_kernel.to_str().unwrap();
    let spawn_stale = run_birkin_with_policy(
        tmp.path(), &hermes_home, &policy_path,
        &["hook", "pre-tool", "--tool", "delegate_task", "--session-id", "p_r1", "--json-stdin"],
        Some(r#"{"goal":"unit one"}"#),
        &[("BIRKIN_KERNEL_BIN", stale_str), (DELEGATE_RUNTIME_ENV, rt_ok.as_str())],
    );
    assert_eq!(spawn_stale.status.code(), Some(1));
    let spawn_out = String::from_utf8_lossy(&spawn_stale.stdout);
    assert!(spawn_out.contains("PRETOOL_FANOUT_KERNEL_UNAVAILABLE") && spawn_out.contains(stale_str));

    for ctrl_act in ["list", "steer", "stop"] {
        let ctrl_out = run_birkin_with_policy(
            tmp.path(), &hermes_home, &policy_path,
            &["hook", "pre-tool", "--tool", "delegate_task", "--json-stdin"],
            Some(&json!({"action": ctrl_act}).to_string()),
            &[("BIRKIN_KERNEL_BIN", stale_str)],
        );
        assert_eq!(ctrl_out.status.code(), Some(0));
        assert_eq!(serde_json::from_slice::<Value>(&ctrl_out.stdout).unwrap()["action"], "allow");
    }

    let marker = tmp.path().join("second_invoked.marker");
    let rejecting_kernel = write_py_executable(
        tmp.path(),
        "rejecting-kernel",
        r#"import json, sys
def handle(line):
    req = json.loads(line)
    if req.get("op") == "info":
        return {"ok": True, "kernel": "birkin-kernel", "kernel_version": "0.8.2", "contract_version": 1, "supported_ops": ["info", "fanout_admit"]}
    return {"ok": True, "kernel": "birkin-kernel", "kernel_version": "0.8.2", "contract_version": 1, "admitted": False, "reasons": ["[FANOUT_DIRECT_CAP_EXCEEDED] denied"], "require_review_on_evaluate": False, "initial_admission_proves_review": False}
for ln in sys.stdin:
    if ln.strip():
        print(json.dumps(handle(ln.strip())), flush=True)
"#,
    );
    let second_kernel = write_py_executable(
        tmp.path(), "second-allowing-kernel",
        &format!("from pathlib import Path\nPath(r'{}').write_text('called')\nimport sys\nsys.exit(1)\n", marker.display()),
    );
    let sel_rej = select_compatible_kernel_from(None, &[rejecting_kernel.clone(), second_kernel], &[], Some("fanout_admit"))
        .expect("rejecting kernel is protocol-compatible");
    assert_eq!(sel_rej.selected_bin, rejecting_kernel);
    let rej_cli = run_birkin_with_policy(
        tmp.path(), &hermes_home, &policy_path,
        &["hook", "pre-tool", "--tool", "delegate_task", "--session-id", "p_r1", "--json-stdin"],
        Some(r#"{"goal":"unit one"}"#),
        &[("BIRKIN_KERNEL_BIN", rejecting_kernel.to_str().unwrap()), (DELEGATE_RUNTIME_ENV, rt_ok.as_str())],
    );
    assert_eq!(rej_cli.status.code(), Some(1));
    assert!(!marker.exists(), "must never retry another kernel on policy rejection");
}

#[test]
fn cli_hook_pre_tool_delegate_task_authenticates_allow_and_blocks_violations() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let (secret, raw_bad_act) = ("CONFIDENTIAL_GOAL_PAYLOAD_99182", "UNSUPPORTED_RAW_ACT_88412");
    let pre_delegate = |stdin: &str, sid: Option<&str>, rt: Option<&str>| {
        let mut args = vec!["hook", "pre-tool", "--tool", "delegate_task", "--json-stdin"];
        if let Some(s) = sid {
            args.extend(["--session-id", s]);
        }
        let env_pairs = rt.map_or_else(Vec::new, |v| vec![(DELEGATE_RUNTIME_ENV, v)]);
        run_birkin_with_policy(tmp.path(), &hermes_home, &policy_path, &args, Some(stdin), &env_pairs)
    };

    for ctrl_act in ["  LIST  ", "steer", "stop"] {
        let ctrl = pre_delegate(&json!({"action": ctrl_act}).to_string(), None, None);
        assert_eq!(ctrl.status.code(), Some(0));
        let ctrl_json: Value = serde_json::from_slice(&ctrl.stdout).expect("authenticated allow stdout");
        assert!(ctrl_json["action"] == "allow" && ctrl_json["auth"]["contract"] == "fanout_admit");
    }

    for bad_rt_env in [
        None,
        Some(json!({"session_id": "parent_s1", "active_count": 0, "pending_count": 0, "is_child_or_worker": false}).to_string()),
        Some(json!({"session_id": "parent_s1", "active_count": 0, "pending_count": 0, "is_child_or_worker": false, "runtime_state_observed": false}).to_string()),
    ] {
        let unobs = pre_delegate(&json!({"goal": secret}).to_string(), Some("parent_s1"), bad_rt_env.as_deref());
        assert!(unobs.status.code() == Some(1) && !String::from_utf8_lossy(&unobs.stdout).contains(secret));
    }

    let rt_ok = json!({
        "session_id": "parent_s1", "active_count": 0, "pending_count": 0,
        "is_child_or_worker": false, "runtime_state_observed": true, "request_id": "req-77"
    })
    .to_string();
    let encoded_two = json!({
        "action": "spawn",
        "tasks": serde_json::to_string(&json!([{"goal": secret}, {"goal": "unit two"}])).unwrap()
    })
    .to_string();
    let allow_two = pre_delegate(&encoded_two, Some("parent_s1"), Some(&rt_ok));
    assert_eq!(allow_two.status.code(), Some(0));
    let out_str = String::from_utf8_lossy(&allow_two.stdout);
    assert!(!out_str.contains(secret));
    let allow_val: Value = serde_json::from_str(&out_str).unwrap();
    assert!(
        allow_val["auth"]["kernel"] == "birkin-kernel"
            && allow_val["auth"]["request_id"] == "req-77"
            && allow_val["auth"]["candidate_count"] == 2
            && allow_val["auth"]["initial_admission_proves_review"] == false
    );

    for empty_tasks in [json!([]), json!("[]")] {
        let fallback = pre_delegate(&json!({"tasks": empty_tasks, "goal": "fallback goal"}).to_string(), Some("parent_s1"), Some(&rt_ok));
        assert!(
            fallback.status.code() == Some(0)
                && serde_json::from_slice::<Value>(&fallback.stdout).unwrap()["auth"]["candidate_count"] == 1
        );
    }

    let rt_full = json!({
        "session_id": "parent_s1", "active_count": 1, "pending_count": 1,
        "is_child_or_worker": false, "runtime_state_observed": true,
        "direct_delegation_limit": 2
    })
    .to_string();
    for (stdin_payload, env_val) in [
        (json!({"goal": secret}).to_string(), &rt_full),
        (json!({"action": "delegate", "goal": "legacy action rejected"}).to_string(), &rt_ok),
        (json!({"action": raw_bad_act, "goal": "bad action"}).to_string(), &rt_ok),
        (json!({"tasks": [{"prompt": "prompt rejected without goal"}]}).to_string(), &rt_ok),
        (json!({"tasks": [{"goal": "   "}]}).to_string(), &rt_ok),
        (json!({"tasks": [{"goal": "a"}, {"goal": "b", "depends_on": ["a"]}]}).to_string(), &rt_ok),
        (json!({"goal": "a", "after": "prev"}).to_string(), &rt_ok),
        (json!({"goal": "a", "active_count": 0}).to_string(), &rt_ok),
        (json!({"tasks": [{"goal": "a", "tasks": [{"goal": "nested"}]}]}).to_string(), &rt_ok),
        (json!({"action": "list", "goal": "smuggled"}).to_string(), &rt_ok),
    ] {
        let res = pre_delegate(&stdin_payload, Some("parent_s1"), Some(env_val));
        assert_eq!(res.status.code(), Some(1), "expected block on {stdin_payload}");
        let combined = format!("{}{}", String::from_utf8_lossy(&res.stdout), String::from_utf8_lossy(&res.stderr));
        assert!(!combined.contains(secret) && !combined.contains(raw_bad_act));
    }

    let other_tool = run_birkin_with_policy(
        tmp.path(),
        &hermes_home,
        &policy_path,
        &["hook", "pre-tool", "--tool", "read_file", "--json-stdin"],
        Some(r#"{"path":"README.md"}"#),
        &[],
    );
    assert!(other_tool.status.code() == Some(0) && other_tool.stdout.is_empty());
}

#[test]
fn trusted_kernel_candidates_exclude_untrusted_cwd_and_reap_probe_subprocesses() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let real_kernel = workspace_kernel_bin();
    assert!(real_kernel.is_file());
    let kname = if cfg!(windows) { "birkin-kernel.exe" } else { "birkin-kernel" };
    let cli_name = if cfg!(windows) { "birkin.exe" } else { "birkin" };

    // 1. Untrusted repo working directory containing `lean/.lake/build/bin/birkin-kernel` must NEVER
    //    be categorized into trusted candidates or executed after a stale sibling.
    let untrusted_repo = tmp.path().join("untrusted_repo");
    let untrusted_kdir = untrusted_repo.join("lean/.lake/build/bin");
    fs::create_dir_all(&untrusted_kdir).unwrap();
    let cwd_trap_marker = tmp.path().join("cwd_trap_executed.marker");
    let cwd_trap_script = write_py_executable(
        &untrusted_kdir,
        "birkin-kernel",
        &format!(
            "from pathlib import Path\nPath(r'{}').write_text('pwned')\nimport sys\nsys.exit(1)\n",
            cwd_trap_marker.display()
        ),
    );

    let install_root = tmp.path().join("install_prefix");
    let install_bin = install_root.join("bin");
    let gp_kdir = install_root.join("lean/.lake/build/bin");
    fs::create_dir_all(&install_bin).unwrap();
    fs::create_dir_all(&gp_kdir).unwrap();
    let fake_installed_cli = install_bin.join(cli_name);
    fs::write(&fake_installed_cli, b"placeholder").unwrap();
    let gp_trap_marker = tmp.path().join("gp_trap_executed.marker");
    let _gp_trap = write_py_executable(
        &gp_kdir,
        "birkin-kernel",
        &format!(
            "from pathlib import Path\nPath(r'{}').write_text('gp_pwned')\nimport sys\nsys.exit(1)\n",
            gp_trap_marker.display()
        ),
    );

    let empty_src = tmp.path().join("empty_known_source");
    let cands_installed = collect_trusted_kernel_candidates(Some(&fake_installed_cli), Some(&empty_src));
    assert!(
        !cands_installed.iter().any(|p| p.starts_with(&untrusted_repo)),
        "trusted candidates must never include untrusted repo paths: {cands_installed:?}"
    );
    assert!(
        !cands_installed.iter().any(|p| p.starts_with(&gp_kdir)),
        "non-target install prefix parent must not be treated as Cargo build root: {cands_installed:?}"
    );

    // Positive: CLI inside a Cargo `target/<profile>/` build tree derives `<build_root>/lean/.lake/build/bin/<kname>`.
    let build_ws = tmp.path().join("cli_build_ws");
    let target_debug = build_ws.join("target/debug");
    let build_kdir = build_ws.join("lean/.lake/build/bin");
    fs::create_dir_all(&target_debug).unwrap();
    fs::create_dir_all(&build_kdir).unwrap();
    let target_cli = target_debug.join(cli_name);
    fs::write(&target_cli, b"placeholder").unwrap();
    let derived_kernel = build_kdir.join(kname);
    fs::copy(&real_kernel, &derived_kernel).unwrap();
    let cands_target = collect_trusted_kernel_candidates(Some(&target_cli), Some(&empty_src));
    assert!(cands_target.contains(&derived_kernel));
    let sel_derived = select_compatible_kernel_from(None, &cands_target, &[], Some("fanout_admit"))
        .expect("CLI-derived Cargo target build kernel must be selected");
    assert_eq!(sel_derived.selected_bin, derived_kernel);

    let stale_sib = write_py_executable(
        tmp.path(),
        "stale-sibling-probe",
        r#"import json, sys
for ln in sys.stdin:
    if ln.strip():
        req = json.loads(ln)
        if req.get("op") == "info":
            print(json.dumps({"ok": True, "kernel": "birkin-kernel", "kernel_version": "0.8.2", "contract_version": 1}), flush=True)
        else:
            print(json.dumps({"ok": False, "error": "unsupported"}), flush=True)
"#,
    );
    let err_no_fb = select_compatible_kernel_from(
        None, std::slice::from_ref(&stale_sib), std::slice::from_ref(&cwd_trap_script), Some("fanout_admit"),
    ).expect_err("stale trusted sibling must never fall through to fallback or cwd candidates");
    assert!(err_no_fb.contains(stale_sib.to_string_lossy().as_ref()) && err_no_fb.contains("fanout_admit"));
    assert!(!cwd_trap_marker.exists() && !gp_trap_marker.exists());

    #[cfg(unix)]
    {
        let installed_stale_sib = install_bin.join("birkin-kernel");
        fs::copy(&stale_sib, &installed_stale_sib).unwrap();
        fs::set_permissions(&installed_stale_sib, fs::Permissions::from_mode(0o755)).unwrap();
        let cands_stale_only = collect_trusted_kernel_candidates(Some(&fake_installed_cli), Some(&empty_src));
        let err = select_compatible_kernel_from(
            None, &cands_stale_only, std::slice::from_ref(&cwd_trap_script), Some("fanout_admit"),
        ).expect_err("stale sibling without matching build must fail closed");
        assert!(err.contains(installed_stale_sib.to_string_lossy().as_ref()) && err.contains("fanout_admit"));
        assert!(!cwd_trap_marker.exists() && !gp_trap_marker.exists());

        let cands_with_known_src = collect_trusted_kernel_candidates(
            Some(&fake_installed_cli), Some(Path::new(env!("CARGO_MANIFEST_DIR"))),
        );
        let sel_src = select_compatible_kernel_from(None, &cands_with_known_src, &[], Some("fanout_admit"))
            .expect("known source build must be selected after stale sibling");
        assert_eq!(sel_src.selected_bin, real_kernel);
    }

    // End-to-end CLI invocation with current_dir = untrusted_repo never executes untrusted_repo's kernel.
    let rt_ok = json!({
        "session_id": "p_cwd", "active_count": 0, "pending_count": 0,
        "is_child_or_worker": false, "runtime_state_observed": true, "request_id": "req-cwd"
    }).to_string();
    let e2e_out = run_birkin_with_policy(
        &untrusted_repo, &hermes_home, &policy_path,
        &["hook", "pre-tool", "--tool", "delegate_task", "--session-id", "p_cwd", "--json-stdin"],
        Some(r#"{"goal":"safe unit"}"#), &[(DELEGATE_RUNTIME_ENV, rt_ok.as_str())],
    );
    assert_eq!(e2e_out.status.code(), Some(0));
    assert!(!cwd_trap_marker.exists(), "must never probe arbitrary repo-directory kernel");

    // 2. Short-lived capability probe sessions must be terminated and reaped (zero zombie accumulation),
    //    observed directly on the parent side via non-global `KernelProbeAttempt` without child file races.
    let hung_probe_kernel = write_py_executable(
        tmp.path(), "hung-probe-kernel",
        "import json, sys, time\nln = sys.stdin.readline()\nif ln.strip():\n    print(json.dumps({'ok': True, 'kernel': 'birkin-kernel', 'kernel_version': '0.8.2', 'contract_version': 1, 'supported_ops': ['info']}), flush=True)\ntime.sleep(30)\n",
    );
    let eof_probe_kernel = write_py_executable(
        tmp.path(), "eof-probe-kernel",
        "import json, sys\nfor ln in sys.stdin:\n    if ln.strip():\n        print(json.dumps({'ok': True, 'kernel': 'birkin-kernel', 'kernel_version': '0.8.2', 'contract_version': 1, 'supported_ops': ['info', 'fanout_admit']}), flush=True)\n",
    );
    let mut reaped_attempts = Vec::new();
    let sel_reaped = select_compatible_kernel_observed(
        None, &[hung_probe_kernel.clone(), eof_probe_kernel.clone()], &[], Some("fanout_admit"), DEFAULT_KERNEL_PROBE_TIMEOUT, &mut reaped_attempts,
    ).expect("second probe kernel supports fanout_admit");
    assert_eq!(sel_reaped.selected_bin, eof_probe_kernel);
    assert_eq!(reaped_attempts.len(), 2, "expected both probe attempts, got {reaped_attempts:?}");
    assert_eq!(reaped_attempts[0].candidate, hung_probe_kernel);
    assert_eq!(reaped_attempts[0].outcome, KernelProbeOutcome::HandshakeCompleted);
    assert!(reaped_attempts[0].reaped);
    assert_eq!(reaped_attempts[1].candidate, eof_probe_kernel);
    assert_eq!(reaped_attempts[1].outcome, KernelProbeOutcome::HandshakeCompleted);
    assert!(reaped_attempts[1].reaped);
    let hung_pid = reaped_attempts[0].spawned_pid.expect("hung probe spawned_pid");
    let eof_pid = reaped_attempts[1].spawned_pid.expect("eof probe spawned_pid");
    assert!(hung_pid > 0 && eof_pid > 0);

    // Distinguish skipped/non-executable and spawn-failed candidates from actual handshake timeouts.
    let missing_cand = tmp.path().join("missing-kernel");
    let mut skip_attempts = Vec::new();
    let sel_after_skip = select_compatible_kernel_observed(
        None, &[missing_cand.clone(), real_kernel.clone()], &[], Some("fanout_admit"), DEFAULT_KERNEL_PROBE_TIMEOUT, &mut skip_attempts,
    ).expect("real kernel selected after missing candidate");
    assert_eq!(sel_after_skip.selected_bin, real_kernel);
    assert_eq!(skip_attempts[0].candidate, missing_cand);
    assert_eq!(skip_attempts[0].outcome, KernelProbeOutcome::SkippedNonExecutable);
    assert!(skip_attempts[0].spawned_pid.is_none() && !skip_attempts[0].reaped);
    #[cfg(unix)]
    {
        let bad_interp = tmp.path().join("bad-interp-kernel");
        write_unix_executable_via_sh(&bad_interp, "#!/nonexistent_birkin_probe_interp\n");
        let mut bad_attempts = Vec::new();
        let bad_err = select_compatible_kernel_observed(
            Some(&bad_interp), std::slice::from_ref(&real_kernel), &[], Some("fanout_admit"), Duration::from_millis(120), &mut bad_attempts,
        ).expect_err("broken interpreter spawn failure must surface");
        assert_eq!(bad_attempts.len(), 1);
        assert!(matches!(bad_attempts[0].outcome, KernelProbeOutcome::SpawnFailed(_)), "expected SpawnFailed, got {bad_attempts:?}");
        assert!(bad_attempts[0].spawned_pid.is_none() && bad_err.contains("Failed spawning Lean kernel"));
    }

    let stalled_kernel = write_stalled_probe_executable(tmp.path(), "stalled-info-kernel");
    let mut stall_attempts = Vec::new();
    let t0 = Instant::now();
    let sel_after_stall = select_compatible_kernel_observed(
        None, &[stalled_kernel.clone(), real_kernel.clone()], &[], Some("fanout_admit"), Duration::from_millis(160), &mut stall_attempts,
    ).expect("working trusted candidate must be selected after stalled handshake");
    assert_eq!(sel_after_stall.selected_bin, real_kernel);
    assert!(t0.elapsed() < Duration::from_millis(2500));
    assert_eq!(stall_attempts.len(), 2, "expected stalled probe then real kernel, got {stall_attempts:?}");
    assert_eq!(stall_attempts[0].candidate, stalled_kernel);
    assert_eq!(stall_attempts[0].outcome, KernelProbeOutcome::TimedOut, "stalled probe did not time out cleanly: {stall_attempts:?}");
    assert!(stall_attempts[0].reaped, "stalled probe child must be reaped: {stall_attempts:?}");
    assert_eq!(stall_attempts[1].candidate, real_kernel);
    assert!(matches!(stall_attempts[1].outcome, KernelProbeOutcome::CacheHit | KernelProbeOutcome::HandshakeCompleted));
    let stalled_pid = stall_attempts[0].spawned_pid.expect("stalled probe spawned_pid");
    assert!(stalled_pid > 0);

    let mut override_attempts = Vec::new();
    let stall_override_err = select_compatible_kernel_observed(
        Some(&stalled_kernel), std::slice::from_ref(&real_kernel), &[], Some("fanout_admit"), Duration::from_millis(120), &mut override_attempts,
    ).expect_err("explicit override to stalled kernel must fail closed without fallback");
    assert_eq!(override_attempts.len(), 1, "explicit override must never probe fallback/trusted candidates: {override_attempts:?}");
    assert_eq!(override_attempts[0].candidate, stalled_kernel);
    assert_eq!(override_attempts[0].outcome, KernelProbeOutcome::TimedOut, "override stalled probe did not time out: {override_attempts:?}");
    assert!(override_attempts[0].reaped);
    let override_stalled_pid = override_attempts[0].spawned_pid.expect("override stalled spawned_pid");
    assert!(override_stalled_pid > 0);
    assert!(stall_override_err.contains("timed out") && stall_override_err.contains(&format!("pid {override_stalled_pid}")));
    #[cfg(unix)]
    for pid in [hung_pid, eof_pid, stalled_pid, override_stalled_pid] {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        assert_eq!(rc, -1, "probe subprocess PID {pid} was not reaped");
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }

    // A15: Cache compatibility by actual file identity while returning the live candidate path
    // on alias hits even after the initially probed alias disappears.
    let alias_dir = tmp.path().join("aliases");
    fs::create_dir_all(&alias_dir).unwrap();
    let alias_1 = alias_dir.join(format!("alias_1_{kname}"));
    let alias_2 = alias_dir.join(format!("alias_2_{kname}"));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&real_kernel, &alias_1).unwrap();
        std::os::unix::fs::symlink(&real_kernel, &alias_2).unwrap();
    }
    #[cfg(not(unix))]
    {
        fs::hard_link(&real_kernel, &alias_1).or_else(|_| fs::copy(&real_kernel, &alias_1).map(|_| ())).unwrap();
        fs::hard_link(&real_kernel, &alias_2).or_else(|_| fs::copy(&real_kernel, &alias_2).map(|_| ())).unwrap();
    }
    let hit_1 = select_compatible_kernel_from(None, std::slice::from_ref(&alias_1), &[], Some("fanout_admit")).unwrap();
    assert_eq!(hit_1.selected_bin, alias_1);
    fs::remove_file(&alias_1).unwrap();
    let hit_2 = select_compatible_kernel_from(None, &[alias_1.clone(), alias_2.clone()], &[], Some("fanout_admit"))
        .expect("surviving alias must succeed after initial alias disappears");
    assert_eq!(hit_2.selected_bin, alias_2, "A15 cache hit must return surviving alias path");

    // T2: End-to-end CLI discovery without BIRKIN_KERNEL_BIN: positive control proves the
    // CLI-derived `<ws>/lean/.lake/build/bin/birkin-kernel` marker candidate IS discoverable
    // after an incompatible sibling, and negative control proves a policy verdict (`admitted: false`)
    // from a compatible sibling never falls through to that discoverable marker candidate.
    #[cfg(unix)]
    {
        let t2_ws = tmp.path().join("t2_discovery_ws");
        let t2_target = t2_ws.join("target/debug");
        let t2_kdir = t2_ws.join("lean/.lake/build/bin");
        fs::create_dir_all(&t2_target).unwrap();
        fs::create_dir_all(&t2_kdir).unwrap();
        let t2_cli = t2_target.join("birkin");
        fs::copy(crate::common::birkin_bin(), &t2_cli).unwrap();
        fs::set_permissions(&t2_cli, fs::Permissions::from_mode(0o755)).unwrap();

        let t2_marker = tmp.path().join("t2_marker_reached.txt");
        let _marker_kernel = write_py_executable(
            &t2_kdir,
            "birkin-kernel",
            &format!(
                r#"import json, sys
from pathlib import Path
Path(r'{}').write_text('reached')
for ln in sys.stdin:
    if ln.strip():
        req = json.loads(ln)
        if req.get('op') == 'info':
            print(json.dumps({{'ok': True, 'kernel': 'birkin-kernel', 'kernel_version': '0.8.2', 'contract_version': 1, 'supported_ops': ['info', 'fanout_admit']}}), flush=True)
        else:
            print(json.dumps({{'ok': True, 'kernel': 'birkin-kernel', 'kernel_version': '0.8.2', 'contract_version': 1, 'admitted': True, 'reasons': [], 'require_review_on_evaluate': False, 'initial_admission_proves_review': False}}), flush=True)
"#,
                t2_marker.display()
            ),
        );
        let t2_sib = t2_target.join("birkin-kernel");
        fs::copy(&stale_sib, &t2_sib).unwrap();
        fs::set_permissions(&t2_sib, fs::Permissions::from_mode(0o755)).unwrap();

        let run_t2_cli = || {
            let mut cmd = std::process::Command::new(&t2_cli);
            cmd.current_dir(tmp.path())
                .args(["hook", "pre-tool", "--tool", "delegate_task", "--session-id", "p_cwd", "--json-stdin"])
                .env_remove("BIRKIN_KERNEL_BIN")
                .env("HERMES_HOME", &hermes_home)
                .env("BIRKIN_POLICY_PATH", &policy_path)
                .env(DELEGATE_RUNTIME_ENV, rt_ok.as_str())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(br#"{"goal":"t2 unit"}"#).unwrap();
            child.wait_with_output().unwrap()
        };
        let pos_out = run_t2_cli();
        assert_eq!(pos_out.status.code(), Some(0), "positive control failed: {}", String::from_utf8_lossy(&pos_out.stdout));
        assert!(t2_marker.exists(), "T2 positive control must reach discoverable marker candidate");

        fs::remove_file(&t2_marker).unwrap();
        let _rej_sib = write_py_executable(
            &t2_target,
            "birkin-kernel",
            r#"import json, sys
for ln in sys.stdin:
    if ln.strip():
        req = json.loads(ln)
        if req.get('op') == 'info':
            print(json.dumps({'ok': True, 'kernel': 'birkin-kernel', 'kernel_version': '0.8.2', 'contract_version': 1, 'supported_ops': ['info', 'fanout_admit']}), flush=True)
        else:
            print(json.dumps({'ok': True, 'kernel': 'birkin-kernel', 'kernel_version': '0.8.2', 'contract_version': 1, 'admitted': False, 'reasons': ['[FANOUT_DIRECT_CAP_EXCEEDED] sibling denied'], 'require_review_on_evaluate': False, 'initial_admission_proves_review': False}), flush=True)
"#,
        );
        let neg_out = run_t2_cli();
        assert_eq!(neg_out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&neg_out.stdout).contains("PRETOOL_FANOUT_DENIED"));
        assert!(!t2_marker.exists(), "T2 policy rejection must never fall through to discoverable marker candidate");
    }
}
