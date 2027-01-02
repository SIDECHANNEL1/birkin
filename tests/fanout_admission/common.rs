use birkin::contracts::fanout::{
    KernelFanoutRequest, KernelFanoutWorkerLink, KernelVerifierGroup, DELEGATE_RUNTIME_ENV,
};
#[cfg(unix)]
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub fn birkin_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_birkin"))
}

pub fn workspace_kernel_bin() -> PathBuf {
    let name = if cfg!(windows) {
        "birkin-kernel.exe"
    } else {
        "birkin-kernel"
    };
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("lean")
        .join(".lake")
        .join("build")
        .join("bin")
        .join(name)
}

/// Write an explicit hermetic `birkin-policy.yaml` so child CLI and rendered hook tests
/// never depend on the operator's host policy (`A3`).
pub fn write_test_policy(root: &Path) -> (PathBuf, PathBuf) {
    let hermes_home = root.join("hermes_home");
    fs::create_dir_all(&hermes_home).unwrap();
    let policy_path = hermes_home.join("birkin-policy.yaml");
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("birkin-policy.example.yaml");
    let body = fs::read_to_string(example).expect("read birkin-policy.example.yaml");
    fs::write(&policy_path, body).unwrap();
    (hermes_home, policy_path)
}

/// Resolve Python 3.9+ across the current `PATH` to an absolute executable path
/// before any test filters `PATH` (`A4`).
pub fn find_python3_abs() -> PathBuf {
    let path_var = env::var_os("PATH").unwrap_or_default();
    let names: &[&str] = if cfg!(windows) {
        &["python3.exe", "python.exe", "python3", "python"]
    } else {
        &["python3", "python"]
    };
    for dir in env::split_paths(&path_var) {
        for name in names {
            let cand = dir.join(name);
            if !cand.is_file() {
                continue;
            }
            #[cfg(unix)]
            if !fs::metadata(&cand).is_ok_and(|m| m.permissions().mode() & 0o111 != 0) {
                continue;
            }
            if Command::new(&cand)
                .args(["-c", "import sys; assert sys.version_info >= (3, 9)"])
                .output()
                .is_ok_and(|o| o.status.success())
            {
                return fs::canonicalize(&cand).unwrap_or(cand);
            }
        }
    }
    panic!("Python 3.9+ executable not found in PATH for the Python-side admission tests");
}

#[allow(clippy::too_many_arguments)]
pub fn direct_req(
    wf: bool,
    ctrl: bool,
    spawn: bool,
    peer: bool,
    obs: bool,
    child: bool,
    a: usize,
    p: usize,
    c: usize,
) -> KernelFanoutRequest {
    KernelFanoutRequest {
        surface: "direct_delegate".into(),
        payload_well_formed: wf,
        is_control_action: ctrl,
        has_spawn_payload: spawn,
        has_peer_dependency: peer,
        runtime_state_observed: obs,
        is_child_or_worker: child,
        active_count: a,
        pending_count: p,
        candidate_count: c,
        no_receipt_bypass: false,
        kanban_observed: false,
        wave_worker_ids: Vec::new(),
        verifier_groups: Vec::new(),
        direct_delegation_limit: None,
        plan_verifier_threshold: None,
    }
}

/// Pin a finite (or unlimited) direct delegation limit on an existing request.
pub fn with_direct_limit(mut req: KernelFanoutRequest, limit: Option<u32>) -> KernelFanoutRequest {
    req.direct_delegation_limit = limit;
    req
}

pub fn worker_link_card(
    id: &str,
    card_id: &str,
    model: &str,
    runtime: &str,
    live: bool,
    linked: bool,
) -> KernelFanoutWorkerLink {
    KernelFanoutWorkerLink {
        worker_id: id.into(),
        worker_card_id: card_id.into(),
        card_observed: true,
        status_live: live,
        linked_parent: linked,
        worker_model: model.into(),
        worker_runtime: runtime.into(),
    }
}

pub fn worker_link(
    id: &str,
    model: &str,
    runtime: &str,
    live: bool,
    linked: bool,
) -> KernelFanoutWorkerLink {
    worker_link_card(id, id, model, runtime, live, linked)
}

pub fn vgroup(id: &str, model: &str, worker_ids: &[&str], w_model: &str) -> KernelVerifierGroup {
    KernelVerifierGroup {
        verifier_id: id.into(),
        card_observed: true,
        status_pending: true,
        verifier_model: model.into(),
        verifier_runtime: String::new(),
        workers: worker_ids
            .iter()
            .map(|w| worker_link(w, w_model, "", true, true))
            .collect(),
    }
}

pub fn run_birkin_with_policy(
    cwd: &Path,
    hermes_home: &Path,
    policy_path: &Path,
    args: &[&str],
    stdin_text: Option<&str>,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(birkin_bin());
    cmd.current_dir(cwd)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in [
        DELEGATE_RUNTIME_ENV,
        "BIRKIN_KERNEL_BIN",
        "BIRKIN_AGENT_ROLE",
        "HERMES_SUBAGENT",
        "HERMES_KANBAN_TASK",
        "HERMES_KANBAN_TASK_ID",
        "SIBYL_DB_TASK_ID",
        "HERMES_DELEGATED_CHILD",
        "HERMES_PARENT_SESSION_ID",
        "HERMES_ONESHOT",
    ] {
        cmd.env_remove(k);
    }
    cmd.env("HERMES_HOME", hermes_home);
    cmd.env("BIRKIN_POLICY_PATH", policy_path);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdin(if stdin_text.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = cmd.spawn().expect("spawn birkin");
    if let Some(body) = stdin_text {
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(body.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait birkin")
}

#[cfg(unix)]
pub fn init_hermetic_repo(root: &Path) {
    for d in [".birkin", "src"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::write(
        root.join(".birkin/config.yaml"),
        "version: 1\nproject:\n  name: fanout-fixture\n  languages: [rust]\ntelemetry:\n  enabled: true\nworkflow:\n  enabled_contracts: [plan, scope, authority, review_closure]\n",
    )
    .unwrap();
    fs::write(root.join("src/work.txt"), "v0\n").unwrap();
    for args in [
        &["init"][..],
        &["add", "."][..],
        &[
            "-c",
            "core.hooksPath=.git/unused-hooks",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-m",
            "init",
        ][..],
    ] {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[cfg(unix)]
pub fn sh_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', r"'\''"))
}

#[cfg(unix)]
pub fn setup_fake_hermes_paths(tmp: &Path) -> (PathBuf, String, String) {
    setup_fake_hermes_paths_with_python(tmp, &find_python3_abs())
}

#[cfg(unix)]
pub fn setup_fake_hermes_paths_with_python(
    tmp: &Path,
    py_abs: &Path,
) -> (PathBuf, String, String) {
    let bin_dir = tmp.join("fake_bin");
    let safe_bin_dir = tmp.join("safe_bin");
    for d in [&bin_dir, &safe_bin_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let default_board = tmp.join("default_kanban_board.json");
    if !default_board.exists() {
        write_json(
            &default_board,
            &json!({
                "card_fast": kanban_card("card_fast", "ready", Some("default"), Some("openai/model-worker"), &[], &[]),
                "card_slow": {
                    "_test_sleep_sec": 2.0,
                    "task": {
                        "id": "card_slow",
                        "model_override": "openai/model-worker",
                        "provider_override": null,
                        "status": "ready",
                        "assignee": "default",
                        "description": "CARD_BODY_DO_NOT_LEAK"
                    },
                    "parents": [],
                    "children": []
                }
            }),
        );
    }
    let py_code = concat!(
        "import json,os,sys,time; ",
        "hr=os.environ.get('TEST_KANBAN_HOLD_READY_FILE',''); ",
        "rf=os.environ.get('TEST_KANBAN_RELEASE_FILE',''); ",
        "open(hr,'w').write('ready') if hr else None; ",
        "t0=time.monotonic()\n",
        "while rf and not os.path.exists(rf) and time.monotonic()-t0<4.0: time.sleep(0.01)\n",
        "bf=os.environ.get('TEST_KANBAN_BOARD_FILE') or sys.argv[2]; ",
        "d=json.load(open(bf)); c=d.get(sys.argv[1]); ",
        "sl=float(os.environ.get('TEST_KANBAN_SLEEP_SEC') or (c.get('_test_sleep_sec',0) if isinstance(c,dict) else 0)); ",
        "time.sleep(sl) if sl>0 else None; ",
        "sys.exit(1) if not isinstance(c,dict) else print(json.dumps({k:v for k,v in c.items() if k!='_test_sleep_sec'}))"
    );
    let fake_hermes = bin_dir.join("hermes");
    fs::write(
        &fake_hermes,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"kanban\" ] && [ \"$2\" = \"show\" ] && [ \"$4\" = \"--json\" ]; then\n  exec {} -c {} \"$3\" {}\nfi\nexit 1\n",
            sh_single_quote(&py_abs.to_string_lossy()),
            sh_single_quote(py_code),
            sh_single_quote(&default_board.to_string_lossy()),
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_hermes, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = env::var_os("PATH").unwrap_or_default();
    for tool in ["git", "sh", "grep", "lean"] {
        if let Some(found) = env::split_paths(&orig_path)
            .map(|d| d.join(tool))
            .find(|p| p.is_file())
        {
            let _ = std::os::unix::fs::symlink(found, safe_bin_dir.join(tool));
        }
    }
    let mut filtered_dirs = vec![safe_bin_dir];
    filtered_dirs.extend(env::split_paths(&orig_path).filter(|d| !d.join("hermes").exists()));
    let no_hermes_path = env::join_paths(&filtered_dirs)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let path_with_hermes = format!("{}:{no_hermes_path}", bin_dir.display());
    (fake_hermes, no_hermes_path, path_with_hermes)
}

#[cfg(unix)]
pub fn plan_cards_with_verifiers(
    specs: &[(&str, &str, &[&str], Option<&str>)],
    verifier_cards: &[&str],
) -> Value {
    let tasks: Vec<Value> = specs
        .iter()
        .map(|(id, status, evidence, card_id)| {
            let mut obj = json!({
                "id": id,
                "title": format!("Task {id}"),
                "context": "Isolated context",
                "expected_behavior": "Update src/work.txt to v1",
                "owner": "implementation",
                "status": status,
                "depends_on": [],
                "completion_evidence": evidence,
                "allowed_paths": ["src/"],
                "forbidden_paths": [".birkin/"],
                "acceptance": ["src/work.txt contains v1"],
                "verification": [{"method": "grep -q v1 src/work.txt", "expected": "exit_code == 0"}],
                "stop_conditions": ["Scope conflict"]
            });
            if let Some(cid) = card_id {
                obj["kanban_card_id"] = json!(cid);
            }
            obj
        })
        .collect();
    let mut doc = json!({
        "version": 1,
        "intent": "implement",
        "outcome": "Test fan-out plan wave",
        "non_goals": [],
        "constraints": ["English only"],
        "evidence": ["src/work.txt"],
        "questions": [],
        "tasks": tasks
    });
    if !verifier_cards.is_empty() {
        doc["verifier_cards"] = json!(verifier_cards);
    }
    doc
}

#[cfg(unix)]
pub fn plan_cards(specs: &[(&str, &str, &[&str], Option<&str>)]) -> Value {
    plan_cards_with_verifiers(specs, &[])
}

#[cfg(unix)]
pub fn kanban_card(
    id: &str,
    status: &str,
    assignee: Option<&str>,
    model: Option<&str>,
    parents: &[&str],
    children: &[&str],
) -> Value {
    json!({
        "task": {
            "id": id,
            "model_override": model,
            "provider_override": null,
            "status": status,
            "assignee": assignee,
            "description": "CARD_BODY_DO_NOT_LEAK"
        },
        "parents": parents,
        "children": children
    })
}

#[cfg(unix)]
pub fn write_json(path: &Path, val: &Value) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, serde_json::to_string(val).unwrap()).unwrap();
}

#[cfg(unix)]
pub fn mutate_json(base: &Value, f: impl FnOnce(&mut Value)) -> Value {
    let mut c = base.clone();
    f(&mut c);
    c
}
