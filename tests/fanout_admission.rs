//! Integration and kernel behavior tests for pre-spawn delegation and fan-out admission
//! (`BirkinSpec.FanoutAdmission` / `birkin-kernel` op `fanout_admit`).

use birkin::fanout_contract::{
    certify_fanout, eval_fanout, is_live_kanban_worker_status, KernelFanoutRequest,
    KernelFanoutWorkerLink, KernelVerifierGroup, DELEGATE_RUNTIME_ENV,
};
use birkin::hermes_plugin::install_hermes_plugin;
#[cfg(unix)]
use birkin::ledger::git_revision_state;
use serde_json::{json, Value};
#[cfg(unix)]
use std::{env, os::unix::fs::PermissionsExt};
use std::{fs, io::Write, path::{Path, PathBuf}, process::{Command, Output, Stdio}};
use tempfile::TempDir;

fn birkin_bin() -> PathBuf { PathBuf::from(env!("CARGO_BIN_EXE_birkin")) }

#[allow(clippy::too_many_arguments)]
fn direct_req(wf: bool, ctrl: bool, spawn: bool, peer: bool, obs: bool, child: bool, a: usize, p: usize, c: usize) -> KernelFanoutRequest {
    KernelFanoutRequest {
        surface: "direct_delegate".into(), payload_well_formed: wf, is_control_action: ctrl, has_spawn_payload: spawn,
        has_peer_dependency: peer, runtime_state_observed: obs, is_child_or_worker: child, active_count: a, pending_count: p,
        candidate_count: c, no_receipt_bypass: false, kanban_observed: false, wave_worker_ids: Vec::new(), verifier_groups: Vec::new(),
    }
}

fn worker_link(id: &str, model: &str, runtime: &str, live: bool, linked: bool) -> KernelFanoutWorkerLink {
    KernelFanoutWorkerLink { worker_id: id.into(), card_observed: true, status_live: live, linked_parent: linked, worker_model: model.into(), worker_runtime: runtime.into() }
}

fn vgroup(id: &str, model: &str, worker_ids: &[&str], w_model: &str) -> KernelVerifierGroup {
    KernelVerifierGroup { verifier_id: id.into(), card_observed: true, status_pending: true, verifier_model: model.into(), verifier_runtime: String::new(), workers: worker_ids.iter().map(|w| worker_link(w, w_model, "", true, true)).collect() }
}

fn run_birkin(cwd: &Path, args: &[&str], stdin_text: Option<&str>, extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(birkin_bin());
    cmd.current_dir(cwd).args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.env_remove(DELEGATE_RUNTIME_ENV);
    for (k, v) in extra_env { cmd.env(k, v); }
    cmd.stdin(if stdin_text.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn().expect("spawn birkin");
    if let Some(body) = stdin_text { child.stdin.as_mut().expect("stdin").write_all(body.as_bytes()).expect("write stdin"); }
    child.wait_with_output().expect("wait birkin")
}

#[test]
fn kernel_fanout_admit_and_certify_positive_and_negative_matrix() {
    let v_ctrl = eval_fanout(&direct_req(true, true, false, false, false, false, 4, 2, 0)).expect("ctrl");
    assert!(v_ctrl.verdict.admitted && !v_ctrl.require_review_on_evaluate && !v_ctrl.initial_admission_proves_review);
    assert!(!eval_fanout(&direct_req(true, true, true, false, true, false, 0, 0, 1)).unwrap().verdict.admitted);

    for (a, p, c) in [(0, 0, 1), (0, 0, 2), (1, 0, 1), (0, 1, 1)] {
        let res = eval_fanout(&direct_req(true, false, true, false, true, false, a, p, c)).unwrap();
        assert!(res.verdict.admitted && !res.initial_admission_proves_review);
    }
    assert!(certify_fanout(&direct_req(true, false, true, false, true, false, 1, 0, 1), None).unwrap().certified);

    for bad in [
        direct_req(true, false, true, false, true, false, 0, 0, 3), direct_req(true, false, true, false, true, false, 2, 0, 1),
        direct_req(true, false, true, false, true, false, 1, 1, 1), direct_req(true, false, true, false, true, false, 0, 2, 1),
        direct_req(true, false, true, true, true, false, 0, 0, 1), direct_req(true, false, true, false, true, true, 0, 0, 1),
        direct_req(true, false, true, false, false, false, 0, 0, 1), direct_req(false, false, true, false, true, false, 0, 0, 1),
    ] {
        let res = eval_fanout(&bad).unwrap();
        assert!(!res.verdict.admitted && !res.verdict.reasons.is_empty());
    }
    assert!(!certify_fanout(&direct_req(true, false, true, false, true, false, 2, 0, 1), None).unwrap().certified);

    let plan_two = KernelFanoutRequest {
        surface: "structured_plan".into(), payload_well_formed: true, is_control_action: false,
        has_spawn_payload: true, has_peer_dependency: false, runtime_state_observed: true,
        is_child_or_worker: false, active_count: 1, pending_count: 0, candidate_count: 1,
        no_receipt_bypass: false, kanban_observed: false,
        wave_worker_ids: vec!["w1".into(), "w2".into()], verifier_groups: Vec::new(),
    };
    let v_p2 = eval_fanout(&plan_two).unwrap();
    assert!(v_p2.verdict.admitted && !v_p2.require_review_on_evaluate);

    let mut plan_three = KernelFanoutRequest {
        wave_worker_ids: vec!["w1".into(), "w2".into(), "w3".into()], kanban_observed: true,
        verifier_groups: vec![vgroup("v1", "model-verifier", &["w1", "w2", "w3"], "model-worker")],
        ..plan_two
    };
    let v_p3 = eval_fanout(&plan_three).unwrap();
    assert!(v_p3.verdict.admitted && v_p3.require_review_on_evaluate && !v_p3.initial_admission_proves_review);
    assert!(certify_fanout(&plan_three, None).unwrap().certified);

    let plan_six = KernelFanoutRequest {
        wave_worker_ids: vec!["w1".into(), "w2".into(), "w3".into(), "w4".into(), "w5".into(), "w6".into()],
        verifier_groups: vec![vgroup("v1", "model-v1", &["w1", "w2", "w3"], "model-w"), vgroup("v2", "model-v2", &["w4", "w5", "w6"], "model-w")],
        ..plan_three.clone()
    };
    assert!(eval_fanout(&plan_six).unwrap().verdict.admitted);

    let mut same_model_no_rt = plan_three.clone();
    same_model_no_rt.verifier_groups[0].verifier_model = "model-worker".into();
    assert!(!eval_fanout(&same_model_no_rt).unwrap().verdict.admitted);

    let mut rt_distinct = plan_three.clone();
    rt_distinct.verifier_groups[0].verifier_model = "model-shared".into();
    rt_distinct.verifier_groups[0].verifier_runtime = "runtime-b".into();
    for w in &mut rt_distinct.verifier_groups[0].workers { w.worker_model = "model-shared".into(); w.worker_runtime = "runtime-a".into(); }
    assert!(eval_fanout(&rt_distinct).unwrap().verdict.admitted);

    let mut five_group = plan_three.clone();
    five_group.wave_worker_ids = vec!["w1".into(), "w2".into(), "w3".into(), "w4".into(), "w5".into()];
    five_group.verifier_groups[0].workers.extend([worker_link("w4", "model-worker", "", true, true), worker_link("w5", "model-worker", "", true, true)]);
    assert!(!eval_fanout(&five_group).unwrap().verdict.admitted);
    plan_three.no_receipt_bypass = true;
    assert!(!eval_fanout(&plan_three).unwrap().verdict.admitted);
    for ok_st in ["ready", "running", "in_progress"] { assert!(is_live_kanban_worker_status(ok_st)); }
    for bad_st in ["blocked", "done", "archived", "todo", ""] { assert!(!is_live_kanban_worker_status(bad_st)); }
}

#[test]
fn cli_hook_pre_tool_delegate_task_authenticates_allow_and_blocks_violations() {
    let tmp = TempDir::new().unwrap();
    let (secret, raw_bad_act) = ("CONFIDENTIAL_GOAL_PAYLOAD_99182", "UNSUPPORTED_RAW_ACT_88412");
    let pre_delegate = |stdin: &str, sid: Option<&str>, rt: Option<&str>| {
        let mut args = vec!["hook", "pre-tool", "--tool", "delegate_task", "--json-stdin"];
        if let Some(s) = sid { args.extend(["--session-id", s]); }
        let env_pairs = rt.map_or_else(Vec::new, |v| vec![(DELEGATE_RUNTIME_ENV, v)]);
        run_birkin(tmp.path(), &args, Some(stdin), &env_pairs)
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

    let rt_ok = json!({"session_id": "parent_s1", "active_count": 0, "pending_count": 0, "is_child_or_worker": false, "runtime_state_observed": true, "request_id": "req-77"}).to_string();
    let encoded_two = json!({"action": "spawn", "tasks": serde_json::to_string(&json!([{"goal": secret}, {"goal": "unit two"}])).unwrap()}).to_string();
    let allow_two = pre_delegate(&encoded_two, Some("parent_s1"), Some(&rt_ok));
    assert_eq!(allow_two.status.code(), Some(0));
    let out_str = String::from_utf8_lossy(&allow_two.stdout);
    assert!(!out_str.contains(secret));
    let allow_val: Value = serde_json::from_str(&out_str).unwrap();
    assert!(allow_val["auth"]["kernel"] == "birkin-kernel" && allow_val["auth"]["request_id"] == "req-77" && allow_val["auth"]["candidate_count"] == 2 && allow_val["auth"]["initial_admission_proves_review"] == false);

    for empty_tasks in [json!([]), json!("[]")] {
        let fallback = pre_delegate(&json!({"tasks": empty_tasks, "goal": "fallback goal"}).to_string(), Some("parent_s1"), Some(&rt_ok));
        assert!(fallback.status.code() == Some(0) && serde_json::from_slice::<Value>(&fallback.stdout).unwrap()["auth"]["candidate_count"] == 1);
    }

    let rt_full = json!({"session_id": "parent_s1", "active_count": 1, "pending_count": 1, "is_child_or_worker": false, "runtime_state_observed": true}).to_string();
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

    let other_tool = run_birkin(tmp.path(), &["hook", "pre-tool", "--tool", "read_file", "--json-stdin"], Some(r#"{"path":"README.md"}"#), &[]);
    assert!(other_tool.status.code() == Some(0) && other_tool.stdout.is_empty());
}

fn find_python3() -> String {
    for cand in ["python3", "python"] {
        if Command::new(cand).args(["-c", "import sys; assert sys.version_info >= (3, 9)"]).output().is_ok_and(|o| o.status.success()) {
            return cand.to_string();
        }
    }
    panic!("Python 3.9+ is required to execute rendered Hermes plugin tests");
}

#[test]
fn hermes_plugin_reservations_races_controls_auth_and_redaction() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    install_hermes_plugin(&plugins_dir, Some(&birkin_bin())).unwrap();
    let outdated_cli = tmp.path().join(if cfg!(windows) { "outdated.cmd" } else { "outdated.sh" });
    if cfg!(windows) {
        fs::write(&outdated_cli, "@echo off\r\nexit /b 0\r\n").unwrap();
    } else {
        fs::write(&outdated_cli, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&outdated_cli, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let script = tmp.path().join("verify_plugin.py");
    fs::write(&script, r#"import json, subprocess, sys, threading, types
from pathlib import Path
plugins_dir, real_birkin, outdated_birkin = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
sys.path.insert(0, str(plugins_dir))
import birkin as plugin

class HookCtx:
    def __init__(self): self.hooks = {}
    def register_hook(self, name, fn): self.hooks[name] = fn

# Standalone fallback without host delegation runtime: 7 hooks, blocks unobserved spawns, permits controls
iso_ctx = HookCtx()
plugin.register(iso_ctx)
assert "subagent_start" not in iso_ctx.hooks and "subagent_stop" not in iso_ctx.hooks and len(iso_ctx.hooks) == 7
assert plugin.on_pre_tool_call("delegate_task", {"goal": "unobs"}, session_id="p_iso", tool_call_id="tc_iso")["action"] == "block"
assert plugin.on_pre_tool_call("delegate_task", {"action": "list"}, session_id="p_iso") is None

reg_mod, tools_pkg = types.ModuleType("tools.delegate_tool_registry"), types.ModuleType("tools")
active_rows, reg_raise = [], False
def list_active_subagents():
    if reg_raise: raise RuntimeError("registry unavailable")
    return list(active_rows)
reg_mod.list_active_subagents, tools_pkg.delegate_tool_registry = list_active_subagents, reg_mod
sys.modules["tools"], sys.modules["tools.delegate_tool_registry"] = tools_pkg, reg_mod
assert plugin.on_pre_tool_call("delegate_task", {"goal": "no_ctx"}, session_id="p_noctx", tool_call_id="tc_nc")["action"] == "block"
assert plugin.on_pre_tool_call("delegate_task", {"action": "list"}, session_id="p_noctx") is None
ctx_mod, agent_pkg = types.ModuleType("agent.delegation_context"), types.ModuleType("agent")
is_child_flag, kanban_flag = False, False
child_fn, kanban_fn = (lambda: is_child_flag), (lambda: kanban_flag)
ctx_mod.is_delegated_child_process_context, ctx_mod.owned_kanban_task = child_fn, kanban_fn
agent_pkg.delegation_context = ctx_mod
sys.modules["agent"], sys.modules["agent.delegation_context"] = agent_pkg, ctx_mod

# With mocked host delegation runtime available: register() attaches both observer callbacks and callback path works
host_ctx = HookCtx()
plugin.register(host_ctx)
assert "subagent_start" in host_ctx.hooks and "subagent_stop" in host_ctx.hooks and len(host_ctx.hooks) == 9

captured_inputs, orig_run, force_timeout, sim_auth_mut = [], subprocess.run, False, None
def spy_run(*a, **kw):
    if force_timeout: raise subprocess.TimeoutExpired(cmd=a[0], timeout=5)
    if kw.get("input") is not None: captured_inputs.append(str(kw["input"]))
    if sim_auth_mut is not None:
        rt = json.loads((kw.get("env") or {}).get("BIRKIN_DELEGATE_RUNTIME_JSON", "{}"))
        auth = {"tool": "delegate_task", "contract": "fanout_admit", "kernel": "birkin-kernel", "kernel_version": "0.8.2", "contract_version": 1, "candidate_count": 1, "is_control_action": False, "initial_admission_proves_review": False, "request_id": rt.get("request_id", "")}
        sim_auth_mut(auth)
        return subprocess.CompletedProcess(a[0], 0, json.dumps({"action": "allow", "auth": auth}), "")
    return orig_run(*a, **kw)
plugin.subprocess.run = spy_run

def pre(arg, sid="p_main", tcid=""):
    return plugin.on_pre_tool_call("delegate_task", arg, session_id=sid, tool_call_id=tcid)
def post(res, sid="p_main", tcid="", args=None, status="", raw_none=False):
    a = None if raw_none else ({} if args is None else args)
    plugin.on_post_tool_call("delegate_task", a, res, session_id=sid, tool_call_id=tcid, status=status)
def start(p, cs, sa): plugin.on_subagent_start(parent_session_id=p, child_session_id=cs, child_subagent_id=sa)
def stop(p, cs): plugin.on_subagent_stop(parent_session_id=p, child_session_id=cs)
def end_s(p): plugin.on_session_end(p)
def assert_blk(arg, sid="p_main", tcid=""):
    res = pre(arg, sid, tcid)
    assert isinstance(res, dict) and res.get("action") == "block", f"expected block, got {res!r}"
    return res

host_ctx.hooks["subagent_start"](parent_session_id="p_cb", child_session_id="cs_cb", child_subagent_id="sa_cb")
assert_blk({"goal": "nested"}, "cs_cb")
assert_blk({"tasks": [{"goal": "a"}, {"goal": "b"}]}, "p_cb")
host_ctx.hooks["subagent_stop"](parent_session_id="p_cb", child_session_id="cs_cb")
assert pre({"tasks": [{"goal": "a"}, {"goal": "b"}]}, "p_cb", "tc_cb") is None
end_s("p_cb")

ctx_mod.owned_kanban_task = None
assert_blk({"goal": "noncall_k"}, "p_nc", "tc_nk"); assert pre({"action": "steer", "subagent_id": "s1", "message": "ok"}, "p_nc") is None
ctx_mod.owned_kanban_task, ctx_mod.is_delegated_child_process_context = kanban_fn, 123
assert_blk({"goal": "noncall_c"}, "p_nc", "tc_nc"); assert pre({"action": "stop", "subagent_id": "s1"}, "p_nc") is None
ctx_mod.is_delegated_child_process_context = child_fn

for bad_row in [{"subagent_id": "sa_x", "status": "running"}, {"owner_agent_session_id": None, "subagent_id": "sa_x", "status": "running"}, {"owner_agent_session_id": "   ", "subagent_id": "sa_x", "status": "running"}, {"owner_agent_session_id": 42, "subagent_id": "sa_x", "status": "running"}]:
    active_rows[:] = [bad_row]
    assert_blk({"goal": "bad_owner"}, "p_bown", "tc_bo"); assert pre({"action": "list"}, "p_bown") is None
active_rows[:] = [{"owner_agent_session_id": "other_p1", "subagent_id": "sa_o1", "status": "running"}, {"owner_agent_session_id": "other_p2", "subagent_id": "sa_o2", "status": "running"}]
assert pre({"tasks": [{"goal": "i1"}, {"goal": "i2"}]}, "p_indep", "tc_ind") is None
active_rows.clear(); end_s("p_indep")

sim_auth_mut = lambda a: None
assert pre({"goal": "sim_ok"}, "p_sim", "tc_sok") is None; end_s("p_sim")
for idx, mut in enumerate([
    lambda a: a.update(contract_version=True), lambda a: a.update(contract_version=1.0), lambda a: a.update(contract_version="1"),
    lambda a: a.update(contract_version=2), lambda a: a.update(contract_version=0), lambda a: a.update(contract="other_contract"),
    lambda a: a.update(candidate_count=True), lambda a: a.update(candidate_count=1.0), lambda a: a.update(candidate_count=2),
    lambda a: a.update(is_control_action=True), lambda a: a.update(is_control_action=0),
    lambda a: a.update(initial_admission_proves_review=0), lambda a: a.update(kernel_version=1),
]):
    sim_auth_mut = mut
    assert_blk({"goal": "sim_bad"}, "p_sim", f"tc_sb_{idx}")
sim_auth_mut = None

secret, bad_act = "TOP_SECRET_DELEGATE_GOAL_7781", "RAW_UNSUPPORTED_ACT_5512"
assert pre({"tasks": [{"goal": secret}, {"goal": "second"}]}, "p_main", "tc_ok") is None
assert "goal" not in json.loads(captured_inputs[-1]) and secret not in captured_inputs[-1] and not plugin._parent_gate_lock("p_main").locked()

assert pre({"tasks": "[]", "goal": "solo"}, "subagent_named_parent", "tc_solo") is None
post({"status": "completed"}, "subagent_named_parent", "tc_solo")
assert_blk({"tasks": [{"prompt": "no goal"}]}, "subagent_named_parent")
assert_blk({"action": "delegate", "goal": "old"}, "subagent_named_parent")
assert bad_act not in assert_blk({"action": bad_act, "goal": "x"}, "subagent_named_parent")["message"]

dup_blk = assert_blk({"goal": "dup"}, "p_main", "tc_ok")
post(dup_blk, "p_main", "tc_ok", args={"goal": "dup"}, status="blocked")
assert pre({"action": "list"}, "p_main") is None
post({"subagents": []}, "p_main", raw_none=True)
assert_blk({"goal": "still full"}, "p_main", "tc_extra")

start("p_main", "cs_1", "sa_1"); start("p_main", "cs_2", "sa_2")
assert_blk({"goal": "nested"}, "cs_1", "tc_n")
assert pre({"action": "list"}, "cs_1", "tc_nl") is None
stop("p_main", "cs_1")
post({"status": "dispatched", "mode": "background", "count": 2, "subagent_ids": ["sa_1", "sa_2"]}, "p_main", "tc_ok")
assert pre({"goal": "replacement"}, "p_main", "tc_rep") is None
post({"error": "boom"}, "p_main", "tc_rep", status="error")
stop("p_main", "cs_2")

assert pre({"goal": "A"}, "p_il", "call_A") is None and pre({"goal": "B"}, "p_il", "call_B") is None
start("p_il", "cs_B", "sa_B")
post({"status": "dispatched", "mode": "background", "count": 1, "subagent_ids": ["sa_B", "sa_B"]}, "p_il", "call_B")
assert_blk({"goal": "C1"}, "p_il", "call_C1")
active_rows[:] = [{"owner_agent_session_id": "p_il", "subagent_id": "sa_B", "status": "running"}]
assert_blk({"goal": "C2"}, "p_il", "call_C2")
active_rows.clear(); stop("p_il", "cs_B")
assert_blk({"tasks": [{"goal": "x"}, {"goal": "y"}]}, "p_il", "call_2")
end_s("p_il")

active_rows[:] = [{"owner_agent_session_id": "p_pre", "subagent_id": "unrelated_live", "status": "running"}]
assert pre({"goal": "first"}, "p_pre", "tc_p1") is None
assert_blk({"goal": "second"}, "p_pre", "tc_p2")
active_rows.clear(); end_s("p_pre")

start("p_old", "cs_old", "sa_old")
assert_blk({"tasks": [{"goal": "a"}, {"goal": "b"}]}, "p_old", "tc_o2")
assert pre({"goal": "one"}, "p_old", "tc_o1") is None
active_rows[:] = [{"owner_agent_session_id": "p_old", "subagent_id": "sa_old", "status": "running"}]
assert_blk({"goal": "two"}, "p_old", "tc_o3")
active_rows.clear(); stop("p_old", "cs_old")
assert pre({"goal": "after_old_stop"}, "p_old", "tc_o4") is None
end_s("p_old")

assert pre({"tasks": [{"goal": "p1"}, {"goal": "p2"}]}, "p_part", "tc_pt") is None
post("{malformed_bg_json", "p_part", "tc_pt")
assert_blk({"goal": "blocked"}, "p_part", "tc_pt2")
end_s("p_part")

assert pre({"goal": "u1"}, "p_unm", "tc_u1") is None
post("nonempty plain text output", "p_unm", "tc_u1", status="completed")
assert pre({"goal": "u2"}, "p_unm", "tc_u2") is None
post({"status": "running", "output": "partial"}, "p_unm", "tc_u2", status="ok")
assert_blk({"goal": "u3"}, "p_unm", "tc_u3")
stop("p_unm", "cs_uncorrelated"); stop("p_unm", "")
assert_blk({"goal": "u4"}, "p_unm", "tc_u4")
end_s("p_unm")
assert pre({"tasks": [{"goal": "d1"}, {"goal": "d2"}]}, "p_df", "tc_df") is None
dup_df = assert_blk({"goal": "dup"}, "p_df", "tc_df")
post({"status": "completed", "results": [{"status": "completed", "summary": "ok"}]}, "p_df", "tc_df")
assert pre({"tasks": [{"goal": "r1"}, {"goal": "r2"}]}, "p_df", "tc_df") is None
post(dup_df, "p_df", "tc_df", args={"goal": "dup"}, status="blocked")
assert_blk({"goal": "still_full"}, "p_df", "tc_df2")
end_s("p_df")
h_pre, h_post, pair_j = host_ctx.hooks["pre_tool_call"], host_ctx.hooks["post_tool_call"], json.dumps({"tasks": [{"goal": "a1"}, {"goal": "a2"}]})
assert h_pre("delegate_task", pair_j, session_id="p_la", tool_call_id="tc_veto") is None
h_post("delegate_task", pair_j, json.dumps({"error": "separate policy declined"}), session_id="p_la", tool_call_id="tc_veto", status="blocked", error_type="plugin_block")
assert h_pre("delegate_task", pair_j, session_id="p_la", tool_call_id="tc_live") is None
assert h_pre("delegate_task", pair_j, session_id="p_la", tool_call_id="tc_live")["action"] == "block"
h_post("delegate_task", pair_j, json.dumps({"error": "duplicate blocked"}), session_id="p_la", tool_call_id="tc_live", status="blocked", error_type="plugin_block")
assert h_pre("delegate_task", json.dumps({"action": "list"}), session_id="p_la", tool_call_id="tc_live") is None
h_post("delegate_task", json.dumps({"action": "list"}), json.dumps({"error": "separate policy declined"}), session_id="p_la", tool_call_id="tc_live", status="blocked", error_type="plugin_block")
assert h_pre("delegate_task", json.dumps({"action": "list"}), session_id="p_la", tool_call_id="tc_live") is None
h_post("delegate_task", None, json.dumps({"error": "separate policy declined"}), session_id="p_la", tool_call_id="tc_live", status="blocked", error_type="plugin_block")
h_post("delegate_task", pair_j, json.dumps({"error": "unidentified"}), session_id="p_la", tool_call_id="", status="blocked", error_type="plugin_block")
assert h_pre("delegate_task", json.dumps({"goal": "still_held"}), session_id="p_la", tool_call_id="tc_chk")["action"] == "block"; end_s("p_la")
for s_i, (a_v, r_v, st_v, et_v) in enumerate([(pair_j, {"action": "block", "message": "unconfirmed"}, "", ""), (pair_j, {"status": "blocked", "error": "unconfirmed"}, "blocked", ""), (None, {"error": "missing args"}, "blocked", "plugin_block"), (json.dumps({"goal": "mismatch"}), {"error": "wrong args"}, "blocked", "plugin_block")]):
    assert h_pre("delegate_task", pair_j, session_id=f"p_uc{s_i}", tool_call_id="tc_x") is None
    h_post("delegate_task", a_v, json.dumps(r_v), session_id=f"p_uc{s_i}", tool_call_id="tc_x", status=st_v, error_type=et_v)
    assert h_pre("delegate_task", json.dumps({"goal": "still_full"}), session_id=f"p_uc{s_i}", tool_call_id="tc_y")["action"] == "block"; end_s(f"p_uc{s_i}")
assert h_pre("delegate_task", pair_j, session_id="p_ru", tool_call_id="tc_ru") is None and h_pre("delegate_task", pair_j, session_id="p_ru", tool_call_id="tc_ru")["action"] == "block"
h_post("delegate_task", pair_j, json.dumps({"status": "completed", "results": [{"status": "completed", "summary": "ok"}]}), session_id="p_ru", tool_call_id="tc_ru", status="completed")
assert h_pre("delegate_task", pair_j, session_id="p_ru", tool_call_id="tc_ru") is None
h_post("delegate_task", pair_j, json.dumps({"error": "delayed birkin dup"}), session_id="p_ru", tool_call_id="tc_ru", status="blocked", error_type="plugin_block")
assert h_pre("delegate_task", json.dumps({"goal": "still_held"}), session_id="p_ru", tool_call_id="tc_ru_chk")["action"] == "block"; end_s("p_ru")
assert h_pre("delegate_task", pair_j, session_id="p_lb", tool_call_id="tc_lb1") is None
h_post("delegate_task", pair_j, json.dumps({"status": "completed", "results": [{"status": "completed", "summary": "Observed a [birkin fanout] rejection."}, {"status": "completed", "summary": "ok"}]}), session_id="p_lb", tool_call_id="tc_lb1", status="completed")
assert h_pre("delegate_task", pair_j, session_id="p_lb", tool_call_id="tc_lb2") is None; end_s("p_lb")
def run_race(sid, payloads):
    bar, out = threading.Barrier(len(payloads)), []
    ts = [threading.Thread(target=lambda i=i, pl=pl: (bar.wait(), out.append(pre(pl, sid, f"w_{i}")))) for i, pl in enumerate(payloads)]
    for t in ts: t.start()
    for t in ts: t.join()
    return out

assert run_race("p_1p1", [{"goal": "g0"}, {"goal": "g1"}]) == [None, None]
out2 = run_race("p_2p1", [{"tasks": [{"goal": "a"}, {"goal": "b"}]}, {"goal": "c"}])
assert sum(1 for r in out2 if r is None) == 1 and sum(1 for r in out2 if isinstance(r, dict) and r.get("action") == "block") == 1

plugin._BIRKIN_BIN = outdated_birkin
assert_blk({"goal": "sneak"}, "p_od", "tc_od")
assert pre({"action": "steer", "subagent_id": "s1", "message": "hi"}, "p_od") is None
plugin._BIRKIN_BIN, reg_raise = str(plugins_dir / "nonexistent-birkin"), True
assert_blk({"goal": "failclosed"}, "p_err", "tc_e")
assert pre({"action": "stop", "subagent_id": "s1"}, "p_err") is None
reg_raise, plugin._BIRKIN_BIN, force_timeout = False, real_birkin, True
assert_blk({"goal": "timeout"}, "p_to", "tc_to")
assert pre({"action": "list"}, "p_to") is None
force_timeout = False

for _ in range(4):
    rw = plugin._record_stagnation_and_maybe_rewind("delegate_task", {"action": bad_act, "goal": secret}, {"action": "block", "message": "denied"}, "p_stag", True)
assert rw is not None and "action=invalid" in rw and secret not in rw and bad_act not in rw
"#,
    ).unwrap();

    let out = Command::new(find_python3()).args([script.to_str().unwrap(), plugins_dir.to_str().unwrap(), birkin_bin().to_str().unwrap(), outdated_cli.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "plugin test failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

#[cfg(unix)]
fn init_hermetic_repo(root: &Path) {
    for d in [".birkin", "src"] { fs::create_dir_all(root.join(d)).unwrap(); }
    fs::write(root.join(".birkin/config.yaml"), "version: 1\nproject:\n  name: fanout-fixture\n  languages: [rust]\ntelemetry:\n  enabled: true\nworkflow:\n  enabled_contracts: [plan, scope, authority, review_closure]\n").unwrap();
    fs::write(root.join("src/work.txt"), "v0\n").unwrap();
    for args in [&["init"][..], &["add", "."][..], &["-c", "core.hooksPath=.git/unused-hooks", "-c", "commit.gpgSign=false", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "init"][..]] {
        let out = Command::new("git").current_dir(root).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    }
}
#[cfg(unix)]
fn plan_cards(specs: &[(&str, &str, &[&str], Option<&str>)]) -> Value {
    let tasks: Vec<Value> = specs.iter().map(|(id, status, evidence, card_id)| {
        let mut obj = json!({"id": id, "title": format!("Task {id}"), "context": "Isolated context", "expected_behavior": "Update src/work.txt to v1", "owner": "implementation", "status": status, "depends_on": [], "completion_evidence": evidence, "allowed_paths": ["src/"], "forbidden_paths": [".birkin/"], "acceptance": ["src/work.txt contains v1"], "verification": [{"method": "grep -q v1 src/work.txt", "expected": "exit_code == 0"}], "stop_conditions": ["Scope conflict"]});
        if let Some(cid) = card_id { obj["kanban_card_id"] = json!(cid); }
        obj
    }).collect();
    json!({"version": 1, "intent": "implement", "outcome": "Test fan-out plan wave", "non_goals": [], "constraints": ["English only"], "evidence": ["src/work.txt"], "questions": [], "tasks": tasks})
}
#[cfg(unix)]
fn kanban_card(id: &str, status: &str, assignee: Option<&str>, model: Option<&str>, parents: &[&str], children: &[&str]) -> Value {
    json!({"task": {"id": id, "model_override": model, "provider_override": null, "status": status, "assignee": assignee, "description": "CARD_BODY_DO_NOT_LEAK"}, "parents": parents, "children": children})
}
#[cfg(unix)]
fn write_json(path: &Path, val: &Value) { fs::write(path, serde_json::to_string(val).unwrap()).unwrap(); }
#[cfg(unix)]
fn mutate_json(base: &Value, f: impl FnOnce(&mut Value)) -> Value { let mut c = base.clone(); f(&mut c); c }

#[test]
#[cfg(unix)]
fn plan_unit_admit_live_hermes_path_and_post_admission_review_binding() {
    let tmp = TempDir::new().unwrap();
    let (meta_dir, bin_dir, safe_bin_dir) = (tmp.path().join("meta"), tmp.path().join("fake_bin"), tmp.path().join("safe_bin"));
    for d in [&meta_dir, &bin_dir, &safe_bin_dir] { fs::create_dir_all(d).unwrap(); }

    let fake_hermes = bin_dir.join("hermes");
    fs::write(&fake_hermes, format!("#!/bin/sh\nif [ \"$1\" = \"kanban\" ] && [ \"$2\" = \"show\" ] && [ \"$4\" = \"--json\" ]; then\n  exec '{}' -c 'import json,os,sys; d=json.load(open(os.environ[\"TEST_KANBAN_BOARD_FILE\"])); c=d.get(sys.argv[1]); sys.exit(1) if c is None else print(json.dumps(c))' \"$3\"\nfi\nexit 1\n", find_python3())).unwrap();
    fs::set_permissions(&fake_hermes, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = env::var_os("PATH").unwrap_or_default();
    for tool in ["git", "sh", "grep", "lean"] {
        if let Some(found) = env::split_paths(&orig_path).map(|d| d.join(tool)).find(|p| p.is_file()) {
            let _ = std::os::unix::fs::symlink(found, safe_bin_dir.join(tool));
        }
    }
    let mut filtered_dirs = vec![safe_bin_dir];
    filtered_dirs.extend(env::split_paths(&orig_path).filter(|d| !d.join("hermes").exists()));
    let no_hermes_path = env::join_paths(&filtered_dirs).unwrap().to_string_lossy().into_owned();
    let path_with_hermes = format!("{}:{no_hermes_path}", bin_dir.display());

    let (ledger_dir, history_path) = (meta_dir.join("ledgers"), meta_dir.join("history.jsonl"));
    let (repo_a, repo_b) = (tmp.path().join("repo_a"), tmp.path().join("repo_b"));
    for r in [&repo_a, &repo_b] { init_hermetic_repo(r); }
    let base_env = [("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()), ("PATH", &no_hermes_path)];

    let plan_a = meta_dir.join("plan_a.json");
    let admit_a = |task: &str, extra: &[&str], env_vars: &[(&str, &str)]| -> Output {
        let mut args = vec!["unit", "admit", "--plan", plan_a.to_str().unwrap(), "--task", task, "--role", "implement", "--tier", "W"];
        args.extend_from_slice(extra);
        run_birkin(&repo_a, &args, None, env_vars)
    };

    write_json(&plan_a, &plan_cards(&[("w1", "ready", &[], None), ("w2", "ready", &[], None), ("w3", "ready", &[], Some("card_w3")), ("w4", "ready", &[], None), ("w5", "ready", &[], None)]));
    let adm_w1 = admit_a("w1", &["--json"], &base_env);
    assert_eq!(adm_w1.status.code(), Some(0));
    let w1_rep: Value = serde_json::from_slice(&adm_w1.stdout).unwrap();
    assert!(w1_rep["require_review_on_evaluate"] == false && w1_rep["initial_admission_proves_review"] == false);

    write_json(&plan_a, &plan_cards(&[("w1", "in_progress", &[], None), ("w2", "ready", &[], None), ("w3", "ready", &[], Some("card_w3")), ("w4", "ready", &[], None)]));
    assert_eq!(admit_a("w2", &[], &base_env).status.code(), Some(0));

    write_json(&plan_a, &plan_cards(&[("w1", "in_progress", &[], None), ("w2", "in_progress", &[], None), ("w3", "ready", &[], Some("card_w3")), ("w4", "ready", &[], None)]));
    assert_eq!(admit_a("w3", &[], &base_env).status.code(), Some(1));

    let valid_board_val = json!({
        "w1": kanban_card("w1", "running", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "w2": kanban_card("w2", "running", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "card_w3": kanban_card("card_w3", "ready", Some("default"), Some("openai/model-worker"), &[], &["v_group1"]),
        "v_group1": kanban_card("v_group1", "todo", Some("reviewer-profile"), Some("anthropic/model-verifier"), &["w1", "w2", "card_w3"], &[])
    });
    let write_meta = |name: &str, val: Value| { let p = meta_dir.join(name); write_json(&p, &val); p };
    let valid_board = write_meta("board_valid.json", valid_board_val.clone());
    let hermes_env = [("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()), ("PATH", path_with_hermes.as_str()), ("TEST_KANBAN_BOARD_FILE", valid_board.to_str().unwrap())];
    assert_eq!(admit_a("w3", &["--no-receipt"], &hermes_env).status.code(), Some(1));

    for (idx, bad_board) in [
        mutate_json(&valid_board_val, |b| b["v_group1"]["task"]["model_override"] = json!("default")),
        mutate_json(&valid_board_val, |b| { b["w1"]["task"]["assignee"] = json!("profile-alpha"); b["v_group1"]["task"]["assignee"] = json!("profile-beta"); b["v_group1"]["task"]["model_override"] = json!("provider-x/model-worker"); }),
        mutate_json(&valid_board_val, |b| b["w1"]["task"]["assignee"] = Value::Null),
        mutate_json(&valid_board_val, |b| b["w1"]["task"]["status"] = json!("blocked")),
        mutate_json(&valid_board_val, |b| b["w1"]["task"]["status"] = json!("done")),
        mutate_json(&valid_board_val, |b| b["w2"]["task"]["status"] = json!("archived")),
        mutate_json(&valid_board_val, |b| { b.as_object_mut().unwrap().remove("w2"); }),
        mutate_json(&valid_board_val, |b| b["v_group1"]["task"]["status"] = json!("done")),
        mutate_json(&valid_board_val, |b| b["v_group1"]["parents"] = json!(["w1", "w2", "card_w3", "extra_card"])),
        mutate_json(&valid_board_val, |b| b["v_group1"]["parents"] = json!(["w1", "w2"])),
    ].into_iter().enumerate() {
        let bf = write_meta(&format!("bad_{idx}.json"), bad_board);
        let res = admit_a("w3", &[], &[("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap()), ("PATH", path_with_hermes.as_str()), ("TEST_KANBAN_BOARD_FILE", bf.to_str().unwrap())]);
        assert!(res.status.code() == Some(1) && !String::from_utf8_lossy(&res.stdout).contains("CARD_BODY_DO_NOT_LEAK"), "bad board {idx} should fail");
    }

    fs::write(repo_a.join("src/work.txt"), "v1\n").unwrap();
    let rev_w1_scoped = write_meta("review_w1.json", json!({"canonical_review_items": [], "plan": plan_a.to_str().unwrap(), "task": "w1"}));
    let verify_rev = |rev_path: &Path, extra: &[&str]| -> Output {
        let mut args = vec!["review-closure", "verify", rev_path.to_str().unwrap()];
        args.extend_from_slice(extra);
        run_birkin(&repo_a, &args, None, &hermes_env)
    };
    assert_eq!(verify_rev(&rev_w1_scoped, &["--reviewer-identity", "anthropic/model-verifier"]).status.code(), Some(0));

    let adm_w3 = admit_a("w3", &["--certify", "--json"], &hermes_env);
    assert_eq!(adm_w3.status.code(), Some(0), "w3 admit failed: {}", String::from_utf8_lossy(&adm_w3.stdout));
    let w3_rep: Value = serde_json::from_slice(&adm_w3.stdout).unwrap();
    assert!(w3_rep["verification_mode"] == "lean_certified" && w3_rep["require_review_on_evaluate"] == true && w3_rep["initial_admission_proves_review"] == false);

    let td_a = git_revision_state(&repo_a, None).tree_digest.unwrap();
    let checks_file = meta_dir.join("checks.json");
    fs::write(&checks_file, r#"{"checks":[{"id":"verify-v1","kind":"measured_command","command":"grep -q v1 src/work.txt","pass_condition":"exit_code == 0","boundary":"Measured source content in src/work.txt"}]}"#).unwrap();
    let make_handoff = |name: &str, tid: &str, td: &str| write_meta(name, json!({"task_id": tid, "claimed_status": "pass", "claimed_tree_digest": td, "claimed_changed_files": ["src/work.txt"], "claimed_checks": [{"id": "verify-v1", "exit_code": 0}]}));
    let (h_w1, h_w4) = (make_handoff("h_w1.json", "w1", &td_a), make_handoff("h_w4.json", "w4", &td_a));
    let eval_unit = |repo: &Path, plan_p: &Path, tid: &str, handoff_p: &Path, extra: &[&str]| -> Output {
        let mut args = vec!["unit", "evaluate", "--plan", plan_p.to_str().unwrap(), "--task", tid, "--handoff", handoff_p.to_str().unwrap(), "--checks", checks_file.to_str().unwrap()];
        args.extend_from_slice(extra);
        run_birkin(repo, &args, None, &hermes_env)
    };
    let eval_w1 = |extra: &[&str]| eval_unit(&repo_a, &plan_a, "w1", &h_w1, extra);

    let ev_preadm = eval_w1(&["--no-record-history", "--json"]);
    assert!(ev_preadm.status.code() == Some(1) && String::from_utf8_lossy(&ev_preadm.stdout).contains("predates unit admission"));

    write_json(&plan_a, &plan_cards(&[("w1", "ready", &[], None), ("w2", "done", &["c2"], None), ("w3", "done", &["c3"], Some("card_w3")), ("w4", "ready", &[], None)]));
    assert_eq!(admit_a("w1", &["--model", "wrong-worker-model"], &hermes_env).status.code(), Some(1));
    let readm_ok = admit_a("w1", &["--model", "openai/model-worker", "--json"], &hermes_env);
    assert!(readm_ok.status.code() == Some(0) && serde_json::from_slice::<Value>(&readm_ok.stdout).unwrap()["require_review_on_evaluate"] == true);

    assert_eq!(eval_unit(&repo_a, &plan_a, "w4", &h_w4, &["--no-record-history"]).status.code(), Some(0));
    let other_plan = write_meta("other_plan.json", plan_cards(&[("w1", "ready", &[], None)]));
    assert_eq!(eval_unit(&repo_a, &other_plan, "w1", &h_w1, &["--no-record-history"]).status.code(), Some(0));
    fs::write(repo_b.join("src/work.txt"), "v1\n").unwrap();
    let (plan_b, h_b) = (write_meta("plan_b.json", plan_cards(&[("w1", "ready", &[], None)])), make_handoff("h_b.json", "w1", &git_revision_state(&repo_b, None).tree_digest.unwrap()));
    assert_eq!(eval_unit(&repo_b, &plan_b, "w1", &h_b, &["--no-record-history"]).status.code(), Some(0));

    assert_eq!(run_birkin(&repo_a, &["plan", "verify", plan_a.to_str().unwrap()], None, &hermes_env).status.code(), Some(0));
    assert_eq!(eval_w1(&["--review-receipt", "plan-verify", "--no-record-history"]).status.code(), Some(1));

    let rev_unscoped = write_meta("rev_unscoped.json", json!({"canonical_review_items": []}));
    assert_eq!(verify_rev(&rev_unscoped, &["--reviewer-identity", "model-verifier"]).status.code(), Some(0));
    assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(1));
    assert_eq!(verify_rev(&rev_unscoped, &["--plan", plan_a.to_str().unwrap(), "--task", "w2", "--reviewer-identity", "model-verifier"]).status.code(), Some(0));
    assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(1));
    for bad_rev in ["other-unassigned-verifier", "provider-z/model-worker"] {
        assert_eq!(verify_rev(&rev_w1_scoped, &["--reviewer-identity", bad_rev]).status.code(), Some(0));
        assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(1));
    }

    let rev_contradict = write_meta("rev_contradict.json", json!({"canonical_review_items": [], "plan": plan_a.to_str().unwrap(), "task": "w1", "reviewer_identity": "openai/model-worker"}));
    let contradict_res = verify_rev(&rev_contradict, &["--reviewer-identity", "anthropic/model-verifier"]);
    assert!(contradict_res.status.code() == Some(5) && format!("{}{}", String::from_utf8_lossy(&contradict_res.stdout), String::from_utf8_lossy(&contradict_res.stderr)).contains("contradicts review state JSON"));
    assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(1));

    let rev_json_only = write_meta("rev_json_only.json", json!({"canonical_review_items": [], "plan": plan_a.to_str().unwrap(), "task": "w1", "reviewer_identity": "anthropic/model-verifier"}));
    assert_eq!(verify_rev(&rev_json_only, &[]).status.code(), Some(0));
    assert_eq!(eval_w1(&["--worker-identity", "spoofed-worker", "--no-record-history"]).status.code(), Some(1));
    let ev_pass = eval_w1(&["--history", history_path.to_str().unwrap(), "--certify", "--json"]);
    assert_eq!(ev_pass.status.code(), Some(0), "expected genuine review pass: {}", String::from_utf8_lossy(&ev_pass.stdout));
    let ev_json: Value = serde_json::from_slice(&ev_pass.stdout).unwrap();
    assert!(ev_json["admitted"] == true && ev_json["certification"]["certified"] == true);

    for entry in fs::read_dir(&ledger_dir).unwrap().flatten() {
        if entry.path().extension().and_then(|s| s.to_str()) == Some("jsonl") {
            writeln!(fs::OpenOptions::new().append(true).open(entry.path()).unwrap(), "{{corrupt").unwrap();
        }
    }
    assert_eq!(eval_w1(&["--no-record-history"]).status.code(), Some(5));
}
