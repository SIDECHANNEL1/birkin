use crate::common::{birkin_bin, find_python3_abs, write_test_policy};
use birkin::sidechannel::hermes_plugin::install_hermes_plugin;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn hermes_plugin_reservations_races_controls_auth_and_redaction() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let plugins_dir = tmp.path().join("plugins");
    install_hermes_plugin(&plugins_dir, Some(&birkin_bin())).unwrap();
    let outdated_cli = tmp
        .path()
        .join(if cfg!(windows) { "outdated.cmd" } else { "outdated.sh" });
    if cfg!(windows) {
        fs::write(&outdated_cli, "@echo off\r\nexit /b 0\r\n").unwrap();
    } else {
        fs::write(&outdated_cli, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&outdated_cli, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let script = tmp.path().join("verify_plugin.py");
    fs::write(
        &script,
        r#"import json, os, subprocess, sys, threading, types
from pathlib import Path
plugins_dir, real_birkin, outdated_birkin = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
# A4: Block any globally installed Hermes `tools` / `agent` packages before testing standalone 7-hook fallback.
for _mod_name in ("tools", "tools.delegate_tool_registry", "agent", "agent.delegation_context"):
    sys.modules[_mod_name] = None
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

# A3: Real child/worker environments (HERMES_SUBAGENT=1, HERMES_KANBAN_TASK, delegation_context flags) still block spawns while permitting controls.
for env_k, env_v in (("HERMES_SUBAGENT", "1"), ("HERMES_KANBAN_TASK", "card_child_1"), ("HERMES_DELEGATED_CHILD", "1")):
    os.environ[env_k] = env_v
    blk_child = assert_blk({"goal": "child_nested"}, "p_real_child", f"tc_ch_{env_k}")
    assert "FANOUT_NESTED_DELEGATION_FORBIDDEN" in blk_child["message"]
    assert pre({"action": "list"}, "p_real_child") is None
    os.environ.pop(env_k, None)
is_child_flag = True
assert "FANOUT_NESTED_DELEGATION_FORBIDDEN" in assert_blk({"goal": "ctx_child"}, "p_ctx_child", "tc_cc")["message"]
is_child_flag, kanban_flag = False, True
assert "FANOUT_NESTED_DELEGATION_FORBIDDEN" in assert_blk({"goal": "ctx_kanban"}, "p_ctx_kb", "tc_ck")["message"]
kanban_flag = False
"#,
    )
    .unwrap();

    let mut cmd = Command::new(find_python3_abs());
    cmd.env("HERMES_HOME", &hermes_home).env("BIRKIN_POLICY_PATH", &policy_path).env_remove("BIRKIN_KERNEL_BIN");
    // Pin a finite direct-delegation cap so the reservation/queue-debt assertions stay meaningful:
    // the owner default is unlimited, constrained callers express a cap through this env.
    cmd.env("BIRKIN_FANOUT_DIRECT_LIMIT", "2");
    for k in ["HERMES_SUBAGENT", "HERMES_KANBAN_TASK", "HERMES_KANBAN_TASK_ID", "SIBYL_DB_TASK_ID", "HERMES_DELEGATED_CHILD", "HERMES_PARENT_SESSION_ID", "HERMES_ONESHOT", "BIRKIN_AGENT_ROLE", "PYTHONPATH"] {
        cmd.env_remove(k);
    }
    let out = cmd.args([script.to_str().unwrap(), plugins_dir.to_str().unwrap(), birkin_bin().to_str().unwrap(), outdated_cli.to_str().unwrap()]).output().unwrap();
    assert!(
        out.status.success(),
        "plugin test failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hermes_plugin_idless_partial_duplicate_bg_reconciliation_deferred_veto_and_stagnation_digest() {
    let tmp = TempDir::new().unwrap();
    let (hermes_home, policy_path) = write_test_policy(tmp.path());
    let plugins_dir = tmp.path().join("plugins");
    install_hermes_plugin(&plugins_dir, Some(&birkin_bin())).unwrap();
    let script = tmp.path().join("verify_r7_a5_a6.py");
    fs::write(
        &script,
        r#"import json, sys, types
from pathlib import Path
for _mod_name in ("tools", "tools.delegate_tool_registry", "agent", "agent.delegation_context"):
    sys.modules[_mod_name] = None
sys.path.insert(0, str(Path(sys.argv[1])))
import birkin as plugin

reg_mod, tools_pkg = types.ModuleType("tools.delegate_tool_registry"), types.ModuleType("tools")
active_rows = []
reg_mod.list_active_subagents = lambda: list(active_rows)
tools_pkg.delegate_tool_registry = reg_mod
sys.modules["tools"], sys.modules["tools.delegate_tool_registry"] = tools_pkg, reg_mod

ctx_mod, agent_pkg = types.ModuleType("agent.delegation_context"), types.ModuleType("agent")
ctx_mod.is_delegated_child_process_context = lambda: False
ctx_mod.owned_kanban_task = lambda: False
agent_pkg.delegation_context = ctx_mod
sys.modules["agent"], sys.modules["agent.delegation_context"] = agent_pkg, ctx_mod

class HookCtx:
    def __init__(self): self.hooks = {}
    def register_hook(self, name, fn): self.hooks[name] = fn

ctx = HookCtx()
plugin.register(ctx)
h_pre = ctx.hooks["pre_tool_call"]
h_post = ctx.hooks["post_tool_call"]
h_start = ctx.hooks["subagent_start"]
h_stop = ctx.hooks["subagent_stop"]
end_s = plugin.on_session_end

pair_j = json.dumps({"tasks": [{"goal": "w1"}, {"goal": "w2"}]})
one_a = json.dumps({"goal": "unit_a"})
one_b = json.dumps({"goal": "unit_b"})

def assert_blk_j(payload, sid, tcid):
    r = h_pre("delegate_task", payload, session_id=sid, tool_call_id=tcid)
    assert isinstance(r, dict) and r.get("action") == "block", f"expected block, got {r!r}"

# R7-1: Absent subagent_ids on background dispatch (count=2), empty registry alone never frees,
# two late starts + two corresponding stops reconcile both slots once.
assert h_pre("delegate_task", pair_j, session_id="p_r7_absent", tool_call_id="tc_bg0") is None
h_post("delegate_task", pair_j, json.dumps({"status": "dispatched", "mode": "background", "count": 2}), session_id="p_r7_absent", tool_call_id="tc_bg0")
# Empty registry alone must NOT free queued/unstarted background capacity.
assert_blk_j(one_a, "p_r7_absent", "tc_queued_probe")
# Foreign owner child and uncorrelated stop must NOT free our debt.
active_rows[:] = [{"owner_agent_session_id": "foreign_parent", "subagent_id": "sa_foreign", "status": "running"}]
h_stop(parent_session_id="p_r7_absent", child_session_id="cs_unmatched")
assert_blk_j(one_a, "p_r7_absent", "tc_still_queued")
active_rows.clear()
# Late child 1 and 2 start: capacity stays full while running.
h_start(parent_session_id="p_r7_absent", child_session_id="cs_late1", child_subagent_id="sa_late1")
h_start(parent_session_id="p_r7_absent", child_session_id="cs_late2", child_subagent_id="sa_late2")
assert_blk_j(one_a, "p_r7_absent", "tc_while_running")
# One stops -> exactly 1 slot freed (1-unit probe would fit, 2-unit pair still blocked!).
h_stop(parent_session_id="p_r7_absent", child_session_id="cs_late1")
assert_blk_j(pair_j, "p_r7_absent", "tc_pair_too_big")
# Second stops -> full pair now succeeds!
h_stop(parent_session_id="p_r7_absent", child_session_id="cs_late2")
assert h_pre("delegate_task", pair_j, session_id="p_r7_absent", tool_call_id="tc_fresh_pair") is None
end_s("p_r7_absent")

# R7-2: Partial subagent_ids (count=2, subagent_ids=["sa_p1"]) + 1 late start/stop,
# with a pre-existing child ensuring pre-existing stop never steals our debt.
active_rows[:] = [{"owner_agent_session_id": "p_r7_part", "subagent_id": "sa_pre", "status": "running"}]
# Wait: pre-existing active_rows=1 allows 1 new unit; test pre-existing via start before any reservation and stop before pair:
active_rows.clear()
h_start(parent_session_id="p_r7_part", child_session_id="cs_pre", child_subagent_id="sa_pre")
h_stop(parent_session_id="p_r7_part", child_session_id="cs_pre")
assert h_pre("delegate_task", pair_j, session_id="p_r7_part", tool_call_id="tc_part") is None
h_post("delegate_task", pair_j, json.dumps({"status": "dispatched", "mode": "background", "count": 2, "subagent_ids": ["sa_p1"]}), session_id="p_r7_part", tool_call_id="tc_part")
h_start(parent_session_id="p_r7_part", child_session_id="cs_p1", child_subagent_id="sa_p1")
h_stop(parent_session_id="p_r7_part", child_session_id="cs_p1")
# 1 anonymous slot still held until second child starts and stops.
assert_blk_j(pair_j, "p_r7_part", "tc_part_still_one")
h_start(parent_session_id="p_r7_part", child_session_id="cs_p2", child_subagent_id="sa_p2")
h_stop(parent_session_id="p_r7_part", child_session_id="cs_p2")
assert h_pre("delegate_task", pair_j, session_id="p_r7_part", tool_call_id="tc_part_ok") is None
end_s("p_r7_part")

# R7-3: Duplicate subagent_ids (count=2, subagent_ids=["sa_d1", "sa_d1"]) + late registry discovery & completion.
assert h_pre("delegate_task", pair_j, session_id="p_r7_dup", tool_call_id="tc_dup") is None
h_post("delegate_task", pair_j, json.dumps({"status": "dispatched", "mode": "background", "count": 2, "subagent_ids": ["sa_d1", "sa_d1"]}), session_id="p_r7_dup", tool_call_id="tc_dup")
active_rows[:] = [
    {"owner_agent_session_id": "p_r7_dup", "subagent_id": "sa_d1", "status": "running"},
    {"owner_agent_session_id": "p_r7_dup", "subagent_id": "sa_d2", "status": "running"},
]
assert_blk_j(one_a, "p_r7_dup", "tc_dup_full")
# Both observed registry entries finish and leave active_rows -> both slots reconciled once!
active_rows.clear()
assert h_pre("delegate_task", pair_j, session_id="p_r7_dup", tool_call_id="tc_dup_ok") is None
end_s("p_r7_dup")

# A6-1: Two independent reservations A and B; B starts, A gets genuine host veto BEFORE B's dispatch response, B posts & stops -> fresh pair allowed.
assert h_pre("delegate_task", one_a, session_id="p_a6_before", tool_call_id="tc_A") is None
assert h_pre("delegate_task", one_b, session_id="p_a6_before", tool_call_id="tc_B") is None
h_start(parent_session_id="p_a6_before", child_session_id="cs_B", child_subagent_id="sa_B")
h_post("delegate_task", one_a, json.dumps({"error": "downstream policy veto"}), session_id="p_a6_before", tool_call_id="tc_A", status="blocked", error_type="plugin_block")
# While sa_B is still unattributed before B's post, a 2-unit pair must remain blocked!
assert_blk_j(pair_j, "p_a6_before", "tc_ambig_pair")
# Now B's dispatch response identifies sa_B -> A's deferred veto refunds!
h_post("delegate_task", one_b, json.dumps({"status": "dispatched", "mode": "background", "count": 1, "subagent_ids": ["sa_B"]}), session_id="p_a6_before", tool_call_id="tc_B")
h_stop(parent_session_id="p_a6_before", child_session_id="cs_B")
assert h_pre("delegate_task", pair_j, session_id="p_a6_before", tool_call_id="tc_after_before") is None
end_s("p_a6_before")

# A6-2: Two independent reservations A and B; B starts & posts dispatch response, THEN A gets genuine host veto, B stops -> fresh pair allowed.
assert h_pre("delegate_task", one_a, session_id="p_a6_after", tool_call_id="tc_A2") is None
assert h_pre("delegate_task", one_b, session_id="p_a6_after", tool_call_id="tc_B2") is None
h_start(parent_session_id="p_a6_after", child_session_id="cs_B2", child_subagent_id="sa_B2")
h_post("delegate_task", one_b, json.dumps({"status": "dispatched", "mode": "background", "count": 1, "subagent_ids": ["sa_B2"]}), session_id="p_a6_after", tool_call_id="tc_B2")
h_post("delegate_task", one_a, json.dumps({"error": "downstream policy veto"}), session_id="p_a6_after", tool_call_id="tc_A2", status="blocked", error_type="plugin_block")
h_stop(parent_session_id="p_a6_after", child_session_id="cs_B2")
assert h_pre("delegate_task", pair_j, session_id="p_a6_after", tool_call_id="tc_after_after") is None
end_s("p_a6_after")

# A6 negative: Solo reservation starts a child, then receives contradictory plugin_block veto -> child slot stays held until child stops!
assert h_pre("delegate_task", one_a, session_id="p_a6_solo", tool_call_id="tc_solo") is None
h_start(parent_session_id="p_a6_solo", child_session_id="cs_solo", child_subagent_id="sa_solo")
h_post("delegate_task", one_a, json.dumps({"error": "contradictory veto after start"}), session_id="p_a6_solo", tool_call_id="tc_solo", status="blocked", error_type="plugin_block")
assert_blk_j(pair_j, "p_a6_solo", "tc_solo_still_held")
h_stop(parent_session_id="p_a6_solo", child_session_id="cs_solo")
assert h_pre("delegate_task", pair_j, session_id="p_a6_solo", tool_call_id="tc_solo_freed") is None
end_s("p_a6_solo")

# R7-4 (early start + early stop race): Both identifiable children start AND stop BEFORE ID-less background post_tool_call.
assert h_pre("delegate_task", pair_j, session_id="p_r7_early2", tool_call_id="tc_e2") is None
h_start(parent_session_id="p_r7_early2", child_session_id="cs_e1", child_subagent_id="sa_e1")
h_stop(parent_session_id="p_r7_early2", child_session_id="cs_e1")
h_start(parent_session_id="p_r7_early2", child_session_id="cs_e2", child_subagent_id="sa_e2")
h_stop(parent_session_id="p_r7_early2", child_session_id="cs_e2")
# While tc_e2 has not posted yet, in-flight reservation still blocks a new spawn.
assert_blk_j(one_a, "p_r7_early2", "tc_before_post")
h_post("delegate_task", pair_j, json.dumps({"status": "dispatched", "mode": "background", "count": 2}), session_id="p_r7_early2", tool_call_id="tc_e2")
# Both early-stopped owned completions correlate once with zero leaked debt, and do not carry over to a later batch.
assert h_pre("delegate_task", pair_j, session_id="p_r7_early2", tool_call_id="tc_e2_next") is None
h_post("delegate_task", pair_j, json.dumps({"status": "dispatched", "mode": "background", "count": 2}), session_id="p_r7_early2", tool_call_id="tc_e2_next")
assert_blk_j(one_a, "p_r7_early2", "tc_e2_next_held")
end_s("p_r7_early2")

# R7-5 (1 early stop + 1 queued late start/stop, and 1 early stop + 1 running late stop):
assert h_pre("delegate_task", pair_j, session_id="p_r7_mix", tool_call_id="tc_m1") is None
h_start(parent_session_id="p_r7_mix", child_session_id="cs_m1", child_subagent_id="sa_m1")
h_stop(parent_session_id="p_r7_mix", child_session_id="cs_m1")
# Spoofed/mismatched parent_session_id, empty IDs, and duplicate replayed start/stop must never credit a 2nd slot.
h_start(parent_session_id="p_r7_mix", child_session_id="cs_m1", child_subagent_id="sa_m1")
h_stop(parent_session_id="p_r7_mix", child_session_id="cs_m1")
h_start(parent_session_id="p_r7_mix", child_session_id="cs_m2_live", child_subagent_id="sa_m2_live")
h_stop(parent_session_id="spoofed_parent", child_session_id="cs_m2_live")
h_stop(parent_session_id="", child_session_id="cs_m2_live")
h_stop(parent_session_id="p_r7_mix", child_session_id="")
h_post("delegate_task", pair_j, json.dumps({"status": "dispatched", "mode": "background", "count": 2}), session_id="p_r7_mix", tool_call_id="tc_m1")
# cs_m2_live is still running (spoofed stops were ignored), so a 2-unit pair is blocked until genuine stop!
assert_blk_j(pair_j, "p_r7_mix", "tc_m1_half")
h_stop(parent_session_id="p_r7_mix", child_session_id="cs_m2_live")
assert h_pre("delegate_task", pair_j, session_id="p_r7_mix", tool_call_id="tc_m2") is None
h_start(parent_session_id="p_r7_mix", child_session_id="cs_q1", child_subagent_id="sa_q1")
h_stop(parent_session_id="p_r7_mix", child_session_id="cs_q1")
h_post("delegate_task", pair_j, json.dumps({"status": "dispatched", "mode": "background", "count": 2}), session_id="p_r7_mix", tool_call_id="tc_m2")
# 1 early stop credited, 1 queued slot still held until late start + late stop.
assert_blk_j(pair_j, "p_r7_mix", "tc_m2_queued")
h_start(parent_session_id="p_r7_mix", child_session_id="cs_q2", child_subagent_id="sa_q2")
h_stop(parent_session_id="p_r7_mix", child_session_id="cs_q2")
assert h_pre("delegate_task", pair_j, session_id="p_r7_mix", tool_call_id="tc_m2_ok") is None
end_s("p_r7_mix")

# R7-6 (ambiguous concurrent anonymous ID-less dispatches + A6 sibling veto with early stop):
assert h_pre("delegate_task", one_a, session_id="p_r7_amb", tool_call_id="tc_aA") is None
assert h_pre("delegate_task", one_b, session_id="p_r7_amb", tool_call_id="tc_aB") is None
h_start(parent_session_id="p_r7_amb", child_session_id="cs_amb1", child_subagent_id="sa_amb1")
h_stop(parent_session_id="p_r7_amb", child_session_id="cs_amb1")
h_post("delegate_task", one_a, json.dumps({"status": "dispatched", "mode": "background", "count": 1}), session_id="p_r7_amb", tool_call_id="tc_aA")
# Ambiguous while tc_aB is still in flight: both slots remain accounted so a new spawn is blocked.
assert_blk_j(one_a, "p_r7_amb", "tc_amb_probe")
h_post("delegate_task", one_b, json.dumps({"status": "dispatched", "mode": "background", "count": 1}), session_id="p_r7_amb", tool_call_id="tc_aB")
assert_blk_j(pair_j, "p_r7_amb", "tc_amb_one_left")
h_start(parent_session_id="p_r7_amb", child_session_id="cs_amb2", child_subagent_id="sa_amb2")
h_stop(parent_session_id="p_r7_amb", child_session_id="cs_amb2")
assert h_pre("delegate_task", pair_j, session_id="p_r7_amb", tool_call_id="tc_amb_clear") is None
end_s("p_r7_amb")

assert h_pre("delegate_task", one_a, session_id="p_a6_early", tool_call_id="tc_vA") is None
assert h_pre("delegate_task", one_b, session_id="p_a6_early", tool_call_id="tc_vB") is None
h_start(parent_session_id="p_a6_early", child_session_id="cs_vB", child_subagent_id="sa_vB")
h_stop(parent_session_id="p_a6_early", child_session_id="cs_vB")
h_post("delegate_task", one_a, json.dumps({"error": "downstream policy veto"}), session_id="p_a6_early", tool_call_id="tc_vA", status="blocked", error_type="plugin_block")
h_post("delegate_task", one_b, json.dumps({"status": "dispatched", "mode": "background", "count": 1, "subagent_ids": ["sa_vB"]}), session_id="p_a6_early", tool_call_id="tc_vB")
assert h_pre("delegate_task", pair_j, session_id="p_a6_early", tool_call_id="tc_v_fresh") is None
end_s("p_a6_early")

# A5: Distinct delegate_task goals do not share stagnation failure state, while display shows ONLY action and units (zero goal text).
g1 = {"goal": "CONFIDENTIAL_GOAL_ALPHA_901"}
g2 = {"goal": "CONFIDENTIAL_GOAL_BETA_902"}
blk = {"action": "block", "message": "denied"}
assert plugin._record_stagnation_and_maybe_rewind("delegate_task", g1, blk, "p_a5", True) is None
assert plugin._record_stagnation_and_maybe_rewind("delegate_task", g2, blk, "p_a5", True) is None
rw = plugin._record_stagnation_and_maybe_rewind("delegate_task", g1, blk, "p_a5", True)
assert rw is not None and "(action=spawn,units=1)" in rw
assert "CONFIDENTIAL_GOAL_ALPHA_901" not in rw and "CONFIDENTIAL_GOAL_BETA_902" not in rw and "sha256" not in rw

# N5: Measured case — A posts count=1 without IDs before any start; B reserves; A starts; B starts
# and posts its ID; B stops -> 1 slot free; A stops -> 2 slots free. Plus early stops, reordered
# results, and preserving a genuinely queued unseen slot.
assert h_pre("delegate_task", one_a, session_id="p_n5", tool_call_id="tc_n5_A") is None
h_post("delegate_task", one_a, json.dumps({"status": "dispatched", "mode": "background", "count": 1}), session_id="p_n5", tool_call_id="tc_n5_A")
assert h_pre("delegate_task", one_b, session_id="p_n5", tool_call_id="tc_n5_B") is None
h_start(parent_session_id="p_n5", child_session_id="cs_n5_A", child_subagent_id="sa_n5_A")
h_start(parent_session_id="p_n5", child_session_id="cs_n5_B", child_subagent_id="sa_n5_B")
h_post("delegate_task", one_b, json.dumps({"status": "dispatched", "mode": "background", "count": 1, "subagent_ids": ["sa_n5_B"]}), session_id="p_n5", tool_call_id="tc_n5_B")
assert_blk_j(one_a, "p_n5", "tc_n5_full")
h_stop(parent_session_id="p_n5", child_session_id="cs_n5_B")
assert_blk_j(pair_j, "p_n5", "tc_n5_pair_still_one_busy")
assert h_pre("delegate_task", one_a, session_id="p_n5", tool_call_id="tc_n5_probe1") is None
h_post("delegate_task", one_a, json.dumps({"status": "completed", "results": [{"status": "completed", "summary": "ok"}]}), session_id="p_n5", tool_call_id="tc_n5_probe1", status="completed")
h_stop(parent_session_id="p_n5", child_session_id="cs_n5_A")
assert h_pre("delegate_task", pair_j, session_id="p_n5", tool_call_id="tc_n5_pair_ok") is None
end_s("p_n5")

# N5 early-stop + unseen queued slot: A posts count=1 without IDs, B reserves, A starts & stops BEFORE B posts its ID;
# and when A never starts at all, A's queued unseen slot remains held after B stops!
assert h_pre("delegate_task", one_a, session_id="p_n5_es", tool_call_id="tc_es_A") is None
h_post("delegate_task", one_a, json.dumps({"status": "dispatched", "mode": "background", "count": 1}), session_id="p_n5_es", tool_call_id="tc_es_A")
assert h_pre("delegate_task", one_b, session_id="p_n5_es", tool_call_id="tc_es_B") is None
h_start(parent_session_id="p_n5_es", child_session_id="cs_es_A", child_subagent_id="sa_es_A")
h_stop(parent_session_id="p_n5_es", child_session_id="cs_es_A")
h_start(parent_session_id="p_n5_es", child_session_id="cs_es_B", child_subagent_id="sa_es_B")
h_post("delegate_task", one_b, json.dumps({"status": "dispatched", "mode": "background", "count": 1, "subagent_ids": ["sa_es_B"]}), session_id="p_n5_es", tool_call_id="tc_es_B")
h_stop(parent_session_id="p_n5_es", child_session_id="cs_es_B")
assert h_pre("delegate_task", pair_j, session_id="p_n5_es", tool_call_id="tc_es_ok") is None
end_s("p_n5_es")

assert h_pre("delegate_task", one_a, session_id="p_n5_q", tool_call_id="tc_q_A") is None
h_post("delegate_task", one_a, json.dumps({"status": "dispatched", "mode": "background", "count": 1}), session_id="p_n5_q", tool_call_id="tc_q_A")
assert h_pre("delegate_task", one_b, session_id="p_n5_q", tool_call_id="tc_q_B") is None
h_start(parent_session_id="p_n5_q", child_session_id="cs_q_B", child_subagent_id="sa_q_B")
h_post("delegate_task", one_b, json.dumps({"status": "dispatched", "mode": "background", "count": 1, "subagent_ids": ["sa_q_B"]}), session_id="p_n5_q", tool_call_id="tc_q_B")
h_stop(parent_session_id="p_n5_q", child_session_id="cs_q_B")
assert_blk_j(pair_j, "p_n5_q", "tc_q_unseen_still_held")
end_s("p_n5_q")

# N6 & A5: A and B reserve 1 slot each; B starts and A receives a confirmed host veto; before B posts,
# a 1-slot probe fails while ownership remains uncertain; B posts bg count=1 WITHOUT IDs and stops -> fresh pair succeeds!
for reorder in (False, True):
    sid = "p_n6_reord" if reorder else "p_n6_main"
    assert h_pre("delegate_task", one_a, session_id=sid, tool_call_id="tc_n6_A") is None
    assert h_pre("delegate_task", one_b, session_id=sid, tool_call_id="tc_n6_B") is None
    h_start(parent_session_id=sid, child_session_id="cs_n6_B", child_subagent_id="sa_n6_B")
    if not reorder:
        h_post("delegate_task", one_a, json.dumps({"error": "downstream policy veto"}), session_id=sid, tool_call_id="tc_n6_A", status="blocked", error_type="plugin_block")
        assert_blk_j(one_a, sid, "tc_n6_uncertain_probe")
        h_post("delegate_task", one_b, json.dumps({"status": "dispatched", "mode": "background", "count": 1}), session_id=sid, tool_call_id="tc_n6_B")
    else:
        h_post("delegate_task", one_b, json.dumps({"status": "dispatched", "mode": "background", "count": 1}), session_id=sid, tool_call_id="tc_n6_B")
        assert_blk_j(one_a, sid, "tc_n6_uncertain_probe_r")
        h_post("delegate_task", one_a, json.dumps({"error": "downstream policy veto"}), session_id=sid, tool_call_id="tc_n6_A", status="blocked", error_type="plugin_block")
    assert_blk_j(pair_j, sid, "tc_n6_b_still_live")
    h_stop(parent_session_id=sid, child_session_id="cs_n6_B")
    assert h_pre("delegate_task", pair_j, session_id=sid, tool_call_id="tc_n6_fresh_pair") is None
    end_s(sid)

# N7: Generic content-only tool calls with distinct arguments stay in distinct stagnation buckets
# while keeping displays redacted and triggering on identical retries with zero raw content leakage.
sec_c1, sec_c2 = "PRIVATE_NOTE_PAYLOAD_4411", "PRIVATE_NOTE_PAYLOAD_4422"
assert plugin._record_stagnation_and_maybe_rewind("memory_note", {"content": sec_c1}, blk, "p_n7", True) is None
assert plugin._record_stagnation_and_maybe_rewind("memory_note", {"content": sec_c2}, blk, "p_n7", True) is None
rw_n7 = plugin._record_stagnation_and_maybe_rewind("memory_note", {"content": sec_c1}, blk, "p_n7", True)
assert rw_n7 is not None and "on memory_note (memory_note)" in rw_n7
assert sec_c1 not in rw_n7 and sec_c2 not in rw_n7
assert plugin._record_stagnation_and_maybe_rewind("post_msg", {"kind": "alert", "message": sec_c1}, blk, "p_n7", True) is None
assert plugin._record_stagnation_and_maybe_rewind("post_msg", {"kind": "alert", "message": sec_c2}, blk, "p_n7", True) is None
rw_n7_meta = plugin._record_stagnation_and_maybe_rewind("post_msg", {"kind": "alert", "message": sec_c2}, blk, "p_n7", True)
assert rw_n7_meta is not None and '{"kind": "alert"}' in rw_n7_meta and sec_c1 not in rw_n7_meta and sec_c2 not in rw_n7_meta
"#,
    )
    .unwrap();

    let mut cmd = Command::new(find_python3_abs());
    cmd.env("HERMES_HOME", &hermes_home).env("BIRKIN_POLICY_PATH", &policy_path).env_remove("BIRKIN_KERNEL_BIN");
    // R7 reconciliation asserts capacity blocking, so pin the finite (non-owner) cap of 2.
    cmd.env("BIRKIN_FANOUT_DIRECT_LIMIT", "2");
    for k in ["HERMES_SUBAGENT", "HERMES_KANBAN_TASK", "HERMES_KANBAN_TASK_ID", "SIBYL_DB_TASK_ID", "HERMES_DELEGATED_CHILD", "HERMES_PARENT_SESSION_ID", "HERMES_ONESHOT", "BIRKIN_AGENT_ROLE", "PYTHONPATH"] {
        cmd.env_remove(k);
    }
    let out = cmd.args([script.to_str().unwrap(), plugins_dir.to_str().unwrap()]).output().unwrap();
    assert!(
        out.status.success(),
        "R7/A5/A6 plugin test failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
