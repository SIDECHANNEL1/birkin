//! Renderer for Birkin's fail-closed Hermes `delegate_task` pre-spawn reservation gate (Layer 2 `utils`).

pub fn render_hermes_delegate_guard_py() -> &'static str {
    r###"# Fail-closed delegate_task pre-spawn reservation gate & subagent lifecycle reconciler.
_DELEGATE_STATE_LOCK = threading.Lock()
_DELEGATE_PARENT_LOCKS: OrderedDict[str, threading.Lock] = OrderedDict()
_DELEGATE_PARENTS: OrderedDict[str, dict[str, Any]] = OrderedDict()
_ACTIVE_CHILD_SESSIONS: OrderedDict[str, str] = OrderedDict()
_DELEGATE_REQ_SEQ = 0

_DELEGATE_RUNTIME_ENV = "BIRKIN_DELEGATE_RUNTIME_JSON"
_FANOUT_CONTRACT_NAME, _FANOUT_CONTRACT_VERSION = "fanout_admit", 1
_DELEGATE_CONTROL_ACTIONS = frozenset({"list", "steer", "stop"})
_DELEGATE_SPAWN_ACTIONS = frozenset({"", "spawn"})
_DELEGATE_PEER_KEYS = frozenset({"depends_on", "dependsOn", "after", "blocked_by", "blockedBy", "requires"})
_DELEGATE_SPOOF_KEYS = frozenset({
    "active_count", "pending_count", "candidate_count", "runtime_state",
    "runtime_state_observed", "is_child_or_worker", "is_control_action",
    "payload_well_formed", "has_spawn_payload", "has_peer_dependency",
    "structural_input", "owner_agent_session_id", "parent_session_id",
    "trusted_runtime", "fanout_override", "bypass_fanout",
})
_DELEGATE_CHILD_PLATFORMS = frozenset({"subagent", "kanban", "delegate"})
_DELEGATE_CHILD_ENV_VARS = ("HERMES_SUBAGENT", "HERMES_KANBAN_TASK", "SIBYL_DB_TASK_ID", "HERMES_DELEGATED_CHILD", "HERMES_PARENT_SESSION_ID")
_DELEGATE_TERMINAL_STATUSES = frozenset({"stopped", "completed", "failed", "cancelled", "canceled", "done", "error", "terminated"})
_DELEGATE_SYNC_DONE_STATUSES = frozenset({"completed", "done", "finished", "succeeded", "success", "cancelled", "canceled", "stopped", "terminated"})
_DELEGATE_NONTERMINAL_STATUSES = frozenset({"running", "pending", "queued", "in_progress", "starting", "started", "dispatched", "active", "working"})

def _has_spoofed_delegate_keys(mapping: Mapping[str, Any]) -> bool:
    for k in mapping.keys():
        ks, low = str(k), str(k).lower()
        if low.startswith(("_birkin", "birkin_")) or ks in _DELEGATE_SPOOF_KEYS or low in _DELEGATE_SPOOF_KEYS:
            return True
    return False

def _has_peer_dependency_keys(mapping: Mapping[str, Any]) -> bool:
    return any(k in mapping and mapping.get(k) is not None for k in _DELEGATE_PEER_KEYS)

def _extract_delegate_structural(raw_args: Any) -> dict[str, Any]:
    """Parse untrusted delegate_task arguments into strictly structural fields (zero raw text)."""
    obj: Mapping[str, Any] | None = None
    if isinstance(raw_args, str):
        try:
            decoded = json.loads(raw_args)
            if isinstance(decoded, Mapping):
                obj = decoded
        except Exception:
            obj = None
    elif isinstance(raw_args, Mapping):
        obj = raw_args

    if obj is None or _has_spoofed_delegate_keys(obj):
        return {
            "action": "spawn", "is_control_action": False, "payload_well_formed": False,
            "has_spawn_payload": False, "has_peer_dependency": False, "candidate_count": 0,
        }

    well_formed, has_peer_dep = True, _has_peer_dependency_keys(obj)
    raw_act = obj.get("action")
    act = "" if raw_act is None else (raw_act.strip().lower() if isinstance(raw_act, str) else "")
    is_control = act in _DELEGATE_CONTROL_ACTIONS
    if (raw_act is not None and not isinstance(raw_act, str)) or (not is_control and act not in _DELEGATE_SPAWN_ACTIONS):
        well_formed = False
    for skey in ("context", "message", "subagent_id", "task_id", "model"):
        if obj.get(skey) is not None and not isinstance(obj.get(skey), str):
            well_formed = False
    if obj.get("background") is not None and not isinstance(obj.get("background"), bool):
        well_formed = False
    ts_val = obj.get("toolsets")
    if ts_val is not None and not (isinstance(ts_val, list) and all(isinstance(x, str) for x in ts_val)):
        well_formed = False

    raw_goal = obj.get("goal")
    has_goal = bool(raw_goal.strip()) if isinstance(raw_goal, str) else False
    if raw_goal is not None and not isinstance(raw_goal, str):
        well_formed = False
    raw_tasks, tasks_list = obj.get("tasks"), None
    if isinstance(raw_tasks, list):
        tasks_list = raw_tasks
    elif isinstance(raw_tasks, str):
        try:
            parsed_tasks = json.loads(raw_tasks)
            if isinstance(parsed_tasks, list):
                tasks_list = parsed_tasks
            else:
                well_formed = False
        except Exception:
            well_formed = False
    elif raw_tasks is not None:
        well_formed = False

    if tasks_list is not None and len(tasks_list) > 0:
        has_spawn, candidate_count = True, len(tasks_list)
        for item in tasks_list:
            if not isinstance(item, Mapping):
                well_formed = False
                continue
            if _has_spoofed_delegate_keys(item) or "tasks" in item or "action" in item:
                well_formed = False
            if _has_peer_dependency_keys(item):
                has_peer_dep = True
            ig, its = item.get("goal"), item.get("toolsets")
            if not isinstance(ig, str) or not ig.strip() or (item.get("context") is not None and not isinstance(item.get("context"), str)):
                well_formed = False
            if its is not None and not (isinstance(its, list) and all(isinstance(x, str) for x in its)):
                well_formed = False
    else:
        has_spawn, candidate_count = has_goal, (1 if has_goal else 0)

    return {
        "action": act if is_control else "spawn", "is_control_action": is_control,
        "payload_well_formed": well_formed, "has_spawn_payload": has_spawn,
        "has_peer_dependency": has_peer_dep, "candidate_count": candidate_count,
    }

def _is_pure_delegate_control(st: Mapping[str, Any]) -> bool:
    return (
        bool(st.get("payload_well_formed")) and bool(st.get("is_control_action"))
        and not bool(st.get("has_spawn_payload")) and not bool(st.get("has_peer_dependency"))
        and int(st.get("candidate_count") or 0) == 0
    )

def _parent_gate_lock(session_id: str) -> threading.Lock:
    with _DELEGATE_STATE_LOCK:
        lk = _DELEGATE_PARENT_LOCKS.get(session_id)
        if lk is None:
            lk = threading.Lock()
            _DELEGATE_PARENT_LOCKS[session_id] = lk
            while len(_DELEGATE_PARENT_LOCKS) > _MAX_TRACKED_SESSIONS * 2:
                oldest_sid, oldest_lk = next(iter(_DELEGATE_PARENT_LOCKS.items()))
                if oldest_sid == session_id or oldest_lk.locked() or oldest_sid in _DELEGATE_PARENTS:
                    break
                _DELEGATE_PARENT_LOCKS.pop(oldest_sid, None)
        else:
            _DELEGATE_PARENT_LOCKS.move_to_end(session_id)
        return lk

def _get_parent_delegate_state_locked(session_id: str) -> dict[str, Any]:
    st = _DELEGATE_PARENTS.get(session_id)
    if st is None:
        st = {
            "in_flight": OrderedDict(), "hook_started_uncommitted": set(),
            "preexisting_started": set(), "committed_bg_ids": set(),
            "registry_observed": set(), "stopped_ids": set(), "child_to_subagent": {},
            "seen_tcids": set(), "id_history_overflow": False,
            "anon_ctrl_count": 0, "unaccounted_bg_slots": 0, "anon_seq": 0,
        }
        _DELEGATE_PARENTS[session_id] = st
    else:
        _DELEGATE_PARENTS.move_to_end(session_id)
    return st

def _host_delegation_runtime_available() -> bool:
    try:
        from tools.delegate_tool_registry import list_active_subagents  # type: ignore
        return callable(list_active_subagents)
    except Exception:
        return False

def _observe_host_delegation_runtime(session_id: str, platform: str) -> tuple[bool, bool, set[str]]:
    """Lazily inspect Hermes delegation context and active subagent registry without prefix guessing."""
    is_child = any(_env_truthy(v) for v in _DELEGATE_CHILD_ENV_VARS)
    plat = (platform or "").strip().lower()
    if not plat and session_id:
        with _CADENCE_LOCK:
            plat = _SESSION_PLATFORMS.get(session_id, "")
    if plat in _DELEGATE_CHILD_PLATFORMS:
        is_child = True
    with _DELEGATE_STATE_LOCK:
        if session_id in _ACTIVE_CHILD_SESSIONS:
            is_child = True

    try:
        from agent.delegation_context import is_delegated_child_process_context, owned_kanban_task  # type: ignore
        from tools.delegate_tool_registry import list_active_subagents  # type: ignore
        if not (callable(is_delegated_child_process_context) and callable(owned_kanban_task) and callable(list_active_subagents)):
            return (False, is_child, set())
        if bool(is_delegated_child_process_context()) or bool(owned_kanban_task()):
            is_child = True
        records = list_active_subagents()
    except Exception:
        return (False, is_child, set())

    if not isinstance(records, (list, tuple)):
        return (False, is_child, set())

    live_for_parent: set[str] = set()
    for rec in records:
        if not isinstance(rec, Mapping):
            return (False, is_child, set())
        raw_st = rec.get("status")
        if raw_st is not None and not isinstance(raw_st, str):
            return (False, is_child, set())
        if (raw_st.strip().lower() if isinstance(raw_st, str) and raw_st.strip() else "running") in _DELEGATE_TERMINAL_STATUSES:
            continue
        for ckey in ("child_session_id", "session_id", "agent_session_id", "subagent_id"):
            cval = rec.get(ckey)
            if isinstance(cval, str) and cval.strip() == session_id:
                is_child = True
        owner, said = rec.get("owner_agent_session_id"), rec.get("subagent_id")
        if not isinstance(owner, str) or not owner.strip():
            return (False, is_child, set())
        if owner.strip() == session_id:
            if not isinstance(said, str) or not said.strip():
                return (False, is_child, set())
            live_for_parent.add(said.strip())

    return (True, is_child, live_for_parent)


def _reconcile_and_count_locked(pstate: dict[str, Any], live_registry_ids: set[str]) -> tuple[int, int]:
    """Conservatively count active and pending slots, isolating pre-existing registry and start-hook children."""
    for sa in live_registry_ids:
        pstate["registry_observed"].add(sa)
    for pool_key in ("committed_bg_ids", "preexisting_started"):
        for sa in list(pstate[pool_key]):
            if sa in pstate["registry_observed"] and sa not in live_registry_ids:
                pstate[pool_key].discard(sa)

    active_set = {sa for sa in live_registry_ids if sa not in pstate["stopped_ids"]}
    committed_unreg = {
        sa for sa in (pstate["committed_bg_ids"] | pstate["preexisting_started"])
        if sa not in active_set and sa not in pstate["stopped_ids"] and sa not in pstate["registry_observed"]
    }
    uncommitted_started = pstate["hook_started_uncommitted"] - pstate["committed_bg_ids"] - pstate["preexisting_started"] - pstate["stopped_ids"]
    in_flight_in_active = len(active_set & uncommitted_started)
    in_flight_started_unreg = len(uncommitted_started - active_set)
    total_in_flight_req = sum(int(v["slots"]) for v in pstate["in_flight"].values())
    in_flight_pending = max(in_flight_started_unreg, max(0, total_in_flight_req - in_flight_in_active))
    pending_count = len(committed_unreg) + in_flight_pending + int(pstate["unaccounted_bg_slots"])
    return (len(active_set), pending_count)

def _next_delegate_req_id(session_id: str) -> str:
    global _DELEGATE_REQ_SEQ
    with _DELEGATE_STATE_LOCK:
        _DELEGATE_REQ_SEQ += 1
        seq = _DELEGATE_REQ_SEQ
    return f"{session_id}:{seq}:{time.monotonic_ns()}"

def _invoke_birkin_pre_tool_cli(
    birkin_bin: str, tool_name: str, stdin_payload: Mapping[str, Any],
    session_id: str = "", extra_env: Mapping[str, str] | None = None, compact_json: bool = False,
) -> subprocess.CompletedProcess[str]:
    state_dir = str(Path(os.environ.get("TMPDIR") or Path.home() / ".hermes/cache/scratch"))
    cmd = [birkin_bin, "hook", "pre-tool", "--tool", tool_name, "--json-stdin", "--state-dir", state_dir]
    if session_id:
        cmd.extend(["--session-id", session_id])
    base_env = _birkin_subprocess_env()
    run_env = (dict(base_env) if base_env is not None else dict(os.environ)) if extra_env else base_env
    if extra_env and isinstance(run_env, dict):
        run_env.update(extra_env)
    encoded = json.dumps(stdin_payload, ensure_ascii=False, separators=(",", ":")) if compact_json else json.dumps(stdin_payload, ensure_ascii=False)
    return subprocess.run(
        cmd, input=encoded, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=5, check=False, env=run_env,
    )

def _invoke_birkin_fanout_cli(
    birkin_bin: str, structural_payload: dict[str, Any], runtime_env_payload: dict[str, Any], session_id: str,
) -> subprocess.CompletedProcess[str]:
    rt_json = json.dumps(runtime_env_payload, ensure_ascii=False, separators=(",", ":"))
    return _invoke_birkin_pre_tool_cli(
        birkin_bin, "delegate_task", structural_payload, session_id=session_id,
        extra_env={_DELEGATE_RUNTIME_ENV: rt_json}, compact_json=True,
    )

def _authenticate_fanout_allow(stdout: str, req_id: str, expected_candidates: int) -> bool:
    if type(req_id) is not str or not req_id or type(expected_candidates) is not int or expected_candidates <= 0:
        return False
    raw = (stdout or "").strip()
    if not raw.startswith("{"):
        return False
    try:
        data = json.loads(raw)
    except Exception:
        return False
    auth = data.get("auth") if type(data) is dict and data.get("action") == "allow" else None
    if type(auth) is not dict:
        return False
    cv, cc, kv = auth.get("contract_version"), auth.get("candidate_count"), auth.get("kernel_version")
    return (
        auth.get("tool") == "delegate_task" and auth.get("contract") == _FANOUT_CONTRACT_NAME
        and auth.get("kernel") == "birkin-kernel" and type(kv) is str and bool(kv.strip())
        and type(cv) is int and cv == _FANOUT_CONTRACT_VERSION
        and type(cc) is int and cc == expected_candidates
        and type(auth.get("request_id")) is str and auth.get("request_id") == req_id
        and auth.get("is_control_action") is False and auth.get("initial_admission_proves_review") is False
    )

def _extract_cli_block_message(proc: subprocess.CompletedProcess[str]) -> str:
    out = (proc.stdout or proc.stderr or "").strip()
    if proc.returncode == _POLICY_SCHEMA_EXIT_CODE:
        return _emit_policy_schema_mismatch(out)
    if out.startswith("{"):
        try:
            data = json.loads(out)
            if isinstance(data, dict) and data.get("message"):
                return str(data["message"])
        except Exception:
            pass
    return out or f"[birkin fanout] Blocked delegate_task (exit {proc.returncode})."


def _canonical_delegate_args_fp(raw_args: Any) -> str:
    obj = _parse_args(raw_args)
    if not obj:
        return ""
    try:
        return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="replace")).hexdigest()
    except Exception:
        return ""

def _mark_tcid_seen_locked(pstate: dict[str, Any], tcid: str) -> bool:
    if not tcid:
        return False
    seen = pstate["seen_tcids"]
    if tcid in seen or pstate["id_history_overflow"] or len(seen) >= 4096:
        if len(seen) >= 4096:
            pstate["id_history_overflow"] = True
        for k, ent in pstate["in_flight"].items():
            if pstate["id_history_overflow"] or k == tcid:
                ent["veto_eligible"] = False
        return False
    seen.add(tcid)
    return True

def _block_delegate_spawn(sid: str, tcid: str, msg: str) -> dict[str, str]:
    if sid and tcid:
        with _DELEGATE_STATE_LOCK:
            _mark_tcid_seen_locked(_get_parent_delegate_state_locked(sid), tcid)
    return {"action": "block", "message": msg}

def _handle_delegate_pre_tool_call(args: Any, **kwargs: Any) -> dict[str, str] | None:
    """Enforce pre-spawn fan-out admission on delegate_task without holding locks across execution."""
    pure_control, sid, tcid = False, str(kwargs.get("session_id") or "").strip(), str(kwargs.get("tool_call_id") or "").strip()
    try:
        structural = _extract_delegate_structural(args)
        pure_control = _is_pure_delegate_control(structural)
        platform = str(kwargs.get("platform") or "")
        _remember_session_platform(sid, platform)
        if pure_control:
            birkin_bin = _resolve_bin()
            if birkin_bin:
                try:
                    req_id = _next_delegate_req_id(sid or "control")
                    rt_env = {"session_id": sid, "active_count": 0, "pending_count": 0, "is_child_or_worker": False, "runtime_state_observed": False, "structural_input": True, "request_id": req_id}
                    proc = _invoke_birkin_fanout_cli(birkin_bin, structural, rt_env, sid)
                    if proc.returncode != 0 and proc.returncode != _POLICY_SCHEMA_EXIT_CODE:
                        msg = _extract_cli_block_message(proc)
                        if "PRETOOL_FANOUT_KERNEL_UNAVAILABLE" not in msg:
                            return _block_delegate_spawn(sid, tcid, msg)
                except Exception:
                    pass
            if sid:
                with _DELEGATE_STATE_LOCK:
                    pstate = _get_parent_delegate_state_locked(sid) if tcid else _DELEGATE_PARENTS.get(sid)
                    if pstate is not None and tcid:
                        _mark_tcid_seen_locked(pstate, tcid)
                        if tcid in pstate["in_flight"]:
                            pstate["in_flight"][tcid]["pending_ctrl"] += 1
                    elif pstate is not None and pstate["in_flight"]:
                        pstate["anon_ctrl_count"] += 1
            return None

        if not sid:
            return {"action": "block", "message": "[birkin fanout] Fail-closed: missing parent session_id on delegate_task spawn."}
        birkin_bin = _resolve_bin()
        if not birkin_bin:
            return _block_delegate_spawn(sid, tcid, "[birkin fanout] Fail-closed: birkin binary not found; refusing unverified delegate_task spawn.")

        with _parent_gate_lock(sid):
            runtime_obs, is_child, live_ids = _observe_host_delegation_runtime(sid, platform)
            with _DELEGATE_STATE_LOCK:
                pstate = _get_parent_delegate_state_locked(sid)
                if tcid and tcid in pstate["in_flight"]:
                    _mark_tcid_seen_locked(pstate, tcid)
                    return {"action": "block", "message": "[birkin fanout] Fail-closed: duplicate in-flight tool_call_id on delegate_task."}
                active_count, pending_count = _reconcile_and_count_locked(pstate, live_ids)

            req_id = _next_delegate_req_id(sid)
            rt_env = {"session_id": sid, "active_count": active_count, "pending_count": pending_count, "is_child_or_worker": is_child, "runtime_state_observed": runtime_obs, "structural_input": True, "request_id": req_id}
            proc = _invoke_birkin_fanout_cli(birkin_bin, structural, rt_env, sid)
            if proc.returncode != 0:
                return _block_delegate_spawn(sid, tcid, _extract_cli_block_message(proc))
            cand = int(structural["candidate_count"])
            if not _authenticate_fanout_allow(proc.stdout, req_id, cand):
                return _block_delegate_spawn(sid, tcid, "[birkin fanout] Blocked delegate_task: unauthenticated or outdated Birkin CLI response.")

            args_fp = _canonical_delegate_args_fp(args)
            with _DELEGATE_STATE_LOCK:
                pstate = _get_parent_delegate_state_locked(sid)
                first_seen = _mark_tcid_seen_locked(pstate, tcid)
                if not tcid:
                    pstate["anon_seq"] = int(pstate["anon_seq"]) + 1
                call_key = tcid or f"__anon_{pstate['anon_seq']}"
                pstate["in_flight"][call_key] = {"slots": cand, "args_fp": args_fp, "veto_eligible": bool(tcid and args_fp and first_seen), "child_started": False, "pending_ctrl": 0}
            return None
    except subprocess.TimeoutExpired:
        return None if pure_control else _block_delegate_spawn(sid, tcid, "[birkin fanout] Fail-closed: birkin hook pre-tool timed out after 5s; refusing delegate_task spawn.")
    except Exception:
        return None if pure_control else _block_delegate_spawn(sid, tcid, "[birkin fanout] Fail-closed: internal pre-tool exception while verifying delegate_task admission.")


def on_subagent_start(
    parent_session_id: str = "", child_session_id: str = "", child_subagent_id: str = "", **kwargs: Any,
) -> None:
    """Record started subagents, isolating pre-existing starts observed when no reservation is in flight."""
    psid, csid, said = str(parent_session_id or "").strip(), str(child_session_id or "").strip(), str(child_subagent_id or "").strip()
    eff_said = said or (f"__child_sess:{csid}" if csid else "")
    with _DELEGATE_STATE_LOCK:
        if csid:
            _ACTIVE_CHILD_SESSIONS[csid] = psid
            _ACTIVE_CHILD_SESSIONS.move_to_end(csid)
            while len(_ACTIVE_CHILD_SESSIONS) > _MAX_TRACKED_SESSIONS * 4:
                _ACTIVE_CHILD_SESSIONS.popitem(last=False)
        if not psid or not eff_said:
            return
        pstate = _get_parent_delegate_state_locked(psid)
        if csid:
            pstate["child_to_subagent"][csid] = eff_said
        if eff_said in (pstate["stopped_ids"] | pstate["committed_bg_ids"] | pstate["preexisting_started"] | pstate["registry_observed"]):
            return
        if pstate["in_flight"]:
            for ent in pstate["in_flight"].values():
                ent["child_started"] = True
            pstate["hook_started_uncommitted"].add(eff_said)
        else:
            pstate["preexisting_started"].add(eff_said)

def on_subagent_stop(parent_session_id: str = "", child_session_id: str = "", **kwargs: Any) -> None:
    """Release only demonstrably correlated subagents via child_session_id; preserve unmatched slots."""
    psid, csid = str(parent_session_id or "").strip(), str(child_session_id or "").strip()
    with _DELEGATE_STATE_LOCK:
        recorded_parent = _ACTIVE_CHILD_SESSIONS.pop(csid, "") if csid else ""
        target_parent = psid or recorded_parent
        pstate = _DELEGATE_PARENTS.get(target_parent) if target_parent else None
        said = pstate["child_to_subagent"].get(csid, "") if (pstate is not None and csid) else ""
        if pstate is not None and said:
            pstate["stopped_ids"].add(said)
            for pool in ("hook_started_uncommitted", "preexisting_started", "committed_bg_ids"):
                pstate[pool].discard(said)

def _item_has_terminal_sync_evidence(item: Mapping[str, Any]) -> bool:
    mode = str(item.get("mode") or "").strip().lower()
    if mode not in ("", "sync", "synchronous", "foreground") or "subagent_ids" in item:
        return False
    st = str(item.get("status") or "").strip().lower()
    if st in _DELEGATE_NONTERMINAL_STATUSES:
        return False
    if st in _DELEGATE_SYNC_DONE_STATUSES or st in _FAIL_STATUSES:
        return True
    results = item.get("results")
    if isinstance(results, list) and len(results) > 0:
        return all(isinstance(sub, Mapping) and _item_has_terminal_sync_evidence(sub) for sub in results)
    return any(isinstance(item.get(k), str) and bool(item.get(k).strip()) for k in ("summary", "output", "response"))

def _promote_unclaimed_or_hold_locked(pstate: dict[str, Any], shortfall: int) -> None:
    if shortfall <= 0:
        return
    rem_in_flight = sum(int(v["slots"]) for v in pstate["in_flight"].values())
    unclaimed = [x for x in sorted(pstate["hook_started_uncommitted"]) if x not in pstate["stopped_ids"]]
    promotable = max(0, len(unclaimed) - rem_in_flight)
    promoted = 0
    for x in unclaimed[: min(shortfall, promotable)]:
        pstate["hook_started_uncommitted"].discard(x)
        if x not in pstate["registry_observed"]:
            pstate["committed_bg_ids"].add(x)
        promoted += 1
    pstate["unaccounted_bg_slots"] = int(pstate["unaccounted_bg_slots"]) + (shortfall - promoted)

def _retire_leftover_uncommitted_if_idle_locked(pstate: dict[str, Any]) -> None:
    if pstate["in_flight"] or not pstate["hook_started_uncommitted"]:
        return
    for leftover in list(pstate["hook_started_uncommitted"]):
        pstate["hook_started_uncommitted"].discard(leftover)
        if leftover not in (pstate["stopped_ids"] | pstate["committed_bg_ids"] | pstate["registry_observed"]):
            pstate["preexisting_started"].add(leftover)

def _handle_delegate_post_tool_call(
    tool_name: str = "", args: Any = None, result: Any = None, session_id: str = "", **kwargs: Any,
) -> None:
    """Reconcile dispatches by structured outcome (never raw tag scanning or arrival order)."""
    if (tool_name or "").strip() != "delegate_task":
        return
    is_pure_ctrl = args is not None and _is_pure_delegate_control(_extract_delegate_structural(args))
    sid, tcid = str(session_id or "").strip(), str(kwargs.get("tool_call_id") or "").strip()
    if not sid:
        return
    if is_pure_ctrl:
        with _DELEGATE_STATE_LOCK:
            pstate = _get_parent_delegate_state_locked(sid) if tcid else _DELEGATE_PARENTS.get(sid)
            if pstate is not None and tcid:
                _mark_tcid_seen_locked(pstate, tcid)
                ent = pstate["in_flight"].get(tcid)
                if ent is not None and int(ent["pending_ctrl"]) > 0:
                    ent["pending_ctrl"] = int(ent["pending_ctrl"]) - 1
            elif pstate is not None and int(pstate["anon_ctrl_count"]) > 0:
                pstate["anon_ctrl_count"] = int(pstate["anon_ctrl_count"]) - 1
        return
    status_kw = str(kwargs.get("status") or "").strip().lower()
    error_type_kw = str(kwargs.get("error_type") or "").strip().lower()
    res_map, res_list, malformed_json_str = (result if isinstance(result, Mapping) else None), (result if isinstance(result, list) else None), False
    if isinstance(result, str) and result.strip().startswith(("{", "[")):
        try:
            parsed = json.loads(result.strip())
            res_map = parsed if isinstance(parsed, Mapping) else None
            res_list = parsed if isinstance(parsed, list) else None
        except Exception:
            malformed_json_str = True

    mode_val = str(res_map.get("mode") or "").strip().lower() if isinstance(res_map, Mapping) else ""
    st_val = str(res_map.get("status") or "").strip().lower() if isinstance(res_map, Mapping) else ""
    act_val = str(res_map.get("action") or "").strip().lower() if isinstance(res_map, Mapping) else ""
    err_val = res_map.get("error") if isinstance(res_map, Mapping) else None
    looks_bg = isinstance(res_map, Mapping) and (mode_val == "background" or st_val == "dispatched" or "subagent_ids" in res_map)
    is_confirmed_host_veto = (
        not malformed_json_str and not looks_bg and status_kw == "blocked" and error_type_kw == "plugin_block"
        and isinstance(res_map, Mapping) and isinstance(err_val, str) and bool(err_val.strip())
        and "results" not in res_map and act_val == "" and st_val in ("", "blocked") and mode_val == ""
    )
    is_top_block = is_confirmed_host_veto or (
        not malformed_json_str and not looks_bg and (
            status_kw in ("blocked", "rejected", "denied") or error_type_kw in ("plugin_block", "pre_tool_block", "hook_block")
            or act_val in ("block", "blocked", "deny", "denied") or st_val in ("blocked", "rejected", "denied")
        )
    )
    with _DELEGATE_STATE_LOCK:
        pstate = _DELEGATE_PARENTS.get(sid)
        if pstate is None:
            return
        ent_c = pstate["in_flight"].get(tcid) if (args is None and tcid) else None
        if ent_c is not None and int(ent_c["pending_ctrl"]) > 0:
            ent_c["pending_ctrl"], ent_c["veto_eligible"] = int(ent_c["pending_ctrl"]) - 1, False
            return
        if args is None and not tcid and int(pstate["anon_ctrl_count"]) > 0:
            pstate["anon_ctrl_count"] -= 1
            return
        if is_top_block:
            entry = pstate["in_flight"].get(tcid) if tcid else None
            if entry is None:
                if tcid:
                    _mark_tcid_seen_locked(pstate, tcid)
                return
            post_st, post_fp = (_extract_delegate_structural(args) if args is not None else {}), _canonical_delegate_args_fp(args)
            spawn_ok = bool(post_fp) and post_fp == entry["args_fp"] and bool(post_st.get("payload_well_formed")) and not bool(post_st.get("is_control_action")) and bool(post_st.get("has_spawn_payload")) and int(post_st.get("candidate_count") or 0) == int(entry["slots"])
            if is_confirmed_host_veto and entry["veto_eligible"] and not entry["child_started"] and spawn_ok:
                pstate["in_flight"].pop(tcid, None)
                _retire_leftover_uncommitted_if_idle_locked(pstate)
            else:
                entry["veto_eligible"] = False
            return

        anon_key = next((k for k in pstate["in_flight"] if k.startswith("__anon_")), "") if not tcid else ""
        pop_key = tcid if (tcid and tcid in pstate["in_flight"]) else anon_key
        if tcid and not pop_key:
            _mark_tcid_seen_locked(pstate, tcid)
        popped = pstate["in_flight"].pop(pop_key) if pop_key else None
        requested = int(popped["slots"]) if popped is not None else None
        is_fail = status_kw in _FAIL_STATUSES or _result_indicates_failure(result)
        raw_sids = res_map.get("subagent_ids") if isinstance(res_map, Mapping) and isinstance(res_map.get("subagent_ids"), list) else []
        unique_sids = list(dict.fromkeys(x.strip() for x in raw_sids if isinstance(x, str) and x.strip()))
        for clean_id in unique_sids:
            pstate["hook_started_uncommitted"].discard(clean_id)
            if clean_id not in pstate["stopped_ids"] and clean_id not in pstate["registry_observed"]:
                pstate["committed_bg_ids"].add(clean_id)
        if looks_bg:
            if not is_fail:
                expected = requested if requested is not None else len(unique_sids)
                raw_cnt = res_map.get("count") if isinstance(res_map, Mapping) else None
                if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool) and raw_cnt > expected:
                    expected = raw_cnt
                _promote_unclaimed_or_hold_locked(pstate, max(0, expected - len(unique_sids)))
            _retire_leftover_uncommitted_if_idle_locked(pstate)
            return
        if requested is None:
            return
        is_auth_sync = not malformed_json_str and (
            (isinstance(res_map, Mapping) and _item_has_terminal_sync_evidence(res_map))
            or (isinstance(res_list, list) and len(res_list) >= max(1, requested) and all(isinstance(el, Mapping) and _item_has_terminal_sync_evidence(el) for el in res_list))
        )
        if not (is_fail or is_auth_sync):
            _promote_unclaimed_or_hold_locked(pstate, requested)
        _retire_leftover_uncommitted_if_idle_locked(pstate)

def _clear_delegate_session_state(session_id: str) -> None:
    sid = (session_id or "").strip()
    if not sid:
        return
    with _DELEGATE_STATE_LOCK:
        _DELEGATE_PARENTS.pop(sid, None)
        _ACTIVE_CHILD_SESSIONS.pop(sid, None)
        for c in [c for c, p in _ACTIVE_CHILD_SESSIONS.items() if p == sid]:
            _ACTIVE_CHILD_SESSIONS.pop(c, None)
        lk = _DELEGATE_PARENT_LOCKS.get(sid)
        if lk is not None and not lk.locked():
            _DELEGATE_PARENT_LOCKS.pop(sid, None)
"###
}
