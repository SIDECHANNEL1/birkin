//! Renderer for Birkin's Hermes `delegate_task` subagent lifecycle, ID-less background debt,
//! start-attribution, and deferred host-veto reconciler (Layer 2 `utils`).

pub fn render_hermes_delegate_reconcile_py() -> &'static str {
    r###"# Subagent lifecycle, ID-less background debt, start attribution, and deferred-veto reconciler.
def _reconcile_and_count_locked(pstate: dict[str, Any], live_registry_ids: set[str]) -> tuple[int, int]:
    """Reconcile active registry, ID-less background debt, deferred vetoes, and pre-existing children."""
    known_before = (
        pstate["registry_observed"] | pstate["committed_bg_ids"]
        | pstate["preexisting_started"] | pstate["hook_started_uncommitted"]
        | pstate["unclaimed_finished_starts"] | pstate["stopped_ids"]
    )
    if not pstate["in_flight"] and int(pstate["unclaimed_bg_debt"]) > 0:
        for sa in sorted(live_registry_ids):
            if int(pstate["unclaimed_bg_debt"]) <= 0:
                break
            if sa not in known_before:
                pstate["unclaimed_bg_debt"] = int(pstate["unclaimed_bg_debt"]) - 1
                pstate["committed_bg_ids"].add(sa)

    for sa in live_registry_ids:
        if not pstate["in_flight"] or sa in (pstate["committed_bg_ids"] | pstate["preexisting_started"]):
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
    uncommitted_started = (
        pstate["hook_started_uncommitted"]
        - pstate["committed_bg_ids"]
        - pstate["preexisting_started"]
        - pstate["stopped_ids"]
    )
    in_flight_in_active = len(active_set & uncommitted_started)
    in_flight_started_unreg = len(uncommitted_started - active_set)
    deferred_slots = sum(int(v) for v in pstate["deferred_vetoes"].values())
    total_in_flight_req = sum(int(v["slots"]) for v in pstate["in_flight"].values()) + deferred_slots
    in_flight_pending = max(in_flight_started_unreg, max(0, total_in_flight_req - in_flight_in_active))
    held_debt = int(pstate["unclaimed_bg_debt"]) + int(pstate["permanent_unmatched_slots"])
    pending_count = len(committed_unreg) + in_flight_pending + held_debt
    return (len(active_set), pending_count)

def _revisit_deferred_vetoes_locked(pstate: dict[str, Any]) -> None:
    """Release deferred host vetoes once sibling dispatches attribute starts; never drop a live child."""
    live_unclaimed = [x for x in sorted(pstate["hook_started_uncommitted"]) if x not in pstate["stopped_ids"]]
    done_unclaimed = sorted(pstate["unclaimed_finished_starts"])
    if not live_unclaimed and not done_unclaimed:
        pstate["hook_started_uncommitted"].clear()
        pstate["deferred_vetoes"].clear()
        return
    if not pstate["in_flight"]:
        for leftover in live_unclaimed:
            pstate["hook_started_uncommitted"].discard(leftover)
            if int(pstate["unclaimed_bg_debt"]) > 0:
                pstate["unclaimed_bg_debt"] = int(pstate["unclaimed_bg_debt"]) - 1
            if leftover not in (pstate["stopped_ids"] | pstate["committed_bg_ids"] | pstate["registry_observed"]):
                pstate["committed_bg_ids"].add(leftover)
        for done_id in done_unclaimed:
            pstate["unclaimed_finished_starts"].discard(done_id)
            if int(pstate["unclaimed_bg_debt"]) > 0:
                pstate["unclaimed_bg_debt"] = int(pstate["unclaimed_bg_debt"]) - 1
        pstate["hook_started_uncommitted"].clear()
        pstate["unclaimed_finished_starts"].clear()
        pstate["deferred_vetoes"].clear()

def on_subagent_start(
    parent_session_id: str = "", child_session_id: str = "", child_subagent_id: str = "", **kwargs: Any,
) -> None:
    """Attribute started subagents to in-flight reservations, queued ID-less background debt, or pre-existing pool."""
    psid, csid, said = str(parent_session_id or "").strip(), str(child_session_id or "").strip(), str(child_subagent_id or "").strip()
    eff_said = said or (f"__child_sess:{csid}" if csid else "")
    with _DELEGATE_STATE_LOCK:
        pstate = _get_parent_delegate_state_locked(psid) if (psid and eff_said) else None
        if csid:
            if csid in _ACTIVE_CHILD_SESSIONS or (pstate is not None and csid in pstate["child_to_subagent"]):
                return
            if pstate is not None and eff_said in pstate["stopped_ids"]:
                return
            if pstate is not None and eff_said in pstate["child_to_subagent"].values():
                return
            _ACTIVE_CHILD_SESSIONS[csid] = psid
            _ACTIVE_CHILD_SESSIONS.move_to_end(csid)
            while len(_ACTIVE_CHILD_SESSIONS) > _MAX_TRACKED_SESSIONS * 4:
                _ACTIVE_CHILD_SESSIONS.popitem(last=False)
        if pstate is None:
            return
        if csid:
            pstate["child_to_subagent"][csid] = eff_said
        already_known = (
            pstate["stopped_ids"] | pstate["committed_bg_ids"]
            | pstate["preexisting_started"] | pstate["registry_observed"]
            | pstate["hook_started_uncommitted"] | pstate["unclaimed_finished_starts"]
        )
        if eff_said in already_known:
            return
        if pstate["in_flight"]:
            pstate["hook_started_uncommitted"].add(eff_said)
            if csid:
                pstate["in_flight_owned_csids"].add(csid)
        elif int(pstate["unclaimed_bg_debt"]) > 0:
            pstate["unclaimed_bg_debt"] = int(pstate["unclaimed_bg_debt"]) - 1
            pstate["committed_bg_ids"].add(eff_said)
        else:
            pstate["preexisting_started"].add(eff_said)

def on_subagent_stop(parent_session_id: str = "", child_session_id: str = "", **kwargs: Any) -> None:
    """Release only demonstrably correlated subagents via (parent_session_id, child_session_id); preserve unmatched slots."""
    psid, csid = str(parent_session_id or "").strip(), str(child_session_id or "").strip()
    if not psid or not csid:
        return
    with _DELEGATE_STATE_LOCK:
        recorded_parent = _ACTIVE_CHILD_SESSIONS.get(csid)
        if recorded_parent is None or recorded_parent != psid:
            return
        _ACTIVE_CHILD_SESSIONS.pop(csid, None)
        pstate = _DELEGATE_PARENTS.get(psid)
        said = pstate["child_to_subagent"].get(csid, "") if pstate is not None else ""
        if pstate is not None and said:
            if (
                csid in pstate["in_flight_owned_csids"]
                and said in pstate["hook_started_uncommitted"]
                and said not in pstate["stopped_ids"]
            ):
                pstate["unclaimed_finished_starts"].add(said)
            pstate["in_flight_owned_csids"].discard(csid)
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

def _promote_unclaimed_or_hold_locked(pstate: dict[str, Any], shortfall: int, is_bg_dispatch: bool) -> None:
    if shortfall <= 0:
        return
    other_slots = sum(int(v["slots"]) for v in pstate["in_flight"].values())
    live_unclaimed = [x for x in sorted(pstate["hook_started_uncommitted"]) if x not in pstate["stopped_ids"]]
    done_unclaimed = sorted(pstate["unclaimed_finished_starts"]) if is_bg_dispatch else []
    promotable = max(0, len(live_unclaimed) + len(done_unclaimed) - other_slots)
    budget = min(shortfall, promotable)
    promoted = 0
    for x in live_unclaimed[:budget]:
        pstate["hook_started_uncommitted"].discard(x)
        if x not in pstate["registry_observed"]:
            pstate["committed_bg_ids"].add(x)
        promoted += 1
    if is_bg_dispatch and promoted < budget:
        for y in done_unclaimed[: (budget - promoted)]:
            pstate["unclaimed_finished_starts"].discard(y)
            promoted += 1
    rem = shortfall - promoted
    if rem > 0:
        if is_bg_dispatch:
            pstate["unclaimed_bg_debt"] = int(pstate["unclaimed_bg_debt"]) + rem
        else:
            pstate["permanent_unmatched_slots"] = int(pstate["permanent_unmatched_slots"]) + rem

def _retire_leftover_uncommitted_if_idle_locked(pstate: dict[str, Any]) -> None:
    _revisit_deferred_vetoes_locked(pstate)
    if pstate["in_flight"]:
        return
    pstate["unclaimed_finished_starts"].clear()
    pstate["in_flight_owned_csids"].clear()
    if not pstate["hook_started_uncommitted"]:
        return
    for leftover in list(pstate["hook_started_uncommitted"]):
        pstate["hook_started_uncommitted"].discard(leftover)
        if leftover not in (pstate["stopped_ids"] | pstate["committed_bg_ids"] | pstate["registry_observed"]):
            pstate["preexisting_started"].add(leftover)

def _handle_delegate_post_tool_call(
    tool_name: str = "", args: Any = None, result: Any = None, session_id: str = "", **kwargs: Any,
) -> None:
    """Reconcile dispatches by structured outcome, attributing starts and revisiting deferred vetoes."""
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
            spawn_ok = (
                bool(post_fp) and post_fp == entry["args_fp"]
                and bool(post_st.get("payload_well_formed")) and not bool(post_st.get("is_control_action"))
                and bool(post_st.get("has_spawn_payload")) and int(post_st.get("candidate_count") or 0) == int(entry["slots"])
            )
            if is_confirmed_host_veto and entry["veto_eligible"] and spawn_ok:
                popped_veto = pstate["in_flight"].pop(tcid)
                pstate["deferred_vetoes"][tcid] = int(popped_veto["slots"])
                _revisit_deferred_vetoes_locked(pstate)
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
            pstate["unclaimed_finished_starts"].discard(clean_id)
            if clean_id not in pstate["stopped_ids"] and clean_id not in pstate["registry_observed"]:
                pstate["committed_bg_ids"].add(clean_id)
        if looks_bg:
            if not is_fail:
                expected = requested if requested is not None else len(unique_sids)
                raw_cnt = res_map.get("count") if isinstance(res_map, Mapping) else None
                if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool) and raw_cnt > expected:
                    expected = raw_cnt
                _promote_unclaimed_or_hold_locked(pstate, max(0, expected - len(unique_sids)), True)
            _retire_leftover_uncommitted_if_idle_locked(pstate)
            return
        if requested is None:
            _revisit_deferred_vetoes_locked(pstate)
            return
        is_auth_sync = not malformed_json_str and (
            (isinstance(res_map, Mapping) and _item_has_terminal_sync_evidence(res_map))
            or (isinstance(res_list, list) and len(res_list) >= max(1, requested) and all(isinstance(el, Mapping) and _item_has_terminal_sync_evidence(el) for el in res_list))
        )
        if is_fail or is_auth_sync:
            anon_done = max(0, requested - len(unique_sids))
            for y in sorted(pstate["unclaimed_finished_starts"])[:anon_done]:
                pstate["unclaimed_finished_starts"].discard(y)
        else:
            _promote_unclaimed_or_hold_locked(pstate, requested, False)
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
