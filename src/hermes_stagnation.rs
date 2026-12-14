//! Renderer for Birkin's zero-latency in-process Hermes stagnation detector and rewind memory.
//!
//! Pure Python stdlib (optional PyYAML fast-path), zero subprocesses on the hot path. Tracks
//! normalized `(tool_name, stable_target_key, error_fingerprint)` per named session with bounded
//! LRU storage and injects a ReTRAIL experience-preserving `[birkin stagnation-rewind]` directive
//! with a mandatory single-line failed-hypothesis summary and `DO NOT REPEAT` pivot instruction.

pub fn render_hermes_stagnation_py() -> &'static str {
    r###"# Stagnation detector with ReTRAIL experience-preserving rewind memory (0ms, zero subprocesses).
_STAGNATION_LOCK = threading.Lock()
_STAGNATION_STATE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_MAX_TRACKED_TARGETS_PER_SESSION = 64
_MAX_EXACT_PER_TARGET = 16
_POLICY_CACHE: dict[str, Any] = {"path": "", "mtime": -1.0, "max_bounce_cap": 3, "exact_repeat": 2, "same_target": 3}
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_HEX_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{8,}\b")
_NUM_RE = re.compile(r"\b\d+\b")
_WS_RE = re.compile(r"\s+")
_FLOW_KV_RE = re.compile(r"([a-zA-Z0-9_]+)\s*:\s*(-?\d+)")
_PATH_TOOLS = frozenset({"write_file", "patch", "read_file", "edit_file", "Write", "Edit", "MultiEdit"})
_CMD_TOOLS = frozenset({"terminal", "bash", "run_command"})
_FAIL_STATUSES = frozenset({"error", "failed", "blocked", "rejected", "timeout"})
_REDACTED_STAGNATION_KEYS = frozenset({"goal", "prompt", "tasks", "context", "system_prompt", "message", "content"})


def _apply_autonomy_mapping(mapping: dict[str, Any]) -> tuple[int, int, int]:
    bounce, exact, target = 3, 2, 3
    for key, val in mapping.items():
        if isinstance(val, bool):
            continue
        try:
            num = int(val)
        except (TypeError, ValueError):
            continue
        if key == "max_bounce_cap":
            bounce = max(1, min(8, num))
        elif key == "exact_repeat_threshold":
            exact = max(2, num)
        elif key == "same_target_fail_threshold":
            target = max(2, num)
    target = max(target, exact)
    return (bounce, exact, target)


def _parse_autonomy_limits_fallback(raw_text: str) -> tuple[int, int, int]:
    """Stdlib fallback YAML parser supporting both block and inline/multiline flow mappings."""
    found: dict[str, int] = {}
    in_section = False
    in_flow = False
    flow_buf: list[str] = []
    for line in raw_text.splitlines():
        stripped = line.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        if in_flow:
            flow_buf.append(stripped)
            if "}" in stripped:
                body = " ".join(flow_buf)
                inner = body[body.find("{") + 1 : body.rfind("}")]
                for m in _FLOW_KV_RE.finditer(inner):
                    found[m.group(1)] = int(m.group(2))
                in_flow = False
                in_section = False
                flow_buf = []
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        key_line = stripped.strip()
        if indent == 0:
            if key_line.startswith("autonomy_guard:"):
                rest = key_line.split(":", 1)[1].strip()
                if rest.startswith("{"):
                    if "}" in rest:
                        inner = rest[1 : rest.rfind("}")]
                        for m in _FLOW_KV_RE.finditer(inner):
                            found[m.group(1)] = int(m.group(2))
                        in_section = False
                    else:
                        in_flow = True
                        flow_buf = [rest]
                else:
                    in_section = True
            else:
                in_section = False
            continue
        if not in_section or ":" not in key_line:
            continue
        k, v = (part.strip() for part in key_line.split(":", 1))
        try:
            found[k] = int(v)
        except ValueError:
            continue
    return _apply_autonomy_mapping(found)


def _load_autonomy_limits() -> tuple[int, int, int]:
    """Read autonomy_guard limits from birkin-policy.yaml (mtime-cached, block + flow YAML)."""
    raw_env = (os.environ.get("BIRKIN_POLICY_PATH") or "").strip()
    policy_path = Path(raw_env) if raw_env else (Path(os.environ.get("HERMES_HOME") or (Path.home() / ".hermes")) / "birkin-policy.yaml")
    p_str = str(policy_path)
    try:
        st = policy_path.stat()
        mtime = float(st.st_mtime)
    except OSError:
        return (3, 2, 3)
    with _STAGNATION_LOCK:
        if _POLICY_CACHE["path"] == p_str and _POLICY_CACHE["mtime"] == mtime:
            return (_POLICY_CACHE["max_bounce_cap"], _POLICY_CACHE["exact_repeat"], _POLICY_CACHE["same_target"])
    bounce, exact, target = 3, 2, 3
    try:
        raw_text = policy_path.read_text(encoding="utf-8", errors="replace")
        parsed_via_yaml = False
        try:
            import yaml as _yaml  # type: ignore
            doc = _yaml.safe_load(raw_text)
            if isinstance(doc, dict):
                section = doc.get("autonomy_guard")
                if isinstance(section, dict):
                    bounce, exact, target = _apply_autonomy_mapping(section)
                parsed_via_yaml = True
        except Exception:
            parsed_via_yaml = False
        if not parsed_via_yaml:
            bounce, exact, target = _parse_autonomy_limits_fallback(raw_text)
    except Exception:
        pass
    with _STAGNATION_LOCK:
        _POLICY_CACHE.update({"path": p_str, "mtime": mtime, "max_bounce_cap": bounce, "exact_repeat": exact, "same_target": target})
    return (bounce, exact, target)


def _effective_max_bounce_cap() -> int:
    return _load_autonomy_limits()[0]


def _escape_single_line(text: str, limit: int = 160) -> str:
    escaped = (text or "").replace("\r", "\\r").replace("\n", "\\n")
    return escaped[:limit]


def _normalize_stagnation_target(tool_name: str, args: Any) -> tuple[str, str]:
    """Return `(stable_key, single_line_display)` so distinct commands stay in distinct buckets."""
    parsed = _parse_args(args)
    if isinstance(parsed, dict):
        if tool_name in _PATH_TOOLS:
            raw = str(parsed.get("path") or parsed.get("file_path") or "").strip()
            if raw:
                norm = os.path.normpath(raw)
                return (norm, _escape_single_line(norm, 120))
        if tool_name in _CMD_TOOLS:
            raw = str(parsed.get("command") or parsed.get("cmd") or "").strip()
            if raw:
                stable = _WS_RE.sub(" ", _ISO_TS_RE.sub("<ts>", raw)).strip()
                disp_raw = _WS_RE.sub(" ", _HEX_RE.sub("<hex>", _ISO_TS_RE.sub("<ts>", raw))).strip()
                return (stable, _escape_single_line(disp_raw, 120))
        if tool_name == "delegate_task":
            raw_act = parsed.get("action")
            if raw_act is None:
                act = "spawn"
            elif isinstance(raw_act, str):
                norm_act = raw_act.strip().lower()
                act = "spawn" if norm_act in ("", "spawn") else (norm_act if norm_act in ("list", "steer", "stop") else "invalid")
            else:
                act = "invalid"
            raw_tasks = parsed.get("tasks")
            has_goal = isinstance(parsed.get("goal"), str) and bool(parsed.get("goal", "").strip())
            if isinstance(raw_tasks, list):
                cnt = len(raw_tasks) if raw_tasks else (1 if has_goal else 0)
            elif isinstance(raw_tasks, str):
                try:
                    dec = json.loads(raw_tasks)
                    cnt = (len(dec) if dec else (1 if has_goal else 0)) if isinstance(dec, list) else -1
                except Exception:
                    cnt = -1
            elif raw_tasks is None:
                cnt = 1 if has_goal else 0
            else:
                cnt = -1
            shape = f"action={act},units={cnt}"
            try:
                arg_digest = hashlib.sha256(
                    json.dumps(parsed, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="replace")
                ).hexdigest()[:16]
            except Exception:
                arg_digest = "unhashable"
            return (f"{shape}:{arg_digest}", shape)
        for key in ("path", "file_path", "command", "cmd", "url", "query", "name", "task_id"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                stable = _WS_RE.sub(" ", val.strip())
                return (stable, _escape_single_line(stable, 120))
        sanitized = {k: v for k, v in parsed.items() if str(k) not in _REDACTED_STAGNATION_KEYS}
        priv_digest = ""
        if len(sanitized) != len(parsed):
            try:
                priv_digest = ":" + hashlib.sha256(
                    json.dumps(parsed, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="replace")
                ).hexdigest()[:16]
            except Exception:
                priv_digest = ":unhashable"
        if sanitized:
            compact = json.dumps(sanitized, sort_keys=True, ensure_ascii=False)
            disp = _escape_single_line(_WS_RE.sub(" ", compact), 120)
            return (disp + priv_digest, disp)
        if priv_digest:
            disp = _escape_single_line(tool_name or "tool", 120)
            return (f"{tool_name or 'tool'}{priv_digest}", disp)
    return (tool_name or "tool", _escape_single_line(tool_name or "tool", 120))


def _extract_failure_line(result: Any) -> str | None:
    payload: dict[str, Any] | None = None
    if isinstance(result, dict):
        payload = result
    elif isinstance(result, str):
        s = result.strip()
        if not s:
            return None
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    payload = parsed
            except Exception:
                payload = None
        if payload is None:
            low = s.lower()
            markers = ("error:", "traceback (most recent call last)", "[birkin pre-tool]", "file edit failed")
            has_nonzero_exit = bool(re.search(r"\bexit(?:_code|\s+code)\s*[:=]\s*[1-9]\d*", low))
            if not has_nonzero_exit and not any(m in low for m in markers):
                return None
            lines = [ln.strip() for ln in s.splitlines() if ln.strip()]
            return (lines[-1] if lines else s)[:180]
    if payload is not None:
        exit_code = payload.get("exit_code")
        if exit_code is None:
            exit_code = payload.get("returncode")
        err_val = payload.get("error")
        status = payload.get("status")
        failed = (
            (isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0)
            or bool(err_val)
            or payload.get("ok") is False
            or payload.get("success") is False
            or (isinstance(status, str) and status.strip().lower() in _FAIL_STATUSES)
            or (isinstance(payload.get("action"), str) and payload.get("action").strip().lower() == "block")
        )
        if not failed:
            return None
        for key in ("error", "stderr", "message", "output"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                lines = [ln.strip() for ln in val.splitlines() if ln.strip()]
                if lines:
                    return lines[-1][:180]
        return f"exit_code={exit_code}" if isinstance(exit_code, int) else f"status={status or 'failed'}"
    return None


def _fingerprint_error(tool_name: str, display_target: str, raw_err: str) -> tuple[str, str]:
    clean = _WS_RE.sub(" ", _ANSI_RE.sub("", raw_err or "")).strip()
    summary = _escape_single_line(clean, 160) if clean else _escape_single_line(f"{tool_name} failed on {display_target}", 160)
    canonical = _NUM_RE.sub("#", _HEX_RE.sub("<hex>", _ISO_TS_RE.sub("<ts>", summary.lower())))
    fp = hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()[:16]
    return (fp, summary)


def _clear_stagnation_state(session_id: str) -> None:
    sid = (session_id or "").strip()
    if not sid:
        return
    with _STAGNATION_LOCK:
        _STAGNATION_STATE.pop(sid, None)


def _record_stagnation_and_maybe_rewind(tool_name: str, args: Any, result: Any, session_id: str, can_attach: bool) -> str | None:
    sid = (session_id or "").strip()
    if not tool_name or not sid:
        return None
    target_key, disp_target = _normalize_stagnation_target(tool_name, args)
    disp_tool = _escape_single_line(tool_name, 64)
    fail_line = _extract_failure_line(result)
    _, exact_thresh, target_thresh = _load_autonomy_limits()
    with _STAGNATION_LOCK:
        st = _STAGNATION_STATE.get(sid)
        if st is None:
            st = {"targets": OrderedDict(), "history": []}
            _STAGNATION_STATE[sid] = st
            while len(_STAGNATION_STATE) > _MAX_TRACKED_SESSIONS:
                _STAGNATION_STATE.popitem(last=False)
        else:
            _STAGNATION_STATE.move_to_end(sid)
        targets: OrderedDict[tuple[str, str], dict[str, Any]] = st["targets"]
        tkey = (tool_name, target_key)
        if fail_line is None:
            targets.pop(tkey, None)
            return None
        fp, summary = _fingerprint_error(disp_tool, disp_target, fail_line)
        bucket = targets.get(tkey)
        if bucket is None:
            bucket = {"count": 0, "exact": OrderedDict()}
            targets[tkey] = bucket
            while len(targets) > _MAX_TRACKED_TARGETS_PER_SESSION:
                targets.popitem(last=False)
        else:
            targets.move_to_end(tkey)
        exact_map: OrderedDict[str, int] = bucket["exact"]
        exact_count = int(exact_map.get(fp, 0)) + 1
        exact_map[fp] = exact_count
        exact_map.move_to_end(fp)
        while len(exact_map) > _MAX_EXACT_PER_TARGET:
            exact_map.popitem(last=False)
        target_count = int(bucket["count"]) + 1
        bucket["count"] = target_count
        entry = f"{disp_tool}({disp_target}): {summary}"
        st["history"] = (st["history"] + [entry])[-8:]
        if not can_attach:
            return None
        if exact_count < exact_thresh and target_count < target_thresh:
            return None
        return (
            f"[birkin stagnation-rewind] Stagnation detected (exact_repeat={exact_count}/{exact_thresh}, "
            f"same_target_fail={target_count}/{target_thresh}) on {disp_tool} ({disp_target}).\n"
            f"Failed hypothesis: {entry}\n"
            "DO NOT REPEAT the same failing command or edit, and never bare-reset without carrying this failure memory. "
            "Pivot to a distinct root-cause hypothesis, inspect the underlying state directly, or escalate with DECISION_NEEDED if genuinely blocked."
        )
"###
}
