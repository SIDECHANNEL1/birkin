//! Hermes Agent native plugin renderer and installer for Birkin.
//!
//! Installs `~/.hermes/plugins/birkin/{plugin.yaml,__init__.py}` with:
//! - Best-effort (fail-open on timeout or missing binary) `pre_tool_call` and `pre_verify` hooks,
//!   plus post-edit remediation feedback via `transform_tool_result`.
//! - Global `birkin.live-cadence` system prompt section enforcing immediate partial answers,
//!   milestone progress updates, and anticipatory multi-step execution across every interactive host.
//! - Lightweight silent-streak nudge tracking via `on_interim_message` + `transform_tool_result`
//!   so long silent tool chains are gently prompted to report progress before the final bulk reply.

use crate::sidechannel::hermes_context_guard::{render_hermes_context_guard_py, render_hermes_plugin_support_py};
use crate::sidechannel::hermes_delegate_guard::render_hermes_delegate_guard_py;
use crate::sidechannel::hermes_delegate_reconcile::render_hermes_delegate_reconcile_py;
use crate::sidechannel::hermes_skill_router::render_hermes_skill_router_py;
use crate::sidechannel::hermes_stagnation::render_hermes_stagnation_py;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub fn render_hermes_plugin_yaml() -> String {
    concat!(
        "name: birkin\nversion: \"",
        env!("CARGO_PKG_VERSION"),
        "\"\ndescription: \"Real-time Birkin pre-tool guards, post-edit feedback, pre-verify completion gates, fleet skill routing, context hygiene guards, fan-out admission, and live-cadence progress defaults.\"\nauthor: hauntedfail\nkind: standalone\nprovides_hooks:\n  - pre_llm_call\n  - pre_tool_call\n  - post_tool_call\n  - subagent_start\n  - subagent_stop\n  - transform_tool_result\n  - pre_verify\n  - on_interim_message\n  - on_session_end\n"
    )
    .to_string()
}

pub fn render_hermes_plugin_init_py(birkin_bin: &str) -> String {
    let bin_escaped = birkin_bin.replace('\\', "\\\\").replace('"', "\\\"");
    let support_py = render_hermes_plugin_support_py();
    let stagnation_py = render_hermes_stagnation_py();
    let context_guard_py = render_hermes_context_guard_py();
    let delegate_guard_py = render_hermes_delegate_guard_py();
    let delegate_reconcile_py = render_hermes_delegate_reconcile_py();
    format!(
        r#""""Hermes Agent native plugin delegating guards, feedback, verification, context hygiene, and live-cadence defaults to Birkin."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Mapping

_BIRKIN_BIN = "{bin_escaped}"
_EDIT_TOOLS = frozenset({{"write_file", "patch"}})
_GUARDED_TOOLS = frozenset({{"terminal", "bash", "run_command", "write_file", "patch"}})
_ORCHESTRATION_TOOLS = frozenset({{"delegate_task", "invoke_subagent", "swarm"}})
_SPEC_NAMES = (".birkin/config.yaml", ".birkin/config.yml", "birkin.yaml")
_NON_INTERACTIVE_PLATFORMS = frozenset({{"cron", "webhook", "subagent", "kanban", "oneshot", "delegate", "headless", "api"}})
_NON_INTERACTIVE_SESSION_PREFIXES = ("cron_", "subagent", "kanban_", "deleg_", "sa-", "oneshot_")
_NON_INTERACTIVE_ENV_VARS = ("HERMES_KANBAN_TASK", "HERMES_SUBAGENT", "HERMES_ONESHOT", "SIBYL_DB_TASK_ID")
_POLICY_SCHEMA_EXIT_CODE = 5

# Silent-streak cadence thresholds (distinct API tool rounds + elapsed wall seconds).
_CADENCE_MIN_ROUNDS = 4
_CADENCE_MIN_ELAPSED_SEC = 25.0
_CADENCE_COOLDOWN_ROUNDS = 4
_CADENCE_COOLDOWN_SEC = 35.0
_MAX_TRACKED_SESSIONS = 256

_CADENCE_LOCK = threading.Lock()
_CADENCE_STATE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_SESSION_PLATFORMS: OrderedDict[str, str] = OrderedDict()

{support_py}


def _resolve_bin() -> str | None:
    if _BIRKIN_BIN and Path(_BIRKIN_BIN).is_absolute() and Path(_BIRKIN_BIN).is_file():
        return _BIRKIN_BIN
    return shutil.which(_BIRKIN_BIN if _BIRKIN_BIN and not Path(_BIRKIN_BIN).is_absolute() else "birkin")


def _resolve_git_bin() -> str | None:
    if os.name == "nt":
        candidates = [
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\Git\bin\git.exe",
            shutil.which("git.exe"),
            shutil.which("git"),
        ]
        for cand in candidates:
            if not cand:
                continue
            norm = cand.replace("\\", "/").lower()
            if "/ucrt64/" in norm:
                continue
            if os.path.isfile(cand) and os.access(cand, os.X_OK) and norm.endswith((".exe", ".cmd", ".bat")):
                return cand
        return None
    cand = shutil.which("git")
    return cand if cand and os.path.isfile(cand) and os.access(cand, os.X_OK) else None


def _birkin_subprocess_env() -> dict[str, str] | None:
    if os.name != "nt":
        return None
    git_bin = _resolve_git_bin()
    if not git_bin:
        return None
    git_dir = os.path.dirname(git_bin.replace("\\", "/")).replace("/", os.sep) or "."
    env = dict(os.environ)
    cur_path = env.get("PATH", "")
    parts = [p for p in cur_path.split(os.pathsep) if p]
    if not parts or parts[0].replace("\\", "/").lower() != git_dir.replace("\\", "/").lower():
        env["PATH"] = git_dir + (os.pathsep + cur_path if cur_path else "")
    return env


def _emit_policy_schema_mismatch(detail: str) -> str:
    clean = (detail or "Policy YAML schema rejected by Birkin (exit 5).").strip()
    marker = json.dumps(
        {{"birkin_error": "POLICY_SCHEMA_MISMATCH", "exit_code": _POLICY_SCHEMA_EXIT_CODE, "detail": clean}},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    try:
        sys.stderr.write(marker + "\n")
        sys.stderr.flush()
    except Exception:
        pass
    return (
        f"[birkin POLICY_SCHEMA_MISMATCH (exit 5)] Policy YAML schema mismatch blocked verification: {{clean}}. "
        "Align birkin-policy.yaml with the installed Birkin binary and rerun `birkin static`."
    )


def _env_truthy(name: str) -> bool:
    val = (os.environ.get(name) or "").strip().lower()
    return bool(val) and val not in ("0", "false", "no", "off")


def _remember_session_platform(session_id: str, platform: str) -> None:
    sid, plat = (session_id or "").strip(), (platform or "").strip().lower()
    if not sid or not plat:
        return
    with _CADENCE_LOCK:
        _SESSION_PLATFORMS[sid] = plat
        _SESSION_PLATFORMS.move_to_end(sid)
        while len(_SESSION_PLATFORMS) > _MAX_TRACKED_SESSIONS:
            _SESSION_PLATFORMS.popitem(last=False)


def _is_interactive_session(session_id: str, platform: str = "") -> bool:
    if any(_env_truthy(var) for var in _NON_INTERACTIVE_ENV_VARS):
        return False
    plat = (platform or "").strip().lower()
    if not plat and session_id:
        with _CADENCE_LOCK:
            plat = _SESSION_PLATFORMS.get(session_id.strip(), "")
    if plat in _NON_INTERACTIVE_PLATFORMS:
        return False
    sid = (session_id or "").strip().lower()
    if any(sid.startswith(prefix) for prefix in _NON_INTERACTIVE_SESSION_PREFIXES):
        return False
    return True


def render_live_cadence_prompt(session_info: Mapping[str, Any]) -> str:
    """Inject fleet-wide live communication rules into interactive Hermes sessions."""
    platform = str(session_info.get("platform") or "")
    session_id = str(session_info.get("session_id") or "")
    _remember_session_platform(session_id, platform)
    if not _is_interactive_session(session_id, platform):
        return ""
    return _LIVE_CADENCE_PROMPT


def _cadence_key(session_id: str, turn_id: str) -> str:
    return f"{{session_id}}::{{turn_id}}" if turn_id else session_id


def _touch_cadence_state(key: str, now: float) -> dict[str, Any]:
    state = _CADENCE_STATE.get(key)
    if state is None:
        state = {{
            "seen_req_ids": set(),
            "silent_rounds": 0,
            "last_signal_ts": now,
            "last_nudge_ts": 0.0,
            "last_nudge_rounds": 0,
        }}
        _CADENCE_STATE[key] = state
        while len(_CADENCE_STATE) > _MAX_TRACKED_SESSIONS:
            _CADENCE_STATE.popitem(last=False)
    else:
        _CADENCE_STATE.move_to_end(key)
    return state


def _record_tool_round_and_maybe_nudge(
    session_id: str,
    turn_id: str,
    api_request_id: str,
    *,
    can_attach: bool = True,
    platform: str = "",
) -> str | None:
    if os.environ.get("BIRKIN_DISABLE_CADENCE_NUDGE") == "1":
        return None
    _remember_session_platform(session_id, platform)
    if not session_id or not _is_interactive_session(session_id, platform):
        return None
    now = time.monotonic()
    key = _cadence_key(session_id, turn_id)
    with _CADENCE_LOCK:
        state = _touch_cadence_state(key, now)
        req_token = api_request_id.strip() if isinstance(api_request_id, str) and api_request_id.strip() else "__anon__"
        if req_token not in state["seen_req_ids"]:
            state["seen_req_ids"].add(req_token)
            state["silent_rounds"] += 1
        rounds = int(state["silent_rounds"])
        elapsed = now - float(state["last_signal_ts"])
        since_nudge_sec = now - float(state["last_nudge_ts"]) if state["last_nudge_ts"] else elapsed
        since_nudge_rounds = rounds - int(state["last_nudge_rounds"])
        should_nudge = (
            can_attach
            and rounds >= _CADENCE_MIN_ROUNDS
            and elapsed >= _CADENCE_MIN_ELAPSED_SEC
            and (
                state["last_nudge_ts"] == 0.0
                or (since_nudge_rounds >= _CADENCE_COOLDOWN_ROUNDS and since_nudge_sec >= _CADENCE_COOLDOWN_SEC)
            )
        )
        if not should_nudge:
            return None
        state["last_nudge_ts"] = now
        state["last_nudge_rounds"] = rounds
        return (
            f"[birkin live-cadence] You have executed {{rounds}} silent tool rounds ({{int(elapsed)}}s) "
            "without a user-visible checkpoint. On your next step, emit a crisp 1-2 sentence interim "
            "progress update alongside your next tool call summarizing what is confirmed so far and "
            "what you are doing next."
        )


def on_interim_message(session_id: str = "", turn_id: str = "", **kwargs: Any) -> None:
    """Reset the silent-streak counter whenever the model emits a user-visible interim message."""
    if not session_id:
        return
    now = time.monotonic()
    with _CADENCE_LOCK:
        if turn_id:
            keys = [_cadence_key(session_id, turn_id)]
        else:
            keys = [
                k for k in _CADENCE_STATE if k == session_id or k.startswith(f"{{session_id}}::")
            ] or [session_id]
        for k in keys:
            state = _touch_cadence_state(k, now)
            state["seen_req_ids"].clear()
            state["silent_rounds"] = 0
            state["last_signal_ts"] = now
            state["last_nudge_ts"] = 0.0
            state["last_nudge_rounds"] = 0


_SKILL_ROUTER = _load_skill_router()


def on_pre_llm_call(session_id: str = "", user_message: Any = None, conversation_history: Any = None, **kwargs: Any) -> dict[str, str] | None:
    """Inject compact turn-start hints for relevant installed skills via user sidecar only."""
    _remember_session_platform(session_id, str(kwargs.get("platform") or ""))
    if _SKILL_ROUTER is None:
        return None
    try:
        return _SKILL_ROUTER.on_pre_llm_call(session_id=session_id, user_message=user_message, conversation_history=conversation_history, **kwargs)
    except Exception:
        return None


def on_post_tool_call(tool_name: str = "", args: Any = None, result: Any = None, session_id: str = "", **kwargs: Any) -> None:
    """Track platform, delegate_task reservations, orchestration markers, and skills loaded via skill_view."""
    _remember_session_platform(session_id, str(kwargs.get("platform") or ""))
    try:
        _handle_delegate_post_tool_call(tool_name=tool_name, args=args, result=result, session_id=session_id, **kwargs)
    except Exception:
        pass
    if tool_name in _ORCHESTRATION_TOOLS:
        _record_orchestration_marker(session_id, tool_name, result)
    if _SKILL_ROUTER is None:
        return
    try:
        _SKILL_ROUTER.on_post_tool_call(tool_name=tool_name, args=args, result=result, session_id=session_id, **kwargs)
    except Exception:
        pass


{stagnation_py}


{context_guard_py}


{delegate_guard_py}

{delegate_reconcile_py}


def on_session_end(session_id: str = "", **kwargs: Any) -> None:
    """Evict per-session cadence, delegate reservations, context-drain, orchestration-marker, stagnation, and skill-routing state."""
    if not session_id:
        return
    _clear_delegate_session_state(session_id)
    _clear_orchestration_marker(session_id)
    _clear_stagnation_state(session_id)
    _clear_context_drain_state(session_id)
    with _CADENCE_LOCK:
        _SESSION_PLATFORMS.pop(session_id.strip(), None)
        stale = [k for k in _CADENCE_STATE if k == session_id or k.startswith(f"{{session_id}}::")]
        for k in stale:
            _CADENCE_STATE.pop(k, None)
    if _SKILL_ROUTER is not None:
        try:
            _SKILL_ROUTER.on_session_end(session_id=session_id)
        except Exception:
            pass


def on_pre_tool_call(tool_name: str = "", args: Any = None, **kwargs: Any) -> dict[str, str] | None:
    """Run in-process context-poison guard, delegate_task fan-out reservation gate, skill gate, and Birkin CLI safety guards."""
    if (tool_name or "").strip() == "delegate_task":
        return _handle_delegate_pre_tool_call(args, **kwargs)
    poison_block = _check_context_poison_write(tool_name, args)
    if poison_block:
        return poison_block
    if tool_name not in _GUARDED_TOOLS and tool_name not in ("web_extract", "browser_exec", "execute_code"):
        return None
    parsed = _parse_args(args)
    if not parsed:
        return None
    session_id = str(kwargs.get("session_id") or "")
    if _SKILL_ROUTER is not None:
        try:
            gate = _SKILL_ROUTER.check_pre_tool_skill_gate(tool_name=tool_name, args=parsed, session_id=session_id)
            if gate:
                return gate
        except Exception:
            pass
    if tool_name not in _GUARDED_TOOLS:
        return None
    birkin_bin = _resolve_bin()
    if not birkin_bin:
        return None
    try:
        proc = _invoke_birkin_pre_tool_cli(birkin_bin, tool_name, parsed, session_id=session_id)
        if proc.returncode == 0:
            return None
        out = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode == _POLICY_SCHEMA_EXIT_CODE:
            return {{"action": "block", "message": _emit_policy_schema_mismatch(out)}}
        if out.startswith("{{"):
            data = json.loads(out)
            if isinstance(data, dict) and data.get("action") == "block" and data.get("message"):
                return {{"action": "block", "message": str(data["message"])}}
        if out:
            return {{"action": "block", "message": out}}
    except Exception:
        return None
    return None


def transform_tool_result(tool_name: str = "", args: Any = None, **kwargs: Any) -> str | None:
    """Append post-edit Birkin feedback, context poison/drain guards, cadence nudges, and stagnation rewind."""
    current = kwargs.get("result")
    modified = False
    session_id = str(kwargs.get("session_id") or "")
    turn_id = str(kwargs.get("turn_id") or "")
    api_request_id = str(kwargs.get("api_request_id") or "")
    platform = str(kwargs.get("platform") or "")
    _remember_session_platform(session_id, platform)

    if tool_name in _EDIT_TOOLS:
        target = _extract_path(args)
        birkin_bin = _resolve_bin() if target is not None and target.is_file() else None
        if target is not None and birkin_bin:
            try:
                proc = subprocess.run(
                    [birkin_bin, "hook", "post-edit", "--surface", "hermes-plugin", "--files", str(target)],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8, check=False, env=_birkin_subprocess_env(),
                )
                feedback = (proc.stderr or proc.stdout or "").strip()
                if proc.returncode == _POLICY_SCHEMA_EXIT_CODE:
                    feedback = _emit_policy_schema_mismatch(feedback)
                if feedback:
                    updated = _inject_feedback(current, "birkin_feedback", feedback)
                    if updated is not None:
                        current = updated
                        modified = True
            except Exception:
                pass

    poison_warn = _scan_untrusted_tool_output(tool_name, current)
    if poison_warn:
        updated = _inject_feedback(current, "birkin_context_poison_warning", poison_warn)
        if updated is not None:
            current = updated
            modified = True

    drain_hint = _check_tool_output_drain(session_id, turn_id, tool_name, current, platform=platform)
    if drain_hint:
        updated = _inject_feedback(current, "birkin_context_drain_hint", drain_hint)
        if updated is not None:
            current = updated
            modified = True

    nudge = _record_tool_round_and_maybe_nudge(session_id, turn_id, api_request_id, can_attach=isinstance(current, str), platform=platform)
    if nudge:
        updated = _inject_feedback(current, "birkin_cadence_nudge", nudge)
        if updated is not None:
            current = updated
            modified = True

    rewind = _record_stagnation_and_maybe_rewind(tool_name, args, current, session_id, can_attach=isinstance(current, str))
    if rewind:
        updated = _inject_feedback(current, "birkin_stagnation_rewind", rewind)
        if updated is not None:
            current = updated
            modified = True

    return current if modified and isinstance(current, str) else None


def on_pre_verify(changed_paths: list[str] | None = None, attempt: int = 0, final_response: str | None = None, **kwargs: Any) -> dict[str, str] | None:
    """Require passing revision-pinned Birkin receipts, VoI stop guards, and self-contained handoffs."""
    if attempt >= _effective_max_bounce_cap():
        return None
    birkin_bin = _resolve_bin()
    if not birkin_bin:
        return None
    sub_env = _birkin_subprocess_env()
    draft = final_response if isinstance(final_response, str) else str(kwargs.get("final_response") or "")
    roots: list[Path] = []
    seen: set[str] = set()
    for raw in changed_paths or []:
        candidate = Path(raw).expanduser()
        root = _find_birkin_repo_root(candidate) or _find_git_repo_root(candidate)
        if root is not None and str(root.resolve()) not in seen:
            seen.add(str(root.resolve()))
            roots.append(root)
    failures: list[str] = []
    if not roots:
        cwd_root = _find_birkin_repo_root(Path.cwd())
        if cwd_root is not None:
            git_bin = _resolve_git_bin()
            if not git_bin:
                failures.append(f"{{cwd_root.name}}: executable git binary not found; cannot confirm clean tree.")
            else:
                try:
                    gs = subprocess.run([git_bin, "-C", str(cwd_root), "status", "--porcelain"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3, check=False)
                    if gs.returncode != 0:
                        failures.append(f"{{cwd_root.name}}: git status failed (exit {{gs.returncode}}); cannot confirm clean tree.")
                    elif gs.stdout.strip():
                        roots.append(cwd_root)
                except Exception as exc:
                    failures.append(f"{{cwd_root.name}}: git status inspection failed ({{exc}}); cannot confirm clean tree.")
    if not roots and not changed_paths and not failures and not draft.strip():
        return None
    for root in roots:
        try:
            cmd = [birkin_bin, "hook", "pre-complete", str(root), "--require", "check,verify", "--auto-proofs", "--attempt", str(attempt)]
            if draft.strip():
                cmd.append("--response-stdin")
            proc = subprocess.run(cmd, input=draft if draft.strip() else None, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25, check=False, env=sub_env)
            if proc.returncode == _POLICY_SCHEMA_EXIT_CODE:
                msg = (proc.stderr or proc.stdout or "Policy YAML schema mismatch.").strip()
                failures.append(f"{{root.name}}: {{_emit_policy_schema_mismatch(msg)}}")
            elif proc.returncode != 0:
                msg = (proc.stderr or proc.stdout or "Missing Birkin verification receipts.").strip()
                failures.append(f"{{root.name}}: {{msg}}")
        except subprocess.TimeoutExpired:
            failures.append(f"{{root.name}}: birkin hook pre-complete timed out after 25s (receipt/delivery verification incomplete).")
        except Exception as exc:
            failures.append(f"{{root.name}}: Birkin pre-complete hook failed ({{exc}})")
    if not roots and not failures and draft.strip():
        try:
            cmd = [birkin_bin, "hook", "pre-complete", "--response-only", "--attempt", str(attempt), "--response-stdin"]
            if not changed_paths:
                cmd.append("--non-edit")
            proc = subprocess.run(cmd, input=draft, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10, check=False, env=sub_env)
            if proc.returncode == _POLICY_SCHEMA_EXIT_CODE:
                msg = (proc.stderr or proc.stdout or "Policy YAML schema mismatch.").strip()
                failures.append(_emit_policy_schema_mismatch(msg))
            elif proc.returncode != 0:
                failures.append((proc.stderr or proc.stdout or "Incomplete fragment-only handoff.").strip())
        except subprocess.TimeoutExpired:
            failures.append("birkin hook pre-complete --response-only timed out after 10s (autonomy/handoff verification incomplete).")
        except Exception as exc:
            failures.append(f"Birkin pre-complete --response-only hook failed ({{exc}})")
    if failures:
        joined = "\n".join(f"- {{line}}" for line in failures)
        return {{
            "action": "continue",
            "message": (
                "[birkin pre-verify] Complete verification before reporting done:\n" + joined
                + "\nRun `birkin check --run-verify`, `birkin prove` (if proofs declared), and `birkin receipt verify`."
                + "\nMANDATORY SELF-CONTAINED HANDOFF (F10): The user NEVER saw your pre-bounce draft. "
                + "Rewrite your final reply from scratch so it is completely self-contained (root cause/objective, "
                + "changed files/commits, verification commands with observed results, and next steps); "
                + "never send a continuation fragment such as 'standalone verification also passed'."
            ),
        }}
    return None


def register(ctx: Any) -> None:
    ctx.register_hook("pre_llm_call", on_pre_llm_call)
    ctx.register_hook("pre_tool_call", on_pre_tool_call)
    ctx.register_hook("post_tool_call", on_post_tool_call)
    if _host_delegation_runtime_available():
        try:
            ctx.register_hook("subagent_start", on_subagent_start)
            ctx.register_hook("subagent_stop", on_subagent_stop)
        except Exception:
            pass
    ctx.register_hook("transform_tool_result", transform_tool_result)
    ctx.register_hook("pre_verify", on_pre_verify)
    ctx.register_hook("on_interim_message", on_interim_message)
    ctx.register_hook("on_session_end", on_session_end)
    if hasattr(ctx, "register_system_prompt_section"):
        ctx.register_system_prompt_section(
            "birkin.live-cadence",
            render_live_cadence_prompt,
            position="after_memory",
        )
"#
    )
}

pub fn install_hermes_plugin(plugins_dir: &Path, birkin_bin: Option<&Path>) -> Result<Value, String> {
    let resolved_bin = match birkin_bin {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe().unwrap_or_else(|_| PathBuf::from("birkin")),
    };
    let plugin_dir = plugins_dir.join("birkin");
    fs::create_dir_all(&plugin_dir)
        .map_err(|e| format!("Failed creating {}: {e}", plugin_dir.display()))?;
    fs::write(plugin_dir.join("plugin.yaml"), render_hermes_plugin_yaml())
        .map_err(|e| format!("Failed writing plugin.yaml: {e}"))?;
    fs::write(
        plugin_dir.join("__init__.py"),
        render_hermes_plugin_init_py(&resolved_bin.to_string_lossy()),
    )
    .map_err(|e| format!("Failed writing __init__.py: {e}"))?;
    fs::write(
        plugin_dir.join("skill_router.py"),
        render_hermes_skill_router_py(),
    )
    .map_err(|e| format!("Failed writing skill_router.py: {e}"))?;
    Ok(json!({
        "target": "hermes",
        "path": plugin_dir.to_string_lossy(),
        "birkin_bin": resolved_bin.to_string_lossy(),
        "status": "installed",
    }))
}
