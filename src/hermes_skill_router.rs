//! Renderer for Birkin's in-process, sub-millisecond Hermes skill router (`skill_router.py`).
//!
//! Pure Python stdlib, zero LLM calls, zero subprocesses on the hot path, and zero
//! system-prompt mutation (emits compact turn-start hints only via `pre_llm_call` user
//! sidecar context, preserving prompt prefix caching).

pub fn render_hermes_skill_router_py() -> String {
    r###""""Birkin zero-overhead bilingual Hermes skill router and one-shot pre-tool gate."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, NamedTuple

_INDEX_TTL_SEC = 30.0
_MAX_TRACKED_SESSIONS = 256
_MAX_HINTS = 3
_MIN_SCORE = 4.5
_REL_PRUNE_RATIO = 0.45
_MIN_MSG_CHARS = 6
_WHEN_SNIPPET_CHARS = 320

_SKIP_DIRS = frozenset({"node_modules", "__pycache__", ".git", ".archive", ".hub"})
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "this", "that", "from", "into", "about", "what",
    "how", "can", "you", "your", "please", "help", "make", "need", "want", "check",
    "use", "using", "used", "when", "where", "which", "would", "could", "should",
    "have", "has", "had", "not", "but", "are", "was", "were", "will", "just",
    "also", "more", "some", "any", "all", "one", "two", "now", "here", "there",
})
_TERMINAL_TOOLS = frozenset({"terminal", "bash", "run_command"})

_EN_TOKEN_RE = re.compile("[a-z0-9][a-z0-9-]{1,}")
_CJK_SPAN_RE = re.compile("[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff]{2,8}")
_SLASH_CMD_RE = re.compile("^/[a-zA-Z0-9_-]+(?:\\s+[a-zA-Z0-9_.-]{1,16})?$")

# Casual greetings / short acknowledgements (0ms, 0 tokens).
_CASUAL_RE = re.compile(
    "^(?:hi|hello|hey|yo|gm|gn|good\\s+(?:morning|night|evening)|bye|goodbye|"
    "thanks|thank\\s+you|thx|ty|ok|okay|k|kk|sure|yes|no|yep|nope|yeah|nah|"
    "got\\s+it|sounds\\s+good|lgtm|nice|cool|great|awesome|ping|pong|test|ack|roger|"
    "\u304a\u306f\u3088\u3046(?:\u3054\u3056\u3044\u307e\u3059)?|\u3053\u3093\u306b\u3061\u306f|"
    "\u3053\u3093\u3070\u3093\u306f|\u304a\u3084\u3059\u307f(?:\u306a\u3055\u3044)?|"
    "\u3042\u308a\u304c\u3068\u3046(?:\u3054\u3056\u3044\u307e\u3059)?|\u4e86\u89e3(?:\u3067\u3059)?|"
    "\u308a\u3087\u3046\u304b\u3044|\u308a\u3087|\u306f\u3044|\u3044\u3044\u3048|\u3046\u3093|"
    "\u304a\u3063\u3051\u30fc|\u30aa\u30c3\u30b1\u30fc|\u308f\u304b\u3063\u305f|\u308f\u304b\u308a\u307e\u3057\u305f|"
    "\u3088\u308d\u3057\u304f(?:\u304a\u9858\u3044\u3057\u307e\u3059)?|\u304a\u9858\u3044\u3057\u307e\u3059|"
    "\u304a\u3064\u304b\u308c(?:\u3055\u307e)?|\u304a\u75b2\u308c\u69d8(?:\u3067\u3059)?|"
    "\u52a9\u304b\u308b|\u306a\u308b\u307b\u3069|\u30c6\u30b9\u30c8"
    ")[\\s!?.~\u3002\u3001\uff01\uff1f\u266a]*$",
    re.IGNORECASE,
)

# Bilingual JA->EN intent bridge: (pattern, skill_patterns, expanded_en_tokens, weight).
_INTENT_RULES: tuple[tuple[re.Pattern[str], tuple[str, ...], tuple[str, ...], float], ...] = (
    (re.compile("\u8a2d\u8a08|\u8a08\u753b|\u69cb\u6210|\u4ed5\u69d8|\u30a2\u30fc\u30ad\u30c6\u30af\u30c1\u30e3|exec[-\\s]?plan|\\barchitecture\\b|\\bdesign\\s+plan\\b", re.I), ("fly-face", "9-ops", "writing-plans"), ("plan", "design", "architecture", "workflow", "exec"), 5.0),
    (re.compile("\u5b9f\u88c5|\u30ef\u30fc\u30ab\u30fc|\u59d4\u8b72|\u4e26\u5217|\u69cb\u7bc9|\u30ea\u30d5\u30a1\u30af\u30bf|\u4f5c\u3063\u3066|\\bworker\\b|\\bdelegate\\b|\\bsubagent\\b|\\brefactor\\b|\\bimplement\\b", re.I), ("9-ops", "xo", "two-hand", "claude-code", "codex", "delegated-code-agents"), ("worker", "delegate", "implement", "frontier", "coding"), 4.8),
    (re.compile("\u8abf\u67fb|\u30ea\u30b5\u30fc\u30c1|\u8abf\u3079|\\bresearch\\b|\\binvestigate\\b", re.I), ("research-intelligence",), ("research", "triage", "investigation"), 6.2),
    (re.compile("\u6bd4\u8f03|\u30ec\u30dd\u30fc\u30c8|\u9078\u5b9a|\u8cfc\u5165|\u304a\u3059\u3059\u3081|\u8cb7\u3044|\u88cf\u53d6\u308a|\\bcompare\\b|\\bcomparison\\b|\\bshortlist\\b|\\bdeep\\s+research\\b", re.I), ("deep-research",), ("compare", "report", "shortlist", "research"), 5.6),
    (re.compile("\u6700\u65b0|\u52d5\u5411|\u4e00\u89a7|\u30ea\u30b9\u30c8|\u624b\u6cd5|\u30c8\u30ec\u30f3\u30c9|\u30ea\u30ea\u30fc\u30b9\u30ce\u30fc\u30c8|\\blatest\\b|\\btrends?\\b|\\bchangelog\\b|\\bentity\\s+list\\b", re.I), ("grove-search", "federated-web-search"), ("freshness", "parallel", "sources", "search"), 5.4),
    (re.compile("\u306a\u305c|\u4ed5\u7d44\u307f|\u69cb\u9020|\u30e1\u30ab\u30cb\u30ba\u30e0|\u4eee\u8aac|\u6df1\u6398\u308a|\u539f\u7406|\\bcausal\\b|\\bmechanism\\b|\\bhypothesis\\b|\\bfirst\\s+principles\\b", re.I), ("grove-insight",), ("insight", "synthesis", "causal", "tree"), 5.4),
    (re.compile("\u4f01\u696d\u8abf\u67fb|\u4f1a\u793e\u6982\u8981|\u904b\u55b6\u5143|\u30a4\u30f3\u30b7\u30c7\u30f3\u30c8|\u30c9\u30e1\u30a4\u30f3\u8abf\u67fb|\u7d20\u6027|\u51fa\u6240|\\bwhois\\b|\\bosint\\b|\\bthreat\\s+actor\\b", re.I), ("osint-research", "threat-actor-profiling"), ("osint", "domain", "incident", "provenance"), 5.6),
    (re.compile("\u6839\u62e0|\u5f15\u7528|\u51fa\u5178|\\bcitation\\b|\\bsources\\b", re.I), ("grounded-citations", "federated-web-search"), ("citation", "sources", "grounding"), 5.2),
    (re.compile("\u8ad6\u6587|\\barxiv\\b|\\bpaper\\b", re.I), ("arxiv", "research-intelligence"), ("arxiv", "paper", "research"), 5.4),
    (re.compile("\u30d7\u30eb\u30ea\u30af|\u30de\u30fc\u30b8|\u30d6\u30e9\u30f3\u30c1|\u30a4\u30b7\u30e5\u30fc|\u30ea\u30ea\u30fc\u30b9|\u30ec\u30d3\u30e5\u30fc|\\bgithub\\b|\\bpull\\s+request\\b|\\bpr\\b|\\bgh\\s+(?:pr|issue|repo|release)\\b", re.I), ("github", "github-workflow", "safe-feature-commits-with-gitignore-hygiene"), ("github", "pr", "pull", "issue", "release", "branch"), 5.0),
    (re.compile("\u59c9\u59b9|\u30e1\u30a2\u30ea|\u30ad\u30e9\u30ea|\u30df\u30e9\u30a4|\u30e6\u30e1\u30b3|\u30d5\u30ea\u30fc\u30c8|\u5225\u7aef\u672b|\\bgeminise\\b|\\bgeminish\\b|\\bgeminus\\b|\\bsister\\b|\\bpeer\\s+mail\\b", re.I), ("geminise", "geminise-transport-design"), ("geminise", "peer", "mail", "delegate", "ota", "fleet"), 5.4),
    (re.compile("\u30cf\u30fc\u30e1\u30b9|\u30d7\u30e9\u30b0\u30a4\u30f3|\u30b2\u30fc\u30c8\u30a6\u30a7\u30a4|\u30bb\u30c3\u30b7\u30e7\u30f3|\\bhermes\\b|\\bconfig\\.yaml\\b|\\bplugins?\\b|\\bmcp\\b", re.I), ("hermes-agent", "native-mcp", "hermes-kanban-ops"), ("hermes", "plugin", "gateway", "config", "session", "mcp"), 5.2),
    (re.compile("\u76e3\u8996|\u30b9\u30b1\u30b8\u30e5\u30fc\u30eb|\u5b9a\u671f|\u30a6\u30a3\u30c3\u30b7\u30e5\u30ea\u30b9\u30c8|\u6b32\u3057\u3044\u7269|\u4fa1\u683c\u76e3\u8996|\u30b7\u30d3\u30eb|\\bsibyl-db\\b|\\blounge\\b|\\bschedule\\b|\\bwishlist\\b|\\bmonitor\\b", re.I), ("sibyl-db", "sibyl-db-lounge-ops", "product-price-monitor", "amazon-list-to-sibyl"), ("sibyl", "schedule", "monitor", "lounge", "wishlist", "price"), 5.2),
    (re.compile("\u30e1\u30e2\u30ea|\u8a18\u61b6|\u30c9\u30ea\u30fc\u30df\u30f3\u30b0|\u30db\u30f3\u30c1\u30e7|\\bhoncho\\b|\\bdreaming\\b|\\bmemory\\s+graph\\b", re.I), ("honcho-selfhost", "memory-graph-audit", "yumeko-execution-contract"), ("honcho", "memory", "dreaming", "selfhost", "audit"), 5.2),
    (re.compile("\u30c7\u30d0\u30c3\u30b0|\u30d0\u30b0|\u539f\u56e0|\u30a8\u30e9\u30fc|\u843d\u3061\u308b|\u30c6\u30b9\u30c8|\u76e3\u67fb|\u691c\u8a3c|\u30af\u30e9\u30c3\u30b7\u30e5|\\bdebug\\b|\\btriage\\b|\\bcrash\\b|\\baudit\\b|\\bregression\\b", re.I), ("engineering-workflow", "systematic-debugging", "agent-plugin-rea-c4599aab:crash-triage"), ("debug", "test", "audit", "triage", "verify", "crash"), 4.8),
    (re.compile("\u30a6\u30a3\u30f3\u30c9\u30a6\u30ba|\u521d\u671f\u5316|\\bwindows\\b|\\bwin11\\b|\\bbios\\b|\\buefi\\b|\\boobe\\b", re.I), ("windows-os-setup", "windows-pc-setup"), ("windows", "bios", "uefi", "oobe", "install"), 5.4),
    (re.compile("\u30af\u30e9\u30a6\u30c9\u30d5\u30ec\u30a2|\u30c9\u30e1\u30a4\u30f3|\u30c8\u30f3\u30cd\u30eb|\u30ef\u30fc\u30ab\u30fc\u30ba|\\bcloudflare\\b|\\bwrangler\\b|\\bcloudflared\\b|\\btunnel\\b|\\btld\\b", re.I), ("cloudflare-*", "domain-registration-research"), ("cloudflare", "tunnel", "workers", "wrangler", "domain", "tld"), 5.4),
    (re.compile("\u56f3\u89e3|\u69cb\u6210\u56f3|\u30c0\u30a4\u30a2\u30b0\u30e9\u30e0|\u30c7\u30b6\u30a4\u30f3|\u30e2\u30c3\u30af|\u753b\u9762|\\bdiagram\\b|\\bmockup\\b|\\bmermaid\\b|\\bui\\s+design\\b", re.I), ("architecture-diagram", "claude-design", "creative-production"), ("diagram", "ui", "visual", "mockup", "design"), 5.0),
    (re.compile("\u30bb\u30ad\u30e5\u30ea\u30c6\u30a3|\u8a8d\u8a3c|\u30c8\u30fc\u30af\u30f3|\u30b7\u30fc\u30af\u30ec\u30c3\u30c8|\u8106\u5f31\u6027|\u30da\u30f3\u30c6\u30b9\u30c8|\\bcredential\\b|\\bapi[-_\\s]?key\\b|\\bsecret\\b|\\bpentest\\b|\\bvpn\\b", re.I), ("credential-handover", "ai-pentest-agent-operation", "privacy-vpn-evaluation"), ("credential", "secret", "token", "pentest", "security", "vpn"), 5.2),
    (re.compile("\u30d5\u30a7\u30a4\u30eb\u30aa\u30fc\u30d0\u30fc|\u969c\u5bb3|\u5fa9\u65e7|\u904b\u7528|\u30eb\u30fc\u30bf\u30fc|\u65bd\u9320|\\bfailover\\b|\\boutage\\b|\\bvps\\b|\\brouter\\b|\\bohea\\b", re.I), ("*-operations", "sibyl-ops", "privacy-vps-selection", "home-router-setup", "ohea-lock-debug"), ("ops", "failover", "operations", "vps", "router", "lock"), 5.0),
)

# High-precision one-shot pre_tool_call domain gates (checked before birkin subprocess).
_TOOL_GATE_RULES: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (re.compile("\\bhermes\\s+(?:config|gateway|plugins|mcp)\\b"), ("hermes-agent",)),
    (re.compile("\\b(?:geminise|geminish|geminus)\\b"), ("geminise",)),
    (re.compile("\\b(?:sibyl-db|lounge-sibyl|sibyl\\s+(?:queue|claim|complete|list|add|schedule))\\b"), ("sibyl-db", "sibyl-db-lounge-ops")),
    (re.compile("\\bgh\\s+(?:pr|issue|repo|release)\\s+(?:create|merge)\\b"), ("github-workflow", "github")),
    (re.compile("\\bwrangler\\s+deploy\\b"), ("cloudflare-workers-deploy",)),
    (re.compile("\\bcloudflared\\s+tunnel\\b"), ("cloudflare-access-tunnel",)),
)


class SkillRecord(NamedTuple):
    name: str
    name_lower: str
    short_desc: str
    name_tokens: frozenset[str]
    tag_tokens: frozenset[str]
    desc_tokens: frozenset[str]
    when_tokens: frozenset[str]
    cjk_cues: frozenset[str]


_INDEX_LOCK = threading.Lock()
_INDEX_CACHE: dict[str, Any] = {
    "home": "", "loaded_at": 0.0, "sig": None, "skills": (), "by_name": {}, "auto_load": frozenset(),
}
_STATE_LOCK = threading.Lock()
_SESSION_STATE: OrderedDict[str, dict[str, Any]] = OrderedDict()


def _host_platforms() -> frozenset[str]:
    p = sys.platform.lower()
    if p == "darwin":
        return frozenset({"darwin", "macos", "osx"})
    if p.startswith("win"):
        return frozenset({"windows", "win32", "win"})
    return frozenset({"linux", p})


def _tokenize_en(text: str) -> frozenset[str]:
    out: set[str] = set()
    for raw in _EN_TOKEN_RE.findall(text.lower()):
        if raw not in _STOPWORDS:
            out.add(raw)
        if "-" in raw:
            out.update(p for p in raw.split("-") if len(p) >= 2 and p not in _STOPWORDS)
    return frozenset(out)


def _unquote(val: str) -> str:
    s = val.strip()
    return s[1:-1].strip() if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"') else s


def _parse_inline_list(raw: str) -> list[str]:
    inner = raw.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1]
    return [_unquote(part) for part in inner.split(",") if _unquote(part)]


def _parse_skills_config(config_path: Path) -> tuple[str | None, list[str], set[str], set[str]]:
    create_dir: str | None = None
    external_dirs: list[str] = []
    disabled: set[str] = set()
    auto_load: set[str] = set()
    if not config_path.is_file():
        return create_dir, external_dirs, disabled, auto_load
    try:
        lines = config_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return create_dir, external_dirs, disabled, auto_load

    in_skills = False
    list_field: str | None = None
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            in_skills = s == "skills:"
            list_field = None
            continue
        if not in_skills:
            continue
        if indent <= 2 and ":" in s and not s.startswith("- "):
            key, _, val = s.partition(":")
            key, val, list_field = key.strip(), val.strip(), None
            if key == "create_dir" and val and val != "null":
                create_dir = _unquote(val)
            elif key in ("external_dirs", "disabled", "auto_load"):
                if val.startswith("["):
                    items = _parse_inline_list(val)
                    if key == "external_dirs":
                        external_dirs.extend(items)
                    elif key == "disabled":
                        disabled.update(i.lower() for i in items)
                    else:
                        auto_load.update(i.lower() for i in items)
                elif not val:
                    list_field = key
        elif list_field and s.startswith("- "):
            item = _unquote(s[2:])
            if item:
                if list_field == "external_dirs":
                    external_dirs.append(item)
                elif list_field == "disabled":
                    disabled.add(item.lower())
                else:
                    auto_load.add(item.lower())
    return create_dir, external_dirs, disabled, auto_load


def _parse_skill_md(path: Path) -> tuple[str, str, list[str], list[str], str]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "", "", [], [], ""
    name, desc_parts, tags, platforms, body_start = "", [], [], [], 0
    if lines and lines[0].strip() == "---":
        end_idx = next((i for i in range(1, min(len(lines), 120)) if lines[i].strip() == "---"), -1)
        if end_idx > 0:
            body_start = end_idx + 1
            mode: str | None = None
            mode_ind = 0
            for fline in lines[1:end_idx]:
                s = fline.strip()
                if not s or s.startswith("#"):
                    continue
                ind = len(fline) - len(fline.lstrip(" "))
                if mode == "desc" and ind > mode_ind:
                    desc_parts.append(s)
                    continue
                if mode in ("tags", "platforms") and s.startswith("- "):
                    item = _unquote(s[2:])
                    if item:
                        (tags if mode == "tags" else platforms).append(item)
                    continue
                if ":" in s and not s.startswith("- "):
                    k, _, v = s.partition(":")
                    k, v, mode = k.strip().lower(), v.strip(), None
                    if k == "name" and not name and ind == 0:
                        name = _unquote(v)
                    elif k == "description" and ind == 0:
                        if v in (">", "|", ">-", "|-"):
                            mode, mode_ind = "desc", ind
                        elif v:
                            desc_parts = [_unquote(v)]
                    elif k == "tags":
                        if v.startswith("["):
                            tags.extend(_parse_inline_list(v))
                        elif not v:
                            mode = "tags"
                    elif k == "platforms":
                        if v.startswith("["):
                            platforms.extend(_parse_inline_list(v))
                        elif not v:
                            mode = "platforms"

    name = name or path.parent.name
    description = " ".join(desc_parts).strip()
    when_lines: list[str] = []
    in_when = False
    for bline in lines[body_start:]:
        s = bline.strip()
        if s.lower().startswith("## ") and "when to use" in s.lower():
            in_when = True
            continue
        if in_when and s.startswith("## "):
            break
        if in_when and s:
            when_lines.append(s)
            if sum(len(x) for x in when_lines) >= _WHEN_SNIPPET_CHARS:
                break
    if not when_lines:
        for bline in lines[body_start:]:
            s = bline.strip()
            if s and not s.startswith("#"):
                when_lines.append(s)
                if sum(len(x) for x in when_lines) >= _WHEN_SNIPPET_CHARS:
                    break
    return name, description, tags, platforms, " ".join(when_lines)[:_WHEN_SNIPPET_CHARS]


def _roots_signature(hermes_home: Path, roots: list[Path]) -> tuple[Any, ...]:
    sig: list[Any] = []
    for p in [hermes_home / "config.yaml", *roots]:
        try:
            sig.append((str(p), p.stat().st_mtime_ns))
        except OSError:
            sig.append((str(p), 0))
    return tuple(sig)


def _load_index(force: bool = False) -> tuple[tuple[SkillRecord, ...], dict[str, SkillRecord], frozenset[str]]:
    hermes_home = Path(os.environ.get("HERMES_HOME") or (Path.home() / ".hermes")).expanduser()
    home_key = str(hermes_home)
    now = time.monotonic()
    with _INDEX_LOCK:
        if not force and _INDEX_CACHE["home"] == home_key and _INDEX_CACHE["loaded_at"] > 0.0 and (now - _INDEX_CACHE["loaded_at"]) < _INDEX_TTL_SEC:
            return _INDEX_CACHE["skills"], _INDEX_CACHE["by_name"], _INDEX_CACHE["auto_load"]

    create_dir, ext_dirs, disabled, auto_load_set = _parse_skills_config(hermes_home / "config.yaml")
    roots: list[Path] = [hermes_home / "skills"]
    for raw in ([create_dir] if create_dir else []) + ext_dirs:
        p = Path(os.path.expanduser(raw))
        if p not in roots:
            roots.append(p)
    sig = _roots_signature(hermes_home, roots)
    with _INDEX_LOCK:
        if not force and _INDEX_CACHE["home"] == home_key and _INDEX_CACHE["sig"] == sig:
            _INDEX_CACHE["loaded_at"] = now
            return _INDEX_CACHE["skills"], _INDEX_CACHE["by_name"], _INDEX_CACHE["auto_load"]

    host_plats = _host_platforms()
    records: list[SkillRecord] = []
    by_name: dict[str, SkillRecord] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in _SKIP_DIRS)
            if "SKILL.md" not in filenames:
                continue
            name, desc, tags, platforms, when_snippet = _parse_skill_md(Path(dirpath) / "SKILL.md")
            name_low = name.strip().lower()
            if not name_low or name_low in by_name or name_low in disabled:
                continue
            if platforms:
                norm_plats = {p.strip().lower() for p in platforms if p.strip()}
                if norm_plats and not (norm_plats & host_plats):
                    continue
            rec = SkillRecord(
                name=name.strip(),
                name_lower=name_low,
                short_desc=desc if len(desc) <= 105 else (desc[:102].rstrip() + "..."),
                name_tokens=_tokenize_en(name),
                tag_tokens=_tokenize_en(" ".join(tags)),
                desc_tokens=_tokenize_en(desc),
                when_tokens=_tokenize_en(when_snippet),
                cjk_cues=frozenset(_CJK_SPAN_RE.findall(desc + " " + when_snippet)),
            )
            records.append(rec)
            by_name[name_low] = rec

    frozen, auto_load = tuple(records), frozenset(auto_load_set)
    with _INDEX_LOCK:
        _INDEX_CACHE.update(home=home_key, loaded_at=now, sig=sig, skills=frozen, by_name=by_name, auto_load=auto_load)
    return frozen, by_name, auto_load


def _touch_session(session_id: str) -> dict[str, Any]:
    state = _SESSION_STATE.get(session_id)
    if state is None:
        state = {"loaded": set(), "gated": set(), "hist_len": -1, "hydrated": False}
        _SESSION_STATE[session_id] = state
        while len(_SESSION_STATE) > _MAX_TRACKED_SESSIONS:
            _SESSION_STATE.popitem(last=False)
    else:
        _SESSION_STATE.move_to_end(session_id)
    return state


def _extract_user_text(user_message: Any) -> str:
    if isinstance(user_message, str):
        return user_message.strip()
    if isinstance(user_message, list):
        parts = [
            item["text"] if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str)
            else (item if isinstance(item, str) else "")
            for item in user_message
        ]
        return " ".join(p for p in parts if p).strip()
    return ""


def _parse_json_obj(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        except ValueError:
            return None
    return None


def _hydrate_loaded_from_history(history: list[Any]) -> set[str]:
    call_to_skill: dict[str, str] = {}
    pruned_calls: set[str] = set()
    loaded: set[str] = set()
    for msg in history:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role == "assistant":
            for tc in msg.get("tool_calls") or ():
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                if str(fn.get("name") or tc.get("name") or "") != "skill_view":
                    continue
                args = _parse_json_obj(fn.get("arguments") or tc.get("arguments"))
                sname = str((args or {}).get("name") or "").strip().lower()
                if sname:
                    cid = str(tc.get("id") or "")
                    if cid:
                        call_to_skill[cid] = sname
                    else:
                        loaded.add(sname)
        elif role == "tool":
            content = str(msg.get("content") or "")
            cid = str(msg.get("tool_call_id") or "")
            if "[SKILL_PRUNED]" in content:
                if cid:
                    pruned_calls.add(cid)
            elif str(msg.get("name") or "") == "skill_view":
                parsed = _parse_json_obj(content)
                sname = str((parsed or {}).get("name") or "").strip().lower()
                if sname:
                    loaded.add(sname)
    loaded.update(sname for cid, sname in call_to_skill.items() if cid not in pruned_calls)
    return loaded


def _is_trivial_message(text: str) -> bool:
    return len(text) < _MIN_MSG_CHARS or bool(_SLASH_CMD_RE.match(text)) or bool(_CASUAL_RE.match(text))


_X_POST = re.compile(
    r"https?://(?:(?:www|mobile|m)\.)?(?:x|twitter)\.com/"
    r"(?:i/web|[a-z0-9_]{1,15})/status(?:es)?/[0-9]+(?![a-z0-9_])", re.I,
)


def route_skills(
    user_text: str,
    skills: tuple[SkillRecord, ...],
    loaded_skills: set[str] | frozenset[str],
) -> list[tuple[float, SkillRecord]]:
    if _is_trivial_message(user_text):
        return []
    low_text = user_text.lower()
    query_tokens = _tokenize_en(user_text)
    direct_boosts: dict[str, float] = {}
    glob_boosts: list[tuple[str, float]] = []
    expanded_tokens: set[str] = set()
    for pat, skill_pats, en_tokens, weight in _INTENT_RULES:
        if pat.search(user_text):
            expanded_tokens.update(en_tokens)
            for sp in skill_pats:
                if "*" in sp:
                    glob_boosts.append((sp.lower(), weight))
                elif weight > direct_boosts.get(sp.lower(), 0.0):
                    direct_boosts[sp.lower()] = weight

    scored: list[tuple[float, int, int, str, SkillRecord]] = []
    for sk in skills:
        if sk.name_lower in loaded_skills:
            continue
        score, exact_hit = 0.0, 0
        if len(sk.name_lower) >= 3 and re.search("(?<![a-z0-9_-])" + re.escape(sk.name_lower) + "(?![a-z0-9_-])", low_text):
            score += 8.0
            exact_hit = 1
        if sk.name_lower in direct_boosts:
            score += direct_boosts[sk.name_lower]
        else:
            for gpat, gweight in glob_boosts:
                if fnmatch.fnmatchcase(sk.name_lower, gpat):
                    score += gweight
                    break
        if query_tokens:
            score += 2.6 * len(query_tokens & sk.name_tokens) + 1.6 * len(query_tokens & sk.tag_tokens)
            score += 1.3 * len(query_tokens & sk.desc_tokens) + 0.7 * len(query_tokens & sk.when_tokens)
        if expanded_tokens:
            score += 1.2 * len(expanded_tokens & sk.name_tokens) + 0.8 * len(expanded_tokens & sk.tag_tokens)
            score += 0.6 * len(expanded_tokens & sk.desc_tokens) + 0.3 * len(expanded_tokens & sk.when_tokens)
        if sk.cjk_cues:
            cjk_hits = sum(1 for cue in sk.cjk_cues if cue in user_text)
            if cjk_hits:
                score += min(6.0, 2.5 * cjk_hits)
        if score >= _MIN_SCORE:
            scored.append((score, exact_hit, -len(sk.name), sk.name, sk))

    if not scored:
        return []
    scored.sort(key=lambda row: (-row[0], -row[1], row[2], row[3]))
    floor = scored[0][0] * _REL_PRUNE_RATIO
    return [(r[0], r[4]) for r in scored if r[0] >= floor][:_MAX_HINTS]


def on_pre_llm_call(
    session_id: str = "",
    user_message: Any = None,
    conversation_history: Any = None,
    **kwargs: Any,
) -> dict[str, str] | None:
    if os.environ.get("BIRKIN_DISABLE_SKILL_ROUTER") == "1":
        return None
    text = _extract_user_text(user_message)
    if _is_trivial_message(text):
        return None
    skills, _, auto_load = _load_index()
    if not skills:
        return None

    loaded_snapshot: set[str] = set(auto_load)
    if session_id:
        with _STATE_LOCK:
            state = _touch_session(session_id)
            if isinstance(conversation_history, list):
                cur_len = len(conversation_history)
                if state["hist_len"] >= 0 and cur_len < state["hist_len"]:
                    state["loaded"] = _hydrate_loaded_from_history(conversation_history)
                    state["hydrated"] = True
                elif not state["hydrated"] and cur_len > 0:
                    state["loaded"].update(_hydrate_loaded_from_history(conversation_history))
                    state["hydrated"] = True
                state["hist_len"] = cur_len
            loaded_snapshot.update(state["loaded"])

    # The attached browser tab and recalled messages can have unrelated post URLs.
    question = text.split("\n[Conduit:", 1)[0].split("\n<memory-context>", 1)[0]
    matches = route_skills(text, skills, loaded_snapshot)
    if _X_POST.search(question) and "x-twr" not in loaded_snapshot:
        reader = next((s for s in skills if s.name_lower == "x-twr"), None)
        if reader:
            matches = [(0.0, reader)] + [m for m in matches if m[1] != reader][:_MAX_HINTS - 1]
    if not matches:
        return None
    lines = ["<birkin-skill-hints>", "Relevant installed skills for this turn (call `skill_view(name='...')` before acting):"]
    lines.extend(f"- {sk.name}: {sk.short_desc}" if sk.short_desc else f"- {sk.name}" for _, sk in matches)
    lines.append("</birkin-skill-hints>")
    return {"context": "\n".join(lines)}


def on_post_tool_call(
    tool_name: str = "",
    args: Any = None,
    result: Any = None,
    session_id: str = "",
    status: Any = None,
    **kwargs: Any,
) -> None:
    if tool_name != "skill_view" or not session_id:
        return
    if isinstance(status, str) and status.strip().lower() == "error":
        return
    skill_name = str((_parse_json_obj(args) or {}).get("name") or "").strip().lower()
    if not skill_name or (isinstance(result, str) and '"success": false' in result.lower()):
        return
    with _STATE_LOCK:
        _touch_session(session_id)["loaded"].add(skill_name)


def check_pre_tool_skill_gate(tool_name: str = "", args: Any = None, session_id: str = "") -> dict[str, str] | None:
    if os.environ.get("BIRKIN_DISABLE_SKILL_TOOL_GATE") == "1":
        return None
    parsed = _parse_json_obj(args) or {}
    if tool_name in ("web_extract", "browser_exec", "execute_code"):
        values = parsed.get("urls") if tool_name == "web_extract" else [parsed.get("code")]
        if not isinstance(values, list) or not any(isinstance(v, str) and _X_POST.search(v) for v in values):
            return None
        groups = [("x-twr",)]
    elif tool_name in _TERMINAL_TOOLS:
        cmd = str(parsed.get("command") or parsed.get("cmd") or "").strip()
        groups = [candidates for pattern, candidates in _TOOL_GATE_RULES if pattern.search(cmd)]
        if _X_POST.search(cmd):
            groups.append(("x-twr",))
    else:
        return None
    if not groups:
        return None
    _, by_name, auto_load = _load_index()
    with _STATE_LOCK:
        state = _touch_session(session_id or "__default__")
        for candidates in groups:
            installed = [name for name in candidates if name in by_name]
            if not installed or any(name in auto_load or name in state["loaded"] for name in installed):
                continue
            if installed[0] in state["gated"]:
                continue
            state["gated"].add(installed[0])
            target = by_name[installed[0]].name
            break
        else:
            return None
    if target.lower() == "x-twr":
        return {
            "action": "block",
            "message": "Load skill_view(name='x-twr') first. Read X posts with twr --policy read_only. "
                       "For replies check both --conversation and conversation_id search.",
        }
    return {
        "action": "block",
        "message": (
            f"[birkin skill-gate] Load the `{target}` skill via `skill_view(name='{target}')` "
            "before running this domain command (one-shot gate; retrying will proceed)."
        ),
    }


def on_session_end(session_id: str = "", **kwargs: Any) -> None:
    if not session_id:
        return
    with _STATE_LOCK:
        _SESSION_STATE.pop(session_id, None)
"###
    .to_string()
}
