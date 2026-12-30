//! Integration, negative proof-of-life, and Python runtime verification tests for
//! fleet-wide zero-overhead skill routing & static enforcement.

use birkin::config_utils::load_policy;
use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::hooks::{
    install_hermes_plugin, render_hermes_plugin_yaml, render_hermes_skill_router_py,
};
use birkin::models::{RuntimePolicy, SkillRoutingPolicy};
use birkin::static_check::{verify_static, verify_static_with_plugins};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn routing_enabled_policy() -> RuntimePolicy {
    RuntimePolicy {
        skill_routing: SkillRoutingPolicy {
            enforce_skill_routing: true,
            ..SkillRoutingPolicy::default()
        },
        ..RuntimePolicy::default()
    }
}

fn valid_skill_routing_cfg() -> Value {
    json!({
        "model": {
            "provider": "custom",
            "default": "group/makima",
            "base_url": "http://127.0.0.1:3425/v1"
        },
        "providers": {
            "custom": {
                "base_url": "http://127.0.0.1:3425/v1",
                "api_key": "test-key",
                "models": {
                    "group/makima": { "context_length": 1048576 }
                }
            }
        },
        "fallback_providers": [],
        "compression": {
            "enabled": true,
            "threshold": 0.7,
            "target_ratio": 0.2
        },
        "skills": {
            "index_desc_limit": 120,
            "auto_load": []
        }
    })
}

fn find_python() -> &'static str {
    ["python3", "python"]
        .into_iter()
        .find(|bin| {
            Command::new(bin)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        })
        .expect("python interpreter required to verify Hermes skill router")
}

#[test]
fn skill_routing_static_passes_when_bounds_and_plugin_hooks_hold() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let skills_dir = tmp.path().join("skills");
    fs::create_dir_all(&skills_dir).unwrap();
    install_hermes_plugin(&plugins_dir, Some(Path::new("/usr/local/bin/birkin"))).unwrap();

    let policy = routing_enabled_policy();
    let cfg = valid_skill_routing_cfg();
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, Some(&skills_dir), Some(&plugins_dir));
    assert_eq!(code, EXIT_PASS, "expected pass, got {findings:?}");

    // Also verify derived plugins_dir via legacy verify_static signature.
    let (code2, findings2) = verify_static(&cfg, &policy, None, Some(&skills_dir));
    assert_eq!(code2, EXIT_PASS, "expected derived pass, got {findings2:?}");
}

#[test]
fn skill_routing_static_rejects_bad_desc_limit_auto_load_and_missing_hooks() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    install_hermes_plugin(&plugins_dir, Some(Path::new("/usr/local/bin/birkin"))).unwrap();
    let policy = routing_enabled_policy();

    // 1. Unset index_desc_limit defaults to 60 < 120 -> POLICY_SKILL_DESC_LIMIT_TOO_LOW
    let mut cfg = valid_skill_routing_cfg();
    cfg["skills"].as_object_mut().unwrap().remove("index_desc_limit");
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_DESC_LIMIT_TOO_LOW"));

    // 2. Explicit low index_desc_limit (80 < 120) -> POLICY_SKILL_DESC_LIMIT_TOO_LOW
    let mut cfg = valid_skill_routing_cfg();
    cfg["skills"]["index_desc_limit"] = json!(80);
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_DESC_LIMIT_TOO_LOW"));

    // 3. Excessive index_desc_limit (300 > 240) -> POLICY_SKILL_DESC_LIMIT_TOO_HIGH
    let mut cfg = valid_skill_routing_cfg();
    cfg["skills"]["index_desc_limit"] = json!(300);
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_DESC_LIMIT_TOO_HIGH"));

    // 4. Excessive auto_load (4 > 3) -> POLICY_SKILL_AUTO_LOAD_EXCESSIVE
    let mut cfg = valid_skill_routing_cfg();
    cfg["skills"]["auto_load"] = json!(["a", "b", "c", "d"]);
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_AUTO_LOAD_EXCESSIVE"));

    // 5. Missing plugins_dir -> POLICY_SKILL_ROUTING_HOOKS_MISSING
    let cfg = valid_skill_routing_cfg();
    let (code, findings) = verify_static_with_plugins(&cfg, &policy, None, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_ROUTING_HOOKS_MISSING"));

    // 6. Missing skill_router.py -> POLICY_SKILL_ROUTING_HOOKS_MISSING
    fs::remove_file(plugins_dir.join("birkin/skill_router.py")).unwrap();
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_ROUTING_HOOKS_MISSING"));

    // 7. Missing pre_llm_call in plugin.yaml -> POLICY_SKILL_ROUTING_HOOKS_MISSING
    fs::write(plugins_dir.join("birkin/skill_router.py"), "# stub\n").unwrap();
    fs::write(
        plugins_dir.join("birkin/plugin.yaml"),
        "name: birkin\nprovides_hooks:\n  - post_tool_call\n",
    )
    .unwrap();
    let (code, findings) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_dir));
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SKILL_ROUTING_HOOKS_MISSING"));
}

#[test]
fn policy_example_enables_skill_routing_and_unknown_fields_fail_closed() {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("birkin-policy.example.yaml");
    let loaded = load_policy(&example_path).expect("example policy must parse cleanly");
    assert!(loaded.skill_routing.enforce_skill_routing);
    assert_eq!(loaded.skill_routing.min_index_desc_limit, 120);
    assert_eq!(loaded.skill_routing.max_index_desc_limit, 240);
    assert_eq!(loaded.skill_routing.max_auto_load_skills, 3);
    assert!(loaded.skill_routing.require_plugin_skill_hooks);

    let tmp = TempDir::new().unwrap();
    let bad = tmp.path().join("bad-policy.yaml");
    fs::write(
        &bad,
        "version: 1\nskill_routing:\n  enforce_skill_routing: true\n  bogus_field: 1\n",
    )
    .unwrap();
    let err = load_policy(&bad).unwrap_err();
    assert!(err.contains("unknown field"), "expected deny_unknown_fields, got: {err}");
}

#[test]
fn hermes_skill_router_py_compiles_routes_bilingually_dedups_gates_and_meets_latency_budget() {
    let yaml = render_hermes_plugin_yaml();
    assert!(yaml.contains("pre_llm_call"));
    assert!(yaml.contains("post_tool_call"));
    let router_src = render_hermes_skill_router_py();
    assert!(router_src.contains("BIRKIN_DISABLE_SKILL_ROUTER"));
    assert!(router_src.contains("BIRKIN_DISABLE_SKILL_TOOL_GATE"));

    let tmp = TempDir::new().unwrap();
    let hermes_home = tmp.path().join("hermes-home");
    let plugins_dir = hermes_home.join("plugins");
    let skills_dir = hermes_home.join("skills");
    let ext_dir = tmp.path().join("ext-skills");
    fs::create_dir_all(&skills_dir).unwrap();
    fs::create_dir_all(&ext_dir).unwrap();

    install_hermes_plugin(&plugins_dir, Some(Path::new("/nonexistent/birkin-test-bin"))).unwrap();
    assert!(plugins_dir.join("birkin/skill_router.py").is_file());

    let write_skill = |root: &Path, rel: &str, content: &str| {
        let p = root.join(rel).join("SKILL.md");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    };

    write_skill(
        &skills_dir,
        "social/x-twr",
        "---\nname: x-twr\ndescription: Use twr first for X posts and replies.\n---\n",
    );
    write_skill(
        &skills_dir,
        "dev/fly-face",
        "---\nname: fly-face\ndescription: Use when creating an implementation workflow exec-plan and architecture design.\ntags: [plan, design, architecture]\n---\n## When to Use\nDraft architecture specs and execution plans.\n",
    );
    write_skill(
        &skills_dir,
        "dev/9-ops",
        "---\nname: 9-ops\ndescription: Orchestrator-first execution and worker delegation for multi-file implementation.\ntags: [worker, delegate, implement]\n---\n",
    );
    write_skill(
        &skills_dir,
        "research-intelligence",
        "---\nname: research-intelligence\ndescription: Use when starting any research or investigation task. Triages depth and workflow type, then routes to the right engine.\ntags: [research, triage, orchestration, investigation]\n---\n",
    );
    write_skill(
        &skills_dir,
        "research/deep-research",
        "---\nname: deep-research\ndescription: Use for cited research reports, comparisons, and product shortlists.\ntags: [research, compare, citations]\n---\n",
    );
    write_skill(
        &skills_dir,
        "research/grove-search",
        "---\nname: grove-search\ndescription: Use when gathering cited facts/lists via parallel search.\ntags: [research, freshness, parallel, sources]\n---\n",
    );
    write_skill(
        &skills_dir,
        "research/grove-insight",
        "---\nname: grove-insight\ndescription: Use when running deep tree-based research and causal synthesis.\ntags: [research, insight, synthesis, causal, tree]\n---\n",
    );
    write_skill(
        &skills_dir,
        "research/osint-research",
        "---\nname: osint-research\ndescription: Use when investigating an org, product, domain, incident, or claim with pivots and confidence grading.\ntags: [research, osint, domain, incident, provenance]\n---\n",
    );
    write_skill(
        &skills_dir,
        "research/grounded-citations",
        "---\nname: grounded-citations\ndescription: Ground answers and documents in cited, verifiable sources.\ntags: [citations, sources]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/geminise",
        "---\nname: geminise\ndescription: Peer mail, fleet delegation across sisters, and OTA updates.\ntags: [fleet, peer, geminise]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/hermes-agent",
        "---\nname: hermes-agent\ndescription: Use when configuring, inspecting sessions/gateway runs, plugins, or MCP in Hermes Agent.\ntags: [hermes, config, plugins, gateway]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/sibyl-db",
        "---\nname: sibyl-db\ndescription: Local sibyl-db schedule queue, monitoring ledger, and wishlist sync.\ntags: [sibyl, schedule, monitor, wishlist]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/github-workflow",
        "---\nname: github-workflow\ndescription: GitHub pull requests, issues, CI checks, and releases.\ntags: [github, pr, release]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/cloudflare-access-tunnel",
        "---\nname: cloudflare-access-tunnel\ndescription: Cloudflare cloudflared tunnels, Access IdPs, and MFA setup.\ntags: [cloudflare, tunnel]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/cloudflare-workers-deploy",
        "---\nname: cloudflare-workers-deploy\ndescription: Deploy Cloudflare Workers via Wrangler CLI.\ntags: [cloudflare, workers, wrangler]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/honcho-selfhost",
        "---\nname: honcho-selfhost\ndescription: Setup, audit, or fix self-hosted Honcho memory.\ntags: [honcho, memory]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/engineering-workflow",
        "---\nname: engineering-workflow\ndescription: Systematic debugging, testing, and audit workflow.\ntags: [debug, test, audit]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/fleet-operations",
        "---\nname: fleet-operations\ndescription: Fleet failover recovery and outage operations runbook.\ntags: [ops, failover, outage]\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/disabled-skill",
        "---\nname: disabled-skill\ndescription: Disabled geminise fleet clone that must never route.\n---\n",
    );
    write_skill(
        &skills_dir,
        "ops/other-os-skill",
        "---\nname: other-os-skill\ndescription: Exotic OS skill that must never match host platform.\nplatforms: [plan9]\n---\n",
    );
    write_skill(
        &skills_dir,
        ".archive/archived-geminise",
        "---\nname: archived-geminise\ndescription: Archived geminise skill inside dot-dir that must be ignored.\n---\n",
    );
    write_skill(
        &ext_dir,
        "external-radar",
        "---\nname: external-radar\ndescription: External radar telemetry inspector for satellite diagnostics.\ntags: [radar, satellite]\n---\n",
    );

    fs::write(
        hermes_home.join("config.yaml"),
        format!(
            "skills:\n  index_desc_limit: 120\n  disabled:\n    - disabled-skill\n  external_dirs:\n    - \"{}\"\n",
            ext_dir.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let driver = r#"
import importlib.util, json, os, py_compile, sys, time
from pathlib import Path

plugin_dir = Path(sys.argv[1])
hermes_home = Path(sys.argv[2])
os.environ["HERMES_HOME"] = str(hermes_home)

# 1. Syntax check both generated files
py_compile.compile(str(plugin_dir / "__init__.py"), doraise=True)
py_compile.compile(str(plugin_dir / "skill_router.py"), doraise=True)

# Load as real package matching Hermes plugin loader
spec = importlib.util.spec_from_file_location(
    "hermes_plugins_birkin_test",
    str(plugin_dir / "__init__.py"),
    submodule_search_locations=[str(plugin_dir)],
)
pkg = importlib.util.module_from_spec(spec)
sys.modules["hermes_plugins_birkin_test"] = pkg
spec.loader.exec_module(pkg)

class FakeCtx:
    def __init__(self):
        self.hooks = {}
        self.sections = {}
    def register_hook(self, name, fn):
        self.hooks[name] = fn
    def register_system_prompt_section(self, sid, fn, *, position="after_memory"):
        self.sections[sid] = (fn, position)

ctx = FakeCtx()
pkg.register(ctx)
assert "pre_llm_call" in ctx.hooks and "post_tool_call" in ctx.hooks

pre_llm = ctx.hooks["pre_llm_call"]
post_tool = ctx.hooks["post_tool_call"]
pre_tool = ctx.hooks["pre_tool_call"]
session_end = ctx.hooks["on_session_end"]

examples_pass = ["https://x.com/demo/status/42?s=20", "https://mobile.twitter.com/i/web/status/43"]
examples_fail = ["https://example.com/demo/status/42", "https://x.com.example.org/demo/status/42", "https://x.com/home"]
for url in examples_pass:
    hint = pre_llm(session_id="x", user_message="このcpuの話は本当なの？\n" + url)
    assert hint["context"].splitlines()[2].startswith("- x-twr:"), hint
    for tool, args in [("web_extract", {"urls": [url]}), ("browser_exec", {"code": repr(url)}),
                       ("execute_code", {"code": repr(url)}), ("terminal", {"command": "curl " + url})]:
        sid = tool + url
        first = pre_tool(tool_name=tool, args=args, session_id=sid)
        assert first["action"] == "block" and "x-twr" in first["message"], first
        assert "--policy read_only" in first["message"] and "conversation_id" in first["message"]
        assert pre_tool(tool_name=tool, args=args, session_id=sid) is None
for url in examples_fail:
    assert pre_tool(tool_name="web_extract", args={"urls": [url]}, session_id=url) is None
    assert "x-twr" not in str(pre_llm(session_id=url, user_message=url))
assert "x-twr" not in str(pre_llm(session_id="tab", user_message="Something else\n[Conduit: " + examples_pass[0]))
post_tool(tool_name="skill_view", args={"name": "x-twr"}, result="ok", session_id="read")
assert pre_tool(tool_name="web_extract", args={"urls": examples_pass}, session_id="read") is None

# Earlier domain rules retain priority without masking an independent post URL.
from unittest.mock import patch

def mixed_gate(sid):
    args = {"command": "geminise && curl " + examples_pass[0]}
    return pkg._SKILL_ROUTER.check_pre_tool_skill_gate("terminal", args, sid)

assert "geminise" in mixed_gate("both")["message"]
assert "x-twr" in mixed_gate("both")["message"]
assert mixed_gate("both") is None
post_tool(tool_name="skill_view", args={"name": "geminise"}, result="ok", session_id="loaded")
assert "x-twr" in mixed_gate("loaded")["message"]
_, index, _ = pkg._SKILL_ROUTER._load_index()
with patch.dict(index, {"x-twr": index["x-twr"]}, clear=True):
    assert "x-twr" in mixed_gate("missing")["message"]

# 2. Casual / short / slash messages emit nothing
for msg in ["hi", "ok", "thanks!", "/status", "おはようございます", "了解です。", "ありがとう"]:
    assert pre_llm(session_id="s-casual", user_message=msg, conversation_history=[]) is None, f"unexpected hint for {msg}"

# 3. Bilingual JA + EN routing accuracy & dot-dir/disabled/platform filtering
res_design = pre_llm(session_id="s1", user_message="この機能の設計と計画を立てて", conversation_history=[])
assert res_design and "fly-face" in res_design["context"], res_design

res_triage = pre_llm(session_id="s-research-triage", user_message="このツールについて調査して", conversation_history=[])
assert res_triage and "research-intelligence" in res_triage["context"], res_triage
assert "deep-research" not in res_triage["context"], f"plain research prompt should route to triage only: {res_triage}"

res_research = pre_llm(session_id="s1", user_message="最新モデルの動向を調査して比較して", conversation_history=[])
assert res_research and "research-intelligence" in res_research["context"] and "deep-research" in res_research["context"] and "grove-search" in res_research["context"], res_research

res_causal = pre_llm(session_id="s-research-causal", user_message="なぜレイテンシが跳ねるのか仕組みを深掘りして", conversation_history=[])
assert res_causal and "grove-insight" in res_causal["context"], res_causal

res_osint = pre_llm(session_id="s-research-osint", user_message="このサービスの運営元とドメイン調査をして", conversation_history=[])
assert res_osint and "osint-research" in res_osint["context"], res_osint

res_cite = pre_llm(session_id="s-research-cite", user_message="この数値の出典と引用を付けて", conversation_history=[])
assert res_cite and "grounded-citations" in res_cite["context"], res_cite

res_sister = pre_llm(session_id="s1", user_message="姉妹のメアリに状況を連絡して", conversation_history=[])
assert res_sister and "geminise" in res_sister["context"], res_sister
assert "archived-geminise" not in res_sister["context"]
assert "disabled-skill" not in res_sister["context"]

res_sibyl = pre_llm(session_id="s1", user_message="シビルの定期スケジュール監視を確認して", conversation_history=[])
assert res_sibyl and "sibyl-db" in res_sibyl["context"], res_sibyl

res_cf = pre_llm(session_id="s1", user_message="クラウドフレアのトンネル設定とデプロイ", conversation_history=[])
assert res_cf and ("cloudflare-access-tunnel" in res_cf["context"] or "cloudflare-workers-deploy" in res_cf["context"]), res_cf

res_ops = pre_llm(session_id="s1", user_message="障害のフェイルオーバー復旧手順を確認", conversation_history=[])
assert res_ops and "fleet-operations" in res_ops["context"], res_ops

res_ext = pre_llm(session_id="s1", user_message="Inspect external-radar satellite telemetry diagnostics", conversation_history=[])
assert res_ext and "external-radar" in res_ext["context"], res_ext
assert "other-os-skill" not in res_ext["context"]

# 4. Max-3 cap enforced on broad multi-domain prompt
res_broad = pre_llm(
    session_id="s-cap",
    user_message="設計と調査と姉妹への連絡とシビル監視とクラウドフレアとデバッグとGitHub PRをまとめて実施",
    conversation_history=[],
)
assert res_broad is not None
bullet_lines = [ln for ln in res_broad["context"].splitlines() if ln.startswith("- ")]
assert 1 <= len(bullet_lines) <= 3, f"expected <=3 hints, got {len(bullet_lines)}: {bullet_lines}"

# 5. Session-loaded dedup via post_tool_call
post_tool(tool_name="skill_view", args={"name": "geminise"}, result='{"success": true}', session_id="s1")
res_sister_after = pre_llm(session_id="s1", user_message="姉妹のメアリに再度連絡して", conversation_history=[])
assert res_sister_after is None or "geminise" not in res_sister_after["context"], res_sister_after

# 6. Hydrate from conversation_history on cache miss & respect [SKILL_PRUNED]
hist_loaded = [
    {"role": "user", "content": "start"},
    {"role": "assistant", "tool_calls": [{"id": "c1", "function": {"name": "skill_view", "arguments": '{"name": "geminise"}'}}]},
    {"role": "tool", "tool_call_id": "c1", "name": "skill_view", "content": '{"success": true, "name": "geminise"}'},
]
res_hyd = pre_llm(session_id="s-hydrate", user_message="姉妹のメアリに連絡して", conversation_history=hist_loaded)
assert res_hyd is None or "geminise" not in res_hyd["context"], res_hyd

# Compaction shrinks history length -> previously loaded skill becomes eligible again
res_compact = pre_llm(session_id="s-hydrate", user_message="姉妹のメアリに連絡して", conversation_history=[{"role": "user", "content": "summary"}])
assert res_compact and "geminise" in res_compact["context"], res_compact

# Pruned skill in history is NOT treated as loaded
hist_pruned = [
    {"role": "assistant", "tool_calls": [{"id": "c2", "function": {"name": "skill_view", "arguments": '{"name": "geminise"}'}}]},
    {"role": "tool", "tool_call_id": "c2", "name": "skill_view", "content": "[SKILL_PRUNED]"},
]
res_pruned = pre_llm(session_id="s-pruned", user_message="姉妹のメアリに連絡して", conversation_history=hist_pruned)
assert res_pruned and "geminise" in res_pruned["context"], res_pruned

# 7. One-shot pre_tool_call domain gate
b1 = pre_tool(tool_name="terminal", args={"command": "hermes config set foo bar"}, session_id="s-gate")
assert b1 and b1.get("action") == "block" and "[birkin skill-gate]" in b1.get("message", "") and "hermes-agent" in b1["message"], b1
# Second call for same (session, skill) must NEVER block
b2 = pre_tool(tool_name="terminal", args={"command": "hermes config set foo bar"}, session_id="s-gate")
assert b2 is None, f"expected one-shot gate not to block twice, got {b2}"
# Already-loaded skill never blocks
post_tool(tool_name="skill_view", args={"name": "geminise"}, result='{"success": true}', session_id="s-gate")
assert pre_tool(tool_name="terminal", args={"command": "geminise send meari hi"}, session_id="s-gate") is None
# Non-domain command returns None fast
assert pre_tool(tool_name="terminal", args={"command": "git status"}, session_id="s-gate") is None

# Kill switches
os.environ["BIRKIN_DISABLE_SKILL_ROUTER"] = "1"
assert pre_llm(session_id="s-kill", user_message="姉妹のメアリに連絡して", conversation_history=[]) is None
del os.environ["BIRKIN_DISABLE_SKILL_ROUTER"]

os.environ["BIRKIN_DISABLE_SKILL_TOOL_GATE"] = "1"
assert pre_tool(tool_name="terminal", args={"command": "wrangler deploy"}, session_id="s-kill") is None
del os.environ["BIRKIN_DISABLE_SKILL_TOOL_GATE"]

# 8. Session end eviction
session_end(session_id="s-gate")
b3 = pre_tool(tool_name="terminal", args={"command": "hermes config set foo bar"}, session_id="s-gate")
assert b3 and b3.get("action") == "block"

# 9. Warm latency benchmark (< 5ms per call)
_ = pre_llm(session_id="s-bench", user_message="この機能の設計と計画を立てて", conversation_history=[])
t0 = time.perf_counter()
iters = 50
for _ in range(iters):
    _ = pre_llm(session_id="s-bench", user_message="最新モデルの動向を調査して比較して", conversation_history=[])
avg_ms = ((time.perf_counter() - t0) * 1000.0) / iters
assert avg_ms < 5.0, f"warm pre_llm_call latency too high: {avg_ms:.3f} ms"
print(f"SKILL_ROUTER_POL_OK avg_ms={avg_ms:.3f}")
"#;

    let out = Command::new(find_python())
        .arg("-c")
        .arg(driver)
        .arg(plugins_dir.join("birkin"))
        .arg(&hermes_home)
        .output()
        .expect("run python skill router verification");
    assert!(
        out.status.success(),
        "python skill router test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SKILL_ROUTER_POL_OK"), "stdout: {stdout}");
}
