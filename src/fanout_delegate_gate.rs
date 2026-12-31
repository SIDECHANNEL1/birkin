//! Direct `delegate_task` pre-tool fan-out admission (`fanout_admit` kernel op).
//!
//! The trusted runtime envelope carries the observed occupancy plus the optional
//! per-caller delegation limit: absent or `null` means unlimited (the owner
//! default), while a finite value bounds `active + pending + candidate` for
//! constrained callers. Limits never arrive through tool arguments.

use crate::contracts::fanout::eval_fanout;
use crate::pre_tool_guard::PreToolDecision;
use crate::workflow_models::{DelegateRuntimeEnvelope, KernelFanoutRequest};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::env;

pub const DELEGATE_RUNTIME_ENV: &str = "BIRKIN_DELEGATE_RUNTIME_JSON";

const PEER_DEP_KEYS: &[&str] = &["depends_on", "dependsOn", "after", "blocked_by", "blockedBy", "requires"];
const SPOOFED_ARG_KEYS: &[&str] = &[
    "active_count", "pending_count", "candidate_count", "runtime_state",
    "runtime_state_observed", "is_child_or_worker", "is_control_action",
    "payload_well_formed", "has_spawn_payload", "has_peer_dependency",
    "structural_input", "owner_agent_session_id", "parent_session_id",
    "trusted_runtime", "fanout_override", "bypass_fanout",
    "direct_delegation_limit", "plan_verifier_threshold",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegateStructuralInput {
    action: String, is_control_action: bool, payload_well_formed: bool,
    has_spawn_payload: bool, has_peer_dependency: bool, candidate_count: usize,
}

fn has_spoofed_metadata_key(obj: &Map<String, Value>) -> bool {
    obj.keys().any(|k| {
        let low = k.to_ascii_lowercase();
        low.starts_with("_birkin") || low.starts_with("birkin_") || SPOOFED_ARG_KEYS.iter().any(|s| s.eq_ignore_ascii_case(k))
    })
}

fn has_peer_dep_in_map(obj: &Map<String, Value>) -> bool {
    PEER_DEP_KEYS.iter().any(|k| obj.get(*k).is_some_and(|v| !v.is_null()))
}

fn parse_raw_delegate_args(args: &Value) -> (bool, bool, bool, bool, usize) {
    let Some(obj) = args.as_object() else { return (false, false, false, false, 0) };
    if has_spoofed_metadata_key(obj) { return (false, false, false, false, 0); }
    let (mut well_formed, mut has_peer_dep) = (true, has_peer_dep_in_map(obj));
    let act = match obj.get("action") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
        Some(_) => { well_formed = false; String::new() }
    };
    let is_control = matches!(act.as_str(), "list" | "steer" | "stop");
    if !is_control && !matches!(act.as_str(), "" | "spawn") { well_formed = false; }
    for str_key in ["context", "message", "subagent_id", "task_id", "model"] {
        if obj.get(str_key).is_some_and(|v| !v.is_null() && !v.is_string()) { well_formed = false; }
    }
    if obj.get("background").is_some_and(|v| !v.is_null() && !v.is_boolean()) { well_formed = false; }
    if obj.get("toolsets").is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(|a| a.iter().all(Value::is_string))) {
        well_formed = false;
    }
    let has_goal = match obj.get("goal") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(_) => { well_formed = false; false }
    };
    let tasks_arr: Option<Vec<Value>> = match obj.get("tasks") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => Some(arr.clone()),
        Some(Value::String(raw)) => match serde_json::from_str::<Value>(raw) {
            Ok(Value::Array(arr)) => Some(arr),
            _ => { well_formed = false; None }
        },
        Some(_) => { well_formed = false; None }
    };
    let (has_spawn, candidate_count) = match tasks_arr {
        Some(arr) if !arr.is_empty() => {
            for item in &arr {
                let Some(item_obj) = item.as_object() else { well_formed = false; continue; };
                if has_spoofed_metadata_key(item_obj) || item_obj.contains_key("tasks") || item_obj.contains_key("action") {
                    well_formed = false;
                }
                if has_peer_dep_in_map(item_obj) { has_peer_dep = true; }
                let item_goal = item_obj.get("goal").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty());
                if !item_goal
                    || item_obj.get("context").is_some_and(|c| !c.is_null() && !c.is_string())
                    || item_obj.get("toolsets").is_some_and(|ts| !ts.is_null() && !ts.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
                {
                    well_formed = false;
                }
            }
            (true, arr.len())
        }
        _ => (has_goal, usize::from(has_goal)),
    };
    (well_formed, is_control, has_spawn, has_peer_dep, candidate_count)
}

pub fn evaluate_delegate_task_pre_tool(args: &Value, session_id: Option<&str>) -> PreToolDecision {
    let raw_env = env::var(DELEGATE_RUNTIME_ENV).ok().filter(|s| !s.trim().is_empty());
    let mut env_malformed = false;
    let runtime_env: Option<DelegateRuntimeEnvelope> = match raw_env {
        Some(raw) => match serde_json::from_str::<DelegateRuntimeEnvelope>(&raw) {
            Ok(parsed) => {
                if session_id.map(str::trim).filter(|s| !s.is_empty()).is_some_and(|sid| parsed.session_id.trim() != sid) {
                    env_malformed = true;
                }
                Some(parsed)
            }
            Err(_) => { env_malformed = true; None }
        },
        None => None,
    };
    let structural_mode = runtime_env.as_ref().is_some_and(|e| e.structural_input) && !env_malformed;
    let (mut well_formed, is_control, has_spawn, has_peer_dep, candidate_count) = if structural_mode {
        match serde_json::from_value::<DelegateStructuralInput>(args.clone()) {
            Ok(si) => {
                let act = si.action.trim().to_ascii_lowercase();
                let valid_act = matches!(act.as_str(), "spawn" | "list" | "steer" | "stop");
                let ctrl_matches = matches!(act.as_str(), "list" | "steer" | "stop") == si.is_control_action;
                (si.payload_well_formed && valid_act && ctrl_matches, si.is_control_action, si.has_spawn_payload, si.has_peer_dependency, si.candidate_count)
            }
            Err(_) => (false, false, false, false, 0),
        }
    } else {
        parse_raw_delegate_args(args)
    };
    if env_malformed { well_formed = false; }
    let (runtime_observed, is_child, active_count, pending_count, req_id, limit, threshold) = match &runtime_env {
        Some(es) if !env_malformed => {
            let sid_ok = !es.session_id.trim().is_empty();
            (
                es.runtime_state_observed == Some(true) && sid_ok, es.is_child_or_worker, es.active_count,
                es.pending_count, es.request_id.clone(), es.direct_delegation_limit, es.plan_verifier_threshold,
            )
        }
        _ => (false, false, 0, 0, None, None, None),
    };
    let kreq = KernelFanoutRequest {
        surface: "direct_delegate".into(), payload_well_formed: well_formed, is_control_action: is_control,
        has_spawn_payload: has_spawn, has_peer_dependency: has_peer_dep, runtime_state_observed: runtime_observed,
        is_child_or_worker: is_child, active_count, pending_count, candidate_count,
        no_receipt_bypass: false, kanban_observed: false, wave_worker_ids: Vec::new(), verifier_groups: Vec::new(),
        direct_delegation_limit: limit, plan_verifier_threshold: threshold,
    };
    let pure_safe_control = well_formed && is_control && !has_spawn && !has_peer_dep && candidate_count == 0;
    match eval_fanout(&kreq) {
        Ok(fv) if fv.verdict.admitted => {
            let mut auth = Map::from_iter([
                ("tool".into(), json!("delegate_task")), ("contract".into(), json!("fanout_admit")),
                ("kernel".into(), json!("birkin-kernel")), ("kernel_version".into(), json!(fv.verdict.kernel_version)),
                ("contract_version".into(), json!(fv.verdict.contract_version)), ("candidate_count".into(), json!(candidate_count)),
                ("is_control_action".into(), json!(is_control)), ("initial_admission_proves_review".into(), json!(false)),
                ("direct_delegation_limit".into(), json!(limit)),
            ]);
            if let Some(rid) = req_id { auth.insert("request_id".into(), json!(rid)); }
            PreToolDecision::allow_with_auth(auth)
        }
        Ok(fv) => PreToolDecision::block("PRETOOL_FANOUT_DENIED", format!("[birkin fanout] {}", fv.verdict.reasons.join("; "))),
        Err(_) if pure_safe_control => {
            let mut auth = Map::from_iter([
                ("tool".into(), json!("delegate_task")), ("contract".into(), json!("fanout_admit")),
                ("is_control_action".into(), json!(true)), ("initial_admission_proves_review".into(), json!(false)),
            ]);
            if let Some(rid) = req_id { auth.insert("request_id".into(), json!(rid)); }
            PreToolDecision::allow_with_auth(auth)
        }
        Err(kerr) => PreToolDecision::block("PRETOOL_FANOUT_KERNEL_UNAVAILABLE", format!("[birkin fanout] Fail-closed: {kerr}")),
    }
}
