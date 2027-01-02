//! Fail-closed Hermes fleet skill-routing static policy verification.
//!
//! Enforces bounded `skills.index_desc_limit`, bounded `skills.auto_load`,
//! and installed Birkin `pre_llm_call` / `post_tool_call` skill-router hooks.

use crate::models::{Finding, SkillRoutingPolicy};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

/// Hermes runtime default for `skills.index_desc_limit` when unset.
pub const DEFAULT_HERMES_INDEX_DESC_LIMIT: u32 = 60;

fn routing_finding(
    rule: &str,
    message: String,
    remediation: String,
    details: BTreeMap<String, Value>,
) -> Finding {
    Finding {
        rule: rule.to_string(),
        severity: "error".to_string(),
        layer: "policy".to_string(),
        message,
        remediation,
        details,
    }
}

fn parse_nonneg_u64(val: &Value) -> Option<u64> {
    match val {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u)
            } else {
                let f = n.as_f64()?;
                if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= u64::MAX as f64 {
                    Some(f as u64)
                } else {
                    None
                }
            }
        }
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn read_plugin_provides_hooks(plugin_yaml: &Path) -> Option<HashSet<String>> {
    let raw = fs::read_to_string(plugin_yaml).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(&raw).ok()?;
    let seq = doc
        .as_mapping()?
        .get(serde_yaml::Value::String("provides_hooks".into()))?
        .as_sequence()?;
    let mut hooks = HashSet::new();
    for item in seq {
        if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                hooks.insert(trimmed.to_string());
            }
        }
    }
    Some(hooks)
}

/// Checks Hermes `config.yaml` and installed Birkin plugin against `skill_routing` invariants.
pub fn check_skill_routing(
    cfg: &Map<String, Value>,
    policy: &SkillRoutingPolicy,
    plugins_dir: Option<&Path>,
) -> Vec<Finding> {
    if !policy.enforce_skill_routing {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let skills = cfg.get("skills").and_then(Value::as_object);
    let min_limit = policy.min_index_desc_limit as u64;
    let max_limit = policy.max_index_desc_limit as u64;

    // 1. skills.index_desc_limit bounds (unset defaults to 60 in Hermes)
    let raw_desc_limit = skills.and_then(|s| s.get("index_desc_limit"));
    match raw_desc_limit {
        None | Some(Value::Null) => {
            let effective = DEFAULT_HERMES_INDEX_DESC_LIMIT as u64;
            if effective < min_limit {
                let mut details = BTreeMap::new();
                details.insert("configured".into(), Value::Null);
                details.insert("effective".into(), json!(effective));
                details.insert("min".into(), json!(min_limit));
                details.insert("max".into(), json!(max_limit));
                findings.push(routing_finding(
                    "POLICY_SKILL_DESC_LIMIT_TOO_LOW",
                    format!(
                        "`skills.index_desc_limit` is unset (defaults to {effective}), below required minimum {min_limit}."
                    ),
                    format!(
                        "Run `hermes config set skills.index_desc_limit {min_limit}` (allowed: {min_limit}..={max_limit})."
                    ),
                    details,
                ));
            }
            if effective > max_limit {
                let mut details = BTreeMap::new();
                details.insert("configured".into(), Value::Null);
                details.insert("effective".into(), json!(effective));
                details.insert("min".into(), json!(min_limit));
                details.insert("max".into(), json!(max_limit));
                findings.push(routing_finding(
                    "POLICY_SKILL_DESC_LIMIT_TOO_HIGH",
                    format!(
                        "`skills.index_desc_limit` default ({effective}) exceeds policy maximum {max_limit}."
                    ),
                    format!(
                        "Run `hermes config set skills.index_desc_limit {max_limit}` (allowed: {min_limit}..={max_limit})."
                    ),
                    details,
                ));
            }
        }
        Some(val) => match parse_nonneg_u64(val) {
            None => {
                let mut details = BTreeMap::new();
                details.insert("configured".into(), val.clone());
                details.insert("min".into(), json!(min_limit));
                details.insert("max".into(), json!(max_limit));
                findings.push(routing_finding(
                    "POLICY_SKILL_DESC_LIMIT_TOO_LOW",
                    format!(
                        "`skills.index_desc_limit` must be a non-negative integer within {min_limit}..={max_limit} (got {val})."
                    ),
                    format!(
                        "Run `hermes config set skills.index_desc_limit {min_limit}` (allowed: {min_limit}..={max_limit})."
                    ),
                    details,
                ));
            }
            Some(effective) => {
                if effective < min_limit {
                    let mut details = BTreeMap::new();
                    details.insert("configured".into(), val.clone());
                    details.insert("effective".into(), json!(effective));
                    details.insert("min".into(), json!(min_limit));
                    details.insert("max".into(), json!(max_limit));
                    findings.push(routing_finding(
                        "POLICY_SKILL_DESC_LIMIT_TOO_LOW",
                        format!(
                            "`skills.index_desc_limit` ({effective}) is below required minimum {min_limit}."
                        ),
                        format!(
                            "Run `hermes config set skills.index_desc_limit {min_limit}` (allowed: {min_limit}..={max_limit})."
                        ),
                        details,
                    ));
                }
                if effective > max_limit {
                    let recommended = min_limit.min(max_limit);
                    let mut details = BTreeMap::new();
                    details.insert("configured".into(), val.clone());
                    details.insert("effective".into(), json!(effective));
                    details.insert("min".into(), json!(min_limit));
                    details.insert("max".into(), json!(max_limit));
                    findings.push(routing_finding(
                        "POLICY_SKILL_DESC_LIMIT_TOO_HIGH",
                        format!(
                            "`skills.index_desc_limit` ({effective}) exceeds policy maximum {max_limit} (protects prompt token budget)."
                        ),
                        format!(
                            "Run `hermes config set skills.index_desc_limit {recommended}` (allowed: {min_limit}..={max_limit})."
                        ),
                        details,
                    ));
                }
            }
        },
    }

    // 2. skills.auto_load upper bound (protects per-turn context budget)
    let max_auto_load = policy.max_auto_load_skills as usize;
    if let Some(auto_load_val) = skills.and_then(|s| s.get("auto_load")) {
        match auto_load_val {
            Value::Null => {}
            Value::Array(items) => {
                if items.len() > max_auto_load {
                    let mut details = BTreeMap::new();
                    details.insert("count".into(), json!(items.len()));
                    details.insert("max".into(), json!(max_auto_load));
                    findings.push(routing_finding(
                        "POLICY_SKILL_AUTO_LOAD_EXCESSIVE",
                        format!(
                            "`skills.auto_load` has {} entries, exceeding policy maximum {} (protects per-turn context budget).",
                            items.len(),
                            max_auto_load
                        ),
                        format!(
                            "Keep `skills.auto_load` at or below {max_auto_load} entries and rely on Birkin turn-start skill routing."
                        ),
                        details,
                    ));
                }
            }
            other => {
                let mut details = BTreeMap::new();
                details.insert("configured".into(), other.clone());
                details.insert("max".into(), json!(max_auto_load));
                findings.push(routing_finding(
                    "POLICY_SKILL_AUTO_LOAD_EXCESSIVE",
                    format!(
                        "`skills.auto_load` must be a list of at most {max_auto_load} skill names (got {other})."
                    ),
                    "Set `skills.auto_load` to a list (e.g. `[]`) in ~/.hermes/config.yaml."
                        .into(),
                    details,
                ));
            }
        }
    }

    // 3. Birkin Hermes plugin skill-routing hooks & skill_router.py presence
    if policy.require_plugin_skill_hooks {
        let mut missing_reasons: Vec<String> = Vec::new();
        let mut details = BTreeMap::new();
        match plugins_dir {
            None => {
                missing_reasons.push("plugins_dir not resolved".into());
                details.insert("plugins_dir".into(), Value::Null);
            }
            Some(dir) => {
                let birkin_dir = dir.join("birkin");
                let plugin_yaml = birkin_dir.join("plugin.yaml");
                let skill_router_py = birkin_dir.join("skill_router.py");
                details.insert(
                    "plugin_dir".into(),
                    json!(birkin_dir.to_string_lossy().into_owned()),
                );
                let hooks_opt = read_plugin_provides_hooks(&plugin_yaml);
                let has_pre_llm = hooks_opt
                    .as_ref()
                    .map(|h| h.contains("pre_llm_call"))
                    .unwrap_or(false);
                let has_post_tool = hooks_opt
                    .as_ref()
                    .map(|h| h.contains("post_tool_call"))
                    .unwrap_or(false);
                let has_router_py = fs::metadata(&skill_router_py)
                    .map(|m| m.is_file() && m.len() > 0)
                    .unwrap_or(false);
                details.insert("plugin_yaml_present".into(), json!(plugin_yaml.is_file()));
                details.insert("has_pre_llm_call".into(), json!(has_pre_llm));
                details.insert("has_post_tool_call".into(), json!(has_post_tool));
                details.insert("skill_router_present".into(), json!(has_router_py));
                if hooks_opt.is_none() {
                    missing_reasons.push("birkin/plugin.yaml missing or unreadable".into());
                } else {
                    if !has_pre_llm {
                        missing_reasons
                            .push("birkin/plugin.yaml missing `pre_llm_call` in provides_hooks".into());
                    }
                    if !has_post_tool {
                        missing_reasons
                            .push("birkin/plugin.yaml missing `post_tool_call` in provides_hooks".into());
                    }
                }
                if !has_router_py {
                    missing_reasons.push("birkin/skill_router.py missing or empty".into());
                }
            }
        }
        if !missing_reasons.is_empty() {
            details.insert("reasons".into(), json!(missing_reasons));
            findings.push(routing_finding(
                "POLICY_SKILL_ROUTING_HOOKS_MISSING",
                format!(
                    "Birkin Hermes skill-routing plugin hooks are incomplete: {}.",
                    missing_reasons.join("; ")
                ),
                "Use the private Hermes layer in SIDECHANNEL1/birkin-sidechannel (`birkin-hermes`) to install plugin.yaml (`pre_llm_call` + `post_tool_call`) and `skill_router.py`.".into(),
                details,
            ));
        }
    }

    findings
}
