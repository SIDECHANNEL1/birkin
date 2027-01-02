//! Context hygiene static policy and host-state verifier for Birkin.
//!
//! Enforces bounded context-window budgets, compression thresholds, auxiliary model
//! separation, and presence of the in-process Hermes context-poisoning guard.

use crate::config_utils::{as_number, get_str};
use crate::glob::fnmatch_ci;
use crate::models::{ContextHygienePolicy, Finding, RuntimePolicy};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const MIN_MEMORY_FILE_BYTES: usize = 512;
pub const MAX_MEMORY_FILE_BYTES: usize = 8192;
pub const MIN_USER_FILE_BYTES: usize = 512;
pub const MAX_USER_FILE_BYTES: usize = 8192;
pub const MIN_SOUL_FILE_BYTES: usize = 512;
pub const MAX_SOUL_FILE_BYTES: usize = 32768;
pub const MIN_SKILLS_SNAPSHOT_BYTES: usize = 4096;
pub const MAX_SKILLS_SNAPSHOT_BYTES: usize = 262144;
pub const MIN_STATE_DB_MB: u64 = 16;
pub const MAX_STATE_DB_MB: u64 = 2048;
pub const MIN_COMPRESSION_THRESHOLD: f64 = 0.15;
pub const MAX_COMPRESSION_THRESHOLD: f64 = 0.90;
pub const MIN_HYGIENE_HARD_MESSAGE_LIMIT: u32 = 50;
pub const MAX_HYGIENE_HARD_MESSAGE_LIMIT: u32 = 2000;

pub const REQUIRED_SEPARATED_AUX_ROLES: &[&str] = &["compression", "title_generation"];
pub const CONTEXT_POISON_GUARD_MARKERS: &[&str] = &[
    "_check_context_poison_write",
    "_scan_untrusted_tool_output",
];

fn policy_finding(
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

fn match_forbidden(provider: &str, model: &str, patterns: &[String]) -> Vec<String> {
    if model.is_empty() && provider.is_empty() {
        return Vec::new();
    }
    let combined = if provider.is_empty() {
        model.to_string()
    } else {
        format!("{provider}/{model}")
    };
    patterns
        .iter()
        .filter(|pat| fnmatch_ci(model, pat) || fnmatch_ci(&combined, pat))
        .cloned()
        .collect()
}

fn check_usize_bound(
    findings: &mut Vec<Finding>,
    field: &str,
    rule: &str,
    val: usize,
    min: usize,
    max: usize,
) {
    if val < min || val > max {
        findings.push(policy_finding(
            rule,
            format!("`context_hygiene.{field}` ({val}) must be within {min}..={max}."),
            format!("Set `context_hygiene.{field}` between {min} and {max} in birkin-policy.yaml."),
            BTreeMap::from([
                ("configured".into(), json!(val)),
                ("min".into(), json!(min)),
                ("max".into(), json!(max)),
            ]),
        ));
    }
}

/// Validate static numeric bounds of `context_hygiene` mirroring
/// `BirkinSpec.contextHygienePolicyAdmitted`.
pub fn check_context_hygiene_bounds(policy: &ContextHygienePolicy) -> Vec<Finding> {
    if !policy.enforce_context_hygiene {
        return Vec::new();
    }
    let mut findings = Vec::new();
    check_usize_bound(
        &mut findings,
        "max_memory_file_bytes",
        "POLICY_CONTEXT_MEMORY_BOUND_INVALID",
        policy.max_memory_file_bytes,
        MIN_MEMORY_FILE_BYTES,
        MAX_MEMORY_FILE_BYTES,
    );
    check_usize_bound(
        &mut findings,
        "max_user_file_bytes",
        "POLICY_CONTEXT_USER_BOUND_INVALID",
        policy.max_user_file_bytes,
        MIN_USER_FILE_BYTES,
        MAX_USER_FILE_BYTES,
    );
    check_usize_bound(
        &mut findings,
        "max_soul_file_bytes",
        "POLICY_CONTEXT_SOUL_BOUND_INVALID",
        policy.max_soul_file_bytes,
        MIN_SOUL_FILE_BYTES,
        MAX_SOUL_FILE_BYTES,
    );
    check_usize_bound(
        &mut findings,
        "max_skills_snapshot_bytes",
        "POLICY_CONTEXT_SKILLS_SNAPSHOT_BOUND_INVALID",
        policy.max_skills_snapshot_bytes,
        MIN_SKILLS_SNAPSHOT_BYTES,
        MAX_SKILLS_SNAPSHOT_BYTES,
    );
    if policy.max_state_db_mb < MIN_STATE_DB_MB || policy.max_state_db_mb > MAX_STATE_DB_MB {
        findings.push(policy_finding(
            "POLICY_CONTEXT_STATE_DB_BOUND_INVALID",
            format!(
                "`context_hygiene.max_state_db_mb` ({}) must be within {MIN_STATE_DB_MB}..={MAX_STATE_DB_MB}.",
                policy.max_state_db_mb
            ),
            format!(
                "Set `context_hygiene.max_state_db_mb` between {MIN_STATE_DB_MB} and {MAX_STATE_DB_MB} in birkin-policy.yaml."
            ),
            BTreeMap::from([
                ("configured".into(), json!(policy.max_state_db_mb)),
                ("min".into(), json!(MIN_STATE_DB_MB)),
                ("max".into(), json!(MAX_STATE_DB_MB)),
            ]),
        ));
    }
    if !policy.max_compression_threshold.is_finite()
        || policy.max_compression_threshold < MIN_COMPRESSION_THRESHOLD
        || policy.max_compression_threshold > MAX_COMPRESSION_THRESHOLD
    {
        findings.push(policy_finding(
            "POLICY_CONTEXT_COMPRESSION_BOUND_INVALID",
            format!(
                "`context_hygiene.max_compression_threshold` ({}) must be within {MIN_COMPRESSION_THRESHOLD:.2}..={MAX_COMPRESSION_THRESHOLD:.2}.",
                policy.max_compression_threshold
            ),
            format!(
                "Set `context_hygiene.max_compression_threshold` between {MIN_COMPRESSION_THRESHOLD:.2} and {MAX_COMPRESSION_THRESHOLD:.2} (recommended: 0.50) in birkin-policy.yaml."
            ),
            BTreeMap::from([
                ("configured".into(), json!(policy.max_compression_threshold)),
                ("min".into(), json!(MIN_COMPRESSION_THRESHOLD)),
                ("max".into(), json!(MAX_COMPRESSION_THRESHOLD)),
            ]),
        ));
    }
    if policy.max_hygiene_hard_message_limit < MIN_HYGIENE_HARD_MESSAGE_LIMIT
        || policy.max_hygiene_hard_message_limit > MAX_HYGIENE_HARD_MESSAGE_LIMIT
    {
        findings.push(policy_finding(
            "POLICY_CONTEXT_MSG_LIMIT_BOUND_INVALID",
            format!(
                "`context_hygiene.max_hygiene_hard_message_limit` ({}) must be within {MIN_HYGIENE_HARD_MESSAGE_LIMIT}..={MAX_HYGIENE_HARD_MESSAGE_LIMIT}.",
                policy.max_hygiene_hard_message_limit
            ),
            format!(
                "Set `context_hygiene.max_hygiene_hard_message_limit` between {MIN_HYGIENE_HARD_MESSAGE_LIMIT} and {MAX_HYGIENE_HARD_MESSAGE_LIMIT} (recommended: 400) in birkin-policy.yaml."
            ),
            BTreeMap::from([
                ("configured".into(), json!(policy.max_hygiene_hard_message_limit)),
                ("min".into(), json!(MIN_HYGIENE_HARD_MESSAGE_LIMIT)),
                ("max".into(), json!(MAX_HYGIENE_HARD_MESSAGE_LIMIT)),
            ]),
        ));
    }
    findings
}

fn check_file_size_limit(
    findings: &mut Vec<Finding>,
    path: &Path,
    label: &str,
    rule: &str,
    max_bytes: u64,
    remediation: &str,
) {
    if !path.is_file() {
        return;
    }
    if let Ok(meta) = fs::metadata(path) {
        let actual = meta.len();
        if actual > max_bytes {
            findings.push(policy_finding(
                rule,
                format!(
                    "{label} ({}) is {actual} bytes, exceeding context_hygiene limit of {max_bytes} bytes.",
                    path.display()
                ),
                remediation.to_string(),
                BTreeMap::from([
                    ("path".into(), json!(path.to_string_lossy())),
                    ("actual_bytes".into(), json!(actual)),
                    ("max_bytes".into(), json!(max_bytes)),
                ]),
            ));
        }
    }
}

fn check_compression_limits(
    findings: &mut Vec<Finding>,
    cfg: &Map<String, Value>,
    ch: &ContextHygienePolicy,
) {
    let comp_cfg = cfg.get("compression").and_then(Value::as_object);
    let threshold = comp_cfg.and_then(|c| as_number(c.get("threshold")));
    match threshold {
        Some(t) if t.is_finite() && t > 0.0 && t <= ch.max_compression_threshold => {}
        Some(t) => {
            findings.push(policy_finding(
                "POLICY_CONTEXT_COMPRESSION_THRESHOLD_EXCEEDED",
                format!(
                    "`compression.threshold` ({t}) exceeds context_hygiene.max_compression_threshold ({}).",
                    ch.max_compression_threshold
                ),
                format!(
                    "Set `compression.threshold` <= {} in ~/.hermes/config.yaml to prevent long-session context drain.",
                    ch.max_compression_threshold
                ),
                BTreeMap::from([
                    ("configured".into(), json!(t)),
                    ("max".into(), json!(ch.max_compression_threshold)),
                ]),
            ));
        }
        None => {
            findings.push(policy_finding(
                "POLICY_CONTEXT_COMPRESSION_THRESHOLD_EXCEEDED",
                format!(
                    "`compression.threshold` is missing or non-numeric while context_hygiene enforces <= {}.",
                    ch.max_compression_threshold
                ),
                format!(
                    "Set `compression.threshold` <= {} in ~/.hermes/config.yaml.",
                    ch.max_compression_threshold
                ),
                BTreeMap::from([("max".into(), json!(ch.max_compression_threshold))]),
            ));
        }
    }

    let msg_limit = comp_cfg
        .and_then(|c| c.get("hygiene_hard_message_limit"))
        .and_then(Value::as_u64);
    match msg_limit {
        Some(lim) if lim > 0 && lim <= u64::from(ch.max_hygiene_hard_message_limit) => {}
        other => {
            findings.push(policy_finding(
                "POLICY_CONTEXT_HYGIENE_MSG_LIMIT_EXCEEDED",
                format!(
                    "`compression.hygiene_hard_message_limit` ({other:?}) must be within 1..={} under context_hygiene.",
                    ch.max_hygiene_hard_message_limit
                ),
                format!(
                    "Set `compression.hygiene_hard_message_limit` between 1 and {} in ~/.hermes/config.yaml.",
                    ch.max_hygiene_hard_message_limit
                ),
                BTreeMap::from([
                    ("configured".into(), json!(other)),
                    ("max".into(), json!(ch.max_hygiene_hard_message_limit)),
                ]),
            ));
        }
    }
}

fn check_auxiliary_separation(
    findings: &mut Vec<Finding>,
    cfg: &Map<String, Value>,
    policy: &RuntimePolicy,
) {
    let model_cfg = cfg.get("model").and_then(Value::as_object);
    let default_model = model_cfg.map(|m| get_str(m, "default")).unwrap_or("");
    let active_provider = model_cfg.map(|m| get_str(m, "provider")).unwrap_or("");
    let aux_map = cfg.get("auxiliary").and_then(Value::as_object);
    let forbidden = &policy.fallback_providers.forbidden_patterns;

    for &role in REQUIRED_SEPARATED_AUX_ROLES {
        let role_cfg = aux_map
            .and_then(|m| m.get(role))
            .and_then(Value::as_object);
        let aux_model = role_cfg.map(|r| get_str(r, "model")).unwrap_or("");
        if aux_model.is_empty() {
            findings.push(policy_finding(
                "POLICY_CONTEXT_AUX_MODEL_UNSEPARATED",
                format!(
                    "`auxiliary.{role}.model` is empty or missing while context_hygiene.require_auxiliary_model_separation=true."
                ),
                format!(
                    "Configure an explicit lightweight `auxiliary.{role}.model` distinct from `model.default` in ~/.hermes/config.yaml."
                ),
                BTreeMap::from([("role".into(), json!(role))]),
            ));
            continue;
        }
        if !default_model.is_empty() && aux_model.eq_ignore_ascii_case(default_model) {
            findings.push(policy_finding(
                "POLICY_CONTEXT_AUX_MODEL_SAME_AS_DEFAULT",
                format!(
                    "`auxiliary.{role}.model` ('{aux_model}') matches heavy primary `model.default` ('{default_model}')."
                ),
                format!(
                    "Assign a distinct lightweight model to `auxiliary.{role}.model` so auxiliary compression/title jobs do not drain primary model capacity."
                ),
                BTreeMap::from([
                    ("role".into(), json!(role)),
                    ("model".into(), json!(aux_model)),
                    ("default_model".into(), json!(default_model)),
                ]),
            ));
        }
        let aux_provider = role_cfg.map(|r| get_str(r, "provider")).unwrap_or("");
        let eff_provider = if aux_provider.is_empty() || aux_provider == "auto" {
            active_provider
        } else {
            aux_provider
        };
        let matched = match_forbidden(eff_provider, aux_model, forbidden);
        if !matched.is_empty() {
            findings.push(policy_finding(
                "POLICY_CONTEXT_AUX_MODEL_FORBIDDEN",
                format!(
                    "`auxiliary.{role}.model` ('{aux_model}') matches forbidden pattern(s): {matched:?}."
                ),
                format!(
                    "Set `auxiliary.{role}.model` to an allowed lightweight model not matching fallback_providers.forbidden_patterns."
                ),
                BTreeMap::from([
                    ("role".into(), json!(role)),
                    ("model".into(), json!(aux_model)),
                    ("patterns".into(), json!(matched)),
                ]),
            ));
        }
    }

    if let Some(aux) = aux_map {
        for (role, val) in aux {
            if REQUIRED_SEPARATED_AUX_ROLES.contains(&role.as_str()) {
                continue;
            }
            let Some(role_cfg) = val.as_object() else {
                continue;
            };
            let aux_model = get_str(role_cfg, "model");
            if aux_model.is_empty() {
                continue;
            }
            let aux_provider = get_str(role_cfg, "provider");
            let eff_provider = if aux_provider.is_empty() || aux_provider == "auto" {
                active_provider
            } else {
                aux_provider
            };
            let matched = match_forbidden(eff_provider, aux_model, forbidden);
            if !matched.is_empty() {
                findings.push(policy_finding(
                    "POLICY_CONTEXT_AUX_MODEL_FORBIDDEN",
                    format!(
                        "`auxiliary.{role}.model` ('{aux_model}') matches forbidden pattern(s): {matched:?}."
                    ),
                    format!(
                        "Set `auxiliary.{role}.model` to an allowed lightweight model not matching fallback_providers.forbidden_patterns."
                    ),
                    BTreeMap::from([
                        ("role".into(), json!(role)),
                        ("model".into(), json!(aux_model)),
                        ("patterns".into(), json!(matched)),
                    ]),
                ));
            }
        }
    }
}

fn check_context_poison_guard_installed(
    findings: &mut Vec<Finding>,
    hermes_home: Option<&Path>,
    plugins_dir: Option<&Path>,
) {
    let resolved_plugins = plugins_dir
        .map(Path::to_path_buf)
        .or_else(|| hermes_home.map(|h| h.join("plugins")));
    let Some(pdir) = resolved_plugins else {
        findings.push(policy_finding(
            "POLICY_CONTEXT_POISON_GUARD_MISSING",
            "Cannot locate Hermes plugins directory while context_hygiene.require_context_poison_guard=true.".into(),
            "Use the private Hermes layer in SIDECHANNEL1/birkin-sidechannel (`birkin-hermes`) to install the Birkin context-poisoning runtime guard.".into(),
            BTreeMap::new(),
        ));
        return;
    };
    let init_py = pdir.join("birkin").join("__init__.py");
    let Ok(content) = fs::read_to_string(&init_py) else {
        findings.push(policy_finding(
            "POLICY_CONTEXT_POISON_GUARD_MISSING",
            format!(
                "Birkin Hermes plugin '{}' is missing while context_hygiene.require_context_poison_guard=true.",
                init_py.display()
            ),
            "Use the private Hermes layer in SIDECHANNEL1/birkin-sidechannel (`birkin-hermes`) to install the latest Birkin Hermes plugin.".into(),
            BTreeMap::from([("path".into(), json!(init_py.to_string_lossy()))]),
        ));
        return;
    };
    let missing: Vec<&str> = CONTEXT_POISON_GUARD_MARKERS
        .iter()
        .copied()
        .filter(|m| !content.contains(m))
        .collect();
    if !missing.is_empty() {
        findings.push(policy_finding(
            "POLICY_CONTEXT_POISON_GUARD_MISSING",
            format!(
                "Birkin Hermes plugin '{}' is missing required context-poisoning guard marker(s): {missing:?}.",
                init_py.display()
            ),
            "Reinstall the Birkin Hermes plugin from SIDECHANNEL1/birkin-sidechannel (`birkin-hermes`) to enable in-process context-poisoning guards.".into(),
            BTreeMap::from([
                ("path".into(), json!(init_py.to_string_lossy())),
                ("missing_markers".into(), json!(missing)),
            ]),
        ));
    }
}

/// Layer 1K static context hygiene verification.
pub fn check_context_hygiene_static(
    cfg: &Map<String, Value>,
    policy: &RuntimePolicy,
    hermes_home: Option<&Path>,
    plugins_dir: Option<&Path>,
) -> Vec<Finding> {
    let ch = &policy.context_hygiene;
    if !ch.enforce_context_hygiene {
        return Vec::new();
    }
    let mut findings = check_context_hygiene_bounds(ch);
    check_compression_limits(&mut findings, cfg, ch);

    if let Some(home) = hermes_home {
        check_file_size_limit(
            &mut findings,
            &home.join("memories").join("MEMORY.md"),
            "memories/MEMORY.md",
            "POLICY_CONTEXT_MEMORY_FILE_BLOAT",
            ch.max_memory_file_bytes as u64,
            "Prune stale entries from memories/MEMORY.md so it stays within context_hygiene.max_memory_file_bytes.",
        );
        check_file_size_limit(
            &mut findings,
            &home.join("memories").join("USER.md"),
            "memories/USER.md",
            "POLICY_CONTEXT_USER_FILE_BLOAT",
            ch.max_user_file_bytes as u64,
            "Compact memories/USER.md so it stays within context_hygiene.max_user_file_bytes.",
        );
        check_file_size_limit(
            &mut findings,
            &home.join("SOUL.md"),
            "SOUL.md",
            "POLICY_CONTEXT_SOUL_FILE_BLOAT",
            ch.max_soul_file_bytes as u64,
            "Trim SOUL.md so it stays within context_hygiene.max_soul_file_bytes.",
        );
        check_file_size_limit(
            &mut findings,
            &home.join(".skills_prompt_snapshot.json"),
            ".skills_prompt_snapshot.json",
            "POLICY_CONTEXT_SKILLS_SNAPSHOT_BLOAT",
            ch.max_skills_snapshot_bytes as u64,
            "Shorten skill descriptions or prune unused skills so .skills_prompt_snapshot.json stays within context_hygiene.max_skills_snapshot_bytes.",
        );
        check_file_size_limit(
            &mut findings,
            &home.join("state.db"),
            "state.db",
            "POLICY_CONTEXT_STATE_DB_BLOAT",
            ch.max_state_db_mb.saturating_mul(1024 * 1024),
            "Vacuum or archive old sessions from state.db so it stays within context_hygiene.max_state_db_mb.",
        );
    }

    if ch.require_auxiliary_model_separation {
        check_auxiliary_separation(&mut findings, cfg, policy);
    }
    if ch.require_context_poison_guard {
        check_context_poison_guard_installed(&mut findings, hermes_home, plugins_dir);
    }
    findings
}
