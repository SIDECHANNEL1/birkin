//! CLI handlers for `birkin approval-gate` and `birkin hook pre-send` (Layer 6 `cli`).
//!
//! All boundary decoding and decision logic is delegated to `crate::contracts::approval`
//! and `crate::contracts::approval_state`. Natural-language prose is never classified.

use crate::approval_models::Decision;
use crate::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::contracts::approval::{
    decode_gate_request_bytes, evaluate_decoded_request, parse_rfc3339_ms,
};
use crate::contracts::approval_adapter::detect_bypasses_from_bytes;
use crate::contracts::approval_state::{
    audit_outcome_to_json, evaluate_audit_log_bytes, evaluate_gate_request_with_state,
    gate_state_from_durable, load_durable_state_from_path, resolve_approval_state_path,
    sync_durable_from_gate_state, with_locked_approval_state,
};
use crate::project_init::detect_project_spec;
use crate::project_models::{find_repo_root, find_spec_file, load_project_spec, ProjectSpec};
use clap::Args;
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Args, Debug, Clone)]
pub struct ApprovalGateArgs {
    /// Optional path to a GateEvalRequest JSON file (defaults to stdin when omitted)
    pub input: Option<PathBuf>,
    /// Replay a chronological structured session audit-log JSON file
    #[arg(long = "audit-log")]
    pub audit_log: Option<PathBuf>,
    /// Detect bypassed external effects lacking matching adapter receipts
    #[arg(long = "detect-bypasses")]
    pub detect_bypasses: Option<PathBuf>,
    /// Durable state JSON path for cross-invocation single-use linearity
    #[arg(long)]
    pub state: Option<PathBuf>,
    /// Override evaluation timestamp (RFC 3339 with explicit offset)
    #[arg(long)]
    pub now: Option<String>,
    /// Explicit Birkin config YAML path
    #[arg(long)]
    pub spec: Option<PathBuf>,
    /// Emit machine-readable JSON output
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct PreSendArgs {
    #[arg(default_value = ".")]
    pub path: PathBuf,
    #[arg(long)]
    pub input: Option<PathBuf>,
    #[arg(long = "json-stdin")]
    pub json_stdin: bool,
    #[arg(long)]
    pub state: Option<PathBuf>,
    #[arg(long)]
    pub now: Option<String>,
    #[arg(long)]
    pub spec: Option<PathBuf>,
    #[arg(long = "json")]
    pub as_json: bool,
}

fn load_spec_for_gate(
    anchor: &Path,
    explicit_spec: Option<&Path>,
) -> Result<(PathBuf, ProjectSpec), String> {
    let repo_root = find_repo_root(anchor);
    if explicit_spec.is_some() || find_spec_file(&repo_root).is_some() {
        let (spec, _) = load_project_spec(&repo_root, explicit_spec)?;
        return Ok((repo_root, spec));
    }
    Ok((repo_root.clone(), detect_project_spec(&repo_root)))
}

fn read_input_bytes(input: Option<&Path>, allow_stdin: bool) -> Result<Vec<u8>, String> {
    if let Some(p) = input {
        return fs::read(p).map_err(|e| format!("Failed reading {}: {e}", p.display()));
    }
    if allow_stdin {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed reading stdin: {e}"))?;
        return Ok(buf);
    }
    Ok(Vec::new())
}

fn emit_json_or_human(val: &Value, as_json: bool, human: &str) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".into())
        );
    } else if !human.is_empty() {
        println!("{human}");
    }
}

pub fn handle_approval_gate(args: &ApprovalGateArgs) -> i32 {
    if args.input.is_some() && args.audit_log.is_some() {
        eprintln!("ERROR: cannot pass both positional INPUT and --audit-log");
        return EXIT_TOOL_ERROR;
    }
    if args.detect_bypasses.is_some() && (args.input.is_some() || args.audit_log.is_some()) {
        eprintln!("ERROR: --detect-bypasses cannot be combined with INPUT or --audit-log");
        return EXIT_TOOL_ERROR;
    }
    let anchor = args
        .input
        .as_deref()
        .or(args.audit_log.as_deref())
        .or(args.detect_bypasses.as_deref())
        .unwrap_or_else(|| Path::new("."));
    let (repo_root, spec) = match load_spec_for_gate(anchor, args.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return EXIT_TOOL_ERROR;
        }
    };
    if let Some(ref obs_path) = args.detect_bypasses {
        let raw_obs = match fs::read(obs_path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("ERROR: failed reading {}: {e}", obs_path.display());
                return EXIT_TOOL_ERROR;
            }
        };
        let state_path = match resolve_approval_state_path(&repo_root, &spec, args.state.as_deref()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return EXIT_TOOL_ERROR;
            }
        };
        let durable = match load_durable_state_from_path(&state_path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("ERROR: failed loading approval state {}: {e}", state_path.display());
                return EXIT_TOOL_ERROR;
            }
        };
        let (observed, findings) = match detect_bypasses_from_bytes(&raw_obs, &durable) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("ERROR: invalid observed effects {}: {e}", obs_path.display());
                return EXIT_STATIC;
            }
        };
        let exit_code = if findings.is_empty() { EXIT_PASS } else { EXIT_STATIC };
        let val = json!({
            "command": "approval-gate",
            "mode": "detect-bypasses",
            "gate_enabled": spec.approval_gate.enabled,
            "observed_count": observed.len(),
            "bypass_count": findings.len(),
            "findings": findings,
            "exit_code": exit_code,
        });
        let human = format!(
            "approval-gate detect-bypasses: observed={} bypasses={}",
            observed.len(),
            findings.len()
        );
        emit_json_or_human(&val, args.as_json, &human);
        return exit_code;
    }
    let now_override_ms = match args.now.as_deref() {
        Some(raw) => match parse_rfc3339_ms(raw) {
            Ok(ms) => Some(ms),
            Err(e) => {
                eprintln!("ERROR: invalid --now timestamp: {e}");
                return EXIT_TOOL_ERROR;
            }
        },
        None => None,
    };
    let policy = spec.approval_gate.to_policy();

    if let Some(ref audit_path) = args.audit_log {
        let raw = match fs::read(audit_path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("ERROR: failed reading {}: {e}", audit_path.display());
                return EXIT_TOOL_ERROR;
            }
        };
        let outcome = match evaluate_audit_log_bytes(&raw, &policy, now_override_ms) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("ERROR: invalid audit log {}: {e}", audit_path.display());
                return EXIT_STATIC;
            }
        };
        let exit_code = if outcome.mismatches == 0 && outcome.orphan_rejections == 0 {
            EXIT_PASS
        } else {
            EXIT_STATIC
        };
        let mut payload = audit_outcome_to_json(&outcome);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("gate_enabled".into(), json!(spec.approval_gate.enabled));
            obj.insert("exit_code".into(), json!(exit_code));
        }
        let human = format!(
            "approval-gate audit-log: events={} admitted={} rejected={} mismatches={}",
            outcome.events_evaluated, outcome.admitted, outcome.rejected, outcome.mismatches
        );
        emit_json_or_human(&payload, args.as_json, &human);
        return exit_code;
    }

    let raw = match read_input_bytes(args.input.as_deref(), true) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return EXIT_TOOL_ERROR;
        }
    };
    let outcome = match evaluate_gate_request_with_state(
        &raw,
        &policy,
        now_override_ms,
        args.state.as_deref(),
    ) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return EXIT_TOOL_ERROR;
        }
    };
    let admitted = outcome.decision == Decision::Admit;
    let exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };
    let reason_str = outcome.reason.map(|r| r.as_str());
    let val = json!({
        "command": "approval-gate",
        "gate_enabled": spec.approval_gate.enabled,
        "decision": if admitted { "admit" } else { "reject" },
        "admitted": admitted,
        "reason": reason_str,
        "intent_digest": outcome.intent_digest,
        "stale_digest": outcome.stale_digest,
        "detail": outcome.detail,
        "exit_code": exit_code,
    });
    let human = if admitted {
        format!(
            "approval-gate: ADMIT (intent_digest={})",
            outcome.intent_digest.as_deref().unwrap_or("none")
        )
    } else {
        format!(
            "approval-gate: REJECT (reason={})",
            reason_str.unwrap_or("unknown")
        )
    };
    emit_json_or_human(&val, args.as_json, &human);
    exit_code
}

pub fn handle_hook_pre_send(args: &PreSendArgs) -> i32 {
    let (repo_root, spec) = match load_spec_for_gate(&args.path, args.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return EXIT_TOOL_ERROR;
        }
    };
    if !spec.approval_gate.enabled {
        let val = json!({
            "command": "hook-pre-send",
            "gate_enabled": false,
            "decision": "noop",
            "admitted": true,
            "reason": Value::Null,
            "exit_code": EXIT_PASS,
        });
        emit_json_or_human(&val, args.as_json, "");
        return EXIT_PASS;
    }

    let now_override_ms = match args.now.as_deref() {
        Some(raw) => match parse_rfc3339_ms(raw) {
            Ok(ms) => Some(ms),
            Err(e) => {
                eprintln!("ERROR: invalid --now timestamp: {e}");
                return EXIT_TOOL_ERROR;
            }
        },
        None => None,
    };
    let raw = match read_input_bytes(args.input.as_deref(), args.json_stdin || args.input.is_none()) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return EXIT_TOOL_ERROR;
        }
    };

    let state_path = if args.state.is_some() || spec.approval_gate.state_path.is_some() {
        match resolve_approval_state_path(&repo_root, &spec, args.state.as_deref()) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("ERROR: {e}");
                return EXIT_TOOL_ERROR;
            }
        }
    } else {
        None
    };

    let policy = spec.approval_gate.to_policy();
    let outcome = match state_path {
        Some(ref sp) => match with_locked_approval_state(sp, |durable| {
            let base = gate_state_from_durable(durable);
            let decoded = decode_gate_request_bytes(&raw, now_override_ms, Some(&base));
            let out = evaluate_decoded_request(&policy, &decoded);
            if out.decision == Decision::Admit {
                sync_durable_from_gate_state(durable, &out.next_state);
                Ok((out, true))
            } else {
                Ok((out, false))
            }
        }) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return EXIT_TOOL_ERROR;
            }
        },
        None => {
            let decoded = decode_gate_request_bytes(&raw, now_override_ms, None);
            evaluate_decoded_request(&policy, &decoded)
        }
    };

    let admitted = outcome.decision == Decision::Admit;
    let exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };
    let reason_str = outcome.reason.map(|r| r.as_str());
    let val = json!({
        "command": "hook-pre-send",
        "gate_enabled": true,
        "decision": if admitted { "admit" } else { "reject" },
        "admitted": admitted,
        "reason": reason_str,
        "intent_digest": outcome.intent_digest,
        "stale_digest": outcome.stale_digest,
        "detail": outcome.detail,
        "exit_code": exit_code,
    });
    let human = if admitted {
        format!(
            "[birkin pre-send] ADMIT (intent_digest={})",
            outcome.intent_digest.as_deref().unwrap_or("none")
        )
    } else {
        format!(
            "[birkin pre-send] REJECT (reason={})",
            reason_str.unwrap_or("unknown")
        )
    };
    emit_json_or_human(&val, args.as_json, &human);
    exit_code
}
