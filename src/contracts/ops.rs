//! Operational blocker-escalation and live service cutover/reload freshness contracts.
//!
//! Rust normalizes observed premises, systemd/process metadata, timestamps, and HTTP
//! probe evidence; all admission verdicts are computed directly by the Lean 4 decision
//! kernel (`BirkinSpec.OpsAdmission`) with optional Mode B Lean kernel certificates.

use crate::lean_certify::{run_and_audit_certificate, CertificationOutcome};
use crate::lean_kernel::{
    eval_blocker, eval_cutover, BlockerKernelVerdict, KernelBlockerRequest, KernelCutoverRequest,
    KernelVerdict,
};
use crate::workflow_models::{BlockerDocument, CutoverDocument};
use std::collections::BTreeMap;
use std::path::Path;

fn lean_bool(b: bool) -> &'static str {
    if b { "true" } else { "false" }
}

fn lean_blocker_kind(kind: &str) -> Result<&'static str, String> {
    match kind {
        "service_reload" => Ok(".serviceReload"),
        "missing_credential" => Ok(".missingCredential"),
        "external_approval" => Ok(".externalApproval"),
        "ambiguous_scope" => Ok(".ambiguousScope"),
        "upstream_outage" => Ok(".upstreamOutage"),
        other => Err(format!("Unsupported blocker kind for certificate: {other}")),
    }
}

/// Returns true for systemd `Restart=` policies that automatically respawn an exited process.
pub fn is_auto_restart_policy(policy: &str) -> bool {
    matches!(
        policy.trim().to_ascii_lowercase().as_str(),
        "always" | "on-failure" | "on-abnormal" | "on-abort" | "on-watchdog"
    )
}

/// Returns true when an edge HTTP response is an authentication redirect (for example
/// Cloudflare Access 302 to `*.cloudflareaccess.com` or `/cdn-cgi/access/login`)
/// that intercepts before reaching the origin service.
pub fn is_edge_auth_redirect(status: Option<u16>, location: Option<&str>) -> bool {
    let Some(code) = status else { return false };
    if !matches!(code, 301 | 302 | 303 | 307 | 308) {
        return false;
    }
    let Some(loc) = location else { return false };
    let lower = loc.trim().to_ascii_lowercase();
    lower.contains("cloudflareaccess.com")
        || lower.contains("/cdn-cgi/access/login")
        || lower.contains("/oauth2/start")
        || lower.contains("/auth/login")
}

/// Parse `key=value` lines emitted by `systemctl show`.
pub fn parse_systemd_kv(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if !k.trim().is_empty() {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    map
}

/// Parse HTTP status code and `Location` header from `curl -sSI` output.
pub fn parse_http_head(raw: &str) -> (Option<u16>, Option<String>) {
    let mut status: Option<u16> = None;
    let mut location: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("HTTP/") {
            if let Some(code_str) = trimmed.split_whitespace().nth(1) {
                if let Ok(code) = code_str.parse::<u16>() {
                    status = Some(code);
                    location = None;
                }
            }
        } else if let Some((name, val)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("location") {
                let loc = val.trim();
                if !loc.is_empty() {
                    location = Some(loc.to_string());
                }
            }
        }
    }
    (status, location)
}

/// Normalize blocker evidence into a Lean 4 kernel request.
///
/// Any premise missing `observed=true`, a non-empty command, or a non-empty output excerpt
/// is counted as an unverified assumption so speculative blockers fail closed.
pub fn build_blocker_kernel_request(
    doc: &BlockerDocument,
) -> (KernelBlockerRequest, Vec<String>) {
    let mut observed_premises = 0usize;
    let mut unverified_assumptions = 0usize;
    let mut notes = Vec::new();

    for (idx, p) in doc.premises.iter().enumerate() {
        let stmt_ok = !p.statement.trim().is_empty();
        let cmd_ok = p.command.as_deref().is_some_and(|s| !s.trim().is_empty());
        let out_ok = p
            .output_excerpt
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if p.observed && stmt_ok && cmd_ok && out_ok {
            observed_premises += 1;
        } else {
            unverified_assumptions += 1;
            notes.push(format!(
                "premise[{idx}] lacks verified observation (requires non-empty statement, observed=true, command, and output_excerpt)"
            ));
        }
    }

    let remaining_authorized_paths = doc
        .remaining_authorized_paths
        .iter()
        .filter(|s| !s.trim().is_empty())
        .count();

    let (
        unit_inspected,
        process_owner_inspected,
        process_owned_by_caller,
        auto_restart_enabled,
        sudo_noninteractive_allowed,
        user_unit_manageable,
    ) = if let Some(ref st) = doc.service_state {
        let owned = match (st.caller_user.as_deref(), st.process_user.as_deref()) {
            (Some(c), Some(p)) if !c.trim().is_empty() && !p.trim().is_empty() => {
                c.trim() == p.trim()
            }
            _ => st.process_owned_by_caller.unwrap_or(false),
        };
        let auto_restart = match st.restart_policy.as_deref() {
            Some(policy) if !policy.trim().is_empty() => is_auto_restart_policy(policy),
            _ => st.auto_restart_enabled.unwrap_or(false),
        };
        (
            st.unit_inspected,
            st.process_owner_inspected,
            owned,
            auto_restart,
            st.sudo_noninteractive_allowed,
            st.user_unit_manageable,
        )
    } else {
        (false, false, false, false, false, false)
    };

    (
        KernelBlockerRequest {
            kind: doc.kind.as_wire().into(),
            observed_premises,
            unverified_assumptions,
            remaining_authorized_paths,
            unit_inspected,
            process_owner_inspected,
            process_owned_by_caller,
            auto_restart_enabled,
            sudo_noninteractive_allowed,
            user_unit_manageable,
        },
        notes,
    )
}

/// Evaluate blocker-escalation admission via the Lean 4 decision kernel.
pub fn verify_blocker_admission(
    doc: &BlockerDocument,
) -> Result<(KernelBlockerRequest, BlockerKernelVerdict, Vec<String>), String> {
    let (kreq, notes) = build_blocker_kernel_request(doc);
    let verdict = eval_blocker(&kreq)?;
    Ok((kreq, verdict, notes))
}

/// Normalize cutover/reload freshness evidence into a Lean 4 kernel request.
///
/// When both `config_mtime_epoch` and `service_start_epoch` are present, reload freshness
/// is derived directly (`service_start_epoch >= config_mtime_epoch`), preventing stale
/// caller booleans from overriding observed timestamps.
pub fn build_cutover_kernel_request(
    doc: &CutoverDocument,
) -> (KernelCutoverRequest, Vec<String>) {
    let mut notes = Vec::new();
    let config_reloaded = match (doc.config_mtime_epoch, doc.service_start_epoch) {
        (Some(mtime), Some(start)) => {
            let fresh = start >= mtime;
            if !fresh {
                notes.push(format!(
                    "service_start_epoch ({start}) predates config_mtime_epoch ({mtime})"
                ));
            }
            fresh
        }
        _ => doc.config_reloaded.unwrap_or(false),
    };

    let origin_healthy = match doc.origin_status {
        Some(code) => {
            let ok = (200..400).contains(&code) && doc.origin_healthy.unwrap_or(true);
            if !ok {
                notes.push(format!("origin_status={code} is not healthy (expected 2xx/3xx)"));
            }
            ok
        }
        None => doc.origin_healthy.unwrap_or(false),
    };

    let edge_auth_redirect_only = is_edge_auth_redirect(
        doc.edge_status,
        doc.edge_location.as_deref(),
    ) || doc.edge_auth_redirect_only.unwrap_or(false);

    let edge_probe_ok = match doc.edge_status {
        Some(code) => {
            let ok = (200..400).contains(&code) && doc.edge_probe_ok.unwrap_or(true);
            if !ok {
                notes.push(format!("edge_status={code} did not pass edge probe"));
            }
            ok
        }
        None => doc.edge_probe_ok.unwrap_or(false),
    };

    (
        KernelCutoverRequest {
            config_valid: doc.config_valid,
            service_active: doc.service_active,
            config_reloaded,
            origin_healthy,
            edge_probe_ok,
            edge_auth_redirect_only,
        },
        notes,
    )
}

/// Evaluate live cutover/reload freshness admission via the Lean 4 decision kernel.
pub fn verify_cutover_admission(
    doc: &CutoverDocument,
) -> Result<(KernelCutoverRequest, KernelVerdict, Vec<String>), String> {
    let (kreq, notes) = build_cutover_kernel_request(doc);
    let verdict = eval_cutover(&kreq)?;
    Ok((kreq, verdict, notes))
}

/// Emit and type-check a Mode B Lean 4 proof certificate for blocker admission.
pub fn certify_blocker(
    req: &KernelBlockerRequest,
    emit_proof: Option<&Path>,
) -> Result<CertificationOutcome, String> {
    let kind = lean_blocker_kind(&req.kind)?;
    let source = format!(
        "import BirkinSpec.OpsAdmission\n\nopen BirkinSpec\n\ndef certEv : BlockerEvidence :=\n  {{ kind := {kind}\n  , observedPremises := {}\n  , unverifiedAssumptions := {}\n  , remainingAuthorizedPaths := {}\n  , unitInspected := {}\n  , processOwnerInspected := {}\n  , processOwnedByCaller := {}\n  , autoRestartEnabled := {}\n  , sudoNoninteractiveAllowed := {}\n  , userUnitManageable := {}\n  }}\n\ntheorem certified : blockerAdmitted certEv = true := by decide\n#print axioms certified\n",
        req.observed_premises,
        req.unverified_assumptions,
        req.remaining_authorized_paths,
        lean_bool(req.unit_inspected),
        lean_bool(req.process_owner_inspected),
        lean_bool(req.process_owned_by_caller),
        lean_bool(req.auto_restart_enabled),
        lean_bool(req.sudo_noninteractive_allowed),
        lean_bool(req.user_unit_manageable),
    );
    run_and_audit_certificate(
        "blocker".into(),
        "certified".into(),
        &["certified".to_string()],
        &source,
        emit_proof,
    )
}

/// Emit and type-check a Mode B Lean 4 proof certificate for service cutover admission.
pub fn certify_cutover(
    req: &KernelCutoverRequest,
    emit_proof: Option<&Path>,
) -> Result<CertificationOutcome, String> {
    let source = format!(
        "import BirkinSpec.OpsAdmission\n\nopen BirkinSpec\n\ndef certEv : CutoverEvidence :=\n  {{ configValid := {}\n  , serviceActive := {}\n  , configReloaded := {}\n  , originHealthy := {}\n  , edgeProbeOk := {}\n  , edgeAuthRedirectOnly := {}\n  }}\n\ntheorem certified : cutoverAdmitted certEv = true := by decide\n#print axioms certified\n",
        lean_bool(req.config_valid),
        lean_bool(req.service_active),
        lean_bool(req.config_reloaded),
        lean_bool(req.origin_healthy),
        lean_bool(req.edge_probe_ok),
        lean_bool(req.edge_auth_redirect_only),
    );
    run_and_audit_certificate(
        "cutover".into(),
        "certified".into(),
        &["certified".to_string()],
        &source,
        emit_proof,
    )
}
