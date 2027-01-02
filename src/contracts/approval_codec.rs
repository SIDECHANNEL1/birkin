//! Canonical JSON serialization, domain-separated SHA-256 digests, and
//! target/schema validation for structured `ActionIntent` and `Approval` (Layer 4 `engines`).

use crate::approval_models::{
    ActionIntent, ActionKind, ActionTarget, Approval, ApprovalProducer, ApprovalRevocation,
    CanonicalJsonValue, DeleteTarget, APPROVAL_SCHEMA_VERSION, DEFAULT_APPROVAL_TTL_SECS,
};
use crate::config_utils::sha256_hex;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const PAYLOAD_DIGEST_DOMAIN: &[u8] = b"birkin.action_payload.v1\0";
const INTENT_DIGEST_DOMAIN: &[u8] = b"birkin.action_intent.v1\0";

fn sha256_domain_digest(domain: &[u8], body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(body);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

pub fn compute_payload_digest(payload: &CanonicalJsonValue) -> String {
    sha256_domain_digest(PAYLOAD_DIGEST_DOMAIN, &payload.to_canonical_bytes())
}

pub fn digest_bytes_hex(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

pub fn canonicalize_target(target: &ActionTarget) -> ActionTarget {
    match target {
        ActionTarget::Send { recipient, cc, subject } => {
            let dedup: BTreeSet<String> = cc.iter().cloned().collect();
            ActionTarget::Send {
                recipient: recipient.clone(),
                cc: dedup.into_iter().collect(),
                subject: subject.clone(),
            }
        }
        other => other.clone(),
    }
}

pub fn compute_intent_digest(
    schema_version: u32,
    kind: ActionKind,
    target: &ActionTarget,
    payload_digest: &str,
    turn_id: u64,
    created_at_ms: u64,
    nonce: &str,
) -> Result<String, String> {
    let canonical_target = canonicalize_target(target);
    let target_val = serde_json::to_value(&canonical_target)
        .map_err(|e| format!("failed serializing target: {e}"))?;
    let target_canon = CanonicalJsonValue::from_serde_value(&target_val)?;
    let mut env = BTreeMap::new();
    env.insert("created_at_ms".to_string(), CanonicalJsonValue::Int(i128::from(created_at_ms)));
    env.insert("kind".to_string(), CanonicalJsonValue::String(kind.as_str().to_string()));
    env.insert("nonce".to_string(), CanonicalJsonValue::String(nonce.to_string()));
    env.insert("payload_digest".to_string(), CanonicalJsonValue::String(payload_digest.to_string()));
    env.insert("schema_version".to_string(), CanonicalJsonValue::Int(i128::from(schema_version)));
    env.insert("target".to_string(), target_canon);
    env.insert("turn_id".to_string(), CanonicalJsonValue::Int(i128::from(turn_id)));
    let canon = CanonicalJsonValue::Object(env);
    Ok(sha256_domain_digest(INTENT_DIGEST_DOMAIN, &canon.to_canonical_bytes()))
}

/// Construct a canonically digested `ActionIntent` from structured execution arguments.
pub fn build_signed_intent(
    target: ActionTarget,
    payload: CanonicalJsonValue,
    turn_id: u64,
    created_at: &str,
    nonce: &str,
) -> Result<ActionIntent, String> {
    let created_at_ms = parse_rfc3339_ms(created_at)?;
    let canonical_target = canonicalize_target(&target);
    validate_target(&canonical_target)?;
    if turn_id == 0 {
        return Err("turn_id must be >= 1".into());
    }
    if !is_valid_nonce(nonce) {
        return Err("nonce must match ^[A-Za-z0-9_-]{22,64}$".into());
    }
    let kind = canonical_target.kind();
    let payload_digest = compute_payload_digest(&payload);
    let intent_digest = compute_intent_digest(
        APPROVAL_SCHEMA_VERSION,
        kind,
        &canonical_target,
        &payload_digest,
        turn_id,
        created_at_ms,
        nonce,
    )?;
    Ok(ActionIntent {
        schema_version: APPROVAL_SCHEMA_VERSION,
        kind,
        target: canonical_target,
        payload,
        payload_digest,
        intent_digest,
        turn_id,
        created_at: created_at.to_string(),
        created_at_ms,
        nonce: nonce.to_string(),
        digests_verified: true,
    })
}

pub fn has_control_or_nul(s: &str) -> bool {
    s.chars().any(|c| {
        let code = c as u32;
        code <= 0x1F || code == 0x7F
    })
}

pub fn nonblank_safe(s: &str) -> bool {
    !s.is_empty() && !s.chars().all(char::is_whitespace) && !has_control_or_nul(s)
}

pub fn is_valid_token(s: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn is_valid_nonce(s: &str) -> bool {
    is_valid_token(s, 22, 64)
}

pub fn is_valid_approval_id(s: &str) -> bool {
    is_valid_token(s, 16, 64)
}

pub fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_send_address(s: &str) -> bool {
    if !nonblank_safe(s) || s.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some((local, domain)) = s.split_once('@') {
        return !local.is_empty() && !domain.is_empty() && !domain.contains('@');
    }
    if let Some((scheme, handle)) = s.split_once(':') {
        return !scheme.is_empty()
            && scheme.bytes().all(|b| b.is_ascii_alphanumeric())
            && !handle.is_empty();
    }
    false
}

pub fn is_valid_http_url(s: &str) -> bool {
    if !nonblank_safe(s) || s.chars().any(char::is_whitespace) {
        return false;
    }
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"));
    let Some(after_scheme) = rest else {
        return false;
    };
    let host = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && !host.starts_with(':')
}

pub fn is_valid_git_branch(s: &str) -> bool {
    nonblank_safe(s)
        && !s.chars().any(char::is_whitespace)
        && !s.contains("..")
        && !s.contains("//")
        && !s.contains("@{")
        && !s.starts_with('/')
        && !s.ends_with('/')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.ends_with(".lock")
        && !s.chars().any(|c| matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
}

pub fn validate_target(target: &ActionTarget) -> Result<(), String> {
    match target {
        ActionTarget::Send { recipient, cc, subject } => {
            if !is_valid_send_address(recipient) {
                return Err("Send.recipient must be a valid non-whitespace address or scheme:handle".into());
            }
            for addr in cc {
                if !is_valid_send_address(addr) {
                    return Err("Send.cc entries must be valid non-whitespace addresses".into());
                }
            }
            if has_control_or_nul(subject) {
                return Err("Send.subject must not contain ASCII control characters".into());
            }
        }
        ActionTarget::Submit { url, form_id } => {
            if !is_valid_http_url(url) {
                return Err("Submit.url must be a valid http(s):// URL".into());
            }
            if let Some(fid) = form_id {
                if !nonblank_safe(fid) {
                    return Err("Submit.form_id must be non-blank when present".into());
                }
            }
        }
        ActionTarget::Post { url, account } => {
            if !is_valid_http_url(url) {
                return Err("Post.url must be a valid http(s):// URL".into());
            }
            if !nonblank_safe(account) {
                return Err("Post.account must be non-blank".into());
            }
        }
        ActionTarget::Delete { resource } => match resource {
            DeleteTarget::FilePath { path } => {
                if !nonblank_safe(path) {
                    return Err("Delete.file_path.path must be non-blank and control-free".into());
                }
            }
            DeleteTarget::RemoteUrl { url } => {
                if !is_valid_http_url(url) {
                    return Err("Delete.remote_url.url must be a valid http(s):// URL".into());
                }
            }
            DeleteTarget::Account { account, resource_id } => {
                if !nonblank_safe(account) {
                    return Err("Delete.account.account must be non-blank".into());
                }
                if let Some(rid) = resource_id {
                    if !nonblank_safe(rid) {
                        return Err("Delete.account.resource_id must be non-blank when present".into());
                    }
                }
            }
        },
        ActionTarget::Purchase { account, vendor_url, amount_minor, currency, item } => {
            if !nonblank_safe(account) {
                return Err("Purchase.account must be non-blank".into());
            }
            if let Some(vurl) = vendor_url {
                if !is_valid_http_url(vurl) {
                    return Err("Purchase.vendor_url must be a valid http(s):// URL".into());
                }
            }
            if *amount_minor == 0 {
                return Err("Purchase.amount_minor must be > 0".into());
            }
            if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err("Purchase.currency must be a 3-letter uppercase ASCII ISO 4217 code".into());
            }
            if !nonblank_safe(item) {
                return Err("Purchase.item must be non-blank".into());
            }
        }
        ActionTarget::Push { remote_url, branch, commit_oid, .. } => {
            if !nonblank_safe(remote_url) || remote_url.chars().any(char::is_whitespace) {
                return Err("Push.remote_url must be non-blank without whitespace".into());
            }
            if !is_valid_git_branch(branch) {
                return Err("Push.branch must be a valid Git branch name".into());
            }
            if !is_valid_hex_oid(commit_oid) {
                return Err("Push.commit_oid must be 40 or 64 lowercase hex characters".into());
            }
        }
        ActionTarget::Merge { remote_url, source_branch, target_branch, head_oid } => {
            if !nonblank_safe(remote_url) || remote_url.chars().any(char::is_whitespace) {
                return Err("Merge.remote_url must be non-blank without whitespace".into());
            }
            if !is_valid_git_branch(source_branch) || !is_valid_git_branch(target_branch) {
                return Err("Merge branches must be valid Git branch names".into());
            }
            if !is_valid_hex_oid(head_oid) {
                return Err("Merge.head_oid must be 40 or 64 lowercase hex characters".into());
            }
        }
    }
    Ok(())
}

pub fn parse_rfc3339_ms(raw: &str) -> Result<u64, String> {
    if raw.trim() != raw || raw.is_empty() {
        return Err(format!("invalid RFC 3339 timestamp '{raw}'"));
    }
    let dt = chrono::DateTime::parse_from_rfc3339(raw)
        .map_err(|e| format!("invalid RFC 3339 timestamp '{raw}': {e}"))?;
    let ms = dt.timestamp_millis();
    u64::try_from(ms).map_err(|_| format!("out-of-range pre-epoch timestamp '{raw}'"))
}

pub fn intent_well_formed(i: &ActionIntent) -> bool {
    i.schema_version == APPROVAL_SCHEMA_VERSION
        && i.digests_verified
        && i.turn_id >= 1
        && is_valid_nonce(&i.nonce)
        && is_valid_sha256_digest(&i.payload_digest)
        && is_valid_sha256_digest(&i.intent_digest)
        && i.target.kind() == i.kind
        && validate_target(&i.target).is_ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawActionIntent {
    pub schema_version: u32,
    pub kind: ActionKind,
    pub target: ActionTarget,
    pub payload: Value,
    pub payload_digest: String,
    pub intent_digest: String,
    pub turn_id: u64,
    pub created_at: String,
    pub nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApproval {
    schema_version: u32,
    approval_id: String,
    producer: ApprovalProducer,
    intent_digest: String,
    turn_id: u64,
    granted_at: String,
    #[serde(default = "default_approval_ttl")]
    ttl_seconds: u64,
    #[serde(default)]
    consumed: bool,
    #[serde(default)]
    revoked: bool,
}

fn default_approval_ttl() -> u64 {
    DEFAULT_APPROVAL_TTL_SECS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApprovalRevocation {
    schema_version: u32,
    producer: ApprovalProducer,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    intent_digest: Option<String>,
    #[serde(default)]
    revoke_all_pending: bool,
    revoked_at: String,
}

pub fn decode_approval_value(val: &Value) -> Result<Approval, String> {
    let raw: RawApproval = serde_json::from_value(val.clone())
        .map_err(|e| format!("invalid Approval schema: {e}"))?;
    let granted_at_ms = parse_rfc3339_ms(&raw.granted_at).unwrap_or(u64::MAX);
    let ttl_ms = raw.ttl_seconds.saturating_mul(1000);
    let valid_id = is_valid_approval_id(&raw.approval_id);
    let schema_version = if valid_id && is_valid_sha256_digest(&raw.intent_digest) && granted_at_ms != u64::MAX {
        raw.schema_version
    } else {
        0
    };
    Ok(Approval {
        schema_version,
        approval_id: raw.approval_id,
        producer: raw.producer,
        intent_digest: raw.intent_digest,
        turn_id: raw.turn_id,
        granted_at: raw.granted_at,
        granted_at_ms,
        ttl_ms,
        consumed: raw.consumed,
        revoked: raw.revoked,
    })
}

pub fn decode_revocation_value(val: &Value) -> Result<ApprovalRevocation, String> {
    let raw: RawApprovalRevocation = serde_json::from_value(val.clone())
        .map_err(|e| format!("invalid ApprovalRevocation schema: {e}"))?;
    if raw.schema_version != APPROVAL_SCHEMA_VERSION {
        return Err(format!("unsupported ApprovalRevocation schema_version {}", raw.schema_version));
    }
    let revoked_at_ms = parse_rfc3339_ms(&raw.revoked_at)?;
    if raw.approval_id.is_none() && raw.intent_digest.is_none() && !raw.revoke_all_pending {
        return Err("ApprovalRevocation must specify approval_id, intent_digest, or revoke_all_pending".into());
    }
    Ok(ApprovalRevocation {
        schema_version: raw.schema_version,
        producer: raw.producer,
        approval_id: raw.approval_id,
        intent_digest: raw.intent_digest,
        revoke_all_pending: raw.revoke_all_pending,
        revoked_at: raw.revoked_at,
        revoked_at_ms,
    })
}
