//! Fail-closed data models for structured action intents, explicit approvals,
//! capability-adapter receipts, and bypass detection (Layer 2 `models`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const APPROVAL_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 120;
pub const MAX_APPROVAL_TTL_SECS: u64 = 300;
pub const MAX_INTENT_AGE_SECS: u64 = 300;
pub const MAX_APPROVAL_TTL_MS: u64 = MAX_APPROVAL_TTL_SECS * 1000;
pub const MAX_INTENT_AGE_MS: u64 = MAX_INTENT_AGE_SECS * 1000;

fn default_approval_ttl_secs() -> u64 {
    MAX_APPROVAL_TTL_SECS
}

fn default_intent_age_secs() -> u64 {
    MAX_INTENT_AGE_SECS
}

/// Repository-level approval gate configuration under `.birkin/config.yaml`.
/// Default is `enabled: false` so main-branch behaviour is unchanged unless opted in.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovalGateSpec {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_approval_ttl_secs")]
    pub max_ttl_seconds: u64,
    #[serde(default = "default_intent_age_secs")]
    pub max_intent_age_seconds: u64,
    #[serde(default)]
    pub state_path: Option<String>,
}

impl Default for ApprovalGateSpec {
    fn default() -> Self {
        Self {
            enabled: false,
            max_ttl_seconds: MAX_APPROVAL_TTL_SECS,
            max_intent_age_seconds: MAX_INTENT_AGE_SECS,
            state_path: None,
        }
    }
}

impl ApprovalGateSpec {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=MAX_APPROVAL_TTL_SECS).contains(&self.max_ttl_seconds) {
            return Err(format!(
                "approval_gate.max_ttl_seconds must be in 1..={MAX_APPROVAL_TTL_SECS}, got {}",
                self.max_ttl_seconds
            ));
        }
        if !(1..=MAX_INTENT_AGE_SECS).contains(&self.max_intent_age_seconds) {
            return Err(format!(
                "approval_gate.max_intent_age_seconds must be in 1..={MAX_INTENT_AGE_SECS}, got {}",
                self.max_intent_age_seconds
            ));
        }
        if let Some(ref p) = self.state_path {
            if p.trim().is_empty() {
                return Err("approval_gate.state_path must be non-blank when set".into());
            }
        }
        Ok(())
    }

    pub fn to_policy(&self) -> GatePolicy {
        GatePolicy {
            max_ttl_ms: self.max_ttl_seconds.saturating_mul(1000),
            max_intent_age_ms: self.max_intent_age_seconds.saturating_mul(1000),
        }
    }
}

/// Closed 7-variant enumeration of gated external side effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Send,
    Submit,
    Post,
    Delete,
    Purchase,
    Push,
    Merge,
}

impl ActionKind {
    pub const ALL: [ActionKind; 7] = [
        Self::Send,
        Self::Submit,
        Self::Post,
        Self::Delete,
        Self::Purchase,
        Self::Push,
        Self::Merge,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Send => "send",
            Self::Submit => "submit",
            Self::Post => "post",
            Self::Delete => "delete",
            Self::Purchase => "purchase",
            Self::Push => "push",
            Self::Merge => "merge",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resource_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeleteTarget {
    FilePath {
        path: String,
    },
    RemoteUrl {
        url: String,
    },
    Account {
        account: String,
        #[serde(default)]
        resource_id: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActionTarget {
    Send {
        recipient: String,
        #[serde(default)]
        cc: Vec<String>,
        subject: String,
    },
    Submit {
        url: String,
        #[serde(default)]
        form_id: Option<String>,
    },
    Post {
        url: String,
        account: String,
    },
    Delete {
        resource: DeleteTarget,
    },
    Purchase {
        account: String,
        #[serde(default)]
        vendor_url: Option<String>,
        amount_minor: u64,
        currency: String,
        item: String,
    },
    Push {
        remote_url: String,
        branch: String,
        commit_oid: String,
        force: bool,
    },
    Merge {
        remote_url: String,
        source_branch: String,
        target_branch: String,
        head_oid: String,
    },
}

impl ActionTarget {
    pub fn kind(&self) -> ActionKind {
        match self {
            Self::Send { .. } => ActionKind::Send,
            Self::Submit { .. } => ActionKind::Submit,
            Self::Post { .. } => ActionKind::Post,
            Self::Delete { .. } => ActionKind::Delete,
            Self::Purchase { .. } => ActionKind::Purchase,
            Self::Push { .. } => ActionKind::Push,
            Self::Merge { .. } => ActionKind::Merge,
        }
    }

    /// Canonical target identifier used in adapter receipts and bypass matching.
    pub fn target_key(&self) -> String {
        match self {
            Self::Send { recipient, .. } => format!("send:{recipient}"),
            Self::Submit { url, form_id } => match form_id {
                Some(id) => format!("submit:{url}#{id}"),
                None => format!("submit:{url}"),
            },
            Self::Post { url, account } => format!("post:{account}@{url}"),
            Self::Delete { resource } => match resource {
                DeleteTarget::FilePath { path } => format!("delete:file:{path}"),
                DeleteTarget::RemoteUrl { url } => format!("delete:url:{url}"),
                DeleteTarget::Account { account, resource_id } => match resource_id {
                    Some(rid) => format!("delete:account:{account}:{rid}"),
                    None => format!("delete:account:{account}"),
                },
            },
            Self::Purchase { account, amount_minor, currency, item, .. } => {
                format!("purchase:{account}:{amount_minor}:{currency}:{item}")
            }
            Self::Push { remote_url, branch, commit_oid, force } => {
                format!("push:{remote_url}:{branch}:{commit_oid}:force={force}")
            }
            Self::Merge { remote_url, source_branch, target_branch, head_oid } => {
                format!("merge:{remote_url}:{source_branch}->{target_branch}:{head_oid}")
            }
        }
    }
}

/// Integer-only canonical JSON representation; floats are rejected at decode time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalJsonValue {
    Null,
    Bool(bool),
    Int(i128),
    String(String),
    Array(Vec<CanonicalJsonValue>),
    Object(BTreeMap<String, CanonicalJsonValue>),
}

impl CanonicalJsonValue {
    pub fn from_serde_value(val: &Value) -> Result<Self, String> {
        match val {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(*b)),
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    Ok(Self::Int(i128::from(u)))
                } else if let Some(i) = n.as_i64() {
                    Ok(Self::Int(i128::from(i)))
                } else {
                    Err(format!(
                        "floating-point or out-of-range number '{n}' is forbidden in canonical action payloads"
                    ))
                }
            }
            Value::String(s) => Ok(Self::String(s.clone())),
            Value::Array(items) => items
                .iter()
                .map(Self::from_serde_value)
                .collect::<Result<Vec<_>, _>>()
                .map(Self::Array),
            Value::Object(map) => {
                let mut sorted = BTreeMap::new();
                for (k, v) in map {
                    sorted.insert(k.clone(), Self::from_serde_value(v)?);
                }
                Ok(Self::Object(sorted))
            }
        }
    }

    pub fn to_serde_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(i) => {
                if let Ok(u) = u64::try_from(*i) {
                    Value::Number(u.into())
                } else if let Ok(v) = i64::try_from(*i) {
                    Value::Number(v.into())
                } else {
                    Value::String(i.to_string())
                }
            }
            Self::String(s) => Value::String(s.clone()),
            Self::Array(xs) => Value::Array(xs.iter().map(Self::to_serde_value).collect()),
            Self::Object(m) => {
                let mut out = serde_json::Map::new();
                for (k, v) in m {
                    out.insert(k.clone(), v.to_serde_value());
                }
                Value::Object(out)
            }
        }
    }

    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.extend_from_slice(b"null"),
            Self::Bool(true) => out.extend_from_slice(b"true"),
            Self::Bool(false) => out.extend_from_slice(b"false"),
            Self::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
            Self::String(s) => write_canonical_str(s, out),
            Self::Array(items) => {
                out.push(b'[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(b',');
                    }
                    item.write_canonical(out);
                }
                out.push(b']');
            }
            Self::Object(map) => {
                out.push(b'{');
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(b',');
                    }
                    write_canonical_str(k, out);
                    out.push(b':');
                    v.write_canonical(out);
                }
                out.push(b'}');
            }
        }
    }
}

fn write_canonical_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.extend_from_slice(format!("\\u{code:04x}").as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionIntent {
    pub schema_version: u32,
    pub kind: ActionKind,
    pub target: ActionTarget,
    pub payload: CanonicalJsonValue,
    pub payload_digest: String,
    pub intent_digest: String,
    pub turn_id: u64,
    pub created_at: String,
    pub created_at_ms: u64,
    pub nonce: String,
    pub digests_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum IntentInput {
    Missing,
    Malformed(String),
    Parsed(ActionIntent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalProducer {
    UserConfirmAction,
    Agent,
    ToolOutput,
    Document,
}

impl ApprovalProducer {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UserConfirmAction => "user_confirm_action",
            Self::Agent => "agent",
            Self::ToolOutput => "tool_output",
            Self::Document => "document",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub schema_version: u32,
    pub approval_id: String,
    pub producer: ApprovalProducer,
    pub intent_digest: String,
    pub turn_id: u64,
    pub granted_at: String,
    pub granted_at_ms: u64,
    pub ttl_ms: u64,
    #[serde(default)]
    pub consumed: bool,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRevocation {
    pub schema_version: u32,
    pub producer: ApprovalProducer,
    pub approval_id: Option<String>,
    pub intent_digest: Option<String>,
    pub revoke_all_pending: bool,
    pub revoked_at: String,
    pub revoked_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatePolicy {
    pub max_ttl_ms: u64,
    pub max_intent_age_ms: u64,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            max_ttl_ms: MAX_APPROVAL_TTL_MS,
            max_intent_age_ms: MAX_INTENT_AGE_MS,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateState {
    pub approvals: Vec<Approval>,
    pub consumed_approval_ids: Vec<String>,
    pub consumed_nonces: Vec<String>,
    pub revoked_approval_ids: Vec<String>,
    pub revoked_digests: Vec<String>,
    pub superseded_intent_digests: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriorWork {
    pub draft_content: String,
    pub draft_digest: String,
    pub dispatched: Vec<ActionIntent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RejectReason {
    MissingIntent,
    MalformedIntent,
    IntentNonceReplayed,
    IntentExpired,
    MissingApproval,
    IntentDigestMismatch,
    NonUserApprovalSource,
    MalformedApproval,
    ApprovalRevoked,
    ApprovalAlreadyConsumed,
    ApprovalBeforeIntent,
    InvalidApprovalTimestamp,
    ApprovalExpired,
}

impl RejectReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MissingIntent => "missing-intent",
            Self::MalformedIntent => "malformed-intent",
            Self::IntentNonceReplayed => "intent-nonce-replayed",
            Self::IntentExpired => "intent-expired",
            Self::MissingApproval => "missing-approval",
            Self::IntentDigestMismatch => "intent-digest-mismatch",
            Self::NonUserApprovalSource => "non-user-approval-source",
            Self::MalformedApproval => "malformed-approval",
            Self::ApprovalRevoked => "approval-revoked",
            Self::ApprovalAlreadyConsumed => "approval-already-consumed",
            Self::ApprovalBeforeIntent => "approval-before-intent",
            Self::InvalidApprovalTimestamp => "invalid-approval-timestamp",
            Self::ApprovalExpired => "approval-expired",
        }
    }

    pub fn precedence(&self) -> u8 {
        match self {
            Self::ApprovalRevoked => 7,
            Self::NonUserApprovalSource => 6,
            Self::MalformedApproval => 5,
            Self::ApprovalBeforeIntent => 4,
            Self::InvalidApprovalTimestamp => 3,
            Self::ApprovalExpired => 2,
            Self::ApprovalAlreadyConsumed => 1,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Admit,
    Reject(RejectReason),
}

/// Receipt emitted by a capability adapter only after `decide` returns `Decision::Admit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterReceipt {
    pub schema_version: u32,
    pub receipt_id: String,
    pub kind: ActionKind,
    pub target_key: String,
    pub intent_digest: String,
    pub payload_digest: String,
    pub approval_id: String,
    pub nonce: String,
    pub recorded_at_ms: u64,
    pub actor: String,
}

/// External side effect observed via git, GitHub, hooks, or runtime telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedExternalEffect {
    pub kind: ActionKind,
    pub target_key: String,
    #[serde(default)]
    pub intent_digest: Option<String>,
    pub detail: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DurableApprovalState {
    pub schema_version: u32,
    #[serde(default)]
    pub consumed_approval_ids: Vec<String>,
    #[serde(default)]
    pub consumed_nonces: Vec<String>,
    #[serde(default)]
    pub revoked_approval_ids: Vec<String>,
    #[serde(default)]
    pub revoked_digests: Vec<String>,
    #[serde(default)]
    pub superseded_intent_digests: Vec<String>,
    #[serde(default)]
    pub registered_intent_digests: Vec<String>,
    #[serde(default)]
    pub approvals: Vec<Approval>,
    #[serde(default)]
    pub adapter_receipts: Vec<AdapterReceipt>,
}

impl Default for DurableApprovalState {
    fn default() -> Self {
        Self {
            schema_version: APPROVAL_SCHEMA_VERSION,
            consumed_approval_ids: Vec::new(),
            consumed_nonces: Vec::new(),
            revoked_approval_ids: Vec::new(),
            revoked_digests: Vec::new(),
            superseded_intent_digests: Vec::new(),
            registered_intent_digests: Vec::new(),
            approvals: Vec::new(),
            adapter_receipts: Vec::new(),
        }
    }
}
