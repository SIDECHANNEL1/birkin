//! Strict fail-closed models for per-repository workflow contracts (`workflow:` in `.birkin/config.yaml`)
//! and structured contract inputs/outputs for plan, scope, authority, stage/Sawyer, and review closure.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const VALID_CONTRACTS: &[&str] = &[
    "plan",
    "scope",
    "authority",
    "stage",
    "sawyer",
    "review_closure",
    "blocker",
    "cutover",
    "delivery",
];

pub const VALID_TEST_PARSERS: &[&str] = &[
    "cargo_test",
    "go_test",
    "pytest",
    "vitest",
    "playwright",
    "lake",
    "generic",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TestRunnerSpec {
    pub name: String,
    pub parser: String,
    #[serde(default)]
    pub require_nonzero: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkflowSpec {
    #[serde(default)]
    pub enabled_contracts: Vec<String>,
    #[serde(default)]
    pub require_plan_receipt: bool,
    #[serde(default)]
    pub toolchain_pin_files: Vec<String>,
    #[serde(default)]
    pub exclude_whitelist_path: Option<String>,
    #[serde(default)]
    pub test_runners: Vec<TestRunnerSpec>,
    #[serde(default)]
    pub service_build_guards: Vec<String>,
    #[serde(default)]
    pub delivery_mode: Option<String>,
    #[serde(default)]
    pub protected_branches: Vec<String>,
    #[serde(default)]
    pub protected_paths: Vec<String>,
}

impl WorkflowSpec {
    pub fn validate(&self) -> Result<(), String> {
        let mut seen = HashSet::new();
        for c in &self.enabled_contracts {
            if !VALID_CONTRACTS.contains(&c.as_str()) {
                return Err(format!(
                    "Unsupported workflow contract '{c}' (expected one of: {})",
                    VALID_CONTRACTS.join(", ")
                ));
            }
            if !seen.insert(c.as_str()) {
                return Err(format!("Duplicate workflow contract '{c}'"));
            }
        }
        let mut runner_names = HashSet::new();
        for r in &self.test_runners {
            if r.name.trim().is_empty() {
                return Err("workflow.test_runners[].name must be non-empty".into());
            }
            if !runner_names.insert(r.name.as_str()) {
                return Err(format!("Duplicate workflow.test_runners name '{}'", r.name));
            }
            if !VALID_TEST_PARSERS.contains(&r.parser.as_str()) {
                return Err(format!(
                    "Unsupported test parser '{}' on runner '{}'",
                    r.parser, r.name
                ));
            }
        }
        if let Some(ref wl) = self.exclude_whitelist_path {
            if wl.trim().is_empty() {
                return Err("workflow.exclude_whitelist_path must be non-empty when set".into());
            }
        }
        if let Some(ref dm) = self.delivery_mode {
            if !matches!(dm.as_str(), "pr_required" | "direct_allowed") {
                return Err(format!(
                    "Unsupported workflow.delivery_mode '{dm}' (expected 'pr_required' or 'direct_allowed')"
                ));
            }
        }
        if self.protected_paths.iter().any(|p| p.trim().is_empty()) {
            return Err("workflow.protected_paths entries must be non-empty".into());
        }
        Ok(())
    }

    pub fn contract_enabled(&self, name: &str) -> bool {
        self.enabled_contracts.iter().any(|c| c == name)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ApprovalTier {
    R,
    W,
    F,
}

impl ApprovalTier {
    pub fn rank(self) -> u8 {
        match self {
            Self::R => 0,
            Self::W => 1,
            Self::F => 2,
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "R" => Ok(Self::R),
            "W" => Ok(Self::W),
            "F" => Ok(Self::F),
            other => Err(format!(
                "Invalid approval tier '{other}' (expected R, W, or F)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::R => "R",
            Self::W => "W",
            Self::F => "F",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    Scope,
    Review,
    Research,
    Docs,
    Investigate,
    Implement,
    Finalize,
}

impl AgentRole {
    pub fn max_default_tier(self) -> ApprovalTier {
        match self {
            Self::Scope | Self::Review | Self::Research | Self::Docs | Self::Investigate => {
                ApprovalTier::R
            }
            Self::Implement | Self::Finalize => ApprovalTier::W,
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "scope" => Ok(Self::Scope),
            "review" => Ok(Self::Review),
            "research" => Ok(Self::Research),
            "docs" => Ok(Self::Docs),
            "investigate" => Ok(Self::Investigate),
            "implement" => Ok(Self::Implement),
            "finalize" => Ok(Self::Finalize),
            other => Err(format!("Invalid agent role '{other}'")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scope => "scope",
            Self::Review => "review",
            Self::Research => "research",
            Self::Docs => "docs",
            Self::Investigate => "investigate",
            Self::Implement => "implement",
            Self::Finalize => "finalize",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleStage {
    Implemented,
    Verified,
    Reviewed,
    Committed,
    Pushed,
    CiPassed,
    Released,
}

impl LifecycleStage {
    pub fn parse_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "implemented" => Ok(Self::Implemented),
            "verified" => Ok(Self::Verified),
            "reviewed" => Ok(Self::Reviewed),
            "committed" => Ok(Self::Committed),
            "pushed" => Ok(Self::Pushed),
            "ci_passed" | "ci" => Ok(Self::CiPassed),
            "released" => Ok(Self::Released),
            other => Err(format!("Invalid lifecycle stage '{other}'")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Implemented => "implemented",
            Self::Verified => "verified",
            Self::Reviewed => "reviewed",
            Self::Committed => "committed",
            Self::Pushed => "pushed",
            Self::CiPassed => "ci_passed",
            Self::Released => "released",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReviewClassification {
    Unclassified,
    MustFix,
    AlreadyFixed,
    NotValid,
    OutOfScope,
    NeedsClarification,
}

impl ReviewClassification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unclassified => "unclassified",
            Self::MustFix => "must_fix",
            Self::AlreadyFixed => "already_fixed",
            Self::NotValid => "not_valid",
            Self::OutOfScope => "out_of_scope",
            Self::NeedsClarification => "needs_clarification",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanVerificationSpec {
    pub method: String,
    pub expected: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanTaskSpec {
    pub id: String,
    pub title: String,
    pub context: String,
    pub expected_behavior: String,
    pub status: String,
    pub depends_on: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub forbidden_paths: Vec<String>,
    #[serde(default)]
    pub verification_output_paths: Vec<String>,
    #[serde(default)]
    pub checkout_root: Option<String>,
    pub acceptance: Vec<String>,
    pub verification: Vec<PlanVerificationSpec>,
    pub stop_conditions: Vec<String>,
    pub owner: String,
    pub completion_evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanQuestionSpec {
    pub id: String,
    pub question: String,
    pub blocks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanDocument {
    pub version: u32,
    pub intent: String,
    pub outcome: String,
    pub non_goals: Vec<String>,
    pub constraints: Vec<String>,
    pub evidence: Vec<String>,
    pub questions: Vec<PlanQuestionSpec>,
    pub tasks: Vec<PlanTaskSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActiveUnitRecord {
    pub task_id: String,
    pub checkout_root: String,
    #[serde(default)]
    pub write_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DispatchManifest {
    pub role: AgentRole,
    pub requested_tier: ApprovalTier,
    #[serde(default)]
    pub explicit_f_auth: bool,
    #[serde(default)]
    pub is_refusal_retry: bool,
    #[serde(default = "default_tier_r")]
    pub prev_tier: ApprovalTier,
    #[serde(default)]
    pub retries_after_first: u32,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default)]
    pub implementer_model: Option<String>,
    #[serde(default)]
    pub implementer_runtime: Option<String>,
    #[serde(default)]
    pub forbidden_model_patterns: Vec<String>,
}

fn default_tier_r() -> ApprovalTier {
    ApprovalTier::R
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StageEvidenceInput {
    pub discovered_tests: usize,
    pub executed_tests: usize,
    pub toolchain_matched: bool,
    pub receipt_chain_ok: bool,
    pub tree_bound_ok: bool,
    pub review_passed: bool,
    pub sawyer_staged_exact: bool,
    pub sawyer_excluded_clean: bool,
    pub gpg_sign_required: bool,
    pub gpg_sig_valid: bool,
    pub remote_head_matches: bool,
    pub ci_passed: bool,
    pub release_authorized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SawyerContextPack {
    pub repo_root: String,
    pub target_branch: String,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub target_ref: Option<String>,
    pub approved_files: Vec<String>,
    #[serde(default)]
    pub excluded_files: Vec<String>,
    #[serde(default)]
    pub expected_commit_sha: Option<String>,
    #[serde(default)]
    pub require_signed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CanonicalReviewItemSpec {
    #[serde(alias = "itemKey")]
    pub item_key: String,
    pub classification: ReviewClassification,
    #[serde(default)]
    pub replied: bool,
    #[serde(default)]
    pub reply_url: Option<String>,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub fix_verified: bool,
}

pub const REVIEW_CLOSURE_RECEIPT_COMMAND: &str = "review-closure-verify";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReviewStateDocument {
    #[serde(alias = "canonicalReviewItems")]
    pub canonical_review_items: Vec<CanonicalReviewItemSpec>,
    #[serde(default)]
    pub request_re_review: bool,
    #[serde(default)]
    pub reviewer_identity: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BlockerKind {
    ServiceReload,
    MissingCredential,
    ExternalApproval,
    AmbiguousScope,
    UpstreamOutage,
}

impl BlockerKind {
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::ServiceReload => "service_reload",
            Self::MissingCredential => "missing_credential",
            Self::ExternalApproval => "external_approval",
            Self::AmbiguousScope => "ambiguous_scope",
            Self::UpstreamOutage => "upstream_outage",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "service_reload" => Ok(Self::ServiceReload),
            "missing_credential" => Ok(Self::MissingCredential),
            "external_approval" => Ok(Self::ExternalApproval),
            "ambiguous_scope" => Ok(Self::AmbiguousScope),
            "upstream_outage" => Ok(Self::UpstreamOutage),
            other => Err(format!(
                "Invalid blocker kind '{other}' (expected: service_reload, missing_credential, external_approval, ambiguous_scope, upstream_outage)"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BlockerPremiseSpec {
    pub statement: String,
    #[serde(default)]
    pub observed: bool,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub output_excerpt: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServiceReloadStateSpec {
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub unit_inspected: bool,
    #[serde(default)]
    pub process_owner_inspected: bool,
    #[serde(default)]
    pub caller_user: Option<String>,
    #[serde(default)]
    pub process_user: Option<String>,
    #[serde(default)]
    pub process_owned_by_caller: Option<bool>,
    #[serde(default)]
    pub restart_policy: Option<String>,
    #[serde(default)]
    pub auto_restart_enabled: Option<bool>,
    #[serde(default)]
    pub sudo_noninteractive_allowed: bool,
    #[serde(default)]
    pub user_unit_manageable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BlockerDocument {
    pub kind: BlockerKind,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub premises: Vec<BlockerPremiseSpec>,
    #[serde(default)]
    pub remaining_authorized_paths: Vec<String>,
    #[serde(default)]
    pub service_state: Option<ServiceReloadStateSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CutoverDocument {
    pub service_name: String,
    #[serde(default)]
    pub config_valid: bool,
    #[serde(default)]
    pub service_active: bool,
    #[serde(default)]
    pub config_mtime_epoch: Option<u64>,
    #[serde(default)]
    pub service_start_epoch: Option<u64>,
    #[serde(default)]
    pub config_reloaded: Option<bool>,
    #[serde(default)]
    pub origin_status: Option<u16>,
    #[serde(default)]
    pub origin_healthy: Option<bool>,
    #[serde(default)]
    pub edge_status: Option<u16>,
    #[serde(default)]
    pub edge_location: Option<String>,
    #[serde(default)]
    pub edge_probe_ok: Option<bool>,
    #[serde(default)]
    pub edge_auth_redirect_only: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelFanoutWorkerLink {
    pub worker_id: String,
    #[serde(default)]
    pub worker_card_id: String,
    pub card_observed: bool,
    pub status_live: bool,
    pub linked_parent: bool,
    pub worker_model: String,
    pub worker_runtime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelVerifierGroup {
    pub verifier_id: String,
    pub card_observed: bool,
    pub status_pending: bool,
    pub verifier_model: String,
    pub verifier_runtime: String,
    pub workers: Vec<KernelFanoutWorkerLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelFanoutRequest {
    pub surface: String,
    pub payload_well_formed: bool,
    pub is_control_action: bool,
    pub has_spawn_payload: bool,
    pub has_peer_dependency: bool,
    pub runtime_state_observed: bool,
    pub is_child_or_worker: bool,
    pub active_count: usize,
    pub pending_count: usize,
    pub candidate_count: usize,
    pub no_receipt_bypass: bool,
    pub kanban_observed: bool,
    pub wave_worker_ids: Vec<String>,
    pub verifier_groups: Vec<KernelVerifierGroup>,
    /// Per-request direct-delegation cap. `None` (owner default) admits unlimited
    /// concurrent spawns; `Some(n)` bounds `active + pending + candidate` by `n`.
    #[serde(default)]
    pub direct_delegation_limit: Option<u32>,
    /// Optional upward override of the per-verifier worker floor. `None` keeps the
    /// kernel floor (2); values below it are clamped up by the kernel.
    #[serde(default)]
    pub plan_verifier_threshold: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateRuntimeEnvelope {
    pub session_id: String,
    pub active_count: usize,
    pub pending_count: usize,
    pub is_child_or_worker: bool,
    #[serde(default)]
    pub runtime_state_observed: Option<bool>,
    #[serde(default)]
    pub structural_input: bool,
    #[serde(default)]
    pub request_id: Option<String>,
    /// Absent or `null` means the owner default: unlimited direct delegation.
    #[serde(default)]
    pub direct_delegation_limit: Option<u32>,
    /// Absent or `null` keeps the kernel per-verifier worker floor.
    #[serde(default)]
    pub plan_verifier_threshold: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FanoutReviewObligation {
    pub latched: bool,
    pub admit_entry_index: Option<usize>,
    pub worker_identity: Option<String>,
    pub worker_model: Option<String>,
    pub assigned_verifier_id: Option<String>,
    pub assigned_verifier_model: Option<String>,
    pub conflict_error: Option<String>,
}
