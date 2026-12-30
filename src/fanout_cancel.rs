//! Board provenance binding, trusted candidate model resolution before dispatch policy (`A8`),
//! and fail-closed reservation cancellation verification (`N13`, `N14`) (Layer 3 `engines`).

use crate::contracts::fanout::{
    canonicalize_model_slug, is_live_kanban_worker_status, PlanFanoutOutcome,
};
use crate::fanout_io::{ParsedKanbanCard, PersistenceIo};
use crate::fanout_kanban::{observe_kanban_card_with_io, resolve_hermes_bin};
use crate::fanout_state::{
    DurableFanoutPlanState, ReservationBoardProvenance, LEGACY_RECOVERED_RES_PREFIX,
};
use crate::contracts::plan::CardPlanMetadata;
use crate::workflow_models::{AgentRole, PlanDocument};
use std::path::Path;
use std::time::{Duration, Instant};

pub const PROV_BOARD_BOUND: &str = "board_bound";
pub const PROV_BOARD_UNCERTAIN: &str = "board_uncertain";
pub const PROV_LOCAL_NO_HERMES: &str = "local_no_hermes";

pub struct CandidatePolicyInput<'a> {
    pub repo_root: &'a Path,
    pub card_meta: &'a CardPlanMetadata,
    pub durable: &'a DurableFanoutPlanState,
    pub fanout: &'a PlanFanoutOutcome,
}

pub struct UnitCancelCheckInput<'a> {
    pub repo_root: &'a Path,
    pub plan_str: &'a str,
    pub doc: &'a PlanDocument,
    pub card_meta: &'a CardPlanMetadata,
    pub durable: &'a DurableFanoutPlanState,
}

#[derive(Debug, Clone)]
pub struct CandidateBoardPolicyResolution {
    pub provenance: ReservationBoardProvenance,
    pub effective_policy_model: Option<String>,
    pub conflict_errors: Vec<String>,
}

/// Bind board provenance at `unit admit` (preserving original card identity and sticky non-local
/// provenance across retries) and resolve the candidate worker's pinned model from trusted
/// Kanban/latched evidence before `verify_dispatch_checked` (`A8`, `N13`, `N14`).
pub fn resolve_candidate_provenance_and_policy_model(
    input: &CandidatePolicyInput<'_>,
    task_id: &str,
    role: AgentRole,
    cli_model: Option<&str>,
    has_denylist: bool,
    io: &dyn PersistenceIo,
) -> CandidateBoardPolicyResolution {
    let is_mutating = matches!(role, AgentRole::Implement | AgentRole::Finalize);
    let cli_trimmed = cli_model.map(str::trim).filter(|s| !s.is_empty());
    let cli_canon = canonicalize_model_slug(cli_trimmed);
    if !is_mutating {
        return CandidateBoardPolicyResolution {
            provenance: ReservationBoardProvenance::default(),
            effective_policy_model: cli_trimmed.map(ToOwned::to_owned),
            conflict_errors: Vec::new(),
        };
    }

    let mut conflict_errors = Vec::new();
    let cur_explicit = input.card_meta.explicit_task_card_ids.contains_key(task_id);
    let cur_cid = input
        .card_meta
        .task_card_ids
        .get(task_id)
        .map(String::as_str)
        .unwrap_or(task_id);
    let prior_res = input.durable.reservations.get(task_id);

    // An outstanding reservation's original Kanban card identity and explicit-mapping mode are
    // immutable until that reservation is authoritatively retired or cancelled (`N13`, `N14`).
    let (cand_cid, sticky_explicit) = if let Some(prev) = prior_res {
        let orig_cid = prev.kanban_card_id.as_deref().unwrap_or(task_id);
        if cur_cid != orig_cid || prev.explicit_card_mapping != cur_explicit {
            conflict_errors.push(format!(
                "Cannot re-admit task '{task_id}' while reservation '{}' is outstanding: plan Kanban card binding changed from '{orig_cid}' (explicit={}) to '{cur_cid}' (explicit={})",
                prev.reservation_id, prev.explicit_card_mapping, cur_explicit
            ));
        }
        (orig_cid.to_string(), prev.explicit_card_mapping)
    } else {
        (cur_cid.to_string(), cur_explicit)
    };

    let prior_prov = prior_res.and_then(|r| r.board_provenance.as_deref());
    let prior_was_board_bound = prior_prov == Some(PROV_BOARD_BOUND);
    let prior_requires_board = prior_res.is_some_and(|_| prior_prov != Some(PROV_LOCAL_NO_HERMES));

    let mut observed_card: Option<ParsedKanbanCard> = input
        .fanout
        .candidate_card
        .clone()
        .filter(|c| c.id == cand_cid);
    let has_sim = io.simulated_kanban_card(&cand_cid).is_some();
    let hermes_bin = if has_sim { None } else { resolve_hermes_bin().ok() };
    let has_hermes_env = has_sim || hermes_bin.is_some();

    if observed_card.is_none() && has_hermes_env {
        let deadline = Instant::now() + Duration::from_secs(5);
        if let Ok(card) = observe_kanban_card_with_io(
            &cand_cid,
            hermes_bin.as_deref(),
            input.repo_root,
            deadline,
            io,
        ) {
            if card.id == cand_cid {
                observed_card = Some(card);
            } else {
                conflict_errors.push(format!(
                    "Kanban card query for '{cand_cid}' returned mismatched card ID '{}'",
                    card.id
                ));
            }
        }
    }

    let board_provenance = if input.fanout.kernel_request.wave_worker_ids.len() >= 3
        || input.fanout.latched_from_prior_wave
        || prior_was_board_bound
        || observed_card.is_some()
    {
        Some(PROV_BOARD_BOUND.to_string())
    } else if sticky_explicit
        || !input.card_meta.verifier_cards.is_empty()
        || prior_requires_board
        || has_hermes_env
    {
        Some(PROV_BOARD_UNCERTAIN.to_string())
    } else {
        Some(PROV_LOCAL_NO_HERMES.to_string())
    };

    if let (Some(prev), Some(ref card)) = (prior_res, &observed_card) {
        if let Some(ref orig_bm) = prev.bound_card_model {
            if card.canonical_model.as_ref() != Some(orig_bm) {
                conflict_errors.push(format!(
                    "Cannot re-admit task '{task_id}': original Kanban card '{cand_cid}' model_override changed from '{orig_bm}'"
                ));
            }
        }
        if (prev.explicit_card_mapping || prior_was_board_bound)
            && (!card.has_assignee || !is_live_kanban_worker_status(&card.status))
        {
            conflict_errors.push(format!(
                "Cannot re-admit task '{task_id}': original Kanban card '{cand_cid}' is not assigned in a live state (status='{}')",
                card.status
            ));
        }
    }

    let card_canon = observed_card.as_ref().and_then(|c| c.canonical_model.clone());
    let card_live_assigned = observed_card
        .as_ref()
        .is_some_and(|c| c.has_assignee && is_live_kanban_worker_status(&c.status));
    let card_raw_pinned = observed_card
        .as_ref()
        .filter(|_| card_live_assigned)
        .and_then(|c| c.raw_pinned_model.clone().or_else(|| c.canonical_model.clone()));
    let bound_card_model = prior_res
        .and_then(|r| r.bound_card_model.clone())
        .or_else(|| card_canon.clone())
        .or_else(|| input.fanout.wave_worker_models.get(task_id).cloned());

    let mut effective_policy_model = cli_trimmed.map(ToOwned::to_owned);
    let check_card_conflict = has_denylist
        || sticky_explicit
        || input.fanout.latched_from_prior_wave
        || input.fanout.kernel_request.wave_worker_ids.len() >= 3;
    if check_card_conflict {
        if let (Some(_), Some(ref km)) = (cli_trimmed, &card_canon) {
            if cli_canon.as_ref() != Some(km) {
                conflict_errors.push(format!(
                    "Candidate task '{task_id}' supplied --model contradicts Kanban card '{cand_cid}' model_override '{km}'"
                ));
            }
        } else if has_denylist && cli_trimmed.is_some() && observed_card.is_some() && card_canon.is_none() {
            conflict_errors.push(format!(
                "Kanban card '{cand_cid}' lacks a pinned model_override required under model denylist"
            ));
        }
    }
    if effective_policy_model.is_none() {
        if let Some(raw_pin) = card_raw_pinned {
            if has_denylist
                || input.fanout.latched_from_prior_wave
                || input.fanout.kernel_request.wave_worker_ids.len() >= 3
            {
                effective_policy_model = Some(raw_pin);
            }
        } else if input.fanout.latched_from_prior_wave
            || input.fanout.kernel_request.wave_worker_ids.len() >= 3
        {
            effective_policy_model = input.fanout.wave_worker_models.get(task_id).cloned();
        }
    }

    CandidateBoardPolicyResolution {
        provenance: ReservationBoardProvenance {
            kanban_card_id: Some(cand_cid),
            explicit_card_mapping: sticky_explicit,
            board_provenance,
            bound_card_model,
        },
        effective_policy_model,
        conflict_errors,
    }
}

/// Evaluate `birkin unit cancel` against durable reservation provenance, remapping rules,
/// and live Kanban card status (`N13`, `N14`).
pub fn evaluate_unit_cancel(
    input: &UnitCancelCheckInput<'_>,
    task_id: &str,
    req_rid: &str,
    io: &dyn PersistenceIo,
) -> Vec<String> {
    let mut errors = Vec::new();
    let plan_task = input.doc.tasks.iter().find(|t| t.id == task_id);
    let existing_res = input.durable.reservations.get(task_id);

    match (plan_task, existing_res) {
        (None, None) => {
            errors.push(format!(
                "Task '{task_id}' not found in {} and has no pending reservation",
                input.plan_str
            ));
            return errors;
        }
        (Some(task), _) if task.status != "ready" => {
            errors.push(format!(
                "Cannot cancel reservation for task '{task_id}' with non-ready plan status '{}'",
                task.status
            ));
        }
        _ => {}
    }

    let Some(res) = existing_res else {
        if errors.is_empty() {
            errors.push(format!("No pending fan-out reservation exists for task '{task_id}'"));
        }
        return errors;
    };
    if req_rid.is_empty()
        || req_rid.starts_with(LEGACY_RECOVERED_RES_PREFIX)
        || res.reservation_id != req_rid
    {
        errors.push(format!(
            "Stale or mismatched --reservation-id '{req_rid}' (current reservation is '{}')",
            res.reservation_id
        ));
    }
    if !errors.is_empty() {
        return errors;
    }

    let orig_cid = res.kanban_card_id.as_deref().unwrap_or(task_id);
    if plan_task.is_some() {
        let cur_cid = input
            .card_meta
            .task_card_ids
            .get(task_id)
            .map(String::as_str)
            .unwrap_or(task_id);
        let cur_explicit = input.card_meta.explicit_task_card_ids.contains_key(task_id);
        if cur_cid != orig_cid || res.explicit_card_mapping != cur_explicit {
            errors.push(format!(
                "Cannot cancel reservation for task '{task_id}': plan Kanban card mapping changed from '{orig_cid}' to '{cur_cid}'"
            ));
            return errors;
        }
    }

    let has_sim = io.simulated_kanban_card(orig_cid).is_some();
    let hermes_bin = if has_sim { None } else { resolve_hermes_bin().ok() };
    let can_cancel_locally = res.board_provenance.as_deref() == Some(PROV_LOCAL_NO_HERMES)
        && !res.explicit_card_mapping
        && !input.card_meta.explicit_task_card_ids.contains_key(task_id)
        && input.card_meta.verifier_cards.is_empty()
        && plan_task.is_some_and(|t| t.status == "ready")
        && !has_sim
        && hermes_bin.is_none();

    if !can_cancel_locally {
        let deadline = Instant::now() + Duration::from_secs(5);
        match observe_kanban_card_with_io(
            orig_cid,
            hermes_bin.as_deref(),
            input.repo_root,
            deadline,
            io,
        ) {
            Ok(card) => {
                if card.id != orig_cid {
                    errors.push(format!(
                        "Cannot cancel reservation for task '{task_id}': queried card ID '{}' did not match bound card '{orig_cid}'",
                        card.id
                    ));
                }
                if !matches!(card.status.as_str(), "ready" | "todo") {
                    errors.push(format!(
                        "Cannot cancel reservation for task '{task_id}' because Kanban card '{orig_cid}' has status '{}'",
                        card.status
                    ));
                }
                if let Some(ref orig_mod) = res.bound_card_model {
                    if card.canonical_model.as_ref() != Some(orig_mod) {
                        errors.push(format!(
                            "Cannot cancel reservation for task '{task_id}': Kanban card '{orig_cid}' model_override changed from '{orig_mod}'"
                        ));
                    }
                }
            }
            Err(e) => {
                errors.push(format!(
                    "Cannot cancel reservation for task '{task_id}' without confirmed unstarted Kanban card '{orig_cid}' ({e})"
                ));
            }
        }
    }
    errors
}
