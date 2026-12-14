//! Render and kernel-certify the fan-out predicate alongside plan and authority certificates.
use crate::lean_certify::{
    certify_bundle, lean_bool, lean_str, lean_str_list, render_certificate,
    run_and_audit_certificate, CertObligation, CertificationOutcome,
};
use crate::lean_kernel::{KernelAuthorityRequest, KernelPlanDispatchRequest};
use crate::workflow_models::KernelFanoutRequest;
use std::path::Path;

pub fn render_fanout_certificate(req: &KernelFanoutRequest) -> Result<(&'static str, String), String> {
    let surface = match req.surface.as_str() {
        "direct_delegate" => ".directDelegate",
        "structured_plan" => ".structuredPlan",
        other => return Err(format!("Unsupported fanout surface for certificate: {other}")),
    };
    let mut groups_lean = Vec::with_capacity(req.verifier_groups.len());
    for vg in &req.verifier_groups {
        let mut workers_lean = Vec::with_capacity(vg.workers.len());
        for w in &vg.workers {
            let eff_card = if w.worker_card_id.is_empty() { w.worker_id.as_str() } else { w.worker_card_id.as_str() };
            workers_lean.push(format!(
                "      {{ workerId := {}, workerCardId := {}, cardObserved := {}, statusLive := {}, linkedParent := {}, workerModel := {}, workerRuntime := {} }}",
                lean_str(&w.worker_id), lean_str(eff_card), lean_bool(w.card_observed), lean_bool(w.status_live),
                lean_bool(w.linked_parent), lean_str(&w.worker_model), lean_str(&w.worker_runtime),
            ));
        }
        groups_lean.push(format!(
            "  {{ verifierId := {}, cardObserved := {}, statusPending := {}, verifierModel := {}, verifierRuntime := {}, workers := [\n{}\n    ] }}",
            lean_str(&vg.verifier_id), lean_bool(vg.card_observed), lean_bool(vg.status_pending),
            lean_str(&vg.verifier_model), lean_str(&vg.verifier_runtime), workers_lean.join(",\n"),
        ));
    }
    let groups_block = if groups_lean.is_empty() {
        "[]".to_string()
    } else {
        format!("[\n{}\n]", groups_lean.join(",\n"))
    };
    let opt_nat = |v: Option<u32>| v.map_or_else(|| "none".to_string(), |n| format!("some {n}"));
    Ok(("fanout", format!(
        "import BirkinSpec.FanoutAdmission\n\nopen BirkinSpec\n\ndef certFanoutReq : FanoutRequest :=\n  {{ surface := {surface}\n  , payloadWellFormed := {}\n  , isControlAction := {}\n  , hasSpawnPayload := {}\n  , hasPeerDependency := {}\n  , runtimeStateObserved := {}\n  , isChildOrWorker := {}\n  , activeCount := {}\n  , pendingCount := {}\n  , candidateCount := {}\n  , noReceiptBypass := {}\n  , kanbanObserved := {}\n  , waveWorkerIds := {}\n  , verifierGroups := {groups_block}\n  , directFanoutLimit := {}\n  , planVerifierThreshold := {}\n  }}\n\ntheorem certified : fanoutAdmitted certFanoutReq = true := by decide\n#print axioms certified\n",
        lean_bool(req.payload_well_formed), lean_bool(req.is_control_action),
        lean_bool(req.has_spawn_payload), lean_bool(req.has_peer_dependency),
        lean_bool(req.runtime_state_observed), lean_bool(req.is_child_or_worker),
        req.active_count, req.pending_count, req.candidate_count,
        lean_bool(req.no_receipt_bypass), lean_bool(req.kanban_observed),
        lean_str_list(&req.wave_worker_ids),
        opt_nat(req.direct_delegation_limit), opt_nat(req.plan_verifier_threshold),
    )))
}

pub fn certify_fanout(req: &KernelFanoutRequest, emit_proof: Option<&Path>) -> Result<CertificationOutcome, String> {
    let (contract, source) = render_fanout_certificate(req)?;
    run_and_audit_certificate(contract.to_string(), "certified".into(), &["certified".into()], &source, emit_proof)
}

pub fn certify_unit_admit_triple(
    plan_req: &KernelPlanDispatchRequest,
    auth_req: &KernelAuthorityRequest,
    fanout_req: &KernelFanoutRequest,
    emit_proof: Option<&Path>,
) -> Result<CertificationOutcome, String> {
    certify_bundle(
        &[
            render_certificate(&CertObligation::PlanDispatch(plan_req.clone()))?,
            render_certificate(&CertObligation::Authority(auth_req.clone()))?,
            render_fanout_certificate(fanout_req)?,
        ],
        emit_proof,
    )
}
