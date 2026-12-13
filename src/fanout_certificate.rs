//! Render the fan-out predicate alongside the plan and authority certificates.
use crate::lean_certify::{lean_bool, lean_str, lean_str_list};
use crate::workflow_models::KernelFanoutRequest;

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
            workers_lean.push(format!(
                "      {{ workerId := {}, cardObserved := {}, statusLive := {}, linkedParent := {}, workerModel := {}, workerRuntime := {} }}",
                lean_str(&w.worker_id), lean_bool(w.card_observed), lean_bool(w.status_live),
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
    Ok(("fanout", format!(
        "import BirkinSpec.FanoutAdmission\n\nopen BirkinSpec\n\ndef certFanoutReq : FanoutRequest :=\n  {{ surface := {surface}\n  , payloadWellFormed := {}\n  , isControlAction := {}\n  , hasSpawnPayload := {}\n  , hasPeerDependency := {}\n  , runtimeStateObserved := {}\n  , isChildOrWorker := {}\n  , activeCount := {}\n  , pendingCount := {}\n  , candidateCount := {}\n  , noReceiptBypass := {}\n  , kanbanObserved := {}\n  , waveWorkerIds := {}\n  , verifierGroups := {groups_block}\n  }}\n\ntheorem certified : fanoutAdmitted certFanoutReq = true := by decide\n#print axioms certified\n",
        lean_bool(req.payload_well_formed), lean_bool(req.is_control_action),
        lean_bool(req.has_spawn_payload), lean_bool(req.has_peer_dependency),
        lean_bool(req.runtime_state_observed), lean_bool(req.is_child_or_worker),
        req.active_count, req.pending_count, req.candidate_count,
        lean_bool(req.no_receipt_bypass), lean_bool(req.kanban_observed),
        lean_str_list(&req.wave_worker_ids),
    )))
}
