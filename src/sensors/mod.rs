//! Sensor layer: deterministic computational sensors, inferential semantic rules,
//! built-in global surface audits, and EN+JA self-hosted typography audits.

pub mod deterministic;
pub mod semantic;
pub mod surface;
pub mod typography;

pub use deterministic::{
    collect_target_files, evaluate_regex_rules, find_layer_dag_cycles, run_project_sensors,
    run_project_sensors_with_cache_mode,
};
pub use semantic::{collect_review_scope, evaluate_semantic_rules, run_semantic_review};
pub use surface::{
    audit_global_public_surface_policy, audit_global_ui_philosophy_policy,
    audit_public_surface_tokens, audit_ui_native_dialogs, audit_ui_philosophy_contract,
    is_public_surface_path,
};
pub use typography::{
    audit_global_web_ui_typography, audit_web_ui_typography, eval_typography,
    KernelTypographyRequest,
};
