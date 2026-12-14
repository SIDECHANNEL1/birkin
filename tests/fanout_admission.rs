//! Integration and kernel behavior tests for pre-spawn delegation and fan-out admission
//! (`BirkinSpec.FanoutAdmission` / `birkin-kernel` op `fanout_admit`).

#[path = "fanout_admission/common.rs"]
mod common;
#[cfg(unix)]
#[path = "fanout_admission/followup_regressions.rs"]
mod followup_regressions;
#[path = "fanout_admission/hermes_plugin.rs"]
mod hermes_plugin;
#[path = "fanout_admission/kernel_and_cli.rs"]
mod kernel_and_cli;
#[path = "fanout_admission/kernel_matrix.rs"]
mod kernel_matrix;
#[cfg(unix)]
#[path = "fanout_admission/persistence_faults.rs"]
mod persistence_faults;
#[cfg(unix)]
#[path = "fanout_admission/persistence_hardening.rs"]
mod persistence_hardening;
#[cfg(unix)]
#[path = "fanout_admission/plan_board_baseline.rs"]
mod plan_board_baseline;
#[cfg(unix)]
#[path = "fanout_admission/plan_reservations.rs"]
mod plan_reservations;
#[cfg(unix)]
#[path = "fanout_admission/review_and_ledger.rs"]
mod review_and_ledger;
