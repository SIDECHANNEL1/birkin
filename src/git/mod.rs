//! Git-backed repository-state guard layer (`workflow.protected_paths`).
//!
//! Inspects Git commit history, net diffs, protected-path list reductions,
//! and the working tree to prevent unapproved modifications to protected gate
//! artefacts.

pub mod guard;
pub mod history;

pub use guard::{
    matches_protected_path, matching_protected_glob,
    matching_protected_glob_for_allowed_path, normalize_rel_path,
    parse_gate_change_justification, plan_gate_change_justification, TrailerStatus,
    GATE_CHANGE_TRAILER_KEY, MIN_JUSTIFICATION_LEN, RULE_PROTECTED_PATHS_REDUCED,
    RULE_PROTECTED_PATH_MODIFIED, RULE_PROTECTED_PATH_UNCHECKED,
};
pub use history::check_protected_paths;
