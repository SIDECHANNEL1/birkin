//! The SIDECHANNEL rule pack: everything that verifies the Hermes runtime.
//!
//! The engine verifies any repository that describes itself in
//! `.birkin/config.yaml`. These modules verify one project's runtime, and they
//! are the part of the tree the engine does not need in order to be an engine.
//!
//! The boundary is a ratchet, not a wish: `tests/rules_api_contract.rs` pins
//! how many files outside this directory may mention Hermes, so the number can
//! only go down. Moving the pack into its own crate needs the CLI to move out
//! first, because the engine's own modules call into it today.

pub mod hermes_context_guard;
pub mod hermes_delegate_guard;
pub mod hermes_delegate_reconcile;
pub mod hermes_plugin;
pub mod hermes_skill_router;
pub mod hermes_stagnation;
