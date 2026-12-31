//! The rule-pack boundary, exercised from the engine's own test suite.
//!
//! The engine must be able to carry a project's rules without naming them. This
//! test registers a pack the engine has never heard of, and checks that the
//! registry keeps ownership of a specification key unambiguous.

use birkin_rules::{Registry, RegistryError, RuleDescriptor, RulePack, RULES_API_VERSION};

struct Pack {
    name: &'static str,
    keys: &'static [&'static str],
    rules: &'static [RuleDescriptor],
}

impl RulePack for Pack {
    fn name(&self) -> &'static str {
        self.name
    }
    fn api_version(&self) -> u32 {
        RULES_API_VERSION
    }
    fn spec_keys(&self) -> &'static [&'static str] {
        self.keys
    }
    fn rules(&self) -> &'static [RuleDescriptor] {
        self.rules
    }
}

const RULES: &[RuleDescriptor] =
    &[RuleDescriptor::new("EXAMPLE_RUNTIME_RULE", "runtime", "A rule the engine does not know about.")];

#[test]
fn a_project_pack_registers_without_the_engine_naming_it() {
    let mut registry = Registry::new();
    registry
        .register(Box::new(Pack { name: "example", keys: &["example"], rules: RULES }))
        .expect("a well-formed pack registers");
    assert_eq!(registry.owner_of("example"), Some("example"));
    assert_eq!(registry.rule_ids(), vec!["EXAMPLE_RUNTIME_RULE"]);
}

#[test]
fn two_packs_cannot_own_the_same_specification_key() {
    let mut registry = Registry::new();
    registry
        .register(Box::new(Pack { name: "first", keys: &["shared"], rules: RULES }))
        .unwrap();
    let second = registry.register(Box::new(Pack { name: "second", keys: &["shared"], rules: RULES }));
    assert!(matches!(second, Err(RegistryError::DuplicateKey { key: "shared", .. })));
    assert_eq!(registry.packs().count(), 1, "the refused pack must not be registered");
}
