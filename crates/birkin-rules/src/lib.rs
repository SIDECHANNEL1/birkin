//! The boundary between the generic engine and a project's own rules.
//!
//! The engine verifies any repository that describes itself in
//! `.birkin/config.yaml`: layers, budgets, sensors, proofs. A project with
//! runtime surfaces of its own, such as SIDECHANNEL's Hermes agent, adds rules
//! the engine cannot know about. Those rules arrive through this crate, so the
//! engine never has to name them.
//!
//! A pack declares what it owns before it is registered: the specification keys
//! it reads and the rule identifiers it emits. The registry refuses two packs
//! that claim the same key, so a boundary that is only a convention today
//! becomes a check a machine makes.

/// Version of this API. A pack declares the version it was written against, and
/// the registry refuses a pack from a newer major version.
pub const RULES_API_VERSION: u32 = 1;

/// One rule a pack can emit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDescriptor {
    /// Stable identifier, such as `HERMES_DELEGATE_UNRESERVED`.
    pub id: &'static str,
    /// Category the finding lands in, such as `runtime` or `proof`.
    pub category: &'static str,
    /// One sentence a reader can act on.
    pub description: &'static str,
}

impl RuleDescriptor {
    pub const fn new(id: &'static str, category: &'static str, description: &'static str) -> Self {
        Self { id, category, description }
    }
}

/// A project's own rules, as the engine sees them.
pub trait RulePack {
    /// Short name used in findings, such as `sidechannel`.
    fn name(&self) -> &'static str;

    /// The `RULES_API_VERSION` this pack was written against.
    fn api_version(&self) -> u32;

    /// Specification keys this pack owns, such as `fanout` or `workflow`.
    ///
    /// A key belongs to exactly one pack. The engine reads keys it owns itself
    /// and leaves the rest to the pack that claimed them.
    fn spec_keys(&self) -> &'static [&'static str];

    /// Rules this pack can emit.
    fn rules(&self) -> &'static [RuleDescriptor];
}

/// Why a pack could not be registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// The pack was written against a newer API than this build understands.
    ApiTooNew { pack: &'static str, version: u32 },
    /// Another pack already claimed the same specification key.
    DuplicateKey { key: &'static str, first: &'static str, second: &'static str },
    /// A pack declared no name, no keys or no rules.
    Empty { pack: &'static str, what: &'static str },
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApiTooNew { pack, version } => write!(
                f,
                "rule pack `{pack}` targets API version {version}, this build understands {RULES_API_VERSION}"
            ),
            Self::DuplicateKey { key, first, second } => write!(
                f,
                "specification key `{key}` is claimed by both `{first}` and `{second}`"
            ),
            Self::Empty { pack, what } => write!(f, "rule pack `{pack}` declares no {what}"),
        }
    }
}

impl std::error::Error for RegistryError {}

/// The packs a build carries.
#[derive(Default)]
pub struct Registry {
    packs: Vec<Box<dyn RulePack>>,
}

impl Registry {
    pub fn new() -> Self {
        Self { packs: Vec::new() }
    }

    /// Register a pack, refusing one that would make the boundary ambiguous.
    pub fn register(&mut self, pack: Box<dyn RulePack>) -> Result<(), RegistryError> {
        let name = pack.name();
        if name.is_empty() {
            return Err(RegistryError::Empty { pack: "", what: "name" });
        }
        if pack.api_version() > RULES_API_VERSION {
            return Err(RegistryError::ApiTooNew { pack: name, version: pack.api_version() });
        }
        if pack.spec_keys().is_empty() {
            return Err(RegistryError::Empty { pack: name, what: "specification keys" });
        }
        if pack.rules().is_empty() {
            return Err(RegistryError::Empty { pack: name, what: "rules" });
        }
        for key in pack.spec_keys() {
            if let Some(existing) = self.packs.iter().find(|p| p.spec_keys().contains(key)) {
                return Err(RegistryError::DuplicateKey {
                    key,
                    first: existing.name(),
                    second: name,
                });
            }
        }
        self.packs.push(pack);
        Ok(())
    }

    /// Packs in registration order.
    pub fn packs(&self) -> impl Iterator<Item = &Box<dyn RulePack>> {
        self.packs.iter()
    }

    /// Which pack owns a specification key, if any.
    pub fn owner_of(&self, key: &str) -> Option<&'static str> {
        self.packs.iter().find(|p| p.spec_keys().contains(&key)).map(|p| p.name())
    }

    /// Every rule identifier this build can emit.
    pub fn rule_ids(&self) -> Vec<&'static str> {
        self.packs.iter().flat_map(|p| p.rules().iter().map(|r| r.id)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pack {
        name: &'static str,
        version: u32,
        keys: &'static [&'static str],
        rules: &'static [RuleDescriptor],
    }

    impl RulePack for Pack {
        fn name(&self) -> &'static str {
            self.name
        }
        fn api_version(&self) -> u32 {
            self.version
        }
        fn spec_keys(&self) -> &'static [&'static str] {
            self.keys
        }
        fn rules(&self) -> &'static [RuleDescriptor] {
            self.rules
        }
    }

    const ONE: &[RuleDescriptor] = &[RuleDescriptor::new("A_ONE", "runtime", "The first rule.")];
    const TWO: &[RuleDescriptor] = &[RuleDescriptor::new("B_TWO", "runtime", "The second rule.")];

    fn pack(name: &'static str, keys: &'static [&'static str], rules: &'static [RuleDescriptor]) -> Box<dyn RulePack> {
        Box::new(Pack { name, version: RULES_API_VERSION, keys, rules })
    }

    #[test]
    fn registers_a_pack_and_reports_its_key() {
        let mut registry = Registry::new();
        registry.register(pack("sidechannel", &["fanout"], ONE)).unwrap();
        assert_eq!(registry.owner_of("fanout"), Some("sidechannel"));
        assert_eq!(registry.owner_of("architecture"), None);
        assert_eq!(registry.rule_ids(), vec!["A_ONE"]);
    }

    #[test]
    fn refuses_two_packs_that_claim_the_same_key() {
        let mut registry = Registry::new();
        registry.register(pack("first", &["workflow"], ONE)).unwrap();
        let err = registry.register(pack("second", &["workflow"], TWO)).unwrap_err();
        assert_eq!(
            err,
            RegistryError::DuplicateKey { key: "workflow", first: "first", second: "second" }
        );
        assert_eq!(registry.packs().count(), 1);
    }

    #[test]
    fn refuses_a_pack_from_a_newer_api() {
        let mut registry = Registry::new();
        let newer = Box::new(Pack {
            name: "future",
            version: RULES_API_VERSION + 1,
            keys: &["k"],
            rules: ONE,
        });
        assert!(matches!(registry.register(newer), Err(RegistryError::ApiTooNew { .. })));
    }

    #[test]
    fn refuses_an_empty_pack() {
        let mut registry = Registry::new();
        assert!(matches!(
            registry.register(pack("empty", &[], ONE)),
            Err(RegistryError::Empty { what: "specification keys", .. })
        ));
        assert!(matches!(
            registry.register(pack("empty", &["k"], &[])),
            Err(RegistryError::Empty { what: "rules", .. })
        ));
    }
}
