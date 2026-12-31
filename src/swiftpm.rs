//! SwiftPM `Package.swift` target indexing, unified Swift lexical/import extraction,
//! and shared architecture vacuity finding builder (Layer 2: `utils`).

use crate::glob::CompiledGlobSet;
use crate::project_models::{ProjectFinding, ProjectSpec};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwiftTargetKind {
    Library,
    Executable,
    Test,
    Plugin,
    Macro,
    SystemLibrary,
    Binary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftTarget {
    pub name: String,
    pub dir: Option<String>,
    pub kind: SwiftTargetKind,
    pub declared_deps: Vec<String>,
    pub manifest_rel: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwiftManifestDiagKind {
    NonLiteralTargetName,
    NonLiteralTargetPath { target: String },
    PathEscapesRepo { target: String, raw_path: String },
    DuplicateTargetName { target: String, first_manifest: String, first_dir: String },
    UnresolvedTargetsExpr { ident: String },
    MalformedPackageCall,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftManifestDiagnostic {
    pub manifest_rel: String,
    pub line: usize,
    pub kind: SwiftManifestDiagKind,
}

#[derive(Debug, Clone, Default)]
pub struct SwiftPackageIndex {
    targets: Vec<SwiftTarget>,
    by_module: BTreeMap<String, usize>,
    diagnostics: Vec<SwiftManifestDiagnostic>,
}

impl SwiftPackageIndex {
    /// Parse a single `Package.swift` source string at repo-relative path `manifest_rel`.
    pub fn parse_manifest(_manifest_rel: &str, _source: &str) -> Self {
        Self::default()
    }

    /// Build merged index from pre-collected repository files.
    pub fn from_files(_resolved_root: &Path, _files: &[PathBuf]) -> Self {
        Self::default()
    }

    /// Walk `repo_root` deterministically for `Package.swift` manifests.
    pub fn discover(_repo_root: &Path, _excludes: &CompiledGlobSet) -> Self {
        Self::default()
    }

    /// Resolve a Swift module name (first segment of `import Foo.Bar`) to its repo-relative target directory.
    pub fn module_dir(&self, module: &str) -> Option<&str> {
        self.by_module
            .get(module)
            .and_then(|&idx| self.targets.get(idx))
            .and_then(|t| t.dir.as_deref())
    }

    /// Resolve a raw written import (`"Foo"` or `"Foo.Bar"`) to its repo-relative target directory.
    pub fn resolve_raw_import(&self, raw: &str) -> Option<String> {
        let root_mod = raw.split('.').next()?.trim();
        self.module_dir(root_mod).map(str::to_owned)
    }

    pub fn targets(&self) -> &[SwiftTarget] {
        &self.targets
    }

    pub fn diagnostics(&self) -> &[SwiftManifestDiagnostic] {
        &self.diagnostics
    }

    /// Convert manifest ambiguity diagnostics into `ProjectFinding`s (`rule`, `category`).
    pub fn ambiguity_findings(&self, _rule: &str, _category: &str) -> Vec<ProjectFinding> {
        Vec::new()
    }
}

/// Extract unresolved `(line, raw_module_path)` pairs from `.swift` source text.
pub fn parse_swift_raw_imports(_text: &str) -> Vec<(usize, String)> {
    Vec::new()
}

/// Shared builder for `PROOF_ARCH_NO_EDGES` keeping `deterministic.rs` and `prove/mod.rs` under 600 lines.
pub fn maybe_arch_no_edges_finding(
    _spec: &ProjectSpec,
    _layered_code_files: usize,
    _resolved_layer_edges: usize,
    _total_import_edges: usize,
    _category: &str,
) -> Option<ProjectFinding> {
    None
}
