//! Shared SwiftPM target and manifest diagnostic types and path helpers (Layer 2: `utils`).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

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
pub struct DeclaredDep {
    pub name: String,
    pub package: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftTarget {
    pub name: String,
    pub dir: Option<String>,
    pub kind: SwiftTargetKind,
    pub declared_deps: Vec<DeclaredDep>,
    pub manifest_rel: String,
    pub line: usize,
    pub(crate) has_explicit_path: bool,
    pub(crate) is_remote_binary: bool,
    pub(crate) explicit_sources: Vec<String>,
    pub(crate) excluded_paths: Vec<String>,
    pub(crate) rep_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwiftManifestDiagKind {
    NonLiteralTargetName,
    NonLiteralTargetPath { target: String },
    PathEscapesRepo { target: String, raw_path: String },
    DuplicateTargetName { target: String, first_manifest: String, first_dir: String },
    UnresolvedTargetsExpr { ident: String },
    UnrecognizedTargetElement { expr: String },
    UnindexedLocalPackage { package_path: String },
    MalformedPackageCall,
    UnreadableManifest { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftManifestDiagnostic {
    pub manifest_rel: String,
    pub line: usize,
    pub kind: SwiftManifestDiagKind,
}

pub(crate) struct ParsedManifest {
    pub targets: Vec<SwiftTarget>,
    pub diagnostics: Vec<SwiftManifestDiagnostic>,
    pub remote_package_names: BTreeSet<String>,
    pub local_package_paths: Vec<(usize, String)>,
    pub manifest_dir: String,
}

/// SwiftPM mangles `-` and spaces in target names to `_` for Swift module imports (`c99name`).
pub fn swift_c99_name(name: &str) -> String {
    name.replace(['-', ' '], "_")
}

pub fn is_swift_manifest_filename(name: &str) -> bool {
    name == "Package.swift" || (name.starts_with("Package@swift-") && name.ends_with(".swift"))
}

pub fn has_swift_files(targets: &[PathBuf]) -> bool {
    targets
        .iter()
        .any(|p| p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("swift")))
}

pub(crate) fn manifest_dir_of(manifest_rel: &str) -> String {
    Path::new(manifest_rel)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default()
}

pub(crate) fn normalize_manifest_path(manifest_dir: &str, raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim().replace('\\', "/");
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return None;
    }
    let mut segs: Vec<String> = if manifest_dir.is_empty() {
        Vec::new()
    } else {
        manifest_dir.split('/').filter(|s| !s.is_empty()).map(String::from).collect()
    };
    for comp in Path::new(&trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                segs.pop()?;
            }
            Component::Normal(s) => segs.push(s.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(if segs.is_empty() { ".".into() } else { segs.join("/") })
}
