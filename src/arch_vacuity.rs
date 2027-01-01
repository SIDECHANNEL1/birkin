//! Language-agnostic architecture layer/forbidden-import matching and vacuity guard
//! shared by `birkin check` and `birkin prove` (Layer 2: `utils`, imports core + models only).

use crate::glob::CompiledGlobSet;
use crate::project_models::{ForbiddenImportRule, LayerSpec, ProjectFinding, ProjectSpec};
use serde_json::json;
use std::collections::BTreeMap;

/// Precompiled architecture layers and forbidden-import rules.
pub struct CompiledArchRules<'a> {
    pub layers: Vec<(&'a LayerSpec, CompiledGlobSet)>,
    pub forbidden: Vec<(&'a ForbiddenImportRule, CompiledGlobSet, CompiledGlobSet)>,
}

/// Output of evaluating one file's extracted import edges against `CompiledArchRules`.
#[derive(Default)]
pub struct FileArchEval {
    pub layer_edges: Vec<(String, String)>,
    pub cross_layer_edges: usize,
    pub scoped_imports: Vec<(String, String, Option<String>)>,
    pub findings: Vec<ProjectFinding>,
}

/// Formatting/rule-naming policy for `eval_file_edges` (`check` vs `prove`).
#[derive(Clone, Copy)]
pub struct ArchEvalStyle {
    pub category: &'static str,
    pub layer_rule: &'static str,
    pub forbidden_prefix: &'static str,
    pub include_details: bool,
}

impl<'a> CompiledArchRules<'a> {
    /// Compile all `architecture.layers` and `forbidden_imports` with directory-root matching.
    pub fn new(spec: &'a ProjectSpec) -> Self {
        Self {
            layers: spec
                .architecture
                .layers
                .iter()
                .map(|l| (l, CompiledGlobSet::for_layer_paths(&l.paths)))
                .collect(),
            forbidden: spec
                .architecture
                .forbidden_imports
                .iter()
                .map(|r| {
                    (
                        r,
                        CompiledGlobSet::new(&r.from_globs),
                        CompiledGlobSet::for_layer_paths(&r.forbid_patterns),
                    )
                })
                .collect(),
        }
    }

    pub fn is_active(&self) -> bool {
        !self.layers.is_empty() || !self.forbidden.is_empty()
    }

    pub fn layer_for_path(&self, rel: &str) -> Option<&'a LayerSpec> {
        self.layers
            .iter()
            .find(|(_, set)| set.is_match(rel))
            .map(|(l, _)| *l)
    }

    pub fn matching_forbidden_for_path(
        &self,
        rel: &str,
    ) -> Vec<(&'a ForbiddenImportRule, &CompiledGlobSet)> {
        self.forbidden
            .iter()
            .filter(|(_, from_set, _)| from_set.is_match(rel))
            .map(|(rule, _, forbid_set)| (*rule, forbid_set))
            .collect()
    }

    /// Evaluate `(line, raw, resolved_path)` edges for `rel`, returning layer edges,
    /// cross-layer edge count, scoped import facts, and violation findings.
    pub fn eval_file_edges<'b, I>(
        &self,
        rel: &str,
        src_layer: Option<&'a LayerSpec>,
        matching_forbidden: &[(&'a ForbiddenImportRule, &CompiledGlobSet)],
        edges: I,
        style: ArchEvalStyle,
    ) -> FileArchEval
    where
        I: IntoIterator<Item = (usize, &'b str, Option<&'b str>)>,
    {
        let mut out = FileArchEval::default();
        for (line, raw, resolved_dst) in edges {
            if let (Some(sl), Some(dst)) = (src_layer, resolved_dst) {
                if let Some(dl) = self.layer_for_path(dst) {
                    out.layer_edges.push((sl.name.clone(), dl.name.clone()));
                    if dl.name != sl.name {
                        out.cross_layer_edges += 1;
                        if !sl.allowed_dependencies.iter().any(|a| a == &dl.name) {
                            let allowed = if sl.allowed_dependencies.is_empty() {
                                "none".to_string()
                            } else {
                                sl.allowed_dependencies.join(", ")
                            };
                            let rem = if sl.remediation.is_empty() {
                                if style.include_details {
                                    format!(
                                        "Layer '{}' may only depend on: {allowed}. Move shared types to a lower layer.",
                                        sl.name
                                    )
                                } else {
                                    format!("Remove disallowed cross-layer import from '{}'.", sl.name)
                                }
                            } else {
                                sl.remediation.clone()
                            };
                            let mut details = BTreeMap::new();
                            if style.include_details {
                                details.insert("source_layer".into(), json!(sl.name));
                                details.insert("target_layer".into(), json!(dl.name));
                                details.insert("target_file".into(), json!(dst));
                                details.insert("import".into(), json!(raw));
                            }
                            out.findings.push(ProjectFinding {
                                rule: style.layer_rule.to_string(),
                                category: style.category.to_string(),
                                severity: "error".into(),
                                file: Some(rel.to_string()),
                                line: Some(line),
                                message: format!(
                                    "Layer '{}' ({rel}) imports layer '{}' ({dst}) via `{raw}`.",
                                    sl.name, dl.name
                                ),
                                remediation: rem,
                                details,
                            });
                        }
                    }
                }
            }

            for (frule, forbid_set) in matching_forbidden {
                out.scoped_imports.push((
                    frule.id.clone(),
                    raw.to_string(),
                    resolved_dst.map(str::to_string),
                ));
                let hit =
                    forbid_set.is_match(raw) || resolved_dst.is_some_and(|rp| forbid_set.is_match(rp));
                if hit {
                    let mut details = BTreeMap::new();
                    if style.include_details {
                        details.insert("rule_id".into(), json!(frule.id));
                        details.insert("import".into(), json!(raw));
                    }
                    out.findings.push(ProjectFinding {
                        rule: format!("{}{}", style.forbidden_prefix, frule.id),
                        category: style.category.to_string(),
                        severity: "error".into(),
                        file: Some(rel.to_string()),
                        line: Some(line),
                        message: format!("{} (found import `{raw}`)", frule.message),
                        remediation: frule.remediation.clone(),
                        details,
                    });
                }
            }
        }
        out
    }
}

/// Shared fail-closed vacuity guard (`PROOF_ARCH_NO_EDGES`) used by both `check` and `prove`.
///
/// Fails closed when:
/// - `n_layers >= 2` and (`layered_code_files == 0` or `cross_layer_edges == 0`, or `forbidden_imports` matched 0 files),
/// - `n_layers == 1` and (`layered_code_files == 0`, no `forbidden_imports`, `forbidden_from_files == 0`, or `scoped_import_facts == 0`), or
/// - `n_layers == 0` with `forbidden_imports` declared and (`forbidden_from_files == 0` or `scoped_import_facts == 0`).
pub fn maybe_arch_no_edges_finding(
    spec: &ProjectSpec,
    layered_code_files: usize,
    cross_layer_edges: usize,
    forbidden_from_files: usize,
    scoped_import_facts: usize,
    total_import_edges: usize,
    category: &str,
) -> Option<ProjectFinding> {
    let n_layers = spec.architecture.layers.len();
    let n_forbidden = spec.architecture.forbidden_imports.len();
    if n_layers == 0 && n_forbidden == 0 {
        return None;
    }
    let has_forbidden = n_forbidden > 0;
    let vacuous = if n_layers >= 2 {
        layered_code_files == 0
            || cross_layer_edges == 0
            || (has_forbidden && forbidden_from_files == 0)
    } else if n_layers == 1 {
        layered_code_files == 0
            || !has_forbidden
            || forbidden_from_files == 0
            || scoped_import_facts == 0
    } else {
        forbidden_from_files == 0 || scoped_import_facts == 0
    };
    if !vacuous {
        return None;
    }
    let langs = if spec.project.languages.is_empty() {
        "none".to_string()
    } else {
        spec.project.languages.join(", ")
    };
    let message = if n_layers > 0 {
        format!(
            "Declared architecture.layers ({n_layers} layers) resolved {cross_layer_edges} cross-layer edge(s) across {layered_code_files} layered code file(s) ({total_import_edges} total import edges; {forbidden_from_files} forbidden-scoped files; {scoped_import_facts} scoped forbidden-import facts; languages: {langs})."
        )
    } else {
        format!(
            "Declared architecture.forbidden_imports ({n_forbidden} rule(s)) matched {forbidden_from_files} file(s) and extracted {scoped_import_facts} scoped import fact(s) ({total_import_edges} total import edges; languages: {langs})."
        )
    };
    Some(ProjectFinding {
        rule: "PROOF_ARCH_NO_EDGES".into(),
        category: category.into(),
        severity: "error".into(),
        file: None,
        line: None,
        message,
        remediation: "Check that architecture.layers[].paths and forbidden_imports[].from_globs match source files, ensure package manifests (Package.swift, go.mod, Cargo.toml, etc.) are present so cross-layer imports resolve, or declare active forbidden_imports if using a single flat layer.".into(),
        details: BTreeMap::from([
            ("layers".into(), json!(n_layers)),
            ("layered_code_files".into(), json!(layered_code_files)),
            ("cross_layer_edges".into(), json!(cross_layer_edges)),
            ("resolved_layer_edges".into(), json!(cross_layer_edges)),
            ("forbidden_from_files".into(), json!(forbidden_from_files)),
            ("scoped_import_facts".into(), json!(scoped_import_facts)),
            ("total_import_edges".into(), json!(total_import_edges)),
            ("languages".into(), json!(spec.project.languages)),
        ]),
    })
}
