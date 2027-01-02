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
                        CompiledGlobSet::for_forbid_patterns(&r.forbid_patterns),
                    )
                })
                .collect(),
        }
    }

    pub fn is_active(&self) -> bool {
        !self.layers.is_empty() || !self.forbidden.is_empty()
    }

    pub fn layer_index_for_path(&self, rel: &str) -> Option<(usize, &'a LayerSpec)> {
        self.layers
            .iter()
            .enumerate()
            .find(|(_, (_, set))| set.is_match(rel))
            .map(|(idx, (l, _))| (idx, *l))
    }

    pub fn layer_for_path(&self, rel: &str) -> Option<&'a LayerSpec> {
        self.layer_index_for_path(rel).map(|(_, l)| l)
    }

    pub fn matching_forbidden_indices_for_path(
        &self,
        rel: &str,
    ) -> Vec<(usize, &'a ForbiddenImportRule, &CompiledGlobSet)> {
        self.forbidden
            .iter()
            .enumerate()
            .filter(|(_, (_, from_set, _))| from_set.is_match(rel))
            .map(|(idx, (rule, _, forbid_set))| (idx, *rule, forbid_set))
            .collect()
    }

    pub fn matching_forbidden_for_path(
        &self,
        rel: &str,
    ) -> Vec<(&'a ForbiddenImportRule, &CompiledGlobSet)> {
        self.matching_forbidden_indices_for_path(rel)
            .into_iter()
            .map(|(_, rule, forbid_set)| (rule, forbid_set))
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

/// Per-scan architectural coverage counts passed to `maybe_arch_no_edges_finding`.
pub struct ArchVacuityCounts<'a> {
    pub layered_code_files: usize,
    pub cross_layer_edges: usize,
    pub forbidden_from_files: usize,
    pub scoped_import_facts: usize,
    pub total_import_edges: usize,
    pub layer_file_counts: &'a [usize],
    pub forbidden_file_counts: &'a [usize],
    pub checked_files: &'a [String],
}

/// Shared fail-closed vacuity guard (`PROOF_ARCH_NO_EDGES`) used by both `check` and `prove`.
///
/// Fails closed when any declared layer or `forbidden_imports` rule matches 0 files, or when:
/// - `n_layers >= 2` and (`layered_code_files == 0` or `cross_layer_edges == 0`, or `forbidden_imports` matched 0 files),
/// - `n_layers == 1` and (`layered_code_files == 0`, no `forbidden_imports`, `forbidden_from_files == 0`, or `scoped_import_facts == 0`), or
/// - `n_layers == 0` with `forbidden_imports` declared and (`forbidden_from_files == 0` or `scoped_import_facts == 0`).
pub fn maybe_arch_no_edges_finding(
    spec: &ProjectSpec,
    counts: &ArchVacuityCounts<'_>,
    category: &str,
) -> Option<ProjectFinding> {
    let n_layers = spec.architecture.layers.len();
    let n_forbidden = spec.architecture.forbidden_imports.len();
    if n_layers == 0 && n_forbidden == 0 {
        return None;
    }
    let swift_files: Vec<&str> = if !spec.swift_enabled() {
        counts
            .checked_files
            .iter()
            .map(String::as_str)
            .filter(|rel| rel.to_ascii_lowercase().ends_with(".swift"))
            .collect()
    } else {
        Vec::new()
    };
    let swift_covered_layers: Vec<bool> = spec
        .architecture
        .layers
        .iter()
        .enumerate()
        .map(|(i, l)| {
            !swift_files.is_empty()
                && counts.layer_file_counts.get(i).copied().unwrap_or(0) == 0
                && {
                    let set = CompiledGlobSet::for_layer_paths(&l.paths);
                    swift_files.iter().any(|rel| set.is_match(rel))
                }
        })
        .collect();
    let swift_covered_forbidden: Vec<bool> = spec
        .architecture
        .forbidden_imports
        .iter()
        .enumerate()
        .map(|(i, r)| {
            !swift_files.is_empty()
                && counts.forbidden_file_counts.get(i).copied().unwrap_or(0) == 0
                && {
                    let set = CompiledGlobSet::new(&r.from_globs);
                    swift_files.iter().any(|rel| set.is_match(rel))
                }
        })
        .collect();
    let active_layers = swift_covered_layers.iter().filter(|&&c| !c).count();
    let active_forbidden = swift_covered_forbidden.iter().filter(|&&c| !c).count();
    if active_layers == 0 && active_forbidden == 0 {
        return None;
    }
    let dead_layers: Vec<&str> = spec
        .architecture
        .layers
        .iter()
        .enumerate()
        .filter(|(i, _)| !swift_covered_layers[*i] && counts.layer_file_counts.get(*i).copied().unwrap_or(0) == 0)
        .map(|(_, l)| l.name.as_str())
        .collect();
    let dead_forbidden: Vec<&str> = spec
        .architecture
        .forbidden_imports
        .iter()
        .enumerate()
        .filter(|(i, _)| !swift_covered_forbidden[*i] && counts.forbidden_file_counts.get(*i).copied().unwrap_or(0) == 0)
        .map(|(_, r)| r.id.as_str())
        .collect();
    let has_forbidden = active_forbidden > 0;
    let base_vacuous = if active_layers >= 2 {
        counts.layered_code_files == 0
            || counts.cross_layer_edges == 0
            || (has_forbidden && counts.forbidden_from_files == 0)
    } else if active_layers == 1 {
        counts.layered_code_files == 0
            || !has_forbidden
            || counts.forbidden_from_files == 0
            || counts.scoped_import_facts == 0
    } else {
        counts.forbidden_from_files == 0 || counts.scoped_import_facts == 0
    };
    if !base_vacuous && dead_layers.is_empty() && dead_forbidden.is_empty() {
        return None;
    }
    let langs = if spec.project.languages.is_empty() {
        "none".to_string()
    } else {
        spec.project.languages.join(", ")
    };
    let mut extra_dead = String::new();
    if !dead_layers.is_empty() {
        extra_dead.push_str(&format!(" Dead layers (0 matched files): [{}].", dead_layers.join(", ")));
    }
    if !dead_forbidden.is_empty() {
        extra_dead.push_str(&format!(" Dead forbidden_imports rules (0 matched files): [{}].", dead_forbidden.join(", ")));
    }
    let message = if n_layers > 0 {
        format!(
            "Declared architecture.layers ({n_layers} layers) resolved {} cross-layer edge(s) across {} layered code file(s) ({} total import edges; {} forbidden-scoped files; {} scoped forbidden-import facts; languages: {langs}).{extra_dead}",
            counts.cross_layer_edges, counts.layered_code_files, counts.total_import_edges, counts.forbidden_from_files, counts.scoped_import_facts
        )
    } else {
        format!(
            "Declared architecture.forbidden_imports ({n_forbidden} rule(s)) matched {} file(s) and extracted {} scoped import fact(s) ({} total import edges; languages: {langs}).{extra_dead}",
            counts.forbidden_from_files, counts.scoped_import_facts, counts.total_import_edges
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
            ("layered_code_files".into(), json!(counts.layered_code_files)),
            ("cross_layer_edges".into(), json!(counts.cross_layer_edges)),
            ("resolved_layer_edges".into(), json!(counts.cross_layer_edges)),
            ("forbidden_from_files".into(), json!(counts.forbidden_from_files)),
            ("scoped_import_facts".into(), json!(counts.scoped_import_facts)),
            ("total_import_edges".into(), json!(counts.total_import_edges)),
            ("dead_layers".into(), json!(dead_layers)),
            ("dead_forbidden_rules".into(), json!(dead_forbidden)),
            ("languages".into(), json!(spec.project.languages)),
        ]),
    })
}
