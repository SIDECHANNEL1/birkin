//! Source-extracted Lean 4 formal proof extractor and emitter for `proofs.data_relations`.

use crate::glob::{fnmatch, matches_any};
use crate::imports_parser::{detect_go_module, extract_imports_for_file};
use crate::project_models::{ProjectFinding, ProjectSpec};
use crate::proof_models::{DataRelationsProofSpec, DataRouteSpec, DataSourceSpec};
use crate::prove::lean::escape_lean_str;
use crate::prove::ui::{
    collect_reachable_ts_files, lean_str_list, lean_violations_list, rel_posix, CodeViolationFact,
};
use crate::sensors::collect_target_files;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredRouteFact {
    pub path: String,
    pub kind: String,
    pub required_sources: Vec<String>,
    pub require_auth_guard: bool,
    pub require_live_sync: bool,
    pub require_projector: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRouteFact {
    pub path: String,
    pub observed_sources: Vec<String>,
    pub has_auth_guard: bool,
    pub has_live_sync: bool,
    pub has_projector: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DataRelationsFacts {
    pub source_ids: Vec<String>,
    pub discovered_routes: Vec<String>,
    pub declared_routes: Vec<DeclaredRouteFact>,
    pub observed_routes: Vec<ObservedRouteFact>,
    pub frozen_state_hits: Vec<CodeViolationFact>,
    pub hardcoded_state_hits: Vec<CodeViolationFact>,
}

fn match_sources_from_imports(imports: &[String], sources: &[DataSourceSpec]) -> Vec<String> {
    let mut matched = BTreeSet::new();
    for src in sources {
        for imp in imports {
            if src
                .module_patterns
                .iter()
                .any(|pat| imp == pat || fnmatch(imp, pat))
            {
                matched.insert(src.id.clone());
                break;
            }
        }
    }
    matched.into_iter().collect()
}

/// Extract concrete route-to-data-source, guard, live-sync, and hardcoded-state facts.
pub fn extract_data_relations_facts(
    repo_root: &Path,
    spec: &ProjectSpec,
    dr: &DataRelationsProofSpec,
) -> (DataRelationsFacts, Vec<ProjectFinding>) {
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let targets = collect_target_files(&resolved_root, spec, None);
    let go_mod = detect_go_module(&resolved_root);

    let mut facts = DataRelationsFacts {
        source_ids: dr.sources.iter().map(|s| s.id.clone()).collect(),
        ..Default::default()
    };
    let mut findings = Vec::new();

    let mut rel_files: Vec<(String, PathBuf)> = targets
        .into_iter()
        .filter_map(|p| rel_posix(&p, &resolved_root).map(|r| (r, p)))
        .collect();
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut discovered_set: BTreeSet<String> = BTreeSet::new();
    for (rel, _) in &rel_files {
        let is_page = !dr.page_globs.is_empty() && matches_any(rel, &dr.page_globs);
        let is_api = !dr.api_globs.is_empty() && matches_any(rel, &dr.api_globs);
        if is_page || is_api {
            discovered_set.insert(rel.clone());
        }
    }
    facts.discovered_routes = discovered_set.iter().cloned().collect();

    let declared_map: BTreeMap<&str, &DataRouteSpec> =
        dr.routes.iter().map(|r| (r.path.as_str(), r)).collect();

    for dpath in &facts.discovered_routes {
        if !declared_map.contains_key(dpath.as_str()) {
            findings.push(ProjectFinding {
                rule: "PROOF_DATA_UNDECLARED_ROUTE".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(dpath.clone()),
                line: Some(1),
                message: format!(
                    "Discovered route '{dpath}' is not declared in proofs.data_relations.routes."
                ),
                remediation: format!(
                    "Declare '{dpath}' with its canonical sources, auth_guards, and live_sync contract in .birkin/config.yaml."
                ),
                details: BTreeMap::new(),
            });
        }
    }

    for r in &dr.routes {
        let require_auth = if r.kind == "api" && !r.public_endpoint {
            true
        } else {
            !r.auth_guards.is_empty()
        };
        facts.declared_routes.push(DeclaredRouteFact {
            path: r.path.clone(),
            kind: r.kind.clone(),
            required_sources: r.sources.clone(),
            require_auth_guard: require_auth,
            require_live_sync: r.live_sync,
            require_projector: !r.projector_patterns.is_empty(),
        });

        if !discovered_set.contains(&r.path) {
            findings.push(ProjectFinding {
                rule: "PROOF_DATA_MISSING_DECLARED_ROUTE".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(r.path.clone()),
                line: None,
                message: format!(
                    "Declared route '{}' in proofs.data_relations.routes does not exist on disk.",
                    r.path
                ),
                remediation: "Remove stale route declaration or restore the missing route file."
                    .into(),
                details: BTreeMap::new(),
            });
            continue;
        }

        let abs = resolved_root.join(&r.path);
        let route_content = fs::read_to_string(&abs).unwrap_or_default();
        let depth = if r.kind == "page" { 2 } else { 1 };
        let reachable = collect_reachable_ts_files(&r.path, &resolved_root, go_mod.as_deref(), depth);

        let mut raw_imports: Vec<String> = Vec::new();
        for (frel, _) in &reachable {
            let fabs = resolved_root.join(frel);
            for edge in extract_imports_for_file(&fabs, &resolved_root, go_mod.as_deref()) {
                raw_imports.push(edge.raw);
                if let Some(rp) = edge.resolved_path {
                    raw_imports.push(rp);
                }
            }
        }
        let observed_sources = match_sources_from_imports(&raw_imports, &dr.sources);

        for req_src in &r.sources {
            if !observed_sources.contains(req_src) {
                findings.push(ProjectFinding {
                    rule: "PROOF_DATA_SOURCE_UNBOUND".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(r.path.clone()),
                    line: Some(1),
                    message: format!(
                        "Route '{}' declares canonical source '{req_src}' but does not import any matching module.",
                        r.path
                    ),
                    remediation: format!(
                        "Bind '{}' to the canonical '{req_src}' data module instead of synthetic or hardcoded data.",
                        r.path
                    ),
                    details: BTreeMap::new(),
                });
            }
        }

        let has_auth_guard = if r.auth_guards.is_empty() {
            !require_auth
        } else {
            r.auth_guards.iter().any(|g| route_content.contains(g.as_str()))
        };
        if require_auth && !has_auth_guard {
            findings.push(ProjectFinding {
                rule: "PROOF_DATA_AUTH_GUARD_MISSING".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(r.path.clone()),
                line: Some(1),
                message: format!(
                    "Route '{}' is missing required auth guard ({:?}).",
                    r.path, r.auth_guards
                ),
                remediation: "Enforce fail-closed auth guard before reading or mutating state."
                    .into(),
                details: BTreeMap::new(),
            });
        }

        let has_live_sync = if !r.live_sync {
            true
        } else {
            dr.live_sync_markers.iter().any(|marker| {
                reachable.iter().any(|(_, txt)| txt.contains(marker.as_str()))
            })
        };
        if r.live_sync && !has_live_sync {
            findings.push(ProjectFinding {
                rule: "PROOF_DATA_LIVE_SYNC_MISSING".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(r.path.clone()),
                line: Some(1),
                message: format!(
                    "Page '{}' requires live_sync but does not wire any live-sync hook ({}).",
                    r.path,
                    dr.live_sync_markers.join(", ")
                ),
                remediation:
                    "Wire useLiveSync or useLiveRefresh so the view stays fresh on-demand.".into(),
                details: BTreeMap::new(),
            });
        }

        let has_projector = if r.projector_patterns.is_empty() {
            true
        } else {
            r.projector_patterns
                .iter()
                .all(|pat| route_content.contains(pat.as_str()))
        };
        if !r.projector_patterns.is_empty() && !has_projector {
            findings.push(ProjectFinding {
                rule: "PROOF_DATA_PROJECTOR_MISSING".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(r.path.clone()),
                line: Some(1),
                message: format!(
                    "Route '{}' is missing required safe projector(s) ({}).",
                    r.path,
                    r.projector_patterns.join(", ")
                ),
                remediation: "Project sensitive server rows before serializing to Client Components."
                    .into(),
                details: BTreeMap::new(),
            });
        }

        facts.observed_routes.push(ObservedRouteFact {
            path: r.path.clone(),
            observed_sources,
            has_auth_guard,
            has_live_sync,
            has_projector,
        });
    }

    if dr.forbid_frozen_initial_state && !dr.client_globs.is_empty() {
        let frozen_re =
            Regex::new(r"\buseState(?:<[^>]*>)?\(\s*initial[A-Z]").expect("valid frozen regex");
        for (rel, abs) in &rel_files {
            if !matches_any(rel, &dr.client_globs) || matches_any(rel, &dr.frozen_state_exemptions)
            {
                continue;
            }
            let Ok(content) = fs::read_to_string(abs) else {
                continue;
            };
            for (idx, line) in content.lines().enumerate() {
                if frozen_re.is_match(line) {
                    let line_num = idx + 1;
                    facts.frozen_state_hits.push(CodeViolationFact {
                        rule_id: "DATA_FROZEN_INITIAL_STATE".into(),
                        file_path: rel.clone(),
                        line_num,
                        detail: line.trim().chars().take(80).collect(),
                    });
                    findings.push(ProjectFinding {
                        rule: "PROOF_DATA_FROZEN_INITIAL_STATE".into(),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(rel.clone()),
                        line: Some(line_num),
                        message: format!(
                            "Frozen SSR snapshot `useState(initial...)` found in '{rel}:{line_num}'."
                        ),
                        remediation: "Use useLiveSync or derive state directly from live-refreshed props instead of freezing initial SSR props in useState.".into(),
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }

    for hp in &dr.forbid_hardcoded_patterns {
        let Ok(re) = Regex::new(&hp.pattern) else {
            findings.push(ProjectFinding {
                rule: "PROOF_DATA_INVALID_REGEX".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: None,
                line: None,
                message: format!(
                    "Invalid hardcoded-state regex in rule '{}': {}",
                    hp.id, hp.pattern
                ),
                remediation:
                    "Fix the regular expression in proofs.data_relations.forbid_hardcoded_patterns."
                        .into(),
                details: BTreeMap::new(),
            });
            continue;
        };
        for (rel, abs) in &rel_files {
            if !hp.globs.is_empty() && !matches_any(rel, &hp.globs) {
                continue;
            }
            let Ok(content) = fs::read_to_string(abs) else {
                continue;
            };
            for (idx, line) in content.lines().enumerate() {
                if re.is_match(line) {
                    let line_num = idx + 1;
                    facts.hardcoded_state_hits.push(CodeViolationFact {
                        rule_id: hp.id.clone(),
                        file_path: rel.clone(),
                        line_num,
                        detail: line.trim().chars().take(80).collect(),
                    });
                    findings.push(ProjectFinding {
                        rule: format!("PROOF_DATA_HARDCODED_STATE:{}", hp.id),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(rel.clone()),
                        line: Some(line_num),
                        message: if hp.message.is_empty() {
                            format!("Hardcoded state matched '{}' at '{rel}:{line_num}'.", hp.id)
                        } else {
                            format!("{} ({rel}:{line_num})", hp.message)
                        },
                        remediation:
                            "Derive this value dynamically from the canonical runtime source.".into(),
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }

    (facts, findings)
}

/// Emit Lean 4 definitions and kernel-checked theorems for data relations.
pub fn emit_data_relations_lean(
    facts: &DataRelationsFacts,
    out: &mut String,
    theorems: &mut Vec<String>,
) {
    out.push_str(&format!(
        "\ndef dataCanonicalSources : List String := {}\n",
        lean_str_list(&facts.source_ids)
    ));
    out.push_str(&format!(
        "def dataDiscoveredRoutes : List String := {}\n",
        lean_str_list(&facts.discovered_routes)
    ));

    let decls: Vec<String> = facts
        .declared_routes
        .iter()
        .map(|d| {
            format!(
                "{{ path := {}, kind := {}, requiredSources := {}, requireAuthGuard := {}, requireLiveSync := {}, requireProjector := {} }}",
                escape_lean_str(&d.path),
                escape_lean_str(&d.kind),
                lean_str_list(&d.required_sources),
                d.require_auth_guard,
                d.require_live_sync,
                d.require_projector,
            )
        })
        .collect();
    out.push_str(&format!(
        "def dataDeclaredRoutes : List DataRouteSpecFact := [{}]\n",
        decls.join(", ")
    ));

    let obs: Vec<String> = facts
        .observed_routes
        .iter()
        .map(|o| {
            format!(
                "{{ path := {}, observedSources := {}, hasAuthGuard := {}, hasLiveSync := {}, hasProjector := {} }}",
                escape_lean_str(&o.path),
                lean_str_list(&o.observed_sources),
                o.has_auth_guard,
                o.has_live_sync,
                o.has_projector,
            )
        })
        .collect();
    out.push_str(&format!(
        "def dataObservedRoutes : List DataObservedRouteFact := [{}]\n",
        obs.join(", ")
    ));

    out.push_str(
        "theorem data_all_discovered_routes_declared : ∀ p ∈ dataDiscoveredRoutes, ∃ d ∈ dataDeclaredRoutes, d.path = p :=\n  allDiscoveredRoutesDeclared_sound (by decide)\n",
    );
    theorems.push("BirkinProof.data_all_discovered_routes_declared".into());

    out.push_str(
        "theorem data_all_declared_routes_exist : ∀ d ∈ dataDeclaredRoutes, d.path ∈ dataDiscoveredRoutes :=\n  allDeclaredRoutesExist_sound (by decide)\n",
    );
    theorems.push("BirkinProof.data_all_declared_routes_exist".into());

    out.push_str(
        "theorem data_routes_sources_bound : ∀ d ∈ dataDeclaredRoutes, routeSourcesBound dataCanonicalSources dataObservedRoutes d = true :=\n  allRoutesSourcesBound_sound (by decide)\n",
    );
    theorems.push("BirkinProof.data_routes_sources_bound".into());

    out.push_str(
        "theorem data_routes_guards_and_sync_valid : ∀ d ∈ dataDeclaredRoutes, routeGuardsValid dataObservedRoutes d = true :=\n  allRoutesGuardsValid_sound (by decide)\n",
    );
    theorems.push("BirkinProof.data_routes_guards_and_sync_valid".into());

    out.push_str(&format!(
        "def dataFrozenStateHits : List CodeViolationFact := {}\n",
        lean_violations_list(&facts.frozen_state_hits)
    ));
    out.push_str(
        "theorem data_no_frozen_initial_state : dataFrozenStateHits = [] :=\n  noViolationsBool_sound (by decide)\n",
    );
    theorems.push("BirkinProof.data_no_frozen_initial_state".into());

    out.push_str(&format!(
        "def dataHardcodedStateHits : List CodeViolationFact := {}\n",
        lean_violations_list(&facts.hardcoded_state_hits)
    ));
    out.push_str(
        "theorem data_no_hardcoded_state : dataHardcodedStateHits = [] :=\n  noViolationsBool_sound (by decide)\n",
    );
    theorems.push("BirkinProof.data_no_hardcoded_state".into());
}
