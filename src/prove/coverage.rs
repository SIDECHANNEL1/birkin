//! Strict parser and per-theorem axiom-gate resolver for `spec-coverage.yaml`.

use crate::project_models::ProjectFinding;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

pub const STANDARD_AXIOMS: &[&str] = &["propext", "Classical.choice", "Quot.sound"];
pub const COVERAGE_FILENAME: &str = "spec-coverage.yaml";

pub fn is_standard_axiom(axiom: &str) -> bool {
    STANDARD_AXIOMS.contains(&axiom)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceStatus {
    Proven,
    Assumed,
    Unproven,
    NoTheorem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceCoverage {
    pub name: String,
    #[serde(default)]
    pub lean_module: Option<String>,
    #[serde(default)]
    pub rust_counterpart: Option<String>,
    pub status: SurfaceStatus,
    #[serde(default)]
    pub axioms: Vec<String>,
    #[serde(default)]
    pub theorems: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub oracle_diff: Option<String>,
    #[serde(default)]
    pub theorems_audited: Option<usize>,
    #[serde(default)]
    pub last_checked: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

impl SurfaceCoverage {
    pub fn has_valid_reason(&self) -> bool {
        self.reason.as_deref().is_some_and(|r| !r.trim().is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecCoverage {
    #[serde(default)]
    pub sync_commit: Option<String>,
    #[serde(default)]
    pub toolchain: Option<String>,
    pub allowed_axioms: Vec<String>,
    pub surfaces: Vec<SurfaceCoverage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageLoad {
    Absent,
    Loaded(SpecCoverage),
    Invalid(String),
}

/// Load and strictly parse `<project_dir>/spec-coverage.yaml`.
/// Returns `CoverageLoad::Absent` when the file does not exist, and
/// `CoverageLoad::Invalid` on I/O, syntax, or unknown-field errors.
pub fn load_spec_coverage(project_dir: &Path) -> CoverageLoad {
    let path = project_dir.join(COVERAGE_FILENAME);
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return CoverageLoad::Absent,
        Err(err) => {
            return CoverageLoad::Invalid(format!("Failed reading {}: {err}", path.display()));
        }
    };
    parse_spec_coverage(&raw, &path)
}

pub fn parse_spec_coverage(raw: &str, path: &Path) -> CoverageLoad {
    match serde_yaml::from_str::<SpecCoverage>(raw) {
        Ok(cov) => CoverageLoad::Loaded(cov),
        Err(err) => CoverageLoad::Invalid(format!("Failed parsing {}: {err}", path.display())),
    }
}

fn coverage_finding(rule: &str, message: String, remediation: &str) -> ProjectFinding {
    ProjectFinding {
        rule: rule.into(),
        category: "proof".into(),
        severity: "error".into(),
        file: Some(COVERAGE_FILENAME.into()),
        line: None,
        message,
        remediation: remediation.into(),
        details: BTreeMap::new(),
    }
}

/// Validate `spec-coverage.yaml` invariants and resolve each audited theorem to
/// its own surface's allowed axiom set.
///
/// Enforced invariants (all fail closed):
/// - Every `assumed` surface carries a non-empty `reason`.
/// - Non-`assumed` surfaces may not declare non-standard axioms.
/// - A `no_theorem` surface may not list any theorems (and if `theorems_audited`
///   is set, it must be `0`).
/// - When `theorems_audited` is specified on a surface, it must equal the
///   number of audited theorems listed for that surface.
/// - Every entry in `allowed_axioms` beyond `STANDARD_AXIOMS` is claimed by at
///   least one valid `assumed` surface.
/// - Every theorem in `expected` resolves to exactly one surface (neither
///   unclaimed nor claimed by multiple surfaces).
/// - Each theorem's allowed axiom set is scoped to its own surface only.
pub fn resolve_theorem_axioms(
    coverage: &SpecCoverage,
    expected: &[String],
    findings: &mut Vec<ProjectFinding>,
) -> BTreeMap<String, BTreeSet<String>> {
    let expected_set: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    let mut claimed_by_assumed: BTreeSet<&str> = BTreeSet::new();
    let mut theorem_owners: BTreeMap<&str, Vec<&SurfaceCoverage>> = BTreeMap::new();

    for surface in &coverage.surfaces {
        if surface.status == SurfaceStatus::Assumed {
            if surface.has_valid_reason() {
                for ax in &surface.axioms {
                    claimed_by_assumed.insert(ax.as_str());
                }
            } else {
                findings.push(coverage_finding(
                    "PROOF_COVERAGE_ASSUMED_NO_REASON",
                    format!(
                        "Surface '{}' has status 'assumed' without a non-empty 'reason'.",
                        surface.name
                    ),
                    "Add a non-empty 'reason' explaining why this surface assumes extra axioms, or prove it and set status to 'proven'.",
                ));
            }
        } else {
            for ax in &surface.axioms {
                if !is_standard_axiom(ax) {
                    findings.push(coverage_finding(
                        "PROOF_COVERAGE_NONSTANDARD_UNASSUMED",
                        format!(
                            "Surface '{}' declares non-standard axiom '{ax}' without status 'assumed'.",
                            surface.name
                        ),
                        "Mark the surface 'assumed' with a non-empty 'reason', or remove the non-standard axiom.",
                    ));
                }
            }
        }

        if surface.status == SurfaceStatus::NoTheorem {
            if !surface.theorems.is_empty() {
                let listed: Vec<&str> = surface.theorems.iter().map(String::as_str).collect();
                findings.push(coverage_finding(
                    "PROOF_COVERAGE_NO_THEOREM_HAS_THEOREMS",
                    format!(
                        "Surface '{}' has status 'no_theorem' but lists theorem(s): [{}].",
                        surface.name,
                        listed.join(", ")
                    ),
                    "Remove entries from surfaces[].theorems or change status from 'no_theorem' to 'proven', 'assumed', or 'unproven'.",
                ));
            }
            if let Some(declared) = surface.theorems_audited {
                if declared != 0 {
                    findings.push(coverage_finding(
                        "PROOF_COVERAGE_THEOREM_COUNT_MISMATCH",
                        format!(
                            "Surface '{}' has status 'no_theorem' but declares theorems_audited={declared} (expected 0).",
                            surface.name
                        ),
                        "Set theorems_audited to 0 for 'no_theorem' surfaces or change the surface status.",
                    ));
                }
            }
            continue;
        }

        let mut seen_in_surface: BTreeSet<&str> = BTreeSet::new();
        for thm in &surface.theorems {
            let name = thm.trim();
            if name.is_empty() {
                findings.push(coverage_finding(
                    "PROOF_COVERAGE_EMPTY_THEOREM",
                    format!("Surface '{}' lists an empty theorem name.", surface.name),
                    "Remove empty entries from surfaces[].theorems.",
                ));
                continue;
            }
            if seen_in_surface.insert(name) {
                theorem_owners.entry(name).or_default().push(surface);
            } else {
                findings.push(coverage_finding(
                    "PROOF_COVERAGE_DUPLICATE_THEOREM",
                    format!(
                        "Theorem '{name}' is listed more than once in surface '{}'.",
                        surface.name
                    ),
                    "List each theorem once under its owning surface.",
                ));
            }
        }

        if let Some(declared) = surface.theorems_audited {
            let actual_audited = seen_in_surface
                .iter()
                .filter(|thm| expected_set.contains(*thm))
                .count();
            if declared != actual_audited {
                findings.push(coverage_finding(
                    "PROOF_COVERAGE_THEOREM_COUNT_MISMATCH",
                    format!(
                        "Surface '{}' declares theorems_audited={declared}, but {actual_audited} of its listed theorem(s) are audited.",
                        surface.name
                    ),
                    "Update surfaces[].theorems_audited to match the number of audited theorems for this surface.",
                ));
            }
        }
    }

    for ax in &coverage.allowed_axioms {
        if !is_standard_axiom(ax) && !claimed_by_assumed.contains(ax.as_str()) {
            findings.push(coverage_finding(
                "PROOF_COVERAGE_UNCLAIMED_AXIOM",
                format!(
                    "Axiom '{ax}' in allowed_axioms is beyond the standard set and is not claimed by any 'assumed' surface."
                ),
                "Remove the unclaimed axiom from allowed_axioms or claim it on an 'assumed' surface with a non-empty reason.",
            ));
        }
    }

    for (thm, owners) in &theorem_owners {
        if owners.len() > 1 {
            let names: Vec<&str> = owners.iter().map(|s| s.name.as_str()).collect();
            findings.push(coverage_finding(
                "PROOF_COVERAGE_DUPLICATE_THEOREM",
                format!(
                    "Theorem '{thm}' is claimed by multiple surfaces: [{}].",
                    names.join(", ")
                ),
                "Assign each theorem to exactly one surface in spec-coverage.yaml.",
            ));
        }
    }

    let standard_base: BTreeSet<String> = coverage
        .allowed_axioms
        .iter()
        .filter(|ax| is_standard_axiom(ax))
        .cloned()
        .collect();
    let standard_all: BTreeSet<String> = STANDARD_AXIOMS.iter().map(|s| (*s).to_string()).collect();

    let mut per_theorem: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for thm in expected {
        match theorem_owners.get(thm.as_str()).map(Vec::as_slice) {
            None | Some([]) => {
                findings.push(coverage_finding(
                    "PROOF_COVERAGE_UNCLAIMED_THEOREM",
                    format!(
                        "Audited theorem '{thm}' is not claimed by any surface in spec-coverage.yaml."
                    ),
                    "Add the theorem to its owning surface's 'theorems' list in spec-coverage.yaml.",
                ));
                per_theorem.insert(thm.clone(), standard_all.clone());
            }
            Some([surface]) => {
                let mut allowed = standard_base.clone();
                if surface.status == SurfaceStatus::Assumed && surface.has_valid_reason() {
                    allowed.extend(surface.axioms.iter().cloned());
                }
                per_theorem.insert(thm.clone(), allowed);
            }
            Some(_) => {
                per_theorem.insert(thm.clone(), standard_base.clone());
            }
        }
    }

    per_theorem
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn parse_ok(yaml: &str) -> SpecCoverage {
        match parse_spec_coverage(yaml, Path::new(COVERAGE_FILENAME)) {
            CoverageLoad::Loaded(cov) => cov,
            other => panic!("expected Loaded coverage, got {other:?}"),
        }
    }

    #[test]
    fn assumed_surface_axiom_does_not_relax_proven_surface() {
        let cov = parse_ok(
            "allowed_axioms: [propext, Classical.choice, Quot.sound, customAx]
surfaces:
  - name: AssumedSurf
    status: assumed
    reason: External FFI model assumption
    axioms: [customAx]
    theorems: [Pkg.assumed_thm]
  - name: ProvenSurf
    status: proven
    axioms: [propext]
    theorems: [Pkg.proven_thm]
",
        );
        let expected = vec!["Pkg.assumed_thm".into(), "Pkg.proven_thm".into()];
        let mut findings = Vec::new();
        let resolved = resolve_theorem_axioms(&cov, &expected, &mut findings);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
        assert!(resolved["Pkg.assumed_thm"].contains("customAx"));
        assert!(resolved["Pkg.assumed_thm"].contains("propext"));
        assert!(resolved["Pkg.proven_thm"].contains("propext"));
        assert!(!resolved["Pkg.proven_thm"].contains("customAx"));
    }

    #[test]
    fn unclaimed_allowed_axiom_fails_and_names_axiom() {
        let cov = parse_ok(
            "allowed_axioms: [propext, Classical.choice, Quot.sound, sneakyAx]
surfaces:
  - name: ProvenSurf
    status: proven
    axioms: [propext]
    theorems: [Pkg.proven_thm]
",
        );
        let expected = vec!["Pkg.proven_thm".into()];
        let mut findings = Vec::new();
        let resolved = resolve_theorem_axioms(&cov, &expected, &mut findings);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "PROOF_COVERAGE_UNCLAIMED_AXIOM" && f.message.contains("sneakyAx")),
            "expected unclaimed axiom finding naming sneakyAx, got {findings:?}"
        );
        assert!(!resolved["Pkg.proven_thm"].contains("sneakyAx"));
    }

    #[test]
    fn assumed_surface_with_empty_or_missing_reason_fails() {
        for yaml in [
            "allowed_axioms: [propext]
surfaces:
  - name: BlankReason
    status: assumed
    reason: \"   \"
    axioms: [customAx]
    theorems: [Pkg.t]
",
            "allowed_axioms: [propext]
surfaces:
  - name: MissingReason
    status: assumed
    axioms: [customAx]
    theorems: [Pkg.t]
",
        ] {
            let cov = parse_ok(yaml);
            let expected = vec!["Pkg.t".into()];
            let mut findings = Vec::new();
            let resolved = resolve_theorem_axioms(&cov, &expected, &mut findings);
            assert!(
                findings.iter().any(|f| f.rule == "PROOF_COVERAGE_ASSUMED_NO_REASON"),
                "expected missing/empty reason finding, got {findings:?}"
            );
            assert!(!resolved["Pkg.t"].contains("customAx"));
        }
    }

    #[test]
    fn unclaimed_theorem_fails_and_names_theorem() {
        let cov = parse_ok(
            "allowed_axioms: [propext]
surfaces:
  - name: OnlySurf
    status: proven
    axioms: [propext]
    theorems: [Pkg.listed]
",
        );
        let expected = vec!["Pkg.listed".into(), "Pkg.orphan".into()];
        let mut findings = Vec::new();
        resolve_theorem_axioms(&cov, &expected, &mut findings);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "PROOF_COVERAGE_UNCLAIMED_THEOREM" && f.message.contains("Pkg.orphan")),
            "expected unclaimed theorem finding naming Pkg.orphan, got {findings:?}"
        );
    }

    #[test]
    fn duplicate_theorem_across_surfaces_fails_closed() {
        let cov = parse_ok(
            "allowed_axioms: [propext]
surfaces:
  - name: SurfA
    status: proven
    axioms: [propext]
    theorems: [Pkg.dup]
  - name: SurfB
    status: assumed
    reason: Conflicting claim
    axioms: [customAx]
    theorems: [Pkg.dup]
",
        );
        let expected = vec!["Pkg.dup".into()];
        let mut findings = Vec::new();
        let resolved = resolve_theorem_axioms(&cov, &expected, &mut findings);
        assert!(
            findings.iter().any(|f| {
                f.rule == "PROOF_COVERAGE_DUPLICATE_THEOREM"
                    && f.message.contains("Pkg.dup")
                    && f.message.contains("SurfA")
                    && f.message.contains("SurfB")
            }),
            "expected duplicate theorem finding, got {findings:?}"
        );
        assert!(!resolved["Pkg.dup"].contains("customAx"));
    }

    #[test]
    fn missing_coverage_file_returns_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_spec_coverage(dir.path()), CoverageLoad::Absent);
    }

    #[test]
    fn unknown_key_in_coverage_file_fails_closed() {
        let top_unknown = "allowed_axioms: [propext]
mystery_top_key: true
surfaces: []
";
        match parse_spec_coverage(top_unknown, Path::new(COVERAGE_FILENAME)) {
            CoverageLoad::Invalid(msg) => assert!(msg.contains("mystery_top_key"), "msg: {msg}"),
            other => panic!("expected Invalid for unknown top key, got {other:?}"),
        }

        let surface_unknown = "allowed_axioms: [propext]
surfaces:
  - name: A
    status: proven
    bogus_surface_key: 42
    axioms: [propext]
    theorems: [Pkg.a]
";
        match parse_spec_coverage(surface_unknown, Path::new(COVERAGE_FILENAME)) {
            CoverageLoad::Invalid(msg) => {
                assert!(msg.contains("bogus_surface_key"), "msg: {msg}")
            }
            other => panic!("expected Invalid for unknown surface key, got {other:?}"),
        }
    }

    #[test]
    fn repo_spec_coverage_resolves_all_audited_config_theorems() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let cov = match load_spec_coverage(&root.join("lean")) {
            CoverageLoad::Loaded(c) => c,
            other => panic!("repo lean/spec-coverage.yaml failed to load: {other:?}"),
        };
        let cfg_raw = fs::read_to_string(root.join(".birkin/config.yaml")).unwrap();
        let cfg: crate::project_models::ProjectSpec = serde_yaml::from_str(&cfg_raw).unwrap();
        let lp = cfg
            .proofs
            .lean_projects
            .iter()
            .find(|p| p.name == "birkin-spec")
            .expect("birkin-spec lean project");
        let mut findings = Vec::new();
        let resolved = resolve_theorem_axioms(&cov, &lp.theorems, &mut findings);
        assert!(findings.is_empty(), "repo coverage findings: {findings:?}");
        assert_eq!(resolved.len(), lp.theorems.len());
        let mut audited_sum = 0;
        for surface in &cov.surfaces {
            if let Some(count) = surface.theorems_audited {
                assert_eq!(surface.theorems.len(), count, "surface {}", surface.name);
                audited_sum += count;
            }
        }
        assert_eq!(audited_sum, lp.theorems.len());
        let uc = cov.surfaces.iter().find(|s| s.name == "UnitConvergence").unwrap();
        assert_eq!((uc.status, uc.theorems_audited, uc.theorems.len()), (SurfaceStatus::Proven, Some(18), 18));
        for name in ["Json", "Kernel", "Oracle"] {
            let s = cov.surfaces.iter().find(|s| s.name == name).unwrap();
            assert_eq!((s.status, s.theorems_audited, s.theorems.is_empty()), (SurfaceStatus::NoTheorem, Some(0), true));
        }
    }

    #[test]
    fn no_theorem_surface_with_empty_theorems_succeeds() {
        let cov = parse_ok("allowed_axioms: [propext]\nsurfaces:\n  - { name: H, status: no_theorem, axioms: [], theorems_audited: 0, theorems: [] }\n  - { name: P, status: proven, axioms: [propext], theorems_audited: 1, theorems: [Pkg.p] }\n");
        assert_eq!(cov.surfaces[0].status, SurfaceStatus::NoTheorem);
        let mut findings = Vec::new();
        let resolved = resolve_theorem_axioms(&cov, &["Pkg.p".into()], &mut findings);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(resolved.len(), 1);
    }

    #[test]
    fn no_theorem_surface_listing_theorem_fails_closed() {
        let cov_a = parse_ok("allowed_axioms: [propext]\nsurfaces:\n  - { name: E, status: no_theorem, axioms: [], theorems_audited: 0, theorems: [Pkg.t] }\n");
        let mut fa = Vec::new();
        resolve_theorem_axioms(&cov_a, &["Pkg.t".into()], &mut fa);
        assert!(fa.iter().any(|f| f.rule == "PROOF_COVERAGE_NO_THEOREM_HAS_THEOREMS" && f.message.contains("E") && f.message.contains("Pkg.t")), "{fa:?}");
        assert!(fa.iter().any(|f| f.rule == "PROOF_COVERAGE_UNCLAIMED_THEOREM" && f.message.contains("Pkg.t")), "{fa:?}");
        let cov_b = parse_ok("allowed_axioms: [propext]\nsurfaces:\n  - { name: H, status: no_theorem, axioms: [], theorems_audited: 0, theorems: [Pkg.extra] }\n  - { name: P, status: proven, axioms: [propext], theorems_audited: 1, theorems: [Pkg.ok] }\n");
        let mut fb = Vec::new();
        resolve_theorem_axioms(&cov_b, &["Pkg.ok".into()], &mut fb);
        assert!(fb.iter().any(|f| f.rule == "PROOF_COVERAGE_NO_THEOREM_HAS_THEOREMS" && f.message.contains("H") && f.message.contains("Pkg.extra")), "{fb:?}");
    }

    #[test]
    fn theorems_audited_mismatch_fails_closed() {
        for (yaml, expected) in [
            ("allowed_axioms: [propext]\nsurfaces:\n  - { name: A, status: proven, axioms: [propext], theorems_audited: 2, theorems: [Pkg.a] }\n", vec!["Pkg.a".into()]),
            ("allowed_axioms: [propext]\nsurfaces:\n  - { name: B, status: no_theorem, axioms: [], theorems_audited: 1, theorems: [] }\n", vec![]),
            ("allowed_axioms: [propext]\nsurfaces:\n  - { name: C, status: proven, axioms: [propext], theorems_audited: 2, theorems: [Pkg.a, Pkg.unaudited] }\n", vec!["Pkg.a".into()]),
        ] {
            let cov = parse_ok(yaml);
            let mut findings = Vec::new();
            resolve_theorem_axioms(&cov, &expected, &mut findings);
            assert!(findings.iter().any(|f| f.rule == "PROOF_COVERAGE_THEOREM_COUNT_MISMATCH"), "{yaml}: {findings:?}");
        }
    }
}
