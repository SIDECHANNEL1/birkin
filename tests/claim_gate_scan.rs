//! The Lean source audit must tell a constructor named `admit` from the
//! `admit` tactic.
//!
//! A bare `\badmit\b` scan flagged `Decision.admit` and a constructor
//! declaration (`| admit`) inside an inductive block: false positives in a file
//! with no `sorry`. Exempting every `|` in front would open the opposite hole,
//! because `by first | admit` and `| sorry` are tactic alternatives. This test
//! pins both halves, plus the same pair for `sorry`.

use birkin::project_models::load_project_spec;
use birkin::prove::run_prove;
use std::fs;
use tempfile::TempDir;

#[test]
fn sorry_scan_tells_names_from_tactics() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("spec")).unwrap();
    fs::write(
        root.join("spec/lakefile.toml"),
        "name = \"claim-spec\"\nversion = \"0.1.0\"\ndefaultTargets = [\"ClaimSpec\"]\n\n[[lean_lib]]\nname = \"ClaimSpec\"\n",
    )
    .unwrap();
    // A constructor declaration and a projection: names, not tactics.
    fs::write(
        root.join("spec/ClaimSpec.lean"),
        "inductive Decision where\n  | admit\n  | reject (reason : String)\n\ndef ok : Decision := Decision.admit\n",
    )
    .unwrap();
    fs::write(
        root.join("spec/Bare.lean"),
        "theorem bare : True := by\n  admit\n",
    )
    .unwrap();
    // `first | admit` is a tactic alternative, not a constructor.
    fs::write(
        root.join("spec/First.lean"),
        "theorem first_admit : True := by\n  first | admit | trivial\n",
    )
    .unwrap();
    fs::write(
        root.join("spec/SorryAlt.lean"),
        "theorem sorry_alt : True := by\n  first | sorry | trivial\n",
    )
    .unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: claim-gate-scan
  languages: [lean]
proofs:
  require_zero_sorry: true
  prove_architecture: false
  lean_projects:
    - name: claim-spec
      dir: spec
      modules: [ClaimSpec]
      theorems: []
"#,
    )
    .unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    let out = run_prove(root, &spec, None, false);
    let mut flagged: Vec<String> = out
        .findings
        .iter()
        .filter(|f| f.rule == "PROOF_LEAN_SORRY")
        .map(|f| {
            let file = f.file.clone().unwrap_or_default();
            file.rsplit('/').next().unwrap_or(&file).to_string()
        })
        .collect();
    flagged.sort();
    assert_eq!(
        flagged,
        vec!["Bare.lean".to_string(), "First.lean".to_string(), "SorryAlt.lean".to_string()],
        "constructor declarations and projections must pass; every tactic must fail"
    );
}
