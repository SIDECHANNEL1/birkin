//! The Lean source audit must not read a constructor or projection named
//! `admit` as the `admit` tactic.
//!
//! `Decision.admit` is a name in the ClaimGate model, not an unproved goal, so
//! a bare `\badmit\b` scan reported three false positives on a file with no
//! `sorry` in it. The scan now ignores an `admit` that follows a dot, and this
//! test pins both halves: the name passes, the tactic still fails.

use birkin::project_models::load_project_spec;
use birkin::prove::run_prove;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

#[test]
fn sorry_scan_ignores_admit_as_a_name_but_not_as_a_tactic() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("spec")).unwrap();
    fs::write(
        root.join("spec/lakefile.toml"),
        "name = \"claim-spec\"\nversion = \"0.1.0\"\ndefaultTargets = [\"ClaimSpec\"]\n\n[[lean_lib]]\nname = \"ClaimSpec\"\n",
    )
    .unwrap();
    fs::write(
        root.join("spec/ClaimSpec.lean"),
        "inductive Decision where\n  | admit\n  | reject (reason : String)\n\ndef ok : Decision := Decision.admit\n",
    )
    .unwrap();
    fs::write(
        root.join("spec/Bad.lean"),
        "theorem t : True := by\n  admit\n",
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
    let flagged: Vec<(String, Option<usize>)> = out
        .findings
        .iter()
        .filter(|f| f.rule == "PROOF_LEAN_SORRY")
        .map(|f| (f.file.clone().unwrap_or_default(), f.line))
        .collect();
    assert_eq!(
        flagged.len(),
        1,
        "expected only the bare `admit` tactic: {flagged:?}"
    );
    assert!(
        Path::new(&flagged[0].0).ends_with("Bad.lean"),
        "the name `Decision.admit` must not be flagged: {flagged:?}"
    );
}
