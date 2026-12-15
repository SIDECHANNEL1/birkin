//! Lean 4 process runner, `#print axioms` kernel auditor, and custom Lean project verifier.

use crate::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::project_models::{ProjectFinding, ProjectSpec};
use crate::proof_models::LeanProjectSpec;
pub use crate::prove_cache::ProcResult;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Instant;
use walkdir::WalkDir;

pub const STANDARD_AXIOMS: &[&str] = &["propext", "Classical.choice", "Quot.sound"];

pub fn tail_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        s.chars().skip(count - max_chars).collect()
    }
}

pub fn summarize_lean_errors(stdout: &str, stderr: &str, max_chars: usize) -> String {
    let combined = format!("{stdout}\n{stderr}");
    let err_lines: Vec<&str> = combined
        .lines()
        .filter(|l| l.contains("error:") || l.contains("failed"))
        .take(6)
        .collect();
    if !err_lines.is_empty() {
        tail_chars(&err_lines.join(" | "), max_chars)
    } else {
        tail_chars(combined.trim(), max_chars)
    }
}

pub fn run_lean_process(
    program: &str,
    args: &[&str],
    cwd: &Path,
    stdin_payload: Option<&str>,
    timeout_secs: u64,
) -> ProcResult {
    crate::prove_cache::run_timed_process(program, args, cwd, stdin_payload, timeout_secs, &[])
}

pub fn run_lean_process_with_env(
    program: &str,
    args: &[&str],
    cwd: &Path,
    stdin_payload: Option<&str>,
    timeout_secs: u64,
    extra_env: &[(&str, &str)],
) -> ProcResult {
    crate::prove_cache::run_timed_process(program, args, cwd, stdin_payload, timeout_secs, extra_env)
}

/// Parse Lean 4 `#print axioms` output (including multi-line wrapped axiom lists)
/// into a theorem -> axiom list map.
pub fn parse_print_axioms(stdout: &str) -> BTreeMap<String, Vec<String>> {
    let re_none = Regex::new(r"(?m)^'([^']+)' does not depend on any axioms\s*$").unwrap();
    let re_some =
        Regex::new(r"(?ms)^'([^']+)' depends on axioms:\s*\[([^\]]*)\]").unwrap();
    let mut map = BTreeMap::new();
    for caps in re_none.captures_iter(stdout) {
        map.insert(caps[1].to_string(), Vec::new());
    }
    for caps in re_some.captures_iter(stdout) {
        let axioms: Vec<String> = caps[2]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        map.insert(caps[1].to_string(), axioms);
    }
    map
}

pub fn audit_axioms(
    expected: &[String],
    observed: &BTreeMap<String, Vec<String>>,
    require_standard_only: bool,
    findings: &mut Vec<ProjectFinding>,
) {
    if require_standard_only {
        let allowed: BTreeSet<String> =
            STANDARD_AXIOMS.iter().map(|s| s.to_string()).collect();
        audit_axioms_against(expected, observed, Some(&allowed), findings);
    } else {
        audit_axioms_against(expected, observed, None, findings);
    }
}

/// Audit theorems against an explicit allowed axiom set (`None` skips the
/// axiom check but still reports unaudited theorems).
pub fn audit_axioms_against(
    expected: &[String],
    observed: &BTreeMap<String, Vec<String>>,
    allowed: Option<&BTreeSet<String>>,
    findings: &mut Vec<ProjectFinding>,
) {
    for thm in expected {
        let Some(axioms) = observed.get(thm) else {
            findings.push(ProjectFinding {
                rule: "PROOF_THEOREM_UNAUDITED".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: None,
                line: None,
                message: format!("Expected theorem '{thm}' missing from Lean #print axioms output."),
                remediation: "Ensure the theorem compiles and matches the declared fully-qualified name.".into(),
                details: BTreeMap::new(),
            });
            continue;
        };
        let Some(allowed) = allowed else {
            continue;
        };
        let forbidden: Vec<&str> = axioms
            .iter()
            .map(String::as_str)
            .filter(|ax| !allowed.contains(*ax))
            .collect();
        if !forbidden.is_empty() {
            findings.push(ProjectFinding {
                rule: "PROOF_FORBIDDEN_AXIOM".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: None,
                line: None,
                message: format!(
                    "Theorem '{thm}' depends on axiom(s) outside the allowed set: [{}].",
                    forbidden.join(", ")
                ),
                remediation: "Remove `sorry`, `native_decide`, or custom `axiom` declarations so proofs rely only on allowed axioms, or record the axiom in the project's spec-coverage.yaml if the surface genuinely assumes it.".into(),
                details: BTreeMap::new(),
            });
        }
    }
}

/// The allowed axiom set declared by a Lean project's `spec-coverage.yaml`:
/// the file's `allowed_axioms` plus any extra axioms a surface marked
/// `assumed` relies on. Returns `None` when the project has no coverage
/// file (or it does not parse), in which case callers fall back to
/// `STANDARD_AXIOMS`.
pub fn coverage_allowed_axioms(project_dir: &Path) -> Option<BTreeSet<String>> {
    let raw = fs::read_to_string(project_dir.join("spec-coverage.yaml")).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(&raw).ok()?;
    let mut allowed: BTreeSet<String> = doc
        .get("allowed_axioms")?
        .as_sequence()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    if let Some(surfaces) = doc.get("surfaces").and_then(|s| s.as_sequence()) {
        for surface in surfaces {
            if surface.get("status").and_then(|s| s.as_str()) == Some("assumed") {
                if let Some(axioms) = surface.get("axioms").and_then(|a| a.as_sequence()) {
                    allowed.extend(
                        axioms.iter().filter_map(|v| v.as_str().map(str::to_string)),
                    );
                }
            }
        }
    }
    Some(allowed)
}

/// Audit a Lean project's theorems against the allowed axiom set from its
/// `spec-coverage.yaml` when one is present, and against `STANDARD_AXIOMS`
/// otherwise.
pub fn audit_lean_project_axioms(
    project_dir: &Path,
    expected: &[String],
    observed: &BTreeMap<String, Vec<String>>,
    require_standard_only: bool,
    findings: &mut Vec<ProjectFinding>,
) {
    if require_standard_only {
        if let Some(allowed) = coverage_allowed_axioms(project_dir) {
            return audit_axioms_against(expected, observed, Some(&allowed), findings);
        }
    }
    audit_axioms(expected, observed, require_standard_only, findings)
}

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

pub fn strip_lean_comments(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut depth = 0usize;
    let mut in_str = false;

    while i < n {
        let ch = chars[i];
        if depth > 0 {
            if ch == '/' && i + 1 < n && chars[i + 1] == '-' {
                depth += 1;
                i += 2;
            } else if ch == '-' && i + 1 < n && chars[i + 1] == '/' {
                depth -= 1;
                i += 2;
            } else {
                if ch == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if in_str {
            if ch == '\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '-' {
            depth = 1;
            i += 2;
            continue;
        }
        if ch == '-' && i + 1 < n && chars[i + 1] == '-' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

pub fn scan_lean_project_shortcuts(
    repo_root: &Path,
    project_dir: &Path,
    require_zero_sorry: bool,
    require_standard_axioms_only: bool,
) -> Vec<ProjectFinding> {
    let mut findings = Vec::new();
    let sorry_re = Regex::new(r"\b(?:sorry|admit)\b").unwrap();
    let axiom_re = Regex::new(r"^\s*(?:(?:private|protected|local)\s+)*axiom\b").unwrap();

    for entry in WalkDir::new(project_dir)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| e.file_name().to_str() != Some(".lake"))
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.path().extension().and_then(|s| s.to_str()) != Some("lean") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let cleaned = strip_lean_comments(&raw);
        let rel = rel_posix(entry.path(), repo_root)
            .unwrap_or_else(|| entry.path().to_string_lossy().into_owned());
        for (idx, line) in cleaned.lines().enumerate() {
            if require_zero_sorry && sorry_re.is_match(line) {
                findings.push(ProjectFinding {
                    rule: "PROOF_LEAN_SORRY".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(rel.clone()),
                    line: Some(idx + 1),
                    message: format!("Unproved `sorry`/`admit` found in {rel}:{}.", idx + 1),
                    remediation: "Complete the formal proof without `sorry` or `admit`.".into(),
                    details: BTreeMap::new(),
                });
            }
            if require_standard_axioms_only && axiom_re.is_match(line) {
                findings.push(ProjectFinding {
                    rule: "PROOF_CUSTOM_AXIOM_DECL".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(rel.clone()),
                    line: Some(idx + 1),
                    message: format!("Custom `axiom` declaration found in {rel}:{}.", idx + 1),
                    remediation: "Prove the statement as a theorem instead of postulating a custom `axiom`.".into(),
                    details: BTreeMap::new(),
                });
            }
        }
    }
    findings
}

pub fn verify_lean_project(
    repo_root: &Path,
    lp: &LeanProjectSpec,
    spec: &ProjectSpec,
    axioms_out: &mut BTreeMap<String, Vec<String>>,
    theorems_out: &mut Vec<String>,
) -> (i32, Vec<ProjectFinding>, Value) {
    verify_lean_project_with_cache(repo_root, lp, spec, axioms_out, theorems_out, true)
}

pub fn verify_lean_project_with_cache(
    repo_root: &Path,
    lp: &LeanProjectSpec,
    spec: &ProjectSpec,
    axioms_out: &mut BTreeMap<String, Vec<String>>,
    theorems_out: &mut Vec<String>,
    use_cache: bool,
) -> (i32, Vec<ProjectFinding>, Value) {
    let dir = repo_root.join(&lp.dir);
    let mut findings = Vec::new();
    if !dir.is_dir()
        || (!dir.join("lakefile.toml").is_file() && !dir.join("lakefile.lean").is_file())
    {
        findings.push(ProjectFinding {
            rule: "PROOF_LEAN_PROJECT_MISSING".into(),
            category: "proof".into(),
            severity: "error".into(),
            file: Some(lp.dir.clone()),
            line: None,
            message: format!(
                "Lean project '{}' directory '{}' lacks lakefile.toml or lakefile.lean.",
                lp.name, lp.dir
            ),
            remediation: "Fix proofs.lean_projects[].dir or initialize the Lake project.".into(),
            details: BTreeMap::new(),
        });
        return (
            EXIT_STATIC,
            findings,
            json!({"name": lp.name, "dir": lp.dir, "status": "FAIL", "cached": false}),
        );
    }

    let t0 = Instant::now();
    let effective_mem = crate::proof_models::effective_lean_memory_mb(spec.proofs.memory_limit_mb);
    let allow_cache = use_cache
        && crate::prove_cache::cache_enabled(false)
        && effective_mem.is_none_or(|mb| mb >= 64);
    let lean_ver = allow_cache.then(|| crate::prove_cache::detect_lean_version_in(&dir)).flatten();
    let snap_before = lean_ver.as_deref().and_then(|ver| {
        crate::prove_cache::snapshot_lean_project_inputs(
            &dir, &lp.modules, &lp.theorems,
            spec.proofs.require_zero_sorry, spec.proofs.require_standard_axioms_only,
            effective_mem.unwrap_or(0), ver,
        )
    });
    if let Some(ref before) = snap_before {
        if let Some(hit) = crate::prove_cache::lookup_proof_cache(&before.0) {
            let snap_verify = lean_ver.as_deref().and_then(|ver| {
                crate::prove_cache::snapshot_lean_project_inputs(
                    &dir, &lp.modules, &lp.theorems,
                    spec.proofs.require_zero_sorry, spec.proofs.require_standard_axioms_only,
                    effective_mem.unwrap_or(0), ver,
                )
            });
            if snap_verify.as_ref() == Some(before) {
                axioms_out.extend(hit.axioms_audited);
                theorems_out.extend(hit.theorems_proved);
                return (EXIT_PASS, findings, json!({
                    "name": lp.name, "dir": lp.dir, "status": "PASS", "cached": true,
                    "theorems_audited": lp.theorems.len(), "duration_ms": t0.elapsed().as_millis() as u64,
                }));
            }
        }
    }

    findings.extend(scan_lean_project_shortcuts(
        repo_root,
        &dir,
        spec.proofs.require_zero_sorry,
        spec.proofs.require_standard_axioms_only,
    ));
    if spec.proofs.require_zero_sorry {
        findings.extend(crate::verification_separation::scan_lean_project_semantic_integrity(
            repo_root,
            &dir,
            strip_lean_comments,
            false,
        ));
    }

    let mut code = EXIT_PASS;
    match run_lean_process("lake", &["build"], &dir, None, spec.proofs.timeout_seconds) {
        ProcResult::Finished { ok: true, .. } => {}
        ProcResult::Finished { code: ec, stdout, stderr, .. } => {
            code = EXIT_STATIC;
            findings.push(ProjectFinding {
                rule: format!("PROOF_LEAN_BUILD_FAIL:{}", lp.name), category: "proof".into(),
                severity: "error".into(), file: Some(lp.dir.clone()), line: None,
                message: format!("`lake build` failed for '{}' (exit {ec}): {}", lp.name, tail_chars(format!("{stdout}\n{stderr}").trim(), 400)),
                remediation: format!("Fix Lean proof errors in '{}'.", lp.dir), details: BTreeMap::new(),
            });
        }
        ProcResult::TimedOut { .. } => {
            code = EXIT_STATIC;
            findings.push(ProjectFinding {
                rule: format!("PROOF_LEAN_TIMEOUT:{}", lp.name), category: "proof".into(),
                severity: "error".into(), file: Some(lp.dir.clone()), line: None,
                message: format!("`lake build` timed out after {}s for '{}'.", spec.proofs.timeout_seconds, lp.name),
                remediation: "Simplify slow proof steps or raise proofs.timeout_seconds.".into(), details: BTreeMap::new(),
            });
        }
        ProcResult::NotFound(msg) | ProcResult::SpawnError(msg) => {
            code = EXIT_TOOL_ERROR;
            findings.push(ProjectFinding {
                rule: "PROOF_LEAN_TOOLCHAIN_MISSING".into(), category: "proof".into(),
                severity: "error".into(), file: None, line: None, message: msg,
                remediation: "Install Lean 4 (`elan` / `lake`) and ensure `lake` is on PATH.".into(), details: BTreeMap::new(),
            });
        }
    }

    if code == EXIT_PASS && !lp.theorems.is_empty() {
        let mut script = String::new();
        for m in &lp.modules {
            script.push_str(&format!("import {m}\n"));
        }
        for thm in &lp.theorems {
            script.push_str(&format!("#print axioms {thm}\n"));
        }
        let mut audit_args: Vec<String> = vec!["env".into(), "lean".into()];
        if let Some(mb) = effective_mem {
            audit_args.extend(["-M".into(), mb.to_string()]);
        }
        audit_args.push("--stdin".into());
        let audit_arg_refs: Vec<&str> = audit_args.iter().map(String::as_str).collect();
        match run_lean_process(
            "lake",
            &audit_arg_refs,
            &dir,
            Some(&script),
            spec.proofs.timeout_seconds,
        ) {
            ProcResult::Finished {
                ok: true, stdout, ..
            } => {
                let parsed = parse_print_axioms(&stdout);
                audit_lean_project_axioms(
                    &dir,
                    &lp.theorems,
                    &parsed,
                    spec.proofs.require_standard_axioms_only,
                    &mut findings,
                );
                axioms_out.extend(parsed);
                theorems_out.extend(lp.theorems.iter().cloned());
            }
            ProcResult::Finished { stdout, stderr, .. } => {
                code = EXIT_STATIC;
                findings.push(ProjectFinding {
                    rule: format!("PROOF_AXIOM_AUDIT_FAIL:{}", lp.name), category: "proof".into(),
                    severity: "error".into(), file: Some(lp.dir.clone()), line: None,
                    message: format!("Axiom audit failed for '{}': {}", lp.name, tail_chars(format!("{stdout}\n{stderr}").trim(), 400)),
                    remediation: "Verify proofs.lean_projects[].modules and theorem names.".into(), details: BTreeMap::new(),
                });
            }
            ProcResult::TimedOut { .. } => {
                code = EXIT_STATIC;
                findings.push(ProjectFinding {
                    rule: format!("PROOF_AXIOM_AUDIT_TIMEOUT:{}", lp.name), category: "proof".into(),
                    severity: "error".into(), file: Some(lp.dir.clone()), line: None,
                    message: format!("Axiom audit timed out for '{}'.", lp.name),
                    remediation: "Raise proofs.timeout_seconds.".into(), details: BTreeMap::new(),
                });
            }
            ProcResult::NotFound(msg) | ProcResult::SpawnError(msg) => {
                code = EXIT_TOOL_ERROR;
                findings.push(ProjectFinding {
                    rule: "PROOF_LEAN_TOOLCHAIN_MISSING".into(), category: "proof".into(),
                    severity: "error".into(), file: None, line: None, message: msg,
                    remediation: "Install Lean 4 (`elan` / `lake`).".into(), details: BTreeMap::new(),
                });
            }
        }
    }

    if findings.iter().any(|f| f.severity == "error") && code == EXIT_PASS {
        code = EXIT_STATIC;
    }
    if code == EXIT_PASS {
        if let (Some(ref before), Some(ref ver)) = (&snap_before, &lean_ver) {
            let snap_after = crate::prove_cache::snapshot_lean_project_inputs(
                &dir, &lp.modules, &lp.theorems,
                spec.proofs.require_zero_sorry, spec.proofs.require_standard_axioms_only,
                effective_mem.unwrap_or(0), ver,
            );
            if snap_after.as_ref() == Some(before) {
                let proj_axioms: BTreeMap<String, Vec<String>> = lp
                    .theorems
                    .iter()
                    .filter_map(|t| axioms_out.get(t).map(|v| (t.clone(), v.clone())))
                    .collect();
                crate::prove_cache::store_proof_cache(&before.0, ver, &lp.theorems, &proj_axioms);
            }
        }
    }
    let meta = json!({
        "name": lp.name, "dir": lp.dir, "status": if code == EXIT_PASS { "PASS" } else { "FAIL" },
        "cached": false, "theorems_audited": lp.theorems.len(), "duration_ms": t0.elapsed().as_millis() as u64,
    });
    (code, findings, meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_allowed_axioms_unions_assumed_extras() {
        let dir = std::env::temp_dir()
            .join(format!("birkin-coverage-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("spec-coverage.yaml"),
            "allowed_axioms:
  - propext
surfaces:
  - name: A
    status: assumed
    axioms: [customAx]
  - name: B
    status: proven
    axioms: [propext]
",
        )
        .unwrap();
        let allowed = coverage_allowed_axioms(&dir).expect("coverage parsed");
        assert!(allowed.contains("propext"));
        assert!(allowed.contains("customAx"));
        assert_eq!(allowed.len(), 2);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn coverage_allowed_axioms_missing_file_is_none() {
        let dir = std::env::temp_dir().join("birkin-coverage-test-absent-xyz");
        assert!(coverage_allowed_axioms(&dir).is_none());
    }
}
