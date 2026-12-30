//! End-to-end Lean 4 kernel tests for Phase 1 anti-slop UI gates:
//! - fail-closed `0` defaults for circle indicators, clipped titles, and mobile overflow
//! - static anti-slop rules (raw hex colors, header badges, filler empty copy, JSX backticks)
//! - rendered DOM header badge enforcement and warning-only fold/duplication telemetry.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::project_models::load_project_spec;
use birkin::prove::run_prove;
use birkin::prove::ui::audit::compute_ui_source_fingerprint;
use std::fs;
use tempfile::TempDir;

fn init_slop_test_repo(config_yaml: &str, component_tsx: &str) -> TempDir {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("src/components")).unwrap();
    fs::write(root.join(".birkin/config.yaml"), config_yaml).unwrap();
    fs::write(root.join("src/components/StoreView.tsx"), component_tsx).unwrap();
    tmp
}

#[test]
fn rendered_audit_defaults_fail_closed_at_zero_for_slop_ergonomics() {
    // Deliberately omit max_circle_indicators, max_clipped_titles, and max_mobile_overflow_px
    // so deserialization uses the fail-closed `0` defaults instead of the legacy `999` bypass.
    let cfg = r#"version: 1
project:
  name: default-audit-demo
  languages: [typescript]
proofs:
  require_zero_sorry: true
  require_standard_axioms_only: true
  prove_architecture: false
  ui_uniformity:
    ui_package: "@hauntedfail/sibyl-ui"
    feature_globs: ["src/components/**/*.tsx"]
    rendered_audit:
      report_path: .birkin/ui-audit-report.json
      required_routes: ["/"]
"#;
    let clean_tsx = r#"import { Badge, StatusLabel } from "@hauntedfail/sibyl-ui";
export function StoreView() {
  return (
    <main>
      <header><h1>Store</h1></header>
      <StatusLabel tone="ok">CONVERGED</StatusLabel>
      <Badge tone="neutral">skill</Badge>
    </main>
  );
}
"#;
    let tmp = init_slop_test_repo(cfg, clean_tsx);
    let root = tmp.path();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let ui_spec = spec.proofs.ui_uniformity.as_ref().unwrap();
    let audit_spec = ui_spec.rendered_audit.as_ref().unwrap();
    assert_eq!(audit_spec.max_circle_indicators, 0);
    assert_eq!(audit_spec.max_clipped_titles, 0);
    assert_eq!(audit_spec.max_mobile_overflow_px, 0);

    let fp = compute_ui_source_fingerprint(
        &fs::canonicalize(root).unwrap(),
        &spec,
        ui_spec,
        audit_spec,
    );
    let bad_report = serde_json::json!({
        "source_fingerprint": fp,
        "fixture_items": 60,
        "routes": [{
            "route": "/",
            "min_text_contrast_x100": 680,
            "low_contrast_nodes": 0,
            "min_surface_contrast_x100": 135,
            "max_surface_contrast_x100": 185,
            "xs_text_pct": 20,
            "bordered_boxes": 6,
            "visible_filter_chips": 2,
            "max_meta_per_item": 2,
            "circle_indicator_count": 1,
            "clipped_titles_count": 1,
            "mobile_overflow_px": 12,
            "min_row_height_px": 44,
            "min_body_line_height_x100": 150
        }]
    });
    fs::write(
        root.join(".birkin/ui-audit-report.json"),
        serde_json::to_string_pretty(&bad_report).unwrap(),
    )
    .unwrap();

    let outcome = run_prove(root, &spec, None, true);
    assert_eq!(outcome.exit_code, EXIT_STATIC);
    let ergo = outcome
        .findings
        .iter()
        .find(|f| f.rule == "PROOF_UI_RENDERED_ERGONOMICS")
        .expect("expected rendered ergonomics failure under default 0 caps");
    assert!(ergo.message.contains("circular indicator"), "msg={}", ergo.message);
    assert!(ergo.message.contains("clipped title"), "msg={}", ergo.message);
    assert!(
        ergo.message.contains("mobile horizontal overflow"),
        "msg={}",
        ergo.message
    );
}

#[test]
fn static_and_rendered_anti_slop_gates_prove_clean_and_falsify_slop() {
    let cfg = r#"version: 1
project:
  name: anti-slop-demo
  languages: [typescript]
proofs:
  require_zero_sorry: true
  require_standard_axioms_only: true
  prove_architecture: false
  ui_uniformity:
    ui_package: "@hauntedfail/sibyl-ui"
    feature_globs: ["src/components/**/*.tsx"]
    forbid_badge_tones: ["ok", "info"]
    forbid_raw_hex_colors: true
    forbid_header_badges: true
    forbid_filler_empty_copy: true
    forbid_jsx_backticks: true
    rendered_audit:
      report_path: .birkin/ui-audit-report.json
      required_routes: ["/"]
      max_header_badges: 0
      warn_max_primary_table_top_y_pct: 50
      warn_max_duplicate_status_tokens: 1
"#;
    // Clean component: StatusLabel tone="ok", table body Badge, JS template literal, issue #404 text
    let clean_tsx = r#"import { Badge, CardHeader, StatusLabel } from "@hauntedfail/sibyl-ui";
export function StoreView({ id }: { id: string }) {
  const endpoint = `/api/items/${id}`;
  return (
    <section>
      <CardHeader>
        <h2>Shared Assets #404</h2>
      </CardHeader>
      <StatusLabel tone="ok">CONVERGED</StatusLabel>
      <table><tbody><tr><td><Badge tone="neutral">{endpoint}</Badge></td></tr></tbody></table>
    </section>
  );
}
"#;
    let tmp = init_slop_test_repo(cfg, clean_tsx);
    let root = tmp.path();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let ui_spec = spec.proofs.ui_uniformity.as_ref().unwrap();
    let audit_spec = ui_spec.rendered_audit.as_ref().unwrap();
    let fp = compute_ui_source_fingerprint(
        &fs::canonicalize(root).unwrap(),
        &spec,
        ui_spec,
        audit_spec,
    );

    let clean_report = serde_json::json!({
        "source_fingerprint": fp,
        "fixture_items": 60,
        "routes": [{
            "route": "/",
            "min_text_contrast_x100": 680,
            "low_contrast_nodes": 0,
            "min_surface_contrast_x100": 135,
            "max_surface_contrast_x100": 185,
            "xs_text_pct": 20,
            "bordered_boxes": 6,
            "visible_filter_chips": 2,
            "max_meta_per_item": 2,
            "circle_indicator_count": 0,
            "clipped_titles_count": 0,
            "mobile_overflow_px": 0,
            "header_badge_count": 0,
            "primary_table_top_y_pct": 24,
            "duplicate_status_tokens": 0,
            "min_row_height_px": 44,
            "min_body_line_height_x100": 150
        }]
    });
    fs::write(
        root.join(".birkin/ui-audit-report.json"),
        serde_json::to_string_pretty(&clean_report).unwrap(),
    )
    .unwrap();

    let ok = run_prove(root, &spec, None, true);
    assert_eq!(ok.exit_code, EXIT_PASS, "findings={:?}", ok.findings);
    for thm in [
        "BirkinProof.ui_no_raw_hex_colors",
        "BirkinProof.ui_no_header_badges",
        "BirkinProof.ui_no_filler_empty_copy",
        "BirkinProof.ui_no_jsx_backticks",
    ] {
        assert!(
            ok.theorems_proved.iter().any(|t| t == thm),
            "missing theorem {thm}, proved={:?}",
            ok.theorems_proved
        );
    }

    // Negative falsification: inject all 4 static slop rules + header_badge_count error + 2 warnings
    let sloppy_tsx = r##"import { Badge, CardHeader } from "@hauntedfail/sibyl-ui";
const CLASS_COLORS = { skill: "#14b8a6" };
export function StoreView() {
  return (
    <section>
      <CardHeader>
        <h2>Release Snapshot</h2>
        <Badge tone="neutral">latest · epoch 2</Badge>
      </CardHeader>
      <p description="Publish assets with `ego publish` first.">Published snapshots will appear here.</p>
      <span className={CLASS_COLORS.skill} />
    </section>
  );
}
"##;
    fs::write(root.join("src/components/StoreView.tsx"), sloppy_tsx).unwrap();
    let fp2 = compute_ui_source_fingerprint(
        &fs::canonicalize(root).unwrap(),
        &spec,
        ui_spec,
        audit_spec,
    );
    let sloppy_report = serde_json::json!({
        "source_fingerprint": fp2,
        "fixture_items": 60,
        "routes": [{
            "route": "/",
            "min_text_contrast_x100": 680,
            "low_contrast_nodes": 0,
            "min_surface_contrast_x100": 135,
            "max_surface_contrast_x100": 185,
            "xs_text_pct": 20,
            "bordered_boxes": 6,
            "visible_filter_chips": 2,
            "max_meta_per_item": 2,
            "circle_indicator_count": 0,
            "clipped_titles_count": 0,
            "mobile_overflow_px": 0,
            "header_badge_count": 2,
            "primary_table_top_y_pct": 68,
            "duplicate_status_tokens": 3,
            "min_row_height_px": 44,
            "min_body_line_height_x100": 150
        }]
    });
    fs::write(
        root.join(".birkin/ui-audit-report.json"),
        serde_json::to_string_pretty(&sloppy_report).unwrap(),
    )
    .unwrap();

    let bad = run_prove(root, &spec, None, true);
    assert_eq!(bad.exit_code, EXIT_STATIC);
    let rules: Vec<&str> = bad.findings.iter().map(|f| f.rule.as_str()).collect();
    for expected in [
        "PROOF_UI_RAW_HEX_COLOR",
        "PROOF_UI_HEADER_BADGE",
        "PROOF_UI_FILLER_EMPTY_COPY",
        "PROOF_UI_JSX_BACKTICKS",
        "PROOF_UI_RENDERED_ERGONOMICS",
        "PROOF_UI_PRIMARY_TABLE_FOLD",
        "PROOF_UI_DUPLICATE_STATUS_TOKENS",
        "PROOF_KERNEL_REJECTED",
    ] {
        assert!(
            rules.contains(&expected),
            "expected rule {expected} in {rules:?}"
        );
    }
    let fold_warn = bad
        .findings
        .iter()
        .find(|f| f.rule == "PROOF_UI_PRIMARY_TABLE_FOLD")
        .unwrap();
    assert_eq!(fold_warn.severity, "warning");
    let dup_warn = bad
        .findings
        .iter()
        .find(|f| f.rule == "PROOF_UI_DUPLICATE_STATUS_TOKENS")
        .unwrap();
    assert_eq!(dup_warn.severity, "warning");
}
