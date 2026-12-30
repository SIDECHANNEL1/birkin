//! End-to-end Lean 4 kernel tests (positive + negative falsification) for
//! `proofs.ui_uniformity` and `proofs.data_relations`.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::project_models::load_project_spec;
use birkin::prove::run_prove;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Birkin Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Birkin Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_web_repo() -> TempDir {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    git(root, &["init", "-q"]);
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("lib")).unwrap();
    fs::create_dir_all(root.join("components/features")).unwrap();
    fs::create_dir_all(root.join("app/providers")).unwrap();
    fs::create_dir_all(root.join("app/api/providers")).unwrap();

    fs::write(
        root.join("lib/magpie.ts"),
        "export function getUsage() { return { ok: true }; }\n",
    )
    .unwrap();
    fs::write(
        root.join("lib/guard.ts"),
        "export function guardApi() { return { ok: true }; }\nexport function projectSafe<T>(x: T) { return x; }\n",
    )
    .unwrap();
    fs::write(
        root.join("components/features/ProvidersClient.tsx"),
        r#"import { ConsolePage, Badge } from "@hauntedfail/sibyl-ui";
import { useLiveSync } from "@/lib/live";
export function ProvidersClient({ data }: { data: unknown }) {
  const synced = useLiveSync("/api/providers", data);
  return <ConsolePage title="Providers"><Badge tone="neutral">{String(synced)}</Badge></ConsolePage>;
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/providers/page.tsx"),
        r#"import { getUsage } from "@/lib/magpie";
import { projectSafe } from "@/lib/guard";
import { ProvidersClient } from "@/components/features/ProvidersClient";
export default function Page() {
  return <ProvidersClient data={projectSafe(getUsage())} />;
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/api/providers/route.ts"),
        r#"import { getUsage } from "@/lib/magpie";
import { guardApi } from "@/lib/guard";
export async function GET() {
  guardApi();
  return Response.json(getUsage());
}
"#,
    )
    .unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: web-contract-demo
  languages: [typescript]
proofs:
  timeout_seconds: 120
  require_zero_sorry: true
  require_standard_axioms_only: true
  prove_architecture: false
  ui_uniformity:
    ui_package: "@hauntedfail/sibyl-ui"
    forbid_local_ui_globs: ["components/ui/**"]
    page_globs: ["app/**/page.tsx"]
    feature_globs: ["components/features/**/*.tsx"]
    approved_templates: ["ConsolePage", "PortalPage", "CanvasPage"]
    forbid_components: ["PrincipalBadge", "BlastRadiusPill"]
    forbid_badge_tones: ["ok", "info", "teal", "emerald"]
    forbid_manual_refresh: true
  data_relations:
    page_globs: ["app/**/page.tsx"]
    api_globs: ["app/api/**/route.ts"]
    client_globs: ["components/features/**/*.tsx"]
    live_sync_markers: ["useLiveSync", "useLiveRefresh"]
    forbid_frozen_initial_state: true
    sources:
      - id: magpie
        module_patterns: ["@/lib/magpie", "lib/magpie.ts"]
    routes:
      - path: app/providers/page.tsx
        kind: page
        sources: ["magpie"]
        live_sync: true
        projector_patterns: ["projectSafe"]
      - path: app/api/providers/route.ts
        kind: api
        sources: ["magpie"]
        auth_guards: ["guardApi"]
    forbid_hardcoded_patterns:
      - id: no-hardcoded-gateway-url
        globs: ["app/**", "components/**", "lib/**"]
        pattern: "https://example\\.invalid/llm/v1"
        message: "Gateway URL must come from runtime config."
"#,
    )
    .unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "initial"]);
    tmp
}

#[test]
fn ui_and_data_contracts_prove_positive_in_lean_kernel() {
    let tmp = init_web_repo();
    let root = tmp.path();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let outcome = run_prove(root, &spec, None, true);
    assert_eq!(
        outcome.exit_code, EXIT_PASS,
        "expected PASS, findings={:?}",
        outcome.findings
    );
    assert!(outcome.ui_uniformity_proved);
    assert!(outcome.data_relations_proved);
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.ui_no_local_ui_primitives"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.ui_pages_use_approved_templates"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_all_discovered_routes_declared"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_routes_sources_bound"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_routes_guards_and_sync_valid"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_no_frozen_initial_state"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_no_hardcoded_state"));
}

#[test]
fn ui_contract_falsifies_local_primitive_and_manual_refresh() {
    let tmp = init_web_repo();
    let root = tmp.path();
    fs::create_dir_all(root.join("components/ui")).unwrap();
    fs::write(root.join("components/ui/badge.tsx"), "export function Badge() { return null; }\n")
        .unwrap();
    fs::write(
        root.join("components/features/ProvidersClient.tsx"),
        r#"import { RefreshCw } from "lucide-react";
import { ConsolePage, Badge } from "@hauntedfail/sibyl-ui";
import { useLiveSync } from "@/lib/live";
export function ProvidersClient({ data }: { data: unknown }) {
  const synced = useLiveSync("/api/providers", data);
  return <ConsolePage title="Providers"><RefreshCw /><Badge tone="teal">{String(synced)}</Badge></ConsolePage>;
}
"#,
    )
    .unwrap();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let outcome = run_prove(root, &spec, None, true);
    assert_eq!(outcome.exit_code, EXIT_STATIC);
    let rules: Vec<&str> = outcome.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"PROOF_UI_LOCAL_PRIMITIVE"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_MANUAL_REFRESH"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_FORBIDDEN_BADGE_TONE"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_KERNEL_REJECTED"), "rules={rules:?}");
}

#[test]
fn data_contract_falsifies_undeclared_route_frozen_state_and_hardcode() {
    let tmp = init_web_repo();
    let root = tmp.path();
    fs::create_dir_all(root.join("app/api/shadow")).unwrap();
    fs::write(
        root.join("app/api/shadow/route.ts"),
        "export async function GET() { return Response.json({ url: \"https://example.invalid/llm/v1\" }); }\n",
    )
    .unwrap();
    fs::write(
        root.join("components/features/ProvidersClient.tsx"),
        r#"import { useState } from "react";
import { ConsolePage } from "@hauntedfail/sibyl-ui";
import { useLiveSync } from "@/lib/live";
export function ProvidersClient({ initialData }: { initialData: unknown }) {
  const [data] = useState(initialData);
  useLiveSync("/api/providers", data);
  return <ConsolePage title="Providers">{String(data)}</ConsolePage>;
}
"#,
    )
    .unwrap();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let outcome = run_prove(root, &spec, None, true);
    assert_eq!(outcome.exit_code, EXIT_STATIC);
    let rules: Vec<&str> = outcome.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"PROOF_DATA_UNDECLARED_ROUTE"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_DATA_FROZEN_INITIAL_STATE"), "rules={rules:?}");
    assert!(
        rules.contains(&"PROOF_DATA_HARDCODED_STATE:no-hardcoded-gateway-url"),
        "rules={rules:?}"
    );
    assert!(rules.contains(&"PROOF_KERNEL_REJECTED"), "rules={rules:?}");
}

#[test]
fn ui_rendered_audit_proves_positive_and_falsifies_stale_slop_and_dimming() {
    use birkin::prove::ui::audit::compute_ui_source_fingerprint;

    let tmp = init_web_repo();
    let root = tmp.path();
    let cfg_path = root.join(".birkin/config.yaml");
    let orig_cfg = fs::read_to_string(&cfg_path).unwrap();
    let patched_cfg = orig_cfg.replace(
        "    forbid_manual_refresh: true",
        r#"    forbid_manual_refresh: true
    forbid_opacity_dimming: true
    rendered_audit:
      report_path: .birkin/ui-audit-report.json
      required_routes:
        - /providers
      min_text_contrast_x100: 450
      min_surface_contrast_x100: 120
      max_surface_contrast_x100: 220
      max_xs_text_pct: 45
      max_bordered_boxes: 28
      max_filter_chips: 10
      max_meta_per_item: 4
      max_circle_indicators: 0
      max_clipped_titles: 0
      max_mobile_overflow_px: 0
      min_row_height_px: 44
      min_body_line_height_x100: 145
      min_fixture_items: 50"#,
    );
    fs::write(&cfg_path, patched_cfg).unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    let ui_spec = spec.proofs.ui_uniformity.as_ref().unwrap();
    let audit_spec = ui_spec.rendered_audit.as_ref().unwrap();
    let fp = compute_ui_source_fingerprint(
        &fs::canonicalize(root).unwrap(),
        &spec,
        ui_spec,
        audit_spec,
    );

    // 1. Positive proof with fresh fingerprint & compliant ergonomics/contrast
    let good_report = serde_json::json!({
        "source_fingerprint": fp,
        "fixture_items": 80,
        "routes": [{
            "route": "/providers",
            "min_text_contrast_x100": 680,
            "low_contrast_nodes": 0,
            "min_surface_contrast_x100": 135,
            "max_surface_contrast_x100": 185,
            "xs_text_pct": 22,
            "bordered_boxes": 8,
            "visible_filter_chips": 3,
            "max_meta_per_item": 3,
            "circle_indicator_count": 0,
            "clipped_titles_count": 0,
            "mobile_overflow_px": 0,
            "min_row_height_px": 48,
            "min_body_line_height_x100": 150
        }]
    });
    fs::write(
        root.join(".birkin/ui-audit-report.json"),
        serde_json::to_string_pretty(&good_report).unwrap(),
    )
    .unwrap();

    let ok_outcome = run_prove(root, &spec, None, true);
    assert_eq!(ok_outcome.exit_code, EXIT_PASS, "findings={:?}", ok_outcome.findings);
    assert!(ok_outcome
        .theorems_proved
        .iter()
        .any(|t| t == "BirkinProof.ui_no_opacity_contrast_dimming"));
    assert!(ok_outcome
        .theorems_proved
        .iter()
        .any(|t| t == "BirkinProof.ui_audit_fingerprint_fresh"));
    assert!(ok_outcome
        .theorems_proved
        .iter()
        .any(|t| t == "BirkinProof.ui_audit_rendered_ergonomics_sound"));

    // 2. Negative falsification: stale fingerprint + toy fixture + overcrowded low-contrast slop + opacity dimming
    fs::write(
        root.join("components/features/ProvidersClient.tsx"),
        r#"import { ConsolePage } from "@hauntedfail/sibyl-ui";
import { useLiveSync } from "@/lib/live";
export function ProvidersClient({ data }: { data: unknown }) {
  const synced = useLiveSync("/api/providers", data);
  return <ConsolePage title="Providers"><div className="opacity-65">{String(synced)}</div><button>Load more</button></ConsolePage>;
}
"#,
    )
    .unwrap();
    let bad_report = serde_json::json!({
        "source_fingerprint": "deadbeef",
        "fixture_items": 4,
        "routes": [{
            "route": "/providers",
            "min_text_contrast_x100": 380,
            "low_contrast_nodes": 3,
            "min_surface_contrast_x100": 105,
            "max_surface_contrast_x100": 350,
            "xs_text_pct": 88,
            "bordered_boxes": 64,
            "visible_filter_chips": 20,
            "max_meta_per_item": 9,
            "circle_indicator_count": 4,
            "clipped_titles_count": 2,
            "mobile_overflow_px": 48,
            "load_more_button_count": 1,
            "dialog_misaligned_count": 1,
            "min_row_height_px": 28,
            "min_body_line_height_x100": 120
        }]
    });
    fs::write(
        root.join(".birkin/ui-audit-report.json"),
        serde_json::to_string_pretty(&bad_report).unwrap(),
    )
    .unwrap();

    let bad_outcome = run_prove(root, &spec, None, true);
    assert_eq!(bad_outcome.exit_code, EXIT_STATIC);
    let rules: Vec<&str> = bad_outcome.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"PROOF_UI_OPACITY_DIMMING"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_LOAD_MORE_BUTTON"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_AUDIT_STALE"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_AUDIT_TOY_FIXTURE"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_RENDERED_ERGONOMICS"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_KERNEL_REJECTED"), "rules={rules:?}");
    let ergo_msg = bad_outcome
        .findings
        .iter()
        .find(|f| f.rule == "PROOF_UI_RENDERED_ERGONOMICS")
        .unwrap()
        .message
        .clone();
    assert!(ergo_msg.contains("over-contrasted wireframe border"), "msg={ergo_msg}");
    assert!(ergo_msg.contains("circular indicator"), "msg={ergo_msg}");
    assert!(ergo_msg.contains("clipped title"), "msg={ergo_msg}");
    assert!(ergo_msg.contains("mobile horizontal overflow"), "msg={ergo_msg}");
    assert!(ergo_msg.contains("forbidden 'Load more' button"), "msg={ergo_msg}");
    assert!(ergo_msg.contains("misaligned/off-screen dialog"), "msg={ergo_msg}");
}

#[test]
fn visual_entity_media_fidelity_and_global_ui_philosophy_proof_of_life() {
    use birkin::gate_audit::audit_ui_philosophy_contract;
    use birkin::models::UiPhilosophyPolicy;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("app/purchases")).unwrap();
    fs::create_dir_all(root.join("components/features")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs/DESIGN_SYSTEM.md"), "# Design System\n").unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"ec-demo","dependencies":{"next":"16.0.0","react":"19.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        root.join("app/purchases/page.tsx"),
        "import { PurchasesClient } from \"@/components/features/PurchasesClient\";\nexport default function Page() { return <PurchasesClient items={[]} />; }\n",
    )
    .unwrap();
    fs::write(
        root.join("components/features/PurchasesClient.tsx"),
        r#"import { ConsolePage } from "@hauntedfail/sibyl-ui";
export function PurchasesClient({ items }: { items: Array<{ id: string; title: string; image_url: string | null }> }) {
  return (
    <ConsolePage title="Purchases">
      {items.map((it) => (
        <div key={it.id}>
          {it.image_url && <img src={it.image_url} alt={it.title} className="h-20 w-20" />}
          <span>{it.title}</span>
        </div>
      ))}
    </ConsolePage>
  );
}
"#,
    )
    .unwrap();

    // 1. Global policy catches undeclared visual-entity route (/purchases)
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: ec-demo
  languages: [typescript]
orientation:
  required_docs: [docs/DESIGN_SYSTEM.md]
verify:
  commands:
    - name: verify-ui
      cmd: "npm run verify:ui"
      kind: test
proofs:
  ui_uniformity:
    ui_package: "@hauntedfail/sibyl-ui"
    page_globs: ["app/**/page.tsx"]
    feature_globs: ["components/features/**/*.tsx"]
    approved_templates: [ConsolePage]
"#,
    )
    .unwrap();
    let (undeclared_spec, _) = load_project_spec(root, None).unwrap();
    let global_findings = audit_ui_philosophy_contract(
        root,
        &undeclared_spec,
        "package.json",
        &UiPhilosophyPolicy::default(),
        true,
        true,
    );
    assert!(
        global_findings.iter().any(|f| f.rule == "UI_VISUAL_ENTITY_UNDECLARED"),
        "expected UI_VISUAL_ENTITY_UNDECLARED, got {global_findings:?}"
    );

    // 2. Declare /purchases in visual_entity_routes and supply passing rendered visual telemetry
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: ec-demo
  languages: [typescript]
orientation:
  required_docs: [docs/DESIGN_SYSTEM.md]
verify:
  commands:
    - name: verify-ui
      cmd: "npm run verify:ui"
      kind: test
proofs:
  ui_uniformity:
    ui_package: "@hauntedfail/sibyl-ui"
    page_globs: ["app/**/page.tsx"]
    feature_globs: ["components/features/**/*.tsx"]
    approved_templates: [ConsolePage]
    visual_entity_routes: ["/purchases"]
    rendered_audit:
      report_path: ".birkin/ui-audit-report.json"
      required_routes: ["/purchases"]
      min_visual_media_px: 64
      min_visual_media_items: 1
      min_media_coverage_pct: 80
"#,
    )
    .unwrap();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let clean_global = audit_ui_philosophy_contract(
        root,
        &spec,
        "package.json",
        &UiPhilosophyPolicy::default(),
        true,
        true,
    );
    assert!(clean_global.is_empty(), "expected clean global audit, got {clean_global:?}");

    let ui_spec = spec.proofs.ui_uniformity.as_ref().unwrap();
    let audit_spec = ui_spec.rendered_audit.as_ref().unwrap();
    let fp = birkin::prove::ui::audit::compute_ui_source_fingerprint(root, &spec, ui_spec, audit_spec);
    let ok_report = serde_json::json!({
        "source_fingerprint": fp,
        "fixture_items": 50,
        "routes": [{
            "route": "/purchases",
            "min_text_contrast_x100": 720,
            "low_contrast_nodes": 0,
            "min_surface_contrast_x100": 210,
            "xs_text_pct": 25,
            "bordered_boxes": 12,
            "visible_filter_chips": 6,
            "max_meta_per_item": 3,
            "min_row_height_px": 72,
            "min_body_line_height_x100": 150,
            "broken_image_count": 0,
            "visual_media_count": 12,
            "loaded_image_count": 10,
            "min_media_width_px": 80,
            "min_media_height_px": 80,
            "media_coverage_pct": 100,
            "text_only_list_lock": false
        }]
    });
    fs::write(
        root.join(".birkin/ui-audit-report.json"),
        serde_json::to_string_pretty(&ok_report).unwrap(),
    )
    .unwrap();
    let ok_outcome = run_prove(root, &spec, None, true);
    assert_eq!(ok_outcome.exit_code, EXIT_PASS, "findings={:?}", ok_outcome.findings);
    assert!(ok_outcome
        .theorems_proved
        .iter()
        .any(|t| t == "BirkinProof.ui_visual_entity_routes_bind_media"));
    assert!(ok_outcome
        .theorems_proved
        .iter()
        .any(|t| t == "BirkinProof.ui_audit_zero_broken_images"));
    assert!(ok_outcome
        .theorems_proved
        .iter()
        .any(|t| t == "BirkinProof.ui_audit_visual_entities_verified"));

    // 3. Negative falsification: collapse component into text-only list + tiny 24px thumbnails + broken image
    fs::write(
        root.join("components/features/PurchasesClient.tsx"),
        r#"import { ConsolePage } from "@hauntedfail/sibyl-ui";
export function PurchasesClient({ items }: { items: Array<{ id: string; title: string }> }) {
  return <ConsolePage title="Purchases"><ul>{items.map((it) => <li key={it.id}>{it.title}</li>)}</ul></ConsolePage>;
}
"#,
    )
    .unwrap();
    let fp2 = birkin::prove::ui::audit::compute_ui_source_fingerprint(root, &spec, ui_spec, audit_spec);
    let bad_report = serde_json::json!({
        "source_fingerprint": fp2,
        "fixture_items": 50,
        "routes": [{
            "route": "/purchases",
            "min_text_contrast_x100": 720,
            "low_contrast_nodes": 0,
            "min_surface_contrast_x100": 210,
            "xs_text_pct": 25,
            "bordered_boxes": 12,
            "visible_filter_chips": 6,
            "max_meta_per_item": 3,
            "min_row_height_px": 48,
            "min_body_line_height_x100": 150,
            "broken_image_count": 2,
            "visual_media_count": 1,
            "loaded_image_count": 0,
            "min_media_width_px": 24,
            "min_media_height_px": 24,
            "media_coverage_pct": 10,
            "text_only_list_lock": true
        }]
    });
    fs::write(
        root.join(".birkin/ui-audit-report.json"),
        serde_json::to_string_pretty(&bad_report).unwrap(),
    )
    .unwrap();
    let bad_outcome = run_prove(root, &spec, None, true);
    assert_eq!(bad_outcome.exit_code, EXIT_STATIC);
    let rules: Vec<&str> = bad_outcome.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"PROOF_UI_VISUAL_ENTITY_TEXT_ONLY"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_BROKEN_IMAGE"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_VISUAL_ENTITY_MEDIA_DEFICIT"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_KERNEL_REJECTED"), "rules={rules:?}");
}
