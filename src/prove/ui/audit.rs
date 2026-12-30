//! Source-fingerprinted rendered DOM ergonomics & contrast formal proof loader/emitter.
//!
//! Reads the JSON telemetry report produced by a real-browser Playwright verifier,
//! binds its `source_fingerprint` fail-closed to the current UI source files,
//! produces concrete counterexample findings for every contrast/density violation,
//! and emits Lean 4 facts + kernel-checked theorems into the generated proof module.

use crate::glob::matches_any;
use crate::project_models::{ProjectFinding, ProjectSpec};
use crate::proof_models::{UiRenderedAuditSpec, UiUniformityProofSpec};
use crate::prove::lean::escape_lean_str;
use crate::prove::ui::{lean_str_list, rel_posix};
use crate::sensors::collect_target_files;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct UiRenderedRouteReport {
    pub route: String,
    pub min_text_contrast_x100: u32,
    pub low_contrast_nodes: u32,
    pub min_surface_contrast_x100: u32,
    #[serde(default)]
    pub max_surface_contrast_x100: u32,
    pub xs_text_pct: u32,
    pub bordered_boxes: u32,
    pub visible_filter_chips: u32,
    pub max_meta_per_item: u32,
    #[serde(default)]
    pub circle_indicator_count: u32,
    #[serde(default)]
    pub clipped_titles_count: u32,
    #[serde(default)]
    pub mobile_overflow_px: u32,
    #[serde(default)]
    pub load_more_button_count: u32,
    #[serde(default)]
    pub dialog_misaligned_count: u32,
    pub min_row_height_px: u32,
    pub min_body_line_height_x100: u32,
    #[serde(default)]
    pub broken_image_count: u32,
    #[serde(default)]
    pub visual_media_count: u32,
    #[serde(default)]
    pub loaded_image_count: u32,
    #[serde(default)]
    pub min_media_width_px: u32,
    #[serde(default)]
    pub min_media_height_px: u32,
    #[serde(default)]
    pub media_coverage_pct: u32,
    #[serde(default)]
    pub text_only_list_lock: bool,
    #[serde(default)]
    pub header_badge_count: u32,
    #[serde(default)]
    pub primary_table_top_y_pct: Option<u32>,
    #[serde(default)]
    pub duplicate_status_tokens: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UiRenderedAuditReport {
    pub source_fingerprint: String,
    pub fixture_items: u32,
    pub routes: Vec<UiRenderedRouteReport>,
}

#[derive(Debug, Clone)]
pub struct UiRenderedAuditFacts {
    pub spec: UiRenderedAuditSpec,
    pub visual_entity_routes: Vec<String>,
    pub expected_fingerprint: String,
    pub reported_fingerprint: String,
    pub fixture_items: u32,
    pub routes: Vec<UiRenderedRouteReport>,
}

/// Compute a deterministic SHA-256 hex digest over all UI source files.
///
/// Matches the Node.js verifier's hashing contract:
/// sorted POSIX relative paths, updating SHA-256 with `path + "\0" + raw_bytes + "\0"`.
pub fn compute_ui_source_fingerprint(
    resolved_root: &Path,
    spec: &ProjectSpec,
    ui: &UiUniformityProofSpec,
    audit: &UiRenderedAuditSpec,
) -> String {
    let resolved_root =
        fs::canonicalize(resolved_root).unwrap_or_else(|_| resolved_root.to_path_buf());
    let mut globs: Vec<String> = Vec::new();
    globs.extend(ui.page_globs.iter().cloned());
    globs.extend(ui.feature_globs.iter().cloned());
    globs.extend(audit.fingerprint_globs.iter().cloned());

    let targets = collect_target_files(&resolved_root, spec, None);
    let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
    for abs in targets {
        let Some(rel) = rel_posix(&abs, &resolved_root) else {
            continue;
        };
        if !globs.is_empty() && matches_any(&rel, &globs) {
            entries.push((rel, abs));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries.dedup_by(|a, b| a.0 == b.0);

    let mut hasher = Sha256::new();
    for (rel, abs) in entries {
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        if let Ok(bytes) = fs::read(&abs) {
            hasher.update(&bytes);
        }
        hasher.update([0u8]);
    }
    format!("{:x}", hasher.finalize())
}

pub fn extract_ui_rendered_audit_facts(
    resolved_root: &Path,
    spec: &ProjectSpec,
    ui: &UiUniformityProofSpec,
    audit: &UiRenderedAuditSpec,
) -> (UiRenderedAuditFacts, Vec<ProjectFinding>) {
    let expected_fp = compute_ui_source_fingerprint(resolved_root, spec, ui, audit);
    let mut visual_routes: Vec<String> = Vec::new();
    for r in ui.visual_entity_routes.iter().chain(audit.visual_entity_routes.iter()) {
        if !visual_routes.contains(r) {
            visual_routes.push(r.clone());
        }
    }
    let report_abs = resolved_root.join(&audit.report_path);
    let mut findings: Vec<ProjectFinding> = Vec::new();

    let raw = match fs::read_to_string(&report_abs) {
        Ok(s) => s,
        Err(err) => {
            findings.push(ProjectFinding {
                rule: "PROOF_UI_AUDIT_MISSING".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(audit.report_path.clone()),
                line: None,
                message: format!(
                    "Rendered UI audit report '{}' is missing or unreadable ({err}).",
                    audit.report_path
                ),
                remediation: "Run the browser UI verifier (e.g. `npm run verify:ui`) to generate a fresh rendered DOM contrast and density report before `birkin prove`.".into(),
                details: BTreeMap::new(),
            });
            return (
                UiRenderedAuditFacts {
                    spec: audit.clone(),
                    visual_entity_routes: visual_routes,
                    expected_fingerprint: expected_fp,
                    reported_fingerprint: String::new(),
                    fixture_items: 0,
                    routes: Vec::new(),
                },
                findings,
            );
        }
    };

    let parsed: UiRenderedAuditReport = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(err) => {
            findings.push(ProjectFinding {
                rule: "PROOF_UI_AUDIT_INVALID".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(audit.report_path.clone()),
                line: None,
                message: format!(
                    "Rendered UI audit report '{}' failed JSON schema parsing: {err}.",
                    audit.report_path
                ),
                remediation: "Regenerate the rendered audit report via `npm run verify:ui`.".into(),
                details: BTreeMap::new(),
            });
            return (
                UiRenderedAuditFacts {
                    spec: audit.clone(),
                    visual_entity_routes: visual_routes,
                    expected_fingerprint: expected_fp,
                    reported_fingerprint: String::new(),
                    fixture_items: 0,
                    routes: Vec::new(),
                },
                findings,
            );
        }
    };

    if parsed.source_fingerprint != expected_fp {
        findings.push(ProjectFinding {
            rule: "PROOF_UI_AUDIT_STALE".into(),
            category: "proof".into(),
            severity: "error".into(),
            file: Some(audit.report_path.clone()),
            line: None,
            message: format!(
                "Rendered UI audit report is stale: report fingerprint '{}' does not match current UI source fingerprint '{}'.",
                parsed.source_fingerprint, expected_fp
            ),
            remediation: "Re-run `npm run verify:ui` after rebuilding so rendered DOM measurements match the current source tree.".into(),
            details: BTreeMap::new(),
        });
    }

    if parsed.fixture_items < audit.min_fixture_items {
        findings.push(ProjectFinding {
            rule: "PROOF_UI_AUDIT_TOY_FIXTURE".into(),
            category: "proof".into(),
            severity: "error".into(),
            file: Some(audit.report_path.clone()),
            line: None,
            message: format!(
                "Rendered UI audit ran against only {} fixture items (minimum required: {}).",
                parsed.fixture_items, audit.min_fixture_items
            ),
            remediation: "Populate production-scale fixture datasets so density and contrast proofs reflect real user load.".into(),
            details: BTreeMap::new(),
        });
    }

    for req in &audit.required_routes {
        if !parsed.routes.iter().any(|r| &r.route == req) {
            findings.push(ProjectFinding {
                rule: "PROOF_UI_AUDIT_ROUTE_MISSING".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(audit.report_path.clone()),
                line: None,
                message: format!("Required route '{req}' was not measured in '{}'.", audit.report_path),
                remediation: "Measure every required route in the browser verifier.".into(),
                details: BTreeMap::new(),
            });
        }
    }

    for r in &parsed.routes {
        let mut errs: Vec<String> = Vec::new();
        if r.min_text_contrast_x100 < audit.min_text_contrast_x100 || r.low_contrast_nodes > 0 {
            errs.push(format!(
                "text contrast {:.2}:1 ({} low-contrast nodes, min {:.2}:1)",
                r.min_text_contrast_x100 as f64 / 100.0,
                r.low_contrast_nodes,
                audit.min_text_contrast_x100 as f64 / 100.0
            ));
        }
        if r.min_surface_contrast_x100 < audit.min_surface_contrast_x100 {
            errs.push(format!(
                "control/border contrast {:.2}:1 (min {:.2}:1)",
                r.min_surface_contrast_x100 as f64 / 100.0,
                audit.min_surface_contrast_x100 as f64 / 100.0
            ));
        }
        if r.max_surface_contrast_x100 > audit.max_surface_contrast_x100 {
            errs.push(format!(
                "over-contrasted wireframe border {:.2}:1 (max {:.2}:1)",
                r.max_surface_contrast_x100 as f64 / 100.0,
                audit.max_surface_contrast_x100 as f64 / 100.0
            ));
        }
        if r.xs_text_pct > audit.max_xs_text_pct {
            errs.push(format!(
                "12px micro-text ratio {}% (max {}%)",
                r.xs_text_pct, audit.max_xs_text_pct
            ));
        }
        if r.bordered_boxes > audit.max_bordered_boxes {
            errs.push(format!(
                "{} bordered boxes (max {})",
                r.bordered_boxes, audit.max_bordered_boxes
            ));
        }
        if r.visible_filter_chips > audit.max_filter_chips {
            errs.push(format!(
                "{} visible filter chips (max {})",
                r.visible_filter_chips, audit.max_filter_chips
            ));
        }
        if r.max_meta_per_item > audit.max_meta_per_item {
            errs.push(format!(
                "max {} metadata/tag items per row/card (max {})",
                r.max_meta_per_item, audit.max_meta_per_item
            ));
        }
        if r.circle_indicator_count > audit.max_circle_indicators {
            errs.push(format!(
                "{} circular indicator dot(s) (max {})",
                r.circle_indicator_count, audit.max_circle_indicators
            ));
        }
        if r.clipped_titles_count > audit.max_clipped_titles {
            errs.push(format!(
                "{} clipped title(s)/heading(s) (max {})",
                r.clipped_titles_count, audit.max_clipped_titles
            ));
        }
        if r.mobile_overflow_px > audit.max_mobile_overflow_px {
            errs.push(format!(
                "mobile horizontal overflow {}px (max {}px)",
                r.mobile_overflow_px, audit.max_mobile_overflow_px
            ));
        }
        if r.load_more_button_count > audit.max_load_more_buttons {
            errs.push(format!(
                "{} forbidden 'Load more' button(s) (max {})",
                r.load_more_button_count, audit.max_load_more_buttons
            ));
        }
        if r.dialog_misaligned_count > audit.max_dialog_misaligned {
            errs.push(format!(
                "{} misaligned/off-screen dialog(s) (max {})",
                r.dialog_misaligned_count, audit.max_dialog_misaligned
            ));
        }
        if let Some(max_hb) = audit.max_header_badges {
            if r.header_badge_count > max_hb {
                errs.push(format!(
                    "{} badge/chip element(s) inside headers (max {})",
                    r.header_badge_count, max_hb
                ));
            }
        }
        if r.min_row_height_px < audit.min_row_height_px {
            errs.push(format!(
                "min row height {}px (min {}px)",
                r.min_row_height_px, audit.min_row_height_px
            ));
        }
        if r.min_body_line_height_x100 < audit.min_body_line_height_x100 {
            errs.push(format!(
                "body line-height {:.2} (min {:.2})",
                r.min_body_line_height_x100 as f64 / 100.0,
                audit.min_body_line_height_x100 as f64 / 100.0
            ));
        }
        if !errs.is_empty() {
            findings.push(ProjectFinding {
                rule: "PROOF_UI_RENDERED_ERGONOMICS".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(audit.report_path.clone()),
                line: None,
                message: format!("Route '{}' violated rendered UI ergonomics/contrast proof: {}.", r.route, errs.join("; ")),
                remediation: "Improve visual contrast, typography size/line-height, or reduce overcrowded tags/chips/boxes, then rebuild and re-run `npm run verify:ui`.".into(),
                details: BTreeMap::new(),
            });
        }
        crate::prove::ui::slop::check_rendered_slop_warnings(audit, r, &mut findings);
        if r.broken_image_count > 0 {
            findings.push(ProjectFinding {
                rule: "PROOF_UI_BROKEN_IMAGE".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(audit.report_path.clone()),
                line: None,
                message: format!(
                    "Route '{}' rendered {} broken image(s).",
                    r.route, r.broken_image_count
                ),
                remediation: "Fix invalid/unreachable image URLs or handle image load errors cleanly with valid product media.".into(),
                details: BTreeMap::new(),
            });
        }
    }

    for vr in &visual_routes {
        match parsed.routes.iter().find(|r| &r.route == vr) {
            None => {
                findings.push(ProjectFinding {
                    rule: "PROOF_UI_VISUAL_ENTITY_MEDIA_DEFICIT".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(audit.report_path.clone()),
                    line: None,
                    message: format!(
                        "Visual-entity route '{vr}' is missing from rendered UI audit report '{}'.",
                        audit.report_path
                    ),
                    remediation: "Measure visual-entity media telemetry on every declared visual_entity_route in `npm run verify:ui`.".into(),
                    details: BTreeMap::new(),
                });
            }
            Some(r) => {
                let mut verrs: Vec<String> = Vec::new();
                if r.text_only_list_lock {
                    verrs.push("locked to text-only list view".into());
                }
                if r.visual_media_count < audit.min_visual_media_items {
                    verrs.push(format!(
                        "{} visual media frames (min {})",
                        r.visual_media_count, audit.min_visual_media_items
                    ));
                }
                if r.min_media_width_px < audit.min_visual_media_px
                    || r.min_media_height_px < audit.min_visual_media_px
                {
                    verrs.push(format!(
                        "media frame {}x{}px (min {}x{}px)",
                        r.min_media_width_px,
                        r.min_media_height_px,
                        audit.min_visual_media_px,
                        audit.min_visual_media_px
                    ));
                }
                if r.media_coverage_pct < audit.min_media_coverage_pct {
                    verrs.push(format!(
                        "media coverage {}% (min {}%)",
                        r.media_coverage_pct, audit.min_media_coverage_pct
                    ));
                }
                if audit.require_loaded_images_on_visual_routes && r.loaded_image_count == 0 {
                    verrs.push("0 loaded product images (naturalWidth > 0 required)".into());
                }
                if !verrs.is_empty() {
                    findings.push(ProjectFinding {
                        rule: "PROOF_UI_VISUAL_ENTITY_MEDIA_DEFICIT".into(),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(audit.report_path.clone()),
                        line: None,
                        message: format!(
                            "Visual-entity route '{}' violated visual-first media fidelity proof: {}.",
                            r.route,
                            verrs.join("; ")
                        ),
                        remediation: "Render real visual product/media cards or thumbnails (>=64px) by default on visual-entity routes instead of text-only list rows.".into(),
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }

    (
        UiRenderedAuditFacts {
            spec: audit.clone(),
            visual_entity_routes: visual_routes,
            expected_fingerprint: expected_fp,
            reported_fingerprint: parsed.source_fingerprint,
            fixture_items: parsed.fixture_items,
            routes: parsed.routes,
        },
        findings,
    )
}

pub fn emit_ui_rendered_audit_lean(
    audit: &UiRenderedAuditFacts,
    out: &mut String,
    theorems: &mut Vec<String>,
) {
    let b = &audit.spec;
    out.push_str(&format!(
        "\ndef uiRenderedExpectedFingerprint : String := {}\n",
        escape_lean_str(&audit.expected_fingerprint)
    ));
    out.push_str(&format!(
        "def uiRenderedReportedFingerprint : String := {}\n",
        escape_lean_str(&audit.reported_fingerprint)
    ));
    out.push_str(
        "theorem ui_audit_fingerprint_fresh : uiRenderedReportedFingerprint = uiRenderedExpectedFingerprint := by\n  decide\n",
    );
    theorems.push("BirkinProof.ui_audit_fingerprint_fresh".into());

    out.push_str(&format!(
        "def uiRenderedFixtureItems : Nat := {}\n",
        audit.fixture_items
    ));
    out.push_str(&format!(
        "def uiRenderedBudget : UiRenderedBudget := {{\n  minTextContrastX100 := {},\n  minSurfaceContrastX100 := {},\n  maxSurfaceContrastX100 := {},\n  maxXsTextPct := {},\n  maxBorderedBoxes := {},\n  maxFilterChips := {},\n  maxMetaPerItem := {},\n  maxCircleIndicators := {},\n  maxClippedTitles := {},\n  maxMobileOverflowPx := {},\n  maxLoadMoreButtons := {},\n  maxDialogMisaligned := {},\n  minRowHeightPx := {},\n  minBodyLineHeightX100 := {},\n  minFixtureItems := {}\n}}\n",
        b.min_text_contrast_x100,
        b.min_surface_contrast_x100,
        b.max_surface_contrast_x100,
        b.max_xs_text_pct,
        b.max_bordered_boxes,
        b.max_filter_chips,
        b.max_meta_per_item,
        b.max_circle_indicators,
        b.max_clipped_titles,
        b.max_mobile_overflow_px,
        b.max_load_more_buttons,
        b.max_dialog_misaligned,
        b.min_row_height_px,
        b.min_body_line_height_x100,
        b.min_fixture_items,
    ));
    out.push_str(
        "theorem ui_audit_fixture_scale_adequate : uiRenderedFixtureItems ≥ uiRenderedBudget.minFixtureItems := by\n  decide\n",
    );
    theorems.push("BirkinProof.ui_audit_fixture_scale_adequate".into());

    out.push_str(&format!(
        "def uiRenderedRequiredRoutes : List String := {}\n",
        lean_str_list(&b.required_routes)
    ));
    let route_items: Vec<String> = audit
        .routes
        .iter()
        .map(|r| {
            format!(
                "{{ routePath := {}, minTextContrastX100 := {}, lowContrastNodes := {}, minSurfaceContrastX100 := {}, maxSurfaceContrastX100 := {}, xsTextPct := {}, borderedBoxes := {}, visibleFilterChips := {}, maxMetaPerItem := {}, circleIndicatorCount := {}, clippedTitlesCount := {}, mobileOverflowPx := {}, loadMoreButtonCount := {}, dialogMisalignedCount := {}, minRowHeightPx := {}, minBodyLineHeightX100 := {}, brokenImageCount := {}, visualMediaCount := {}, loadedImageCount := {}, minMediaWidthPx := {}, minMediaHeightPx := {}, mediaCoveragePct := {}, textOnlyListLock := {} }}",
                escape_lean_str(&r.route),
                r.min_text_contrast_x100,
                r.low_contrast_nodes,
                r.min_surface_contrast_x100,
                r.max_surface_contrast_x100,
                r.xs_text_pct,
                r.bordered_boxes,
                r.visible_filter_chips,
                r.max_meta_per_item,
                r.circle_indicator_count,
                r.clipped_titles_count,
                r.mobile_overflow_px,
                r.load_more_button_count,
                r.dialog_misaligned_count,
                r.min_row_height_px,
                r.min_body_line_height_x100,
                r.broken_image_count,
                r.visual_media_count,
                r.loaded_image_count,
                r.min_media_width_px,
                r.min_media_height_px,
                r.media_coverage_pct,
                r.text_only_list_lock,
            )
        })
        .collect();
    out.push_str(&format!(
        "def uiRenderedRoutes : List UiRenderedRouteFact := [{}]\n",
        route_items.join(", ")
    ));
    out.push_str(
        "theorem ui_audit_all_routes_measured : ∀ req ∈ uiRenderedRequiredRoutes, ∃ r ∈ uiRenderedRoutes, r.routePath = req :=\n  allRequiredUiRoutesMeasured_sound (by decide)\n",
    );
    theorems.push("BirkinProof.ui_audit_all_routes_measured".into());

    out.push_str(
        "theorem ui_audit_rendered_ergonomics_sound : ∀ r ∈ uiRenderedRoutes, uiRenderedRouteValid uiRenderedBudget r = true :=\n  allUiRenderedRoutesValid_sound (by decide)\n",
    );
    theorems.push("BirkinProof.ui_audit_rendered_ergonomics_sound".into());

    out.push_str(
        "theorem ui_audit_zero_broken_images : ∀ r ∈ uiRenderedRoutes, r.brokenImageCount = 0 :=\n  allUiRoutesZeroBrokenImages_sound (by decide)\n",
    );
    theorems.push("BirkinProof.ui_audit_zero_broken_images".into());

    if !audit.visual_entity_routes.is_empty() {
        out.push_str(&format!(
            "def uiVisualMediaBudget : UiVisualMediaBudget := {{\n  minVisualMediaItems := {},\n  minMediaWidthPx := {},\n  minMediaHeightPx := {},\n  minMediaCoveragePct := {},\n  requireLoadedImages := {}\n}}\n",
            b.min_visual_media_items,
            b.min_visual_media_px,
            b.min_visual_media_px,
            b.min_media_coverage_pct,
            b.require_loaded_images_on_visual_routes,
        ));
        out.push_str(&format!(
            "def uiVisualEntityRoutes : List String := {}\n",
            lean_str_list(&audit.visual_entity_routes)
        ));
        out.push_str(
            "theorem ui_audit_visual_entities_verified : ∀ vr ∈ uiVisualEntityRoutes, ∃ r ∈ uiRenderedRoutes, r.routePath = vr ∧ uiVisualEntityRouteValid uiVisualMediaBudget r = true :=\n  allVisualEntityRoutesValid_sound (by decide)\n",
        );
        theorems.push("BirkinProof.ui_audit_visual_entities_verified".into());
    }
}
