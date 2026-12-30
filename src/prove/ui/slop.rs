//! Static AI-slop UI violation extractors and Lean 4 theorem emitters for `proofs.ui_uniformity`.

use crate::project_models::ProjectFinding;
use crate::proof_models::{UiRenderedAuditSpec, UiUniformityProofSpec};
use crate::prove::ui::{lean_violations_list, CodeViolationFact};
use crate::prove::ui::audit::UiRenderedRouteReport;
use regex::Regex;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct UiSlopFacts {
    pub check_raw_hex_colors: bool,
    pub raw_hex_color_hits: Vec<CodeViolationFact>,
    pub check_header_badges: bool,
    pub header_badge_hits: Vec<CodeViolationFact>,
    pub check_filler_empty_copy: bool,
    pub filler_empty_copy_hits: Vec<CodeViolationFact>,
    pub check_jsx_backticks: bool,
    pub jsx_backtick_hits: Vec<CodeViolationFact>,
}

pub struct UiSlopMatchers {
    hex6_re: Regex,
    hex3_ctx_re: Regex,
    header_open_re: Regex,
    header_close_re: Regex,
    badge_tag_re: Regex,
    filler_re: Regex,
    quoted_backtick_re: Regex,
    jsx_text_backtick_re: Regex,
}

impl UiSlopMatchers {
    pub fn new() -> Self {
        Self {
            hex6_re: Regex::new(
                r#"(?:^|[\s"'`(\[:,=])#[0-9a-fA-F]{6}(?:$|[\s"'`)\],;>/])"#,
            )
            .expect("valid hex6 regex"),
            hex3_ctx_re: Regex::new(
                r#"(?:(?:bg|text|border|ring|fill|stroke)-\[#[0-9a-fA-F]{3}\]|(?:color|fill|stroke|background)\s*[:=]\s*["']#[0-9a-fA-F]{3}["'])"#,
            )
            .expect("valid hex3 context regex"),
            header_open_re: Regex::new(r#"<(?:header|PageHeader|CardHeader)(?:[\s>]|$)"#)
                .expect("valid header open regex"),
            header_close_re: Regex::new(r#"</(?:header|PageHeader|CardHeader)\s*>"#)
                .expect("valid header close regex"),
            badge_tag_re: Regex::new(r#"<(?:Badge|MiracleChip)(?:[\s/>]|$)"#)
                .expect("valid badge tag regex"),
            filler_re: Regex::new(
                r#"(?i)\b(?:will appear here|once (?:events|data|items|snapshots|records) (?:are|have been) (?:recorded|published|created|added))\b"#,
            )
            .expect("valid filler empty copy regex"),
            quoted_backtick_re: Regex::new(
                r#"(?:"[^"\n]*`[A-Za-z0-9_./:@ -]+`[^"\n]*"|'[^'\n]*`[A-Za-z0-9_./:@ -]+`[^'\n]*')"#,
            )
            .expect("valid quoted backtick regex"),
            jsx_text_backtick_re: Regex::new(r#">[^<{\n]*`[A-Za-z0-9_./:@ -]+`[^<{\n]*<"#)
                .expect("valid jsx text backtick regex"),
        }
    }
}

impl Default for UiSlopMatchers {
    fn default() -> Self {
        Self::new()
    }
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*')
}

/// Extract static anti-slop facts and findings for a single UI surface file.
pub fn scan_ui_slop_file(
    rel: &str,
    content: &str,
    ui: &UiUniformityProofSpec,
    m: &UiSlopMatchers,
    facts: &mut UiSlopFacts,
    findings: &mut Vec<ProjectFinding>,
) {
    let mut header_depth: usize = 0;

    for (idx, line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if is_comment_line(trimmed) {
            continue;
        }

        if ui.forbid_raw_hex_colors
            && !line.contains("http://")
            && !line.contains("https://")
            && (m.hex6_re.is_match(line) || m.hex3_ctx_re.is_match(line))
        {
            facts.raw_hex_color_hits.push(CodeViolationFact {
                rule_id: "UI_RAW_HEX_COLOR_FORBIDDEN".into(),
                file_path: rel.to_string(),
                line_num,
                detail: trimmed.chars().take(80).collect(),
            });
            findings.push(ProjectFinding {
                rule: "PROOF_UI_RAW_HEX_COLOR".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(rel.to_string()),
                line: Some(line_num),
                message: format!(
                    "Raw hex color literal found in UI surface '{rel}:{line_num}'."
                ),
                remediation: format!(
                    "Use semantic design tokens or token-indexed series colors from '{}' instead of hardcoded hex literals.",
                    ui.ui_package
                ),
                details: BTreeMap::new(),
            });
        }

        if ui.forbid_header_badges {
            let opened = m.header_open_re.find_iter(line).count();
            let closed = m.header_close_re.find_iter(line).count();
            let self_closed = opened > 0 && line.contains("/>") && closed == 0;
            let active_in_header = header_depth > 0 || opened > 0;
            if active_in_header && m.badge_tag_re.is_match(line) {
                facts.header_badge_hits.push(CodeViolationFact {
                    rule_id: "UI_HEADER_BADGE_FORBIDDEN".into(),
                    file_path: rel.to_string(),
                    line_num,
                    detail: trimmed.chars().take(80).collect(),
                });
                findings.push(ProjectFinding {
                    rule: "PROOF_UI_HEADER_BADGE".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(rel.to_string()),
                    line: Some(line_num),
                    message: format!(
                        "Badge/chip rendered inside a page or card header in '{rel}:{line_num}'."
                    ),
                    remediation: "Keep headers free of decorative pills; render calm monochrome metadata or move status readouts into the body.".into(),
                    details: BTreeMap::new(),
                });
            }
            if !self_closed {
                header_depth = header_depth.saturating_add(opened).saturating_sub(closed);
            }
        }

        if ui.forbid_filler_empty_copy && m.filler_re.is_match(line) {
            facts.filler_empty_copy_hits.push(CodeViolationFact {
                rule_id: "UI_FILLER_EMPTY_COPY_FORBIDDEN".into(),
                file_path: rel.to_string(),
                line_num,
                detail: trimmed.chars().take(80).collect(),
            });
            findings.push(ProjectFinding {
                rule: "PROOF_UI_FILLER_EMPTY_COPY".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(rel.to_string()),
                line: Some(line_num),
                message: format!(
                    "Generic filler empty-state copy ('will appear here' / template boilerplate) found in '{rel}:{line_num}'."
                ),
                remediation: "Replace filler empty-state phrasing with concise factual state copy or omit the description.".into(),
                details: BTreeMap::new(),
            });
        }

        if ui.forbid_jsx_backticks
            && (m.quoted_backtick_re.is_match(line) || m.jsx_text_backtick_re.is_match(line))
        {
            facts.jsx_backtick_hits.push(CodeViolationFact {
                rule_id: "UI_JSX_BACKTICKS_FORBIDDEN".into(),
                file_path: rel.to_string(),
                line_num,
                detail: trimmed.chars().take(80).collect(),
            });
            findings.push(ProjectFinding {
                rule: "PROOF_UI_JSX_BACKTICKS".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(rel.to_string()),
                line: Some(line_num),
                message: format!(
                    "Raw markdown backticks found in UI copy at '{rel}:{line_num}'."
                ),
                remediation: "Remove markdown backticks from user-facing UI strings or render structured inline <code> elements where truly needed.".into(),
                details: BTreeMap::new(),
            });
        }
    }
}

/// Emit Lean 4 formal proofs for any enabled static anti-slop UI gates.
pub fn emit_ui_slop_lean(slop: &UiSlopFacts, out: &mut String, theorems: &mut Vec<String>) {
    if slop.check_raw_hex_colors {
        out.push_str(&format!(
            "def uiRawHexColorHits : List CodeViolationFact := {}\n",
            lean_violations_list(&slop.raw_hex_color_hits)
        ));
        out.push_str(
            "theorem ui_no_raw_hex_colors : uiRawHexColorHits = [] :=\n  noViolationsBool_sound (by decide)\n",
        );
        theorems.push("BirkinProof.ui_no_raw_hex_colors".into());
    }
    if slop.check_header_badges {
        out.push_str(&format!(
            "def uiHeaderBadgeHits : List CodeViolationFact := {}\n",
            lean_violations_list(&slop.header_badge_hits)
        ));
        out.push_str(
            "theorem ui_no_header_badges : uiHeaderBadgeHits = [] :=\n  noViolationsBool_sound (by decide)\n",
        );
        theorems.push("BirkinProof.ui_no_header_badges".into());
    }
    if slop.check_filler_empty_copy {
        out.push_str(&format!(
            "def uiFillerEmptyCopyHits : List CodeViolationFact := {}\n",
            lean_violations_list(&slop.filler_empty_copy_hits)
        ));
        out.push_str(
            "theorem ui_no_filler_empty_copy : uiFillerEmptyCopyHits = [] :=\n  noViolationsBool_sound (by decide)\n",
        );
        theorems.push("BirkinProof.ui_no_filler_empty_copy".into());
    }
    if slop.check_jsx_backticks {
        out.push_str(&format!(
            "def uiJsxBacktickHits : List CodeViolationFact := {}\n",
            lean_violations_list(&slop.jsx_backtick_hits)
        ));
        out.push_str(
            "theorem ui_no_jsx_backticks : uiJsxBacktickHits = [] :=\n  noViolationsBool_sound (by decide)\n",
        );
        theorems.push("BirkinProof.ui_no_jsx_backticks".into());
    }
}

/// Emit warning-only rendered DOM anti-slop telemetry findings (above-the-fold and duplicate status tokens).
pub fn check_rendered_slop_warnings(
    audit: &UiRenderedAuditSpec,
    r: &UiRenderedRouteReport,
    findings: &mut Vec<ProjectFinding>,
) {
    if let (Some(max_y), Some(actual_y)) = (
        audit.warn_max_primary_table_top_y_pct,
        r.primary_table_top_y_pct,
    ) {
        if actual_y > max_y {
            findings.push(ProjectFinding {
                rule: "PROOF_UI_PRIMARY_TABLE_FOLD".into(),
                category: "proof".into(),
                severity: "warning".into(),
                file: Some(audit.report_path.clone()),
                line: None,
                message: format!(
                    "Route '{}' primary table starts at {}% viewport height (warning threshold {}%).",
                    r.route, actual_y, max_y
                ),
                remediation: "Demote secondary KPI strips or charts below the primary table so data starts above the fold.".into(),
                details: BTreeMap::new(),
            });
        }
    }
    if let (Some(max_dup), Some(actual_dup)) = (
        audit.warn_max_duplicate_status_tokens,
        r.duplicate_status_tokens,
    ) {
        if actual_dup > max_dup {
            findings.push(ProjectFinding {
                rule: "PROOF_UI_DUPLICATE_STATUS_TOKENS".into(),
                category: "proof".into(),
                severity: "warning".into(),
                file: Some(audit.report_path.clone()),
                line: None,
                message: format!(
                    "Route '{}' repeats {} duplicate status token(s) across chrome regions (warning threshold {}).",
                    r.route, actual_dup, max_dup
                ),
                remediation: "Consolidate repeated status labels into a single canonical location instead of repeating pills in headers and sub-panels.".into(),
                details: BTreeMap::new(),
            });
        }
    }
}
