//! Source-extracted Lean 4 formal proof extractor and emitter for `proofs.ui_uniformity`.

pub mod audit;
pub mod slop;

use crate::glob::matches_any;
use crate::imports_parser::{detect_go_module, extract_imports_for_file};
use crate::project_models::{ProjectFinding, ProjectSpec};
use crate::proof_models::UiUniformityProofSpec;
use crate::prove::lean::escape_lean_str;
use crate::prove::ui::audit::{
    emit_ui_rendered_audit_lean, extract_ui_rendered_audit_facts, UiRenderedAuditFacts,
};
use crate::prove::ui::slop::{emit_ui_slop_lean, scan_ui_slop_file, UiSlopFacts, UiSlopMatchers};
use crate::sensors::collect_target_files;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageTemplateFact {
    pub page_path: String,
    pub matched_template: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeViolationFact {
    pub rule_id: String,
    pub file_path: String,
    pub line_num: usize,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisualEntityBindingFact {
    pub route_path: String,
    pub page_path: String,
    pub binds_media_field: bool,
    pub renders_media_element: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UiUniformityFacts {
    pub approved_templates: Vec<String>,
    pub local_ui_violations: Vec<CodeViolationFact>,
    pub page_templates: Vec<PageTemplateFact>,
    pub forbidden_component_hits: Vec<CodeViolationFact>,
    pub manual_refresh_hits: Vec<CodeViolationFact>,
    pub load_more_hits: Vec<CodeViolationFact>,
    pub forbidden_badge_tone_hits: Vec<CodeViolationFact>,
    pub check_opacity_dimming: bool,
    pub opacity_dimming_hits: Vec<CodeViolationFact>,
    pub slop: UiSlopFacts,
    pub visual_entity_bindings: Vec<VisualEntityBindingFact>,
    pub rendered_audit: Option<UiRenderedAuditFacts>,
}

pub(crate) fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

pub(crate) fn lean_str_list(items: &[String]) -> String {
    if items.is_empty() {
        return "[]".into();
    }
    let inner: Vec<String> = items.iter().map(|s| escape_lean_str(s)).collect();
    format!("[{}]", inner.join(", "))
}

pub(crate) fn lean_violations_list(items: &[CodeViolationFact]) -> String {
    if items.is_empty() {
        return "[]".into();
    }
    let inner: Vec<String> = items
        .iter()
        .map(|v| {
            format!(
                "{{ ruleId := {}, filePath := {}, lineNum := {}, detail := {} }}",
                escape_lean_str(&v.rule_id),
                escape_lean_str(&v.file_path),
                v.line_num,
                escape_lean_str(&v.detail),
            )
        })
        .collect();
    format!("[{}]", inner.join(", "))
}

pub(crate) fn collect_reachable_ts_files(
    start_rel: &str,
    repo_root: &Path,
    go_mod: Option<&str>,
    max_depth: usize,
) -> Vec<(String, String)> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<(String, usize)> = vec![(start_rel.to_string(), 0)];
    let mut out = Vec::new();

    while let Some((rel, depth)) = queue.pop() {
        if !visited.insert(rel.clone()) {
            continue;
        }
        let abs = repo_root.join(&rel);
        let Ok(content) = fs::read_to_string(&abs) else {
            continue;
        };
        if depth < max_depth {
            for edge in extract_imports_for_file(&abs, repo_root, go_mod) {
                if let Some(resolved) = edge.resolved_path {
                    if !visited.contains(&resolved) {
                        queue.push((resolved, depth + 1));
                    }
                }
            }
        }
        out.push((rel, content));
    }
    out
}

fn page_rel_to_route_path(rel: &str) -> Option<String> {
    let norm = rel.replace('\\', "/");
    for prefix in ["app/", "src/app/"] {
        if let Some(rest) = norm.strip_prefix(prefix) {
            if rest == "page.tsx" || rest == "page.jsx" || rest == "page.ts" || rest == "page.js" {
                return Some("/".into());
            }
            for suffix in ["/page.tsx", "/page.jsx", "/page.ts", "/page.js"] {
                if let Some(dir) = rest.strip_suffix(suffix) {
                    let segs: Vec<&str> = dir
                        .split('/')
                        .filter(|s| !s.is_empty() && !(s.starts_with('(') && s.ends_with(')')))
                        .collect();
                    return Some(if segs.is_empty() {
                        "/".into()
                    } else {
                        format!("/{}", segs.join("/"))
                    });
                }
            }
        }
    }
    None
}

fn find_template_in_sources(sources: &[(String, String)], approved: &[String]) -> Option<String> {
    for tpl in approved {
        let jsx_open = format!("<{tpl}");
        for (_, content) in sources {
            if let Some(idx) = content.find(&jsx_open) {
                let after = content.as_bytes().get(idx + jsx_open.len()).copied();
                if matches!(after, Some(b' ' | b'\n' | b'\r' | b'\t' | b'>' | b'/')) {
                    return Some(tpl.clone());
                }
            }
        }
    }
    None
}

/// Extract concrete UI uniformity facts and actionable counterexample findings.
pub fn extract_ui_uniformity_facts(
    repo_root: &Path,
    spec: &ProjectSpec,
    ui: &UiUniformityProofSpec,
) -> (UiUniformityFacts, Vec<ProjectFinding>) {
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let targets = collect_target_files(&resolved_root, spec, None);
    let go_mod = detect_go_module(&resolved_root);

    let mut facts = UiUniformityFacts {
        approved_templates: ui.approved_templates.clone(),
        check_opacity_dimming: ui.forbid_opacity_dimming,
        slop: UiSlopFacts {
            check_raw_hex_colors: ui.forbid_raw_hex_colors,
            check_header_badges: ui.forbid_header_badges,
            check_filler_empty_copy: ui.forbid_filler_empty_copy,
            check_jsx_backticks: ui.forbid_jsx_backticks,
            ..Default::default()
        },
        ..Default::default()
    };
    let slop_matchers = UiSlopMatchers::new();
    let mut findings = Vec::new();

    let manual_refresh_re = Regex::new(
        r#"(?:\bRefreshCw\b|aria-label=["'][^"']*(?:Refresh|Sync now)[^"']*["']|title=["'][^"']*(?:Refresh|Sync now)[^"']*["']|>\s*(?:Refresh|Sync now)\s*<)"#,
    )
    .expect("valid manual refresh regex");
    let load_more_re = Regex::new(
        r#"(?i)(?:>\s*(?:load|show|view)\s+(?:\{[^}]*\}\s+)?more\b|aria-label=["'][^"']*(?:load|show|view)\s+more[^"']*["']|>\s*(?:もっと見る|さらに読み込む|さらに表示)\s*<|\b(?:Load more|Show \{[^}]+\} more)\b)"#,
    )
    .expect("valid load-more regex");
    let opacity_dim_re =
        Regex::new(r#"(?:^|[\s"'`:])(?:disabled:)?opacity-(?:[1-7][05]?|80)\b"#)
            .expect("valid opacity dimming regex");

    let mut rel_files: Vec<(String, PathBuf)> = targets
        .into_iter()
        .filter_map(|p| rel_posix(&p, &resolved_root).map(|r| (r, p)))
        .collect();
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

    for (rel, abs) in &rel_files {
        if !ui.forbid_local_ui_globs.is_empty() && matches_any(rel, &ui.forbid_local_ui_globs) {
            facts.local_ui_violations.push(CodeViolationFact {
                rule_id: "UI_LOCAL_PRIMITIVE_FORBIDDEN".into(),
                file_path: rel.clone(),
                line_num: 1,
                detail: format!("local UI primitive '{rel}' duplicates '{}'", ui.ui_package),
            });
            findings.push(ProjectFinding {
                rule: "PROOF_UI_LOCAL_PRIMITIVE".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(rel.clone()),
                line: Some(1),
                message: format!(
                    "Local UI primitive '{rel}' exists; UI primitives must be consumed from '{}'.",
                    ui.ui_package
                ),
                remediation: format!(
                    "Remove '{rel}' and import the shared primitive from '{}'.",
                    ui.ui_package
                ),
                details: BTreeMap::new(),
            });
        }

        if !ui.page_globs.is_empty()
            && matches_any(rel, &ui.page_globs)
            && !matches_any(rel, &ui.exempt_pages)
        {
            let reachable = collect_reachable_ts_files(rel, &resolved_root, go_mod.as_deref(), 2);
            let matched = find_template_in_sources(&reachable, &ui.approved_templates);
            if matched.is_none() {
                findings.push(ProjectFinding {
                    rule: "PROOF_UI_PAGE_TEMPLATE_MISSING".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(rel.clone()),
                    line: Some(1),
                    message: format!(
                        "Page '{rel}' does not render any approved layout template ({}).",
                        ui.approved_templates.join(", ")
                    ),
                    remediation: format!(
                        "Compose '{rel}' (or its client view) with one of [{}] from '{}'.",
                        ui.approved_templates.join(", "),
                        ui.ui_package
                    ),
                    details: BTreeMap::new(),
                });
            }
            facts.page_templates.push(PageTemplateFact {
                page_path: rel.clone(),
                matched_template: matched,
            });
        }

        let in_ui_surface = (!ui.page_globs.is_empty() && matches_any(rel, &ui.page_globs))
            || (!ui.feature_globs.is_empty() && matches_any(rel, &ui.feature_globs));
        if !in_ui_surface {
            continue;
        }
        let Ok(content) = fs::read_to_string(abs) else {
            continue;
        };

        for (idx, line) in content.lines().enumerate() {
            let line_num = idx + 1;
            for comp in &ui.forbid_components {
                let tag = format!("<{comp}");
                if line.contains(&tag)
                    || (line.contains("import") && line.contains(comp.as_str()))
                {
                    facts.forbidden_component_hits.push(CodeViolationFact {
                        rule_id: "UI_FORBIDDEN_COMPONENT".into(),
                        file_path: rel.clone(),
                        line_num,
                        detail: comp.clone(),
                    });
                    findings.push(ProjectFinding {
                        rule: "PROOF_UI_FORBIDDEN_COMPONENT".into(),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(rel.clone()),
                        line: Some(line_num),
                        message: format!(
                            "Forbidden UI component '{comp}' referenced in '{rel}:{line_num}'."
                        ),
                        remediation: format!(
                            "Replace '{comp}' with calm monochrome primitives from '{}'.",
                            ui.ui_package
                        ),
                        details: BTreeMap::new(),
                    });
                }
            }

            if ui.forbid_manual_refresh && manual_refresh_re.is_match(line) {
                facts.manual_refresh_hits.push(CodeViolationFact {
                    rule_id: "UI_MANUAL_REFRESH_FORBIDDEN".into(),
                    file_path: rel.clone(),
                    line_num,
                    detail: line.trim().chars().take(80).collect(),
                });
                findings.push(ProjectFinding {
                    rule: "PROOF_UI_MANUAL_REFRESH".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(rel.clone()),
                    line: Some(line_num),
                    message: format!(
                        "Manual refresh UI control found in '{rel}:{line_num}'; data must sync automatically on-demand."
                    ),
                    remediation: "Remove the manual Refresh/Sync button or icon and rely on live background sync.".into(),
                    details: BTreeMap::new(),
                });
            }

            if ui.forbid_load_more_buttons && load_more_re.is_match(line) {
                facts.load_more_hits.push(CodeViolationFact {
                    rule_id: "UI_LOAD_MORE_BUTTON_FORBIDDEN".into(),
                    file_path: rel.clone(),
                    line_num,
                    detail: line.trim().chars().take(80).collect(),
                });
                findings.push(ProjectFinding {
                    rule: "PROOF_UI_LOAD_MORE_BUTTON".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(rel.clone()),
                    line: Some(line_num),
                    message: format!("Manual 'Load more' / 'Show more' button found in '{rel}:{line_num}'."),
                    remediation: "Replace manual 'Load more' buttons with pagination (static sets) or scroll-triggered IntersectionObserver loading (dynamic feeds).".into(),
                    details: BTreeMap::new(),
                });
            }

            for tone in &ui.forbid_badge_tones {
                let single = format!("tone='{tone}'");
                let double = format!("tone=\"{tone}\"");
                if (line.contains(&single) || line.contains(&double))
                    && (line.contains("Badge") || line.contains("badge") || line.contains("tone="))
                    && !line.contains("InlineNotice")
                    && !line.contains("StatusDot")
                    && !line.contains("StatusLabel")
                {
                    facts.forbidden_badge_tone_hits.push(CodeViolationFact {
                        rule_id: "UI_FORBIDDEN_BADGE_TONE".into(),
                        file_path: rel.clone(),
                        line_num,
                        detail: tone.clone(),
                    });
                    findings.push(ProjectFinding {
                        rule: "PROOF_UI_FORBIDDEN_BADGE_TONE".into(),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(rel.clone()),
                        line: Some(line_num),
                        message: format!(
                            "Forbidden badge tone '{tone}' in '{rel}:{line_num}'."
                        ),
                        remediation: "Use calm monochrome Badge tones (neutral, accent, warn, danger) or StatusLabel.".into(),
                        details: BTreeMap::new(),
                    });
                }
            }

            if ui.forbid_opacity_dimming && opacity_dim_re.is_match(line) {
                facts.opacity_dimming_hits.push(CodeViolationFact {
                    rule_id: "UI_OPACITY_CONTRAST_DIMMING".into(),
                    file_path: rel.clone(),
                    line_num,
                    detail: line.trim().chars().take(80).collect(),
                });
                findings.push(ProjectFinding {
                    rule: "PROOF_UI_OPACITY_DIMMING".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(rel.clone()),
                    line: Some(line_num),
                    message: format!(
                        "Opacity-dimming class in '{rel}:{line_num}' silently degrades WCAG text/control contrast."
                    ),
                    remediation: "Use explicit high-contrast semantic tokens (text-ink-secondary, text-ink-muted, bg-rail) instead of opacity attenuation.".into(),
                    details: BTreeMap::new(),
                });
            }
        }
        scan_ui_slop_file(rel, &content, ui, &slop_matchers, &mut facts.slop, &mut findings);
    }

    if !ui.visual_entity_routes.is_empty() {
        let mut route_to_page: BTreeMap<String, String> = BTreeMap::new();
        for (rel, _) in &rel_files {
            if !ui.page_globs.is_empty() && matches_any(rel, &ui.page_globs) {
                if let Some(route) = page_rel_to_route_path(rel) {
                    route_to_page.insert(route, rel.clone());
                }
            }
        }
        for route in &ui.visual_entity_routes {
            if let Some(page_rel) = route_to_page.get(route) {
                let reachable =
                    collect_reachable_ts_files(page_rel, &resolved_root, go_mod.as_deref(), 4);
                let binds_media = reachable.iter().any(|(_, src)| {
                    ui.visual_media_field_markers
                        .iter()
                        .any(|m| !m.is_empty() && src.contains(m.as_str()))
                });
                let renders_media = reachable.iter().any(|(_, src)| {
                    ui.visual_media_component_markers
                        .iter()
                        .any(|m| !m.is_empty() && src.contains(m.as_str()))
                });
                if !binds_media || !renders_media {
                    findings.push(ProjectFinding {
                        rule: "PROOF_UI_VISUAL_ENTITY_TEXT_ONLY".into(),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(page_rel.clone()),
                        line: Some(1),
                        message: format!(
                            "Visual-entity route '{route}' ({page_rel}) fails visual media binding (binds_media_field={binds_media}, renders_media_element={renders_media}); visual entities must not be locked into text-only lists."
                        ),
                        remediation: "Wire a visual media field (e.g. image_url) and render a dedicated visual product/media component (<img / <ProductMedia / <MediaFrame) on this route.".into(),
                        details: BTreeMap::new(),
                    });
                }
                facts.visual_entity_bindings.push(VisualEntityBindingFact {
                    route_path: route.clone(),
                    page_path: page_rel.clone(),
                    binds_media_field: binds_media,
                    renders_media_element: renders_media,
                });
            } else {
                findings.push(ProjectFinding {
                    rule: "PROOF_UI_VISUAL_ENTITY_ROUTE_MISSING".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(".birkin/config.yaml".into()),
                    line: None,
                    message: format!(
                        "Declared visual_entity_route '{route}' did not resolve to any page matching page_globs."
                    ),
                    remediation: "Ensure the visual-entity route matches an existing page under app/**/page.tsx.".into(),
                    details: BTreeMap::new(),
                });
                facts.visual_entity_bindings.push(VisualEntityBindingFact {
                    route_path: route.clone(),
                    page_path: String::new(),
                    binds_media_field: false,
                    renders_media_element: false,
                });
            }
        }
    }

    if let Some(ref audit_spec) = ui.rendered_audit {
        let (audit_facts, audit_findings) =
            extract_ui_rendered_audit_facts(&resolved_root, spec, ui, audit_spec);
        findings.extend(audit_findings);
        facts.rendered_audit = Some(audit_facts);
    }

    (facts, findings)
}

/// Emit Lean 4 definitions and kernel-checked theorems for UI uniformity.
pub fn emit_ui_uniformity_lean(
    facts: &UiUniformityFacts,
    out: &mut String,
    theorems: &mut Vec<String>,
) {
    out.push_str(&format!(
        "\ndef uiApprovedTemplates : List String := {}\n",
        lean_str_list(&facts.approved_templates)
    ));
    out.push_str(&format!(
        "def uiLocalPrimitiveViolations : List CodeViolationFact := {}\n",
        lean_violations_list(&facts.local_ui_violations)
    ));
    out.push_str(
        "theorem ui_no_local_ui_primitives : uiLocalPrimitiveViolations = [] :=\n  noViolationsBool_sound (by decide)\n",
    );
    theorems.push("BirkinProof.ui_no_local_ui_primitives".into());

    let pages: Vec<String> = facts
        .page_templates
        .iter()
        .map(|p| {
            let tpl = match &p.matched_template {
                Some(t) => format!("some {}", escape_lean_str(t)),
                None => "none".into(),
            };
            format!(
                "{{ pagePath := {}, matchedTemplate := {tpl} }}",
                escape_lean_str(&p.page_path)
            )
        })
        .collect();
    out.push_str(&format!(
        "def uiPageTemplates : List UiPageTemplateFact := [{}]\n",
        pages.join(", ")
    ));
    out.push_str(
        "theorem ui_pages_use_approved_templates : ∀ p ∈ uiPageTemplates, uiPageTemplateValid uiApprovedTemplates p = true :=\n  allUiPagesUseApprovedTemplates_sound (by decide)\n",
    );
    theorems.push("BirkinProof.ui_pages_use_approved_templates".into());

    out.push_str(&format!(
        "def uiForbiddenComponentHits : List CodeViolationFact := {}\n",
        lean_violations_list(&facts.forbidden_component_hits)
    ));
    out.push_str(
        "theorem ui_no_forbidden_components : uiForbiddenComponentHits = [] :=\n  noViolationsBool_sound (by decide)\n",
    );
    theorems.push("BirkinProof.ui_no_forbidden_components".into());

    out.push_str(&format!(
        "def uiManualRefreshHits : List CodeViolationFact := {}\n",
        lean_violations_list(&facts.manual_refresh_hits)
    ));
    out.push_str(
        "theorem ui_no_manual_refresh : uiManualRefreshHits = [] :=\n  noViolationsBool_sound (by decide)\n",
    );
    theorems.push("BirkinProof.ui_no_manual_refresh".into());

    out.push_str(&format!(
        "def uiLoadMoreHits : List CodeViolationFact := {}\n",
        lean_violations_list(&facts.load_more_hits)
    ));
    out.push_str(
        "theorem ui_no_load_more_buttons : uiLoadMoreHits = [] :=\n  noViolationsBool_sound (by decide)\n",
    );
    theorems.push("BirkinProof.ui_no_load_more_buttons".into());

    out.push_str(&format!(
        "def uiForbiddenBadgeToneHits : List CodeViolationFact := {}\n",
        lean_violations_list(&facts.forbidden_badge_tone_hits)
    ));
    out.push_str(
        "theorem ui_no_forbidden_badge_tones : uiForbiddenBadgeToneHits = [] :=\n  noViolationsBool_sound (by decide)\n",
    );
    theorems.push("BirkinProof.ui_no_forbidden_badge_tones".into());

    if facts.check_opacity_dimming {
        out.push_str(&format!(
            "def uiOpacityDimmingHits : List CodeViolationFact := {}\n",
            lean_violations_list(&facts.opacity_dimming_hits)
        ));
        out.push_str(
            "theorem ui_no_opacity_contrast_dimming : uiOpacityDimmingHits = [] :=\n  noViolationsBool_sound (by decide)\n",
        );
        theorems.push("BirkinProof.ui_no_opacity_contrast_dimming".into());
    }

    emit_ui_slop_lean(&facts.slop, out, theorems);

    if !facts.visual_entity_bindings.is_empty() {
        let bindings: Vec<String> = facts
            .visual_entity_bindings
            .iter()
            .map(|b| {
                format!(
                    "{{ routePath := {}, pagePath := {}, bindsMediaField := {}, rendersMediaElement := {} }}",
                    escape_lean_str(&b.route_path),
                    escape_lean_str(&b.page_path),
                    b.binds_media_field,
                    b.renders_media_element,
                )
            })
            .collect();
        out.push_str(&format!(
            "def uiVisualEntityBindings : List UiVisualEntityBindingFact := [{}]\n",
            bindings.join(", ")
        ));
        out.push_str(
            "theorem ui_visual_entity_routes_bind_media : ∀ b ∈ uiVisualEntityBindings, uiVisualBindingValid b = true :=\n  allUiVisualBindingsValid_sound (by decide)\n",
        );
        theorems.push("BirkinProof.ui_visual_entity_routes_bind_media".into());
    }

    if let Some(ref audit) = facts.rendered_audit {
        emit_ui_rendered_audit_lean(audit, out, theorems);
    }
}
