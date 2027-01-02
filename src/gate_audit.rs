//! Gate-integrity sensors preventing empty verification gates, disabled CI parity,
//! forbidden native browser dialogs in Web/UI/Tauri/Electron sources, and internal
//! host/token exposure on public surfaces.

use crate::glob::{fnmatch_ci, CompiledGlobSet};
use crate::models::{Finding, RuntimeGuardsPolicy};
use crate::project_models::{find_spec_file, ProjectFinding, ProjectSpec};
pub use crate::sensors::surface::{
    audit_global_public_surface_policy, audit_global_ui_philosophy_policy,
    audit_public_surface_tokens, audit_ui_native_dialogs, audit_ui_philosophy_contract,
    is_public_surface_path,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const UI_FRAMEWORK_DEPS: &[&str] = &[
    "next", "react", "react-dom", "vue", "nuxt", "svelte", "@sveltejs/kit",
    "solid-js", "astro", "tailwindcss", "@radix-ui/react-dialog", "@vitejs/plugin-react",
    "@tauri-apps/api", "@tauri-apps/cli", "electron", "electron-builder",
];

const UI_FILE_EXTENSIONS: &[&str] = &[".tsx", ".jsx", ".vue", ".svelte"];

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

/// Returns true if `path` points to a Birkin project specification file.
pub fn is_birkin_spec_path(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('\\', "/");
    normalized.ends_with("/.birkin/config.yaml")
        || normalized.ends_with("/.birkin/config.yml")
        || normalized == ".birkin/config.yaml"
        || normalized == ".birkin/config.yml"
        || normalized.ends_with("/birkin.yaml")
        || normalized == "birkin.yaml"
}

/// Detects whether a repository is a Web/UI/Tauri/Electron project.
pub fn detect_web_ui_project(repo_root: &Path, spec: &ProjectSpec) -> Option<String> {
    for rel in ["src-tauri/tauri.conf.json", "tauri.conf.json"] {
        if repo_root.join(rel).is_file() {
            return Some(format!("Tauri manifest '{rel}'"));
        }
    }
    let pkg_path = repo_root.join("package.json");
    if pkg_path.is_file() {
        if let Ok(raw) = fs::read_to_string(&pkg_path) {
            if let Ok(Value::Object(pkg)) = serde_json::from_str::<Value>(&raw) {
                for section in ["dependencies", "devDependencies"] {
                    if let Some(deps) = pkg.get(section).and_then(Value::as_object) {
                        for fw in UI_FRAMEWORK_DEPS {
                            if deps.contains_key(*fw) {
                                return Some(format!("package.json {section} includes '{fw}'"));
                            }
                        }
                    }
                }
            }
        }
    }

    let exclude_set = CompiledGlobSet::new(&spec.project.exclude_globs);
    let walker = WalkDir::new(repo_root)
        .max_depth(6)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let Some(rel) = rel_posix(entry.path(), repo_root) else {
                return false;
            };
            if rel == ".birkin/cache"
                || rel.starts_with(".birkin/cache/")
                || rel.contains("/.birkin/cache/")
            {
                return false;
            }
            if entry.file_type().is_dir() {
                !exclude_set.is_match(&rel) && !exclude_set.is_match(&format!("{rel}/x"))
            } else {
                !exclude_set.is_match(&rel)
            }
        });

    for entry in walker.filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(rel) = rel_posix(entry.path(), repo_root) else {
            continue;
        };
        let low = rel.to_ascii_lowercase();
        if UI_FILE_EXTENSIONS.iter().any(|ext| low.ends_with(ext)) {
            return Some(format!("UI source file '{rel}'"));
        }
    }
    None
}

fn has_design_system_doc(repo_root: &Path, spec: &ProjectSpec) -> bool {
    if repo_root.join("docs/DESIGN_SYSTEM.md").is_file()
        || repo_root.join("DESIGN_SYSTEM.md").is_file()
    {
        return true;
    }
    spec.orientation.required_docs.iter().any(|doc| {
        let low = doc.to_ascii_lowercase();
        (low.contains("design") || low.contains("ui-spec") || low.contains("styleguide"))
            && repo_root.join(doc).is_file()
    })
}

fn has_ui_verify_command(spec: &ProjectSpec) -> bool {
    const UI_VERIFY_TOKENS: &[&str] = &[
        "design",
        "verify:ui",
        "verify-ui",
        "playwright",
        "storybook",
        "a11y",
        "visual",
        "smoke",
    ];
    spec.verify.commands.iter().any(|cmd| {
        let hay = format!("{} {}", cmd.name, cmd.cmd).to_ascii_lowercase();
        UI_VERIFY_TOKENS.iter().any(|tok| hay.contains(tok))
    })
}

fn has_ui_regex_rule(spec: &ProjectSpec) -> bool {
    const UI_GLOB_MARKERS: &[&str] = &[
        ".tsx",
        ".jsx",
        ".vue",
        ".svelte",
        ".css",
        "components/",
        "app/",
        "pages/",
        "styles/",
    ];
    spec.invariants.custom_regex_rules.iter().any(|rule| {
        rule.globs.iter().any(|g| {
            let low = g.to_ascii_lowercase();
            UI_GLOB_MARKERS.iter().any(|m| low.contains(m))
        })
    })
}

fn is_release_only_workflow(val: &serde_yaml::Value) -> bool {
    let key = |s: &str| serde_yaml::Value::String(s.into());
    let Some(on_map) = val
        .as_mapping()
        .and_then(|m| m.get(key("on")))
        .and_then(serde_yaml::Value::as_mapping)
    else {
        return false;
    };
    if on_map.contains_key(key("pull_request")) {
        return false;
    }
    if let Some(push) = on_map
        .get(key("push"))
        .and_then(serde_yaml::Value::as_mapping)
    {
        return push.contains_key(key("tags")) && !push.contains_key(key("branches"));
    }
    on_map.contains_key(key("release"))
}

/// Extract `(workflow_rel_path, command_line)` pairs from `.github/workflows/*.yml|yaml`.
pub fn extract_ci_run_commands(repo_root: &Path) -> Vec<(String, String)> {
    let wf_dir = repo_root.join(".github").join("workflows");
    if !wf_dir.is_dir() {
        return Vec::new();
    }
    let mut wf_files: Vec<PathBuf> = fs::read_dir(&wf_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("yml") | Some("yaml")
                )
        })
        .collect();
    wf_files.sort();

    let mut commands = Vec::new();
    for wf in wf_files {
        let rel = rel_posix(&wf, repo_root).unwrap_or_else(|| wf.to_string_lossy().into_owned());
        let Ok(text) = fs::read_to_string(&wf) else {
            continue;
        };
        let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(&text) else {
            continue;
        };
        if is_release_only_workflow(&val) {
            continue;
        }
        let Some(jobs) = val
            .as_mapping()
            .and_then(|m| m.get(serde_yaml::Value::String("jobs".into())))
            .and_then(serde_yaml::Value::as_mapping)
        else {
            continue;
        };
        for job in jobs.values() {
            let Some(steps) = job
                .as_mapping()
                .and_then(|m| m.get(serde_yaml::Value::String("steps".into())))
                .and_then(serde_yaml::Value::as_sequence)
            else {
                continue;
            };
            for step in steps {
                if let Some(run_val) = step
                    .as_mapping()
                    .and_then(|m| m.get(serde_yaml::Value::String("run".into())))
                    .and_then(serde_yaml::Value::as_str)
                {
                    for line in run_val.lines() {
                        let cleaned = line.trim();
                        if !cleaned.is_empty() && !cleaned.starts_with('#') {
                            commands.push((rel.clone(), cleaned.to_string()));
                        }
                    }
                }
            }
        }
    }
    commands
}

/// Extracts verification-like `run:` commands from non-release CI workflows.
pub fn extract_verify_like_ci_commands(repo_root: &Path) -> Vec<(String, String)> {
    const SKIPS: &[&str] = &[
        "pip install", "npm ci", "npm install", "pnpm install", "yarn install", "bun install",
        "cargo fetch", "go mod download", "apt-get", "brew install", "uv sync",
        "elan default", "elan toolchain", "swift package resolve", "swift package reset",
    ];
    const TOKENS: &[&str] = &[
        "pytest", "ruff", "mypy", "pyright", "go test", "go vet", "golangci-lint",
        "cargo test", "cargo clippy", "cargo check", "lake build", "lake exe",
        "swift build", "swift test", "swiftlint", "swiftformat",
        "npm test", "npm run lint", "npm run test", "npm run typecheck",
        "pnpm test", "pnpm run", "bun test", "bun run ", "vitest", "jest", "eslint", "tsc",
    ];
    extract_ci_run_commands(repo_root)
        .into_iter()
        .filter(|(_, cmd)| {
            let low = cmd.to_ascii_lowercase();
            if SKIPS.iter().any(|s| low.contains(s)) {
                return false;
            }
            TOKENS.iter().any(|t| low.contains(t))
                || low.starts_with("birkin ")
                || low.contains("&& birkin ")
                || low.contains("; birkin ")
        })
        .collect()
}

/// Audits fail-closed gate integrity, Web/UI native browser dialogs, and global public-surface tokens.
pub fn audit_gate_integrity(
    repo_root: &Path,
    spec: &ProjectSpec,
    verify_like_ci: &[(String, String)],
) -> Vec<ProjectFinding> {
    let mut findings = Vec::new();
    let global_policy = crate::loop_enforcement::load_global_policy_or_default(None);

    if !spec.verify.check_ci_parity && !verify_like_ci.is_empty() {
        let mut details = BTreeMap::new();
        let cmds: Vec<&str> = verify_like_ci.iter().map(|(_, c)| c.as_str()).collect();
        details.insert("ci_commands".into(), json!(cmds));
        findings.push(ProjectFinding {
            rule: "ADMISSION_CI_PARITY_DISABLED".into(),
            category: "admission".into(),
            severity: "error".into(),
            file: Some(".birkin/config.yaml".into()),
            line: None,
            message: format!(
                "verify.check_ci_parity is false while CI defines {} verification command(s) (first in {}).",
                verify_like_ci.len(),
                verify_like_ci[0].0
            ),
            remediation: "Set `verify.check_ci_parity: true` in .birkin/config.yaml and mirror CI verification commands under verify.commands.".into(),
            details,
        });
    }

    if let Some(ui_evidence) = detect_web_ui_project(repo_root, spec) {
        let has_design_doc = has_design_system_doc(repo_root, spec);
        let has_ui_verify = has_ui_verify_command(spec);
        if find_spec_file(repo_root).is_some()
            && !has_design_doc
            && !has_ui_verify
            && !has_ui_regex_rule(spec)
        {
            let mut details = BTreeMap::new();
            details.insert("detected_via".into(), json!(ui_evidence));
            findings.push(ProjectFinding {
                rule: "UI_EMPTY_DESIGN_GATE".into(),
                category: "admission".into(),
                severity: "error".into(),
                file: Some(".birkin/config.yaml".into()),
                line: None,
                message: format!(
                    "Web/UI repository ({ui_evidence}) has no design-system spec doc, no UI/design verify command, and no UI-scoped custom_regex_rules; empty UI gates cannot pass."
                ),
                remediation: "Add docs/DESIGN_SYSTEM.md (in orientation.required_docs), a design/UI verification command (e.g. verify:design or smoke/Playwright), and UI token/component custom_regex_rules in .birkin/config.yaml.".into(),
                details,
            });
        }
        findings.extend(audit_ui_native_dialogs(repo_root, spec, &ui_evidence));
        findings.extend(audit_global_ui_philosophy_policy(
            repo_root,
            spec,
            &ui_evidence,
            has_design_doc,
            has_ui_verify,
        ));
        findings.extend(crate::sensors::typography::audit_global_web_ui_typography(
            repo_root, spec,
        ));
        findings.extend(crate::loop_enforcement::audit_global_ui_anti_slop_repo(
            repo_root,
            spec,
            &global_policy.ui_philosophy,
        ));
    }

    findings.extend(crate::loop_enforcement::audit_global_backend_floor_repo(
        repo_root,
        spec,
        &global_policy.loop_enforcement,
    ));
    findings.extend(audit_global_public_surface_policy(repo_root, spec));
    findings
}

/// Layer 1E: fail-closed Hermes runtime execution guard invariants.
pub fn check_runtime_guards(
    cfg: &Map<String, Value>,
    guards: &RuntimeGuardsPolicy,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if guards.require_birkin_plugin_enabled {
        let enabled = cfg
            .get("plugins")
            .and_then(|p| p.get("enabled"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().any(|v| v.as_str() == Some("birkin")))
            .unwrap_or(false);
        if !enabled {
            findings.push(Finding {
                rule: "POLICY_BIRKIN_PLUGIN_DISABLED".into(),
                severity: "error".into(),
                layer: "policy".into(),
                message: "plugins.enabled does not include 'birkin' while runtime_guards.require_birkin_plugin_enabled=true.".into(),
                remediation: "Enable the 'birkin' plugin in ~/.hermes/config.yaml and use the private Hermes layer in SIDECHANNEL1/birkin-sidechannel (`birkin-hermes`).".into(),
                details: BTreeMap::new(),
            });
        }
    }
    if guards.require_verify_on_stop {
        let verify_on_stop = cfg
            .get("agent")
            .and_then(|a| a.get("verify_on_stop"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !verify_on_stop {
            findings.push(Finding {
                rule: "POLICY_VERIFY_ON_STOP_DISABLED".into(),
                severity: "error".into(),
                layer: "policy".into(),
                message: "agent.verify_on_stop is not true while runtime_guards.require_verify_on_stop=true.".into(),
                remediation: "Set `agent.verify_on_stop: true` in ~/.hermes/config.yaml so pre_verify gates run before turn completion.".into(),
                details: BTreeMap::new(),
            });
        }
    }
    if !guards.forbid_approvals_deny_patterns.is_empty() {
        if let Some(deny_list) = cfg
            .get("approvals")
            .and_then(|a| a.get("deny"))
            .and_then(Value::as_array)
        {
            for item in deny_list.iter().filter_map(Value::as_str) {
                let matched: Vec<String> = guards
                    .forbid_approvals_deny_patterns
                    .iter()
                    .filter(|pat| fnmatch_ci(item, pat))
                    .cloned()
                    .collect();
                if !matched.is_empty() {
                    let mut details = BTreeMap::new();
                    details.insert("entry".into(), json!(item));
                    details.insert("patterns".into(), json!(matched));
                    findings.push(Finding {
                        rule: "POLICY_FORBIDDEN_APPROVALS_DENY".into(),
                        severity: "error".into(),
                        layer: "policy".into(),
                        message: format!("approvals.deny entry '{item}' matches forbidden wildcard bandaid pattern(s): {matched:?}."),
                        remediation: "Remove the blanket approvals.deny entry and use Birkin pre_tool_call guards or scoped sudoers instead.".into(),
                        details,
                    });
                }
            }
        }
    }
    if guards.require_git_pre_push_hook {
        let hooks_dir = std::process::Command::new("git")
            .args(["config", "--global", "--get", "core.hooksPath"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());
        let wired = hooks_dir
            .as_deref()
            .map(|dir| {
                let p = Path::new(dir).join("pre-push");
                let is_exec = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::metadata(&p)
                            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
                            .unwrap_or(false)
                    }
                    #[cfg(not(unix))]
                    {
                        p.is_file()
                    }
                };
                is_exec
                    && fs::read_to_string(&p)
                        .map(|txt| txt.contains("hook pre-push") && txt.contains("birkin"))
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        if !wired {
            findings.push(Finding {
                rule: "POLICY_GIT_PRE_PUSH_MISSING".into(),
                severity: "error".into(),
                layer: "policy".into(),
                message: "Global Git pre-push hook does not invoke `birkin hook pre-push` while runtime_guards.require_git_pre_push_hook=true.".into(),
                remediation: "Wire `birkin hook pre-push` into your global Git core.hooksPath/pre-push (marked with `# birkin-managed-pre-push`) or run `birkin install-hooks --target git`.".into(),
                details: BTreeMap::new(),
            });
        }
    }
    findings
}
