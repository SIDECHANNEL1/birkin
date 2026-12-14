//! Fail-closed client for the compiled Lean 4 decision kernel (`birkin-kernel`).
//!
//! All five workflow contracts (`plan`, `scope`, `authority`, `stage`, `review_closure`)
//! delegate their admission verdicts to the native executable compiled directly from
//! `lean/BirkinSpec/`. Missing or malformed kernel responses fail closed with an error;
//! there is no unproved Rust decision fallback.

use crate::constants::home_dir;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};

pub const KERNEL_CONTRACT_VERSION: u64 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelPlanTask {
    pub id: String,
    pub status: String,
    pub depends_on: Vec<String>,
    pub has_completion_evidence: bool,
    pub allowed_paths_nonempty: bool,
    pub verification_nonempty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelBlockingQuestion {
    pub id: String,
    pub blocks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelPlanRequest {
    pub tasks: Vec<KernelPlanTask>,
    pub questions: Vec<KernelBlockingQuestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelPlanDispatchRequest {
    pub intent: String,
    pub task_id: String,
    pub tasks: Vec<KernelPlanTask>,
    pub questions: Vec<KernelBlockingQuestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelPathDecision {
    pub inside_root: bool,
    pub matched_allowed: bool,
    pub matched_forbidden: bool,
    pub matched_verify_output: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelScopeRequest {
    pub authority: String,
    pub decisions: Vec<KernelPathDecision>,
    pub my_writes: Vec<String>,
    pub other_active_writes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelAuthorityRequest {
    pub role: String,
    pub requested_tier: String,
    pub explicit_f_auth: bool,
    pub is_refusal_retry: bool,
    pub prev_tier: String,
    pub retries_after_first: u32,
    pub forbidden_model: bool,
    pub same_impl_runtime: bool,
    pub same_impl_model: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelStageRequest {
    pub stage: String,
    pub discovered_tests: usize,
    pub executed_tests: usize,
    pub toolchain_matched: bool,
    pub receipt_chain_ok: bool,
    pub tree_bound_ok: bool,
    pub review_passed: bool,
    pub sawyer_staged_exact: bool,
    pub sawyer_excluded_clean: bool,
    pub gpg_sign_required: bool,
    pub gpg_sig_valid: bool,
    pub remote_head_matches: bool,
    pub ci_passed: bool,
    pub release_authorized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelReviewItem {
    pub item_key: String,
    pub classification: String,
    pub replied: bool,
    pub resolved: bool,
    pub fix_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelReviewClosureRequest {
    pub request_re_review: bool,
    pub items: Vec<KernelReviewItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelBlockerRequest {
    pub kind: String,
    pub observed_premises: usize,
    pub unverified_assumptions: usize,
    pub remaining_authorized_paths: usize,
    pub unit_inspected: bool,
    pub process_owner_inspected: bool,
    pub process_owned_by_caller: bool,
    pub auto_restart_enabled: bool,
    pub sudo_noninteractive_allowed: bool,
    pub user_unit_manageable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelCutoverRequest {
    pub config_valid: bool,
    pub service_active: bool,
    pub config_reloaded: bool,
    pub origin_healthy: bool,
    pub edge_probe_ok: bool,
    pub edge_auth_redirect_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockerKernelVerdict {
    pub verdict: KernelVerdict,
    pub self_reload_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVerdict {
    pub admitted: bool,
    pub reasons: Vec<String>,
    pub kernel_bin: String,
    pub kernel_version: String,
    pub contract_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanKernelVerdict {
    pub verdict: KernelVerdict,
    pub ready_tasks: Vec<String>,
    pub blocked_tasks: Vec<String>,
    pub done_tasks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeKernelVerdict {
    pub verdict: KernelVerdict,
    pub path_admitted: Vec<bool>,
    pub overlapping_writes: Vec<String>,
}

fn kernel_bin_name() -> &'static str {
    if cfg!(windows) { "birkin-kernel.exe" } else { "birkin-kernel" }
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(unix))]
    { path.is_file() }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCompatibilityReport {
    pub selected_bin: PathBuf,
    pub kernel_version: String,
    pub contract_version: u64,
    pub supported_ops: Vec<String>,
}

impl KernelCompatibilityReport {
    fn supports_op(&self, required_op: Option<&str>) -> bool {
        let Some(op) = required_op else { return true };
        if !self.supported_ops.is_empty() {
            return self.supported_ops.iter().any(|s| s == op);
        }
        // Legacy pre-manifest binaries do not implement newer operations like `fanout_admit`.
        op != "fanout_admit"
    }
}

type ProbeCacheKey = (PathBuf, u64, Option<std::time::SystemTime>);
type ProbeCacheMap = std::collections::BTreeMap<ProbeCacheKey, Result<KernelCompatibilityReport, String>>;

fn probe_cache() -> &'static Mutex<ProbeCacheMap> {
    static CACHE: OnceLock<Mutex<ProbeCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(std::collections::BTreeMap::new()))
}

fn probe_kernel_info(bin: &Path) -> Result<KernelCompatibilityReport, String> {
    if !is_executable_file(bin) {
        return Err(format!("missing or non-executable binary {}", bin.display()));
    }
    let meta = std::fs::metadata(bin).ok();
    let cache_key: ProbeCacheKey = (
        std::fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf()),
        meta.as_ref().map_or(0, |m| m.len()),
        meta.and_then(|m| m.modified().ok()),
    );
    if let Some(cached) = probe_cache().lock().unwrap_or_else(|e| e.into_inner()).get(&cache_key).cloned() {
        return cached;
    }
    let run_probe = || -> Result<KernelCompatibilityReport, String> {
        let mut sess = spawn_kernel_session(bin)?;
        let raw_res = exchange_line(&mut sess, r#"{"op":"info"}"#);
        drop(sess);
        let raw = raw_res?;
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid info JSON from {}: {e}", bin.display()))?;
        if parsed.get("ok").and_then(Value::as_bool) != Some(true)
            || parsed.get("kernel").and_then(Value::as_str) != Some("birkin-kernel")
        {
            let err = parsed.get("error").and_then(Value::as_str).unwrap_or("unexpected handshake");
            return Err(format!("kernel {} rejected info handshake ({err})", bin.display()));
        }
        let contract_version = parsed.get("contract_version").and_then(Value::as_u64)
            .ok_or_else(|| format!("kernel {} response missing contract_version", bin.display()))?;
        if contract_version != KERNEL_CONTRACT_VERSION {
            return Err(format!(
                "kernel {} contract_version mismatch (expected {KERNEL_CONTRACT_VERSION}, got {contract_version})",
                bin.display()
            ));
        }
        let kernel_version = parsed.get("kernel_version").and_then(Value::as_str).unwrap_or("unknown").to_string();
        let supported_ops = match parsed.get("supported_ops") {
            Some(Value::Array(arr)) => arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect(),
            None => Vec::new(),
            Some(_) => return Err(format!("kernel {} returned non-array supported_ops", bin.display())),
        };
        Ok(KernelCompatibilityReport {
            selected_bin: bin.to_path_buf(), kernel_version, contract_version, supported_ops,
        })
    };
    let result = run_probe();
    probe_cache().lock().unwrap_or_else(|e| e.into_inner()).insert(cache_key, result.clone());
    result
}

pub fn select_compatible_kernel_from(
    explicit_override: Option<&Path>,
    trusted_candidates: &[PathBuf],
    fallback_candidates: &[PathBuf],
    required_op: Option<&str>,
) -> Result<KernelCompatibilityReport, String> {
    let remediation = "Rebuild and install a matching kernel alongside `birkin` via `(cd lean && lake build) && cp lean/.lake/build/bin/birkin-kernel <install-bin-dir>/`.";
    if let Some(path) = explicit_override {
        if !is_executable_file(path) {
            return Err(format!("BIRKIN_KERNEL_BIN points to missing or non-executable Lean kernel binary: {}", path.display()));
        }
        let rep = probe_kernel_info(path).map_err(|e| format!("Explicit Lean kernel {} is incompatible: {e}. {remediation}", path.display()))?;
        if !rep.supports_op(required_op) {
            return Err(format!(
                "Explicit Lean kernel {} (version {}, contract_version {}) does not support operation '{}'. {remediation}",
                path.display(), rep.kernel_version, rep.contract_version, required_op.unwrap_or("unknown")
            ));
        }
        return Ok(rep);
    }

    let mut seen = std::collections::BTreeSet::new();
    let existing_trusted: Vec<PathBuf> = trusted_candidates
        .iter()
        .filter(|p| is_executable_file(p) && seen.insert(std::fs::canonicalize(p).unwrap_or_else(|_| (*p).clone())))
        .cloned()
        .collect();
    if !existing_trusted.is_empty() {
        let mut rejected_notes = Vec::new();
        for cand in &existing_trusted {
            match probe_kernel_info(cand) {
                Ok(rep) if rep.supports_op(required_op) => return Ok(rep),
                Ok(rep) => rejected_notes.push(format!(
                    "{} (version {}, contract_version {} lacks operation '{}')",
                    cand.display(), rep.kernel_version, rep.contract_version, required_op.unwrap_or("unknown")
                )),
                Err(e) => rejected_notes.push(format!("{} ({e})", cand.display())),
            }
        }
        return Err(format!(
            "No compatible Lean 4 `birkin-kernel` found for operation '{}'; inspected: {}. {remediation}",
            required_op.unwrap_or("info"),
            rejected_notes.join("; ")
        ));
    }

    if let Some(first_fb) = fallback_candidates.iter().find(|p| is_executable_file(p)) {
        let rep = probe_kernel_info(first_fb)
            .map_err(|e| format!("Selected fallback Lean kernel {} is incompatible: {e}. {remediation}", first_fb.display()))?;
        if !rep.supports_op(required_op) {
            return Err(format!(
                "Selected fallback Lean kernel {} (version {}, contract_version {}) does not support operation '{}'. {remediation}",
                first_fb.display(), rep.kernel_version, rep.contract_version, required_op.unwrap_or("unknown")
            ));
        }
        return Ok(rep);
    }

    Err("Lean 4 decision kernel binary `birkin-kernel` not found. Build it with `cd lean && lake build` or set BIRKIN_KERNEL_BIN.".into())
}

fn cli_derived_build_kernel(exe_dir: &Path, kernel_name: &str) -> Option<PathBuf> {
    let mut cur = Some(exe_dir);
    for _ in 0..4 {
        let dir = cur?;
        if dir.file_name().and_then(|n| n.to_str()) == Some("target") {
            return dir
                .parent()
                .map(|root| root.join("lean/.lake/build/bin").join(kernel_name));
        }
        cur = dir.parent();
    }
    None
}

/// Collect trusted kernel candidates strictly from the CLI sibling directory, a Cargo
/// `target/` build tree enclosing the CLI binary, and the known Birkin source build —
/// never from arbitrary working-directory (`cwd`) ancestors.
pub fn collect_trusted_kernel_candidates(
    exe_path: Option<&Path>,
    known_source_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let name = kernel_bin_name();
    let mut trusted = Vec::new();
    if let Some(exe) = exe_path {
        if let Some(dir) = exe.parent() {
            trusted.push(dir.join(name));
            if let Some(bk) = cli_derived_build_kernel(dir, name) {
                trusted.push(bk);
            }
        }
        if let Ok(canon) = std::fs::canonicalize(exe) {
            if let Some(dir) = canon.parent() {
                trusted.push(dir.join(name));
                if let Some(bk) = cli_derived_build_kernel(dir, name) {
                    trusted.push(bk);
                }
            }
        }
    }
    if let Some(src_dir) = known_source_dir {
        trusted.push(src_dir.join("lean/.lake/build/bin").join(name));
    }
    trusted
}

fn collect_kernel_candidates() -> (Option<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let explicit = env::var("BIRKIN_KERNEL_BIN").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).map(PathBuf::from);
    let name = kernel_bin_name();
    let exe = env::current_exe().ok();
    let trusted = collect_trusted_kernel_candidates(exe.as_deref(), Some(Path::new(env!("CARGO_MANIFEST_DIR"))));
    let mut fallbacks = Vec::new();
    if let Some(path_var) = env::var_os("PATH") {
        fallbacks.extend(env::split_paths(&path_var).map(|dir| dir.join(name)));
    }
    let home = home_dir();
    fallbacks.extend([home.join(".local/bin").join(name), home.join(".hermes/scripts").join(name)]);
    (explicit, trusted, fallbacks)
}

pub fn diagnose_kernel_compatibility(required_op: &str) -> Result<KernelCompatibilityReport, String> {
    let (explicit, trusted, fallbacks) = collect_kernel_candidates();
    select_compatible_kernel_from(explicit.as_deref(), &trusted, &fallbacks, Some(required_op))
}

pub fn resolve_kernel_bin() -> Result<PathBuf, String> {
    let (explicit, trusted, fallbacks) = collect_kernel_candidates();
    select_compatible_kernel_from(explicit.as_deref(), &trusted, &fallbacks, None).map(|r| r.selected_bin)
}

struct KernelSession {
    bin: PathBuf,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Drop for KernelSession {
    fn drop(&mut self) {
        drop(self.stdin.take());
        for _ in 0..10 {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn kernel_session_slot() -> &'static Mutex<Option<KernelSession>> {
    static SLOT: OnceLock<Mutex<Option<KernelSession>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn spawn_kernel_session(bin: &Path) -> Result<KernelSession, String> {
    let mut child = Command::new(bin)
        .arg("--serve")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed spawning Lean kernel {}: {e}", bin.display()))?;
    let stdin = child.stdin.take().ok_or_else(|| format!("Failed opening stdin for Lean kernel {}", bin.display()))?;
    let stdout = child.stdout.take().ok_or_else(|| format!("Failed opening stdout for Lean kernel {}", bin.display()))?;
    Ok(KernelSession { bin: bin.to_path_buf(), child, stdin: Some(stdin), stdout: BufReader::new(stdout) })
}

fn exchange_line(session: &mut KernelSession, encoded: &str) -> Result<String, String> {
    let stdin = session.stdin.as_mut()
        .ok_or_else(|| format!("Lean kernel {} stdin is closed", session.bin.display()))?;
    stdin.write_all(encoded.as_bytes())
        .and_then(|_| stdin.write_all(b"\n"))
        .and_then(|_| stdin.flush())
        .map_err(|e| format!("Failed writing to Lean kernel {} stdin: {e}", session.bin.display()))?;
    let mut line = String::new();
    let n = session.stdout.read_line(&mut line)
        .map_err(|e| format!("Failed reading from Lean kernel {} stdout: {e}", session.bin.display()))?;
    if n == 0 {
        return Err(format!("Lean kernel {} closed stdout unexpectedly", session.bin.display()));
    }
    Ok(line.trim().to_string())
}

pub(crate) fn invoke_kernel_raw(payload: &Value) -> Result<(PathBuf, Value), String> {
    let req_op = payload.get("op").and_then(Value::as_str);
    let (explicit, trusted, fallbacks) = collect_kernel_candidates();
    let bin = select_compatible_kernel_from(explicit.as_deref(), &trusted, &fallbacks, req_op)?.selected_bin;
    let encoded = serde_json::to_string(payload).map_err(|e| format!("Failed encoding kernel request JSON: {e}"))?;

    let mut guard = kernel_session_slot().lock().unwrap_or_else(|e| e.into_inner());
    if guard.as_ref().is_none_or(|sess| sess.bin != bin) {
        *guard = Some(spawn_kernel_session(&bin)?);
    }

    let stdout = match exchange_line(guard.as_mut().unwrap(), &encoded) {
        Ok(line) => line,
        Err(_) => {
            *guard = Some(spawn_kernel_session(&bin)?);
            exchange_line(guard.as_mut().unwrap(), &encoded)?
        }
    };
    drop(guard);

    let parsed: Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Invalid JSON from Lean kernel {}: {e} (raw: {stdout})", bin.display()))?;
    if parsed.get("ok").and_then(Value::as_bool) != Some(true) {
        let err_msg = parsed.get("error").and_then(Value::as_str).unwrap_or("unknown kernel error");
        return Err(format!("Lean kernel {} rejected request (op={}): {err_msg}", bin.display(), req_op.unwrap_or("unknown")));
    }
    let version = parsed.get("contract_version").and_then(Value::as_u64)
        .ok_or_else(|| format!("Lean kernel {} response missing contract_version", bin.display()))?;
    if version != KERNEL_CONTRACT_VERSION {
        return Err(format!("Lean kernel {} contract_version mismatch: expected {KERNEL_CONTRACT_VERSION}, got {version}", bin.display()));
    }
    Ok((bin, parsed))
}

fn parse_str_array(val: &Value, key: &str) -> Result<Vec<String>, String> {
    let arr = val.get(key).and_then(Value::as_array)
        .ok_or_else(|| format!("Lean kernel response missing array field '{key}'"))?;
    arr.iter()
        .map(|v| v.as_str().map(ToOwned::to_owned).ok_or_else(|| format!("Lean kernel field '{key}' contains non-string element")))
        .collect()
}

fn parse_bool_array(val: &Value, key: &str) -> Result<Vec<bool>, String> {
    let arr = val.get(key).and_then(Value::as_array)
        .ok_or_else(|| format!("Lean kernel response missing array field '{key}'"))?;
    arr.iter()
        .map(|v| v.as_bool().ok_or_else(|| format!("Lean kernel field '{key}' contains non-boolean element")))
        .collect()
}

pub(crate) fn parse_verdict(bin: &Path, resp: &Value) -> Result<KernelVerdict, String> {
    let admitted = resp.get("admitted").and_then(Value::as_bool)
        .ok_or_else(|| "Lean kernel response missing boolean 'admitted'".to_string())?;
    let reasons = parse_str_array(resp, "reasons")?;
    let kernel_version = resp.get("kernel_version").and_then(Value::as_str).unwrap_or("unknown").to_string();
    let contract_version = resp.get("contract_version").and_then(Value::as_u64).unwrap_or(0);
    Ok(KernelVerdict {
        admitted, reasons, kernel_bin: bin.to_string_lossy().into_owned(), kernel_version, contract_version,
    })
}

pub fn eval_plan(req: &KernelPlanRequest) -> Result<PlanKernelVerdict, String> {
    let payload = json!({"op": "plan_valid", "tasks": req.tasks, "questions": req.questions});
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    Ok(PlanKernelVerdict {
        verdict: parse_verdict(&bin, &resp)?,
        ready_tasks: parse_str_array(&resp, "ready_tasks")?,
        blocked_tasks: parse_str_array(&resp, "blocked_tasks")?,
        done_tasks: parse_str_array(&resp, "done_tasks")?,
    })
}

pub fn eval_plan_dispatch(req: &KernelPlanDispatchRequest) -> Result<KernelVerdict, String> {
    let payload = json!({"op": "plan_dispatch", "intent": req.intent, "task_id": req.task_id, "tasks": req.tasks, "questions": req.questions});
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn eval_scope(req: &KernelScopeRequest) -> Result<ScopeKernelVerdict, String> {
    let payload = json!({"op": "scope_admit", "authority": req.authority, "decisions": req.decisions, "my_writes": req.my_writes, "other_active_writes": req.other_active_writes});
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    Ok(ScopeKernelVerdict {
        verdict: parse_verdict(&bin, &resp)?,
        path_admitted: parse_bool_array(&resp, "path_admitted")?,
        overlapping_writes: parse_str_array(&resp, "overlapping_writes")?,
    })
}

pub fn eval_authority(req: &KernelAuthorityRequest) -> Result<KernelVerdict, String> {
    let payload = json!({
        "op": "authority_admit", "role": req.role, "requested_tier": req.requested_tier,
        "explicit_f_auth": req.explicit_f_auth, "is_refusal_retry": req.is_refusal_retry,
        "prev_tier": req.prev_tier, "retries_after_first": req.retries_after_first,
        "forbidden_model": req.forbidden_model, "same_impl_runtime": req.same_impl_runtime,
        "same_impl_model": req.same_impl_model,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn eval_stage(req: &KernelStageRequest) -> Result<KernelVerdict, String> {
    let payload = json!({
        "op": "stage_admit", "stage": req.stage, "discovered_tests": req.discovered_tests,
        "executed_tests": req.executed_tests, "toolchain_matched": req.toolchain_matched,
        "receipt_chain_ok": req.receipt_chain_ok, "tree_bound_ok": req.tree_bound_ok,
        "review_passed": req.review_passed, "sawyer_staged_exact": req.sawyer_staged_exact,
        "sawyer_excluded_clean": req.sawyer_excluded_clean, "gpg_sign_required": req.gpg_sign_required,
        "gpg_sig_valid": req.gpg_sig_valid, "remote_head_matches": req.remote_head_matches,
        "ci_passed": req.ci_passed, "release_authorized": req.release_authorized,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn eval_review_closure(req: &KernelReviewClosureRequest) -> Result<KernelVerdict, String> {
    let payload = json!({"op": "review_closure", "request_re_review": req.request_re_review, "items": req.items});
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn eval_blocker(req: &KernelBlockerRequest) -> Result<BlockerKernelVerdict, String> {
    let payload = json!({
        "op": "blocker_admit", "kind": req.kind, "observed_premises": req.observed_premises,
        "unverified_assumptions": req.unverified_assumptions, "remaining_authorized_paths": req.remaining_authorized_paths,
        "unit_inspected": req.unit_inspected, "process_owner_inspected": req.process_owner_inspected,
        "process_owned_by_caller": req.process_owned_by_caller, "auto_restart_enabled": req.auto_restart_enabled,
        "sudo_noninteractive_allowed": req.sudo_noninteractive_allowed, "user_unit_manageable": req.user_unit_manageable,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    let verdict = parse_verdict(&bin, &resp)?;
    let self_reload_available = resp
        .get("self_reload_available")
        .and_then(Value::as_bool)
        .ok_or_else(|| "birkin-kernel blocker_admit missing boolean 'self_reload_available'".to_string())?;
    Ok(BlockerKernelVerdict { verdict, self_reload_available })
}

pub fn eval_cutover(req: &KernelCutoverRequest) -> Result<KernelVerdict, String> {
    let payload = json!({
        "op": "cutover_admit", "config_valid": req.config_valid, "service_active": req.service_active,
        "config_reloaded": req.config_reloaded, "origin_healthy": req.origin_healthy,
        "edge_probe_ok": req.edge_probe_ok, "edge_auth_redirect_only": req.edge_auth_redirect_only,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}
