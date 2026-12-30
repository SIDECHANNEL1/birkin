//! Hybrid GitHub PR, check-run, status, and review-thread observer for `birkin loop` and `delivery`.
//!
//! Uses authenticated `gh api` (including GraphQL `reviewThreads { isResolved }`) when available,
//! with automatic public REST API fallback via `ureq`. Paginates all evidence endpoints, preserves
//! HTTP 404 / rate-limit failures as incomplete evidence (fail-closed), and caps every network call
//! to the caller's remaining deadline budget.

use crate::prove::cache::{run_timed_process, ProcResult};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const MAX_PAGES: usize = 20;
const PER_PAGE: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckRunInfo {
    pub name: String, pub producer: String, pub status: String,
    pub conclusion: Option<String>, pub title: Option<String>, pub rate_limited: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrObservation {
    pub exists: bool, pub number: Option<u64>, pub url: Option<String>, pub state: Option<String>,
    pub merged: bool, pub head_sha: Option<String>, pub checks: Vec<CheckRunInfo>,
    pub ci_checks_observed: usize, pub ci_pending: usize, pub ci_failed: usize,
    pub reviews_observed: bool, pub unresolved_reviews: usize, pub changes_requested: usize,
    pub rate_limited: bool, pub source: String,
}

impl PrObservation {
    pub fn missing(source: &str) -> Self {
        Self {
            exists: false, number: None, url: None, state: None, merged: false, head_sha: None,
            checks: Vec::new(), ci_checks_observed: 0, ci_pending: 0, ci_failed: 0,
            reviews_observed: false, unresolved_reviews: 0, changes_requested: 0,
            rate_limited: false, source: source.into(),
        }
    }
}

enum GithubApiError { RateLimited, NotFound(String), Failed(String) }

pub(crate) fn run_git(repo_root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").current_dir(repo_root).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Resolve push remote using Git's precedence:
/// `branch.<name>.pushRemote` -> `remote.pushDefault` -> `branch.<name>.remote` -> `origin` -> first remote.
pub fn resolve_push_remote_and_ref(repo_root: &Path, branch: &str) -> (String, String) {
    let remote = run_git(repo_root, &["config", "--get", &format!("branch.{branch}.pushRemote")])
        .filter(|s| !s.is_empty())
        .or_else(|| run_git(repo_root, &["config", "--get", "remote.pushDefault"]).filter(|s| !s.is_empty()))
        .or_else(|| run_git(repo_root, &["config", "--get", &format!("branch.{branch}.remote")]).filter(|s| !s.is_empty()))
        .or_else(|| {
            let remotes = run_git(repo_root, &["remote"])?;
            let list: Vec<&str> = remotes.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
            if list.contains(&"origin") { Some("origin".into()) } else { list.first().map(|s| (*s).to_string()) }
        })
        .unwrap_or_else(|| "origin".into());
    let remote_branch = run_git(repo_root, &["config", "--get", &format!("branch.{branch}.merge")])
        .and_then(|s| s.strip_prefix("refs/heads/").map(ToOwned::to_owned))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| branch.to_string());
    (remote, remote_branch)
}

pub fn parse_github_repo_slug(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches(".git");
    let rest = if let Some(r) = trimmed.strip_prefix("git@github.com:") {
        r
    } else if let Some(r) = trimmed.strip_prefix("ssh://git@github.com/") {
        r
    } else {
        let after_scheme = trimmed.strip_prefix("https://").or_else(|| trimmed.strip_prefix("http://"))?;
        let host_and_path = after_scheme.rsplit_once('@').map(|(_, rhs)| rhs).unwrap_or(after_scheme);
        host_and_path.strip_prefix("github.com/")?
    };
    let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    (parts.len() >= 2).then(|| format!("{}/{}", parts[0], parts[1]))
}

pub fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub(crate) fn resolve_repo_slug(repo_root: &Path, branch: Option<&str>) -> Option<(String, Option<String>)> {
    let (remote, remote_branch) = match branch {
        Some(b) => { let (r, rb) = resolve_push_remote_and_ref(repo_root, b); (r, Some(rb)) }
        None => (
            run_git(repo_root, &["config", "--get", "remote.pushDefault"])
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "origin".to_string()),
            None,
        ),
    };
    let url = run_git(repo_root, &["remote", "get-url", &remote])
        .or_else(|| {
            branch.and_then(|b| run_git(repo_root, &["config", "--get", &format!("branch.{b}.remote")]))
                .and_then(|fr| run_git(repo_root, &["remote", "get-url", &fr]))
        })
        .or_else(|| run_git(repo_root, &["remote", "get-url", "origin"]))?;
    Some((parse_github_repo_slug(&url)?, remote_branch))
}

fn looks_like_rate_limit(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("rate limit") || low.contains("secondary rate limit") || low.contains("api rate limit")
}

fn remaining_secs(deadline: Instant) -> u64 {
    let rem = deadline.saturating_duration_since(Instant::now());
    rem.as_secs().clamp(1, 15)
}

fn github_rest_get(base_url: &str, endpoint: &str, timeout_secs: u64) -> Result<Value, GithubApiError> {
    let base = base_url.trim_end_matches('/');
    let path = if endpoint.starts_with('/') { endpoint.to_string() } else { format!("/{endpoint}") };
    let url = format!("{base}{path}");
    let t = timeout_secs.clamp(1, 15);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(t.min(10)))
        .timeout_read(Duration::from_secs(t))
        .build();
    let mut req = agent
        .get(&url)
        .set("User-Agent", concat!("birkin/", env!("CARGO_PKG_VERSION")))
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", "2022-11-28");
    if base == "https://api.github.com" {
        if let Ok(tok) = env::var("GITHUB_TOKEN").or_else(|_| env::var("GH_TOKEN")) {
            let tok = tok.trim();
            if !tok.is_empty() { req = req.set("Authorization", &format!("Bearer {tok}")); }
        }
    }
    match req.call() {
        Ok(resp) => resp.into_json::<Value>().map_err(|e| GithubApiError::Failed(format!("Invalid JSON from {url}: {e}"))),
        Err(ureq::Error::Status(code, resp)) => {
            let rem_zero = resp.header("x-ratelimit-remaining") == Some("0");
            let body = resp.into_string().unwrap_or_default();
            if code == 429 || (code == 403 && (rem_zero || looks_like_rate_limit(&body))) {
                Err(GithubApiError::RateLimited)
            } else if code == 404 {
                Err(GithubApiError::NotFound(format!("GitHub API HTTP 404 on {path}")))
            } else {
                let snippet: String = body.trim().chars().take(200).collect();
                Err(GithubApiError::Failed(format!("GitHub API HTTP {code} on {path}: {snippet}")))
            }
        }
        Err(ureq::Error::Transport(err)) => Err(GithubApiError::Failed(format!("GitHub API transport error on {path}: {err}"))),
    }
}

fn github_get_json(repo_root: &Path, endpoint: &str, deadline: Instant) -> Result<(Value, &'static str), GithubApiError> {
    if Instant::now() >= deadline {
        return Err(GithubApiError::Failed(format!("Wait deadline exceeded before querying {endpoint}")));
    }
    let t = remaining_secs(deadline);
    if let Ok(custom_base) = env::var("BIRKIN_GITHUB_API_BASE") {
        let trimmed = custom_base.trim();
        if !trimmed.is_empty() {
            return github_rest_get(trimmed, endpoint, t).map(|v| (v, "github_rest"));
        }
    }
    let ep_arg = endpoint.trim_start_matches('/');
    match run_timed_process("gh", &["api", ep_arg], repo_root, None, t, &[]) {
        ProcResult::Finished { ok: true, stdout, .. } => {
            if let Ok(val) = serde_json::from_str::<Value>(&stdout) {
                return Ok((val, "gh"));
            }
        }
        ProcResult::Finished { stderr, stdout, .. } => {
            if looks_like_rate_limit(&format!("{stdout}\n{stderr}")) {
                return Err(GithubApiError::RateLimited);
            }
        }
        ProcResult::TimedOut { .. } => {
            return Err(GithubApiError::Failed(format!("`gh api {ep_arg}` timed out after {t}s")));
        }
        ProcResult::NotFound(_) | ProcResult::SpawnError(_) => {}
    }
    if Instant::now() >= deadline {
        return Err(GithubApiError::Failed(format!("Wait deadline exceeded before REST fallback on {endpoint}")));
    }
    github_rest_get("https://api.github.com", endpoint, remaining_secs(deadline)).map(|v| (v, "github_rest"))
}

fn pr_is_merged(pr: &Value) -> bool {
    pr.get("merged_at").is_some_and(|m| !m.is_null())
        || pr.get("merged").and_then(Value::as_bool) == Some(true)
        || pr.get("state").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("MERGED"))
}

fn select_pr_from_list<'a>(items: &'a [Value], head_sha: Option<&str>) -> Option<&'a Value> {
    let active_or_merged: Vec<&Value> = items.iter().filter(|it| {
        it.get("state").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("open")) || pr_is_merged(it)
    }).collect();
    if let Some(sha) = head_sha {
        if let Some(exact) = active_or_merged.iter().find(|it| {
            it.get("head").and_then(|h| h.get("sha")).and_then(Value::as_str) == Some(sha)
                || (pr_is_merged(it) && it.get("merge_commit_sha").and_then(Value::as_str) == Some(sha))
        }) {
            return Some(*exact);
        }
    }
    active_or_merged.first().copied().or_else(|| items.first())
}

/// Hybrid GitHub PR status lookup (`gh api` with automatic public REST API fallback).
/// Returns `(pr_exists, pr_head_matches, merged_via_pr, pr_url)`.
pub fn query_github_pr_status_hybrid(
    repo_root: &Path, branch: &str, head_sha: &str, is_protected: bool,
) -> (bool, bool, bool, Option<String>) {
    let deadline = Instant::now() + Duration::from_secs(12);
    let Some((slug, remote_branch)) = resolve_repo_slug(repo_root, Some(branch)) else {
        return (false, false, false, None);
    };
    let owner = slug.split('/').next().unwrap_or("");
    if !is_protected {
        let rb = remote_branch.as_deref().unwrap_or(branch);
        let head_q = percent_encode_query_component(&format!("{owner}:{rb}"));
        let ep = format!("/repos/{slug}/pulls?head={head_q}&state=all&per_page=20");
        if let Ok((Value::Array(items), _)) = github_get_json(repo_root, &ep, deadline) {
            if let Some(pr) = select_pr_from_list(&items, Some(head_sha)) {
                let pr_head = pr.get("head").and_then(|h| h.get("sha")).and_then(Value::as_str);
                let merge_sha = pr.get("merge_commit_sha").and_then(Value::as_str);
                let merged = pr_is_merged(pr);
                let open = pr.get("state").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("open"));
                if open || merged {
                    let head_matches = pr_head == Some(head_sha) || (merged && merge_sha == Some(head_sha));
                    let url = pr.get("html_url").and_then(Value::as_str).map(ToOwned::to_owned);
                    return (true, head_matches, merged && head_matches, url);
                }
            }
        }
        return (false, false, false, None);
    }
    let ep = format!("/repos/{slug}/commits/{head_sha}/pulls?per_page=10");
    if let Ok((Value::Array(items), _)) = github_get_json(repo_root, &ep, deadline) {
        for pr in &items {
            let merge_sha = pr.get("merge_commit_sha").and_then(Value::as_str);
            let pr_head = pr.get("head").and_then(|h| h.get("sha")).and_then(Value::as_str);
            if pr_is_merged(pr) && (merge_sha == Some(head_sha) || pr_head == Some(head_sha)) {
                let url = pr.get("html_url").and_then(Value::as_str).map(ToOwned::to_owned);
                return (true, true, true, url);
            }
        }
    }
    (false, false, false, None)
}

fn parse_actionable_count(body: &str) -> usize {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)actionable comments posted:\s*(\d+)").unwrap())
        .captures(body)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<usize>().ok())
        .unwrap_or(0)
}

fn fetch_paginated_array(repo_root: &Path, base_ep: &str, deadline: Instant) -> Result<Vec<Value>, GithubApiError> {
    let mut all = Vec::new();
    for page in 1..=MAX_PAGES {
        let sep = if base_ep.contains('?') { '&' } else { '?' };
        let ep = format!("{base_ep}{sep}per_page={PER_PAGE}&page={page}");
        let (val, _) = github_get_json(repo_root, &ep, deadline)?;
        let Some(arr) = val.as_array() else {
            return Err(GithubApiError::Failed(format!("Expected JSON array from {ep}")));
        };
        let len = arr.len();
        all.extend(arr.iter().cloned());
        if len < PER_PAGE {
            return Ok(all);
        }
    }
    Err(GithubApiError::Failed(format!("Pagination cap ({MAX_PAGES} pages) exceeded on {base_ep}")))
}

fn fetch_paginated_object_array(
    repo_root: &Path, base_ep: &str, field: &str, deadline: Instant,
) -> Result<Vec<Value>, GithubApiError> {
    let mut all = Vec::new();
    for page in 1..=MAX_PAGES {
        let sep = if base_ep.contains('?') { '&' } else { '?' };
        let ep = format!("{base_ep}{sep}per_page={PER_PAGE}&page={page}");
        let (val, _) = github_get_json(repo_root, &ep, deadline)?;
        let Some(arr) = val.get(field).and_then(Value::as_array) else {
            return Err(GithubApiError::Failed(format!("Missing array field '{field}' in {ep}")));
        };
        let len = arr.len();
        all.extend(arr.iter().cloned());
        let total = val.get("total_count").and_then(Value::as_u64).map(|n| n as usize);
        if len < PER_PAGE || total.is_some_and(|t| all.len() >= t) {
            return Ok(all);
        }
    }
    Err(GithubApiError::Failed(format!("Pagination cap ({MAX_PAGES} pages) exceeded on {base_ep}")))
}

fn classify_checks(
    check_runs: &[Value], statuses: &[Value], ignore_checks: &[String],
) -> (Vec<CheckRunInfo>, usize, usize, usize, bool) {
    let ignore_set: BTreeSet<String> = ignore_checks
        .iter().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
    let mut checks = Vec::new();
    let mut observed = 0usize;
    let mut pending = 0usize;
    let mut failed = 0usize;
    let mut rate_limited = false;

    // Deduplicate re-runs by (producer app id/slug, check name), keeping the highest run id.
    let mut latest_by_key: BTreeMap<(String, String), (u64, &Value)> = BTreeMap::new();
    for (idx, cr) in check_runs.iter().enumerate() {
        let name = cr.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        if name.is_empty() || ignore_set.contains(&name.to_ascii_lowercase()) { continue; }
        let producer = cr.get("app").and_then(|a| {
            a.get("id").and_then(Value::as_u64).map(|n| format!("app:{n}"))
                .or_else(|| a.get("slug").and_then(Value::as_str).map(|s| format!("slug:{s}")))
        }).unwrap_or_default();
        let id = cr.get("id").and_then(Value::as_u64).unwrap_or(idx as u64);
        let key = (producer, name);
        match latest_by_key.get(&key) {
            Some((prev_id, _)) if *prev_id > id => {}
            _ => { latest_by_key.insert(key, (id, cr)); }
        }
    }
    for ((producer, name), (_, cr)) in latest_by_key {
        let status = cr.get("status").and_then(Value::as_str).unwrap_or("queued").to_string();
        let conclusion = cr.get("conclusion").and_then(Value::as_str).map(ToOwned::to_owned);
        let title = cr.get("output").and_then(|o| o.get("title")).and_then(Value::as_str).map(ToOwned::to_owned);
        let summary = cr.get("output").and_then(|o| o.get("summary")).and_then(Value::as_str).unwrap_or("");
        let is_rl = conclusion.as_deref() == Some("neutral")
            && (title.as_deref().is_some_and(looks_like_rate_limit) || looks_like_rate_limit(summary));
        if is_rl {
            rate_limited = true;
        } else {
            observed += 1;
            if status != "completed" { pending += 1; }
            else if !matches!(conclusion.as_deref(), Some("success" | "skipped" | "neutral")) { failed += 1; }
        }
        checks.push(CheckRunInfo { name, producer, status, conclusion, title, rate_limited: is_rl });
    }

    // Legacy commit statuses: keep highest id per context.
    let mut latest_status: BTreeMap<String, (u64, &Value)> = BTreeMap::new();
    for (idx, st) in statuses.iter().enumerate() {
        let name = st.get("context").and_then(Value::as_str).unwrap_or("").to_string();
        if name.is_empty() || ignore_set.contains(&name.to_ascii_lowercase()) { continue; }
        let id = st.get("id").and_then(Value::as_u64).unwrap_or((statuses.len() - idx) as u64);
        match latest_status.get(&name) {
            Some((prev_id, _)) if *prev_id > id => {}
            _ => { latest_status.insert(name, (id, st)); }
        }
    }
    for (name, (_, st)) in latest_status {
        observed += 1;
        let (status, conclusion) = match st.get("state").and_then(Value::as_str).unwrap_or("pending") {
            "success" => ("completed".into(), Some("success".into())),
            "pending" => { pending += 1; ("in_progress".into(), None) }
            other => { failed += 1; ("completed".into(), Some(other.into())) }
        };
        checks.push(CheckRunInfo { name, producer: "status".into(), status, conclusion, title: None, rate_limited: false });
    }
    (checks, observed, pending, failed, rate_limited)
}

/// Query GitHub GraphQL `reviewThreads { isResolved }` via authenticated `gh api graphql`.
fn query_unresolved_threads_graphql(
    repo_root: &Path, slug: &str, pr_num: u64, deadline: Instant,
) -> Option<Result<usize, GithubApiError>> {
    if env::var("BIRKIN_GITHUB_API_BASE").ok().is_some_and(|v| !v.trim().is_empty()) {
        return None;
    }
    let (owner, name) = slug.split_once('/')?;
    let query = "query($owner:String!,$name:String!,$num:Int!,$cursor:String){repository(owner:$owner,name:$name){pullRequest(number:$num){reviewThreads(first:100,after:$cursor){pageInfo{hasNextPage endCursor}nodes{isResolved}}}}}";
    let mut cursor: Option<String> = None;
    let mut unresolved = 0usize;
    for _ in 0..MAX_PAGES {
        if Instant::now() >= deadline {
            return Some(Err(GithubApiError::Failed("Deadline exceeded querying GraphQL reviewThreads".into())));
        }
        let owner_arg = format!("owner={owner}");
        let name_arg = format!("name={name}");
        let num_arg = format!("num={pr_num}");
        let q_arg = format!("query={query}");
        let mut args: Vec<String> = vec!["api".into(), "graphql".into(), "-f".into(), q_arg, "-f".into(), owner_arg, "-f".into(), name_arg, "-F".into(), num_arg];
        if let Some(ref c) = cursor { args.push("-f".into()); args.push(format!("cursor={c}")); }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match run_timed_process("gh", &refs, repo_root, None, remaining_secs(deadline), &[]) {
            ProcResult::Finished { ok: true, stdout, .. } => {
                let Ok(v) = serde_json::from_str::<Value>(&stdout) else { return None; };
                if v.get("errors").is_some_and(|e| e.as_array().is_some_and(|a| !a.is_empty())) { return None; }
                let rt = v.pointer("/data/repository/pullRequest/reviewThreads")?;
                let nodes = rt.get("nodes").and_then(Value::as_array)?;
                unresolved += nodes.iter().filter(|n| n.get("isResolved").and_then(Value::as_bool) != Some(true)).count();
                if !rt.pointer("/pageInfo/hasNextPage").and_then(Value::as_bool).unwrap_or(false) { return Some(Ok(unresolved)); }
                cursor = rt.pointer("/pageInfo/endCursor").and_then(Value::as_str).map(ToOwned::to_owned);
                if cursor.is_none() { return Some(Ok(unresolved)); }
            }
            ProcResult::Finished { stdout, stderr, .. } if looks_like_rate_limit(&format!("{stdout}\n{stderr}")) => return Some(Err(GithubApiError::RateLimited)),
            _ => return None,
        }
    }
    Some(Err(GithubApiError::Failed("GraphQL reviewThreads pagination cap exceeded".into())))
}

fn classify_reviews_rest(reviews: &[Value], comments: &[Value], pr_head: &str) -> (usize, usize) {
    let mut latest_decisive: BTreeMap<String, String> = BTreeMap::new();
    let mut latest_bot_actionable: BTreeMap<String, (u64, usize)> = BTreeMap::new();
    for (idx, rev) in reviews.iter().enumerate() {
        let user = rev.get("user").and_then(|u| u.get("login")).and_then(Value::as_str).unwrap_or("");
        let state = rev.get("state").and_then(Value::as_str).unwrap_or("");
        if matches!(state, "APPROVED" | "CHANGES_REQUESTED" | "DISMISSED") && !user.is_empty() {
            latest_decisive.insert(user.to_string(), state.to_string());
        }
        if rev.get("commit_id").and_then(Value::as_str) == Some(pr_head) {
            let id = rev.get("id").and_then(Value::as_u64).unwrap_or(idx as u64);
            let cnt = parse_actionable_count(rev.get("body").and_then(Value::as_str).unwrap_or(""));
            let key = if user.is_empty() { format!("anon-{idx}") } else { user.to_string() };
            match latest_bot_actionable.get(&key) {
                Some((prev_id, _)) if *prev_id > id => {}
                _ => { latest_bot_actionable.insert(key, (id, cnt)); }
            }
        }
    }
    let bot_actionable: usize = latest_bot_actionable.values().map(|(_, c)| *c).sum();
    let changes_requested = latest_decisive.values().filter(|s| s.as_str() == "CHANGES_REQUESTED").count();

    let mut replied_roots: BTreeSet<u64> = BTreeSet::new();
    let mut head_root_ids: Vec<u64> = Vec::new();
    for c in comments {
        if let Some(parent) = c.get("in_reply_to_id").and_then(Value::as_u64) { replied_roots.insert(parent); }
    }
    for c in comments {
        if c.get("in_reply_to_id").and_then(Value::as_u64).is_some() { continue; }
        let cid = c.get("commit_id").and_then(Value::as_str).unwrap_or("");
        let orig_cid = c.get("original_commit_id").and_then(Value::as_str).unwrap_or("");
        if cid == pr_head || orig_cid == pr_head {
            if let Some(id) = c.get("id").and_then(Value::as_u64) { head_root_ids.push(id); }
        }
    }
    let unreplied_inline = head_root_ids.iter().filter(|id| !replied_roots.contains(id)).count();
    (unreplied_inline.max(bot_actionable), changes_requested)
}

fn resolve_pr_value(
    repo_root: &Path, slug: &str, remote_branch: Option<&str>, head_sha: Option<&str>,
    pr_number: Option<u64>, deadline: Instant,
) -> Result<(Option<Value>, &'static str, bool), String> {
    let owner = slug.split('/').next().unwrap_or("");
    if let Some(num) = pr_number {
        return match github_get_json(repo_root, &format!("/repos/{slug}/pulls/{num}"), deadline) {
            Ok((v, src)) => Ok((Some(v), src, false)),
            Err(GithubApiError::NotFound(_)) => Ok((None, "github_rest", false)),
            Err(GithubApiError::RateLimited) => Ok((None, "github_rest", true)),
            Err(GithubApiError::Failed(e)) => Err(e),
        };
    }
    if let Some(rb) = remote_branch {
        let head_q = percent_encode_query_component(&format!("{owner}:{rb}"));
        let ep = format!("/repos/{slug}/pulls?head={head_q}&state=all&per_page=20");
        match github_get_json(repo_root, &ep, deadline) {
            Ok((Value::Array(items), src)) => {
                if let Some(pr) = select_pr_from_list(&items, head_sha) {
                    return Ok((Some(pr.clone()), src, false));
                }
            }
            Ok(_) | Err(GithubApiError::NotFound(_)) => {}
            Err(GithubApiError::RateLimited) => return Ok((None, "github_rest", true)),
            Err(GithubApiError::Failed(e)) => return Err(e),
        }
    }
    if let Some(sha) = head_sha {
        let ep = format!("/repos/{slug}/commits/{sha}/pulls?per_page=10");
        match github_get_json(repo_root, &ep, deadline) {
            Ok((Value::Array(items), src)) => {
                if let Some(pr) = select_pr_from_list(&items, Some(sha)) {
                    return Ok((Some(pr.clone()), src, false));
                }
            }
            Ok(_) | Err(GithubApiError::NotFound(_)) => {}
            Err(GithubApiError::RateLimited) => return Ok((None, "github_rest", true)),
            Err(GithubApiError::Failed(e)) => return Err(e),
        }
    }
    Ok((None, "github_rest", false))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn observe_pr(
    repo_root: &Path, slug: &str, remote_branch: Option<&str>, head_sha: Option<&str>,
    pr_number: Option<u64>, ignore_checks: &[String], fast_wait_poll: bool,
    deadline: Instant, cached_pr: &mut Option<(Option<String>, Value, String)>,
) -> Result<PrObservation, String> {
    let (pr_val, source) = match cached_pr.as_ref() {
        Some((cached_sha, val, src)) if cached_sha.as_deref() == head_sha => (val.clone(), src.clone()),
        _ => {
            let (pr_opt, src, rl_pr) = resolve_pr_value(repo_root, slug, remote_branch, head_sha, pr_number, deadline)?;
            let Some(v) = pr_opt else {
                let mut obs = PrObservation::missing(src);
                obs.rate_limited = rl_pr;
                return Ok(obs);
            };
            *cached_pr = Some((head_sha.map(str::to_string), v.clone(), src.to_string()));
            (v, src.to_string())
        }
    };

    let number = pr_val.get("number").and_then(Value::as_u64);
    let url = pr_val.get("html_url").and_then(Value::as_str).map(ToOwned::to_owned);
    let state = pr_val.get("state").and_then(Value::as_str).map(ToOwned::to_owned);
    let merged = pr_is_merged(&pr_val);
    let pr_head = pr_val.get("head").and_then(|h| h.get("sha")).and_then(Value::as_str).map(ToOwned::to_owned);
    let merge_sha = pr_val.get("merge_commit_sha").and_then(Value::as_str).map(ToOwned::to_owned);
    // Keep HEAD-match SHA and CI-verification SHA identical (never mix merge commit M with pre-merge SHA).
    let effective_sha = if merged && head_sha.is_some() && merge_sha.as_deref() == head_sha {
        merge_sha
    } else {
        pr_head.clone()
    };

    let mut obs = PrObservation {
        exists: true, number, url, state, merged, head_sha: effective_sha.clone(),
        checks: Vec::new(), ci_checks_observed: 0, ci_pending: 0, ci_failed: 0,
        reviews_observed: false, unresolved_reviews: 0, changes_requested: 0,
        rate_limited: false, source: source.clone(),
    };
    let Some(ref sha) = effective_sha else { return Ok(obs); };

    let check_runs = match fetch_paginated_object_array(repo_root, &format!("/repos/{slug}/commits/{sha}/check-runs"), "check_runs", deadline) {
        Ok(v) => v,
        Err(GithubApiError::RateLimited) => { obs.rate_limited = true; return Ok(obs); }
        Err(GithubApiError::NotFound(e)) | Err(GithubApiError::Failed(e)) => return Err(e),
    };
    let (cr_checks, cr_obs, cr_pend, cr_fail, cr_rl) = classify_checks(&check_runs, &[], ignore_checks);
    if fast_wait_poll && cr_fail == 0 && cr_pend > 0 && !cr_rl {
        obs.checks = cr_checks; obs.ci_checks_observed = cr_obs; obs.ci_pending = cr_pend; obs.ci_failed = cr_fail;
        return Ok(obs);
    }
    let statuses = match fetch_paginated_object_array(repo_root, &format!("/repos/{slug}/commits/{sha}/status"), "statuses", deadline) {
        Ok(v) => v,
        Err(GithubApiError::RateLimited) => { obs.rate_limited = true; return Ok(obs); }
        Err(GithubApiError::NotFound(e)) | Err(GithubApiError::Failed(e)) => return Err(e),
    };
    let (checks, observed, pending, failed, rl_check) = classify_checks(&check_runs, &statuses, ignore_checks);
    obs.checks = checks; obs.ci_checks_observed = observed; obs.ci_pending = pending;
    obs.ci_failed = failed; obs.rate_limited = obs.rate_limited || rl_check;
    if fast_wait_poll && failed == 0 && (pending > 0 || observed == 0) && !obs.rate_limited {
        return Ok(obs);
    }

    if let Some(num) = number {
        let reviews = match fetch_paginated_array(repo_root, &format!("/repos/{slug}/pulls/{num}/reviews"), deadline) {
            Ok(v) => v,
            Err(GithubApiError::RateLimited) => { obs.rate_limited = true; return Ok(obs); }
            Err(GithubApiError::NotFound(_)) => return Ok(obs),
            Err(GithubApiError::Failed(e)) => return Err(e),
        };
        let comments = match fetch_paginated_array(repo_root, &format!("/repos/{slug}/pulls/{num}/comments"), deadline) {
            Ok(v) => v,
            Err(GithubApiError::RateLimited) => { obs.rate_limited = true; return Ok(obs); }
            Err(GithubApiError::NotFound(_)) => return Ok(obs),
            Err(GithubApiError::Failed(e)) => return Err(e),
        };
        let review_sha = pr_head.as_deref().unwrap_or(sha);
        let (rest_unresolved, chg_req) = classify_reviews_rest(&reviews, &comments, review_sha);
        let unresolved = if source == "gh" {
            match query_unresolved_threads_graphql(repo_root, slug, num, deadline) {
                Some(Ok(gql_unresolved)) => gql_unresolved.max(rest_unresolved),
                Some(Err(GithubApiError::RateLimited)) => { obs.rate_limited = true; return Ok(obs); }
                Some(Err(GithubApiError::NotFound(_))) => return Ok(obs),
                Some(Err(GithubApiError::Failed(e))) => return Err(e),
                None => rest_unresolved,
            }
        } else {
            rest_unresolved
        };
        obs.reviews_observed = true;
        obs.unresolved_reviews = unresolved;
        obs.changes_requested = chg_req;
    }
    Ok(obs)
}
