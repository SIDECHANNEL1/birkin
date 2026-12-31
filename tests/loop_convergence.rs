//! Integration and differential Lean-kernel tests for `birkin loop` and hybrid GitHub PR lookups.

use birkin::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use birkin::contracts::loop_convergence::{
    eval_loop, parse_github_repo_slug, percent_encode_query_component,
    resolve_push_remote_and_ref, KernelLoopRequest,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn base_converged_request() -> KernelLoopRequest {
    KernelLoopRequest {
        clean_tree: true,
        receipts_verified: true,
        pr_exists: true,
        pr_open_or_merged: true,
        pr_head_matches: true,
        require_ci: true,
        ci_checks_observed: 3,
        ci_pending: 0,
        ci_failed: 0,
        require_zero_unresolved: true,
        reviews_observed: true,
        unresolved_reviews: 0,
        changes_requested: 0,
        rate_limited: false,
        allow_rate_limited: false,
    }
}

#[test]
fn lean_kernel_loop_admit_proves_all_convergence_invariants() {
    // 1. Fully converged PR -> admitted + next_action="done"
    let ok = eval_loop(&base_converged_request()).expect("loop_admit kernel ok");
    assert!(ok.verdict.admitted, "reasons={:?}", ok.verdict.reasons);
    assert_eq!(ok.next_action, "done");
    assert!(ok.verdict.reasons.is_empty());

    // 2. Dirty tree / missing receipts -> fix_local
    let mut r = base_converged_request();
    r.clean_tree = false;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "fix_local");

    let mut r = base_converged_request();
    r.receipts_verified = false;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "fix_local");

    // 3. Missing PR / head mismatch -> push_or_open_pr
    let mut r = base_converged_request();
    r.pr_exists = false;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "push_or_open_pr");

    // 3b. Missing PR because API was rate-limited -> wait_rate_limit
    r.rate_limited = true;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "wait_rate_limit");

    let mut r = base_converged_request();
    r.pr_head_matches = false;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "push_or_open_pr");

    // 4. Failing CI dominates pending CI -> fix_ci
    let mut r = base_converged_request();
    r.ci_failed = 1;
    r.ci_pending = 2;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "fix_ci");

    // 5. Unobserved reviews CANNOT converge even with allow_rate_limited=true when reviews required
    let mut r = base_converged_request();
    r.reviews_observed = false;
    r.rate_limited = true;
    r.allow_rate_limited = true;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted, "unobserved reviews must never converge when required");
    assert_eq!(v.next_action, "wait_rate_limit");

    r.rate_limited = false;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "fix_reviews");

    // 6. Unresolved reviews or changes_requested -> fix_reviews
    let mut r = base_converged_request();
    r.unresolved_reviews = 2;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "fix_reviews");

    let mut r = base_converged_request();
    r.changes_requested = 1;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "fix_reviews");

    // 7. Pending CI or zero checks observed -> wait_ci
    let mut r = base_converged_request();
    r.ci_pending = 1;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "wait_ci");

    let mut r = base_converged_request();
    r.ci_checks_observed = 0;
    let v = eval_loop(&r).unwrap();
    assert!(!v.verdict.admitted);
    assert_eq!(v.next_action, "wait_ci");

    // 8. Rate-limited neutral reviewer (with reviews observed) fails closed by default, admitted with allow_rate_limited=true
    let mut r = base_converged_request();
    r.rate_limited = true;
    let v_deny = eval_loop(&r).unwrap();
    assert!(!v_deny.verdict.admitted);
    assert_eq!(v_deny.next_action, "wait_rate_limit");

    r.allow_rate_limited = true;
    let v_allow = eval_loop(&r).unwrap();
    assert!(v_allow.verdict.admitted);
    assert_eq!(v_allow.next_action, "done");
}

#[test]
fn github_slug_url_encoding_and_push_remote_precedence() {
    assert_eq!(
        parse_github_repo_slug("git@github.com:hauntedfail/birkin.git").as_deref(),
        Some("hauntedfail/birkin")
    );
    assert_eq!(
        parse_github_repo_slug("https://github.com/hauntedfail/birkin.git").as_deref(),
        Some("hauntedfail/birkin")
    );
    assert_eq!(
        parse_github_repo_slug("https://x-access-token:tok@github.com/hauntedfail/birkin.git").as_deref(),
        Some("hauntedfail/birkin")
    );
    assert_eq!(parse_github_repo_slug("https://gitlab.com/org/repo.git"), None);
    assert_eq!(percent_encode_query_component("acme:feat/a&b#1"), "acme%3Afeat%2Fa%26b%231");

    // pushRemote / remote.pushDefault precedence over upstream fetch remote
    let tmp = TempDir::new().unwrap();
    let d = tmp.path();
    let run = |args: &[&str]| {
        let out = Command::new("git").current_dir(d).args(args).output().unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run(&["init", "-b", "feat/push-test"]);
    run(&["remote", "add", "upstream", "https://gitlab.com/other/repo.git"]);
    run(&["remote", "add", "publish", "https://github.com/acme/demo.git"]);
    run(&["config", "branch.feat/push-test.remote", "upstream"]);
    run(&["config", "remote.pushDefault", "publish"]);
    let (rem, _) = resolve_push_remote_and_ref(d, "feat/push-test");
    assert_eq!(rem, "publish", "remote.pushDefault must take precedence over branch.<name>.remote");
    run(&["remote", "add", "fork", "https://github.com/acme/fork.git"]);
    run(&["config", "branch.feat/push-test.pushRemote", "fork"]);
    let (rem2, _) = resolve_push_remote_and_ref(d, "feat/push-test");
    assert_eq!(rem2, "fork", "branch.<name>.pushRemote must take precedence over remote.pushDefault");
}

fn spawn_mock_github<F>(handler: F) -> (String, Arc<AtomicUsize>)
where
    F: Fn(&str, usize) -> (u16, String, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream);
            let mut request_line = String::new();
            let _ = reader.read_line(&mut request_line);
            let mut total_bytes = request_line.len();
            let mut hdr = String::new();
            while total_bytes < 16384 {
                hdr.clear();
                match reader.read_line(&mut hdr) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        total_bytes += n;
                        if hdr == "\r\n" || hdr == "\n" {
                            break;
                        }
                    }
                }
            }
            let path = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            let count = hits_clone.fetch_add(1, Ordering::SeqCst) + 1;
            let (status, extra_hdr, body) = handler(&path, count);
            let reason = match status {
                200 => "OK",
                403 => "Forbidden",
                404 => "Not Found",
                429 => "Too Many Requests",
                _ => "Error",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let mut stream = reader.into_inner();
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (format!("http://{addr}"), hits)
}

fn init_feature_repo(dir: &Path, ledger_dir: &Path) -> String {
    let run = |args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test"]);
    run(&["config", "commit.gpgsign", "false"]);
    fs::create_dir_all(dir.join(".birkin")).unwrap();
    fs::write(
        dir.join(".birkin/config.yaml"),
        "version: 1\nproject:\n  name: loop-demo\n  languages: [python]\nproofs:\n  prove_architecture: false\n",
    )
    .unwrap();
    fs::write(dir.join("app.py"), "X = 1\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "init"]);
    run(&["remote", "add", "origin", "https://github.com/acme/demo.git"]);
    run(&["checkout", "-b", "feat/demo&loop"]);
    fs::write(dir.join("app.py"), "X = 2\n").unwrap();
    run(&["add", "app.py"]);
    run(&["commit", "-m", "feat"]);
    let sha = run(&["rev-parse", "HEAD"]);

    // Record passing check receipt in isolated temp ledger directory
    let chk = Command::new(env!("CARGO_BIN_EXE_birkin"))
        .env("BIRKIN_LEDGER_DIR", ledger_dir)
        .args(["check", &dir.to_string_lossy()])
        .output()
        .unwrap();
    assert_eq!(chk.status.code(), Some(EXIT_PASS), "check failed: {}", String::from_utf8_lossy(&chk.stderr));
    sha
}

#[test]
fn birkin_loop_cli_waits_for_ci_catches_reviews_pagination_apps_and_rate_limits() {
    let tmp = TempDir::new().unwrap();
    let ledger_tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let head_sha = init_feature_repo(root, ledger_tmp.path());
    let sha_c = head_sha.clone();

    #[derive(Clone, Copy)]
    enum Scenario {
        PendingThenPass,
        FailingCheck,
        CrossAppSameNameFailure,
        UnresolvedReview,
        Reviews404Unavailable,
        PaginatedPage2ChangesRequested,
        RateLimitedReviewer,
        ApiRateLimit429,
        RerunSuperseded,
    }
    let scenario = Arc::new(Mutex::new(Scenario::PendingThenPass));
    let check_polls = Arc::new(AtomicUsize::new(0));
    let sc_ref = Arc::clone(&scenario);
    let cp_ref = Arc::clone(&check_polls);

    let (base_url, _) = spawn_mock_github(move |path, _| {
        let sc = *sc_ref.lock().unwrap();
        if matches!(sc, Scenario::ApiRateLimit429) {
            return (
                429,
                "x-ratelimit-remaining: 0\r\n".into(),
                json!({"message": "API rate limit exceeded"}).to_string(),
            );
        }
        // Branch name `feat/demo&loop` MUST be percent-encoded in query string
        if path.starts_with("/repos/acme/demo/pulls?head=acme%3Afeat%2Fdemo%26loop&") {
            let body = json!([{
                "number": 42,
                "state": "open",
                "html_url": "https://github.com/acme/demo/pull/42",
                "merged_at": null,
                "head": { "sha": sha_c }
            }]);
            return (200, String::new(), body.to_string());
        }
        if path.contains("/check-runs") {
            let n = cp_ref.fetch_add(1, Ordering::SeqCst) + 1;
            let runs = match sc {
                Scenario::PendingThenPass if n == 1 => json!({
                    "total_count": 1,
                    "check_runs": [
                        { "id": 1, "name": "verify-unix", "app": {"id": 100}, "status": "in_progress", "conclusion": null, "output": {} }
                    ]
                }),
                Scenario::PendingThenPass
                | Scenario::UnresolvedReview
                | Scenario::Reviews404Unavailable
                | Scenario::PaginatedPage2ChangesRequested => json!({
                    "total_count": 1,
                    "check_runs": [
                        { "id": 2, "name": "verify-unix", "app": {"id": 100}, "status": "completed", "conclusion": "success", "output": {} }
                    ]
                }),
                Scenario::FailingCheck => json!({
                    "total_count": 1,
                    "check_runs": [
                        { "id": 3, "name": "verify-unix", "app": {"id": 100}, "status": "completed", "conclusion": "failure", "output": {} }
                    ]
                }),
                Scenario::CrossAppSameNameFailure => json!({
                    "total_count": 2,
                    "check_runs": [
                        { "id": 10, "name": "ci", "app": {"id": 100}, "status": "completed", "conclusion": "failure", "output": {} },
                        { "id": 20, "name": "ci", "app": {"id": 200}, "status": "completed", "conclusion": "success", "output": {} }
                    ]
                }),
                Scenario::RateLimitedReviewer => json!({
                    "total_count": 2,
                    "check_runs": [
                        { "id": 1, "name": "verify-unix", "app": {"id": 100}, "status": "completed", "conclusion": "success", "output": {} },
                        { "id": 2, "name": "CodeRabbit", "app": {"id": 300}, "status": "completed", "conclusion": "neutral", "output": { "title": "Review rate limited", "summary": "Rate limit reached" } }
                    ]
                }),
                Scenario::RerunSuperseded => json!({
                    "total_count": 2,
                    "check_runs": [
                        { "id": 10, "name": "verify-unix", "app": {"id": 100}, "status": "completed", "conclusion": "failure", "output": {} },
                        { "id": 20, "name": "verify-unix", "app": {"id": 100}, "status": "completed", "conclusion": "success", "output": {} }
                    ]
                }),
                Scenario::ApiRateLimit429 => unreachable!(),
            };
            return (200, String::new(), runs.to_string());
        }
        if path.contains("/status") {
            return (200, String::new(), json!({"statuses": []}).to_string());
        }
        if path.contains("/pulls/42/reviews") {
            if matches!(sc, Scenario::Reviews404Unavailable) {
                return (404, String::new(), json!({"message": "Not Found"}).to_string());
            }
            if matches!(sc, Scenario::PaginatedPage2ChangesRequested) {
                if path.ends_with("page=1") {
                    let filler: Vec<Value> = (0..100)
                        .map(|i| json!({"id": i + 1, "user": {"login": "bot"}, "state": "COMMENTED", "commit_id": "old", "body": "ok"}))
                        .collect();
                    return (200, String::new(), Value::Array(filler).to_string());
                }
                return (
                    200,
                    String::new(),
                    json!([{"id": 101, "user": {"login": "alice"}, "state": "CHANGES_REQUESTED", "commit_id": sha_c, "body": "fix"}]).to_string(),
                );
            }
            let body = match sc {
                Scenario::UnresolvedReview => json!([{
                    "id": 1, "user": {"login": "coderabbitai[bot]"}, "state": "COMMENTED",
                    "commit_id": sha_c, "body": "**Actionable comments posted: 2**"
                }]),
                _ => json!([]),
            };
            return (200, String::new(), body.to_string());
        }
        if path.contains("/pulls/42/comments") {
            let body = match sc {
                Scenario::UnresolvedReview => json!([{
                    "id": 99, "commit_id": sha_c, "original_commit_id": sha_c, "in_reply_to_id": null
                }]),
                _ => json!([]),
            };
            return (200, String::new(), body.to_string());
        }
        (404, String::new(), json!({"message": "not found"}).to_string())
    });

    let run_loop = |extra: &[&str]| -> (i32, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_birkin"))
            .env("BIRKIN_GITHUB_API_BASE", &base_url)
            .env("BIRKIN_LEDGER_DIR", ledger_tmp.path())
            .args(["loop", &root.to_string_lossy(), "--require", "check", "--no-receipt", "--json"])
            .args(extra)
            .output()
            .unwrap();
        let code = out.status.code().unwrap_or(-1);
        let parsed: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("invalid JSON stdout ({e}): {}", String::from_utf8_lossy(&out.stdout)));
        (code, parsed)
    };

    // 1. --wait polls past pending check on poll #1 and converges on poll #2 (with URL-encoded branch `feat/demo&loop`)
    let (code, j) = run_loop(&["--wait", "--interval", "1", "--timeout", "10"]);
    assert_eq!(code, EXIT_PASS, "j={j}");
    assert_eq!(j["next_action"], "done");
    assert!(j["polls"].as_u64().unwrap_or(0) >= 2);

    // 2. Failing CI -> fix_ci
    *scenario.lock().unwrap() = Scenario::FailingCheck;
    let (code, j) = run_loop(&[]);
    assert_eq!(code, EXIT_STATIC, "j={j}");
    assert_eq!(j["next_action"], "fix_ci");

    // 3. Different GitHub Apps sharing check name "ci" must NOT overwrite each other's failure
    *scenario.lock().unwrap() = Scenario::CrossAppSameNameFailure;
    let (code, j) = run_loop(&[]);
    assert_eq!(code, EXIT_STATIC, "j={j}");
    assert_eq!(j["next_action"], "fix_ci");
    assert_eq!(j["pr"]["ci_checks_observed"], 2);
    assert_eq!(j["pr"]["ci_failed"], 1);

    // 4. Unresolved review on HEAD -> fix_reviews
    *scenario.lock().unwrap() = Scenario::UnresolvedReview;
    let (code, j) = run_loop(&[]);
    assert_eq!(code, EXIT_STATIC, "j={j}");
    assert_eq!(j["next_action"], "fix_reviews");
    assert_eq!(j["pr"]["unresolved_reviews"], 2);

    // 5. 404 on /reviews fails closed (reviews_observed=false) instead of treating as []
    *scenario.lock().unwrap() = Scenario::Reviews404Unavailable;
    let (code, j) = run_loop(&[]);
    assert_eq!(code, EXIT_STATIC, "j={j}");
    assert_eq!(j["pr"]["reviews_observed"], false);

    // 6. Pagination catches CHANGES_REQUESTED on page 2 (after 100 reviews on page 1)
    *scenario.lock().unwrap() = Scenario::PaginatedPage2ChangesRequested;
    let (code, j) = run_loop(&[]);
    assert_eq!(code, EXIT_STATIC, "j={j}");
    assert_eq!(j["next_action"], "fix_reviews");
    assert_eq!(j["pr"]["changes_requested"], 1);

    // 7. Rate-limited neutral reviewer -> fails closed by default, passes with --allow-rate-limited
    *scenario.lock().unwrap() = Scenario::RateLimitedReviewer;
    let (code, j) = run_loop(&[]);
    assert_eq!(code, EXIT_STATIC, "j={j}");
    assert_eq!(j["next_action"], "wait_rate_limit");

    let (code, j) = run_loop(&["--allow-rate-limited"]);
    assert_eq!(code, EXIT_PASS, "j={j}");
    assert_eq!(j["next_action"], "done");

    // 8. GitHub HTTP 429 -> fail-closed rate_limited with next_action=wait_rate_limit
    *scenario.lock().unwrap() = Scenario::ApiRateLimit429;
    let (code, j) = run_loop(&[]);
    assert_eq!(code, EXIT_STATIC, "j={j}");
    assert_eq!(j["pr"]["rate_limited"], true);
    assert_eq!(j["next_action"], "wait_rate_limit");

    // 9. Same-app re-run deduplication: older failed run superseded by newer success run with higher id
    *scenario.lock().unwrap() = Scenario::RerunSuperseded;
    let (code, j) = run_loop(&[]);
    assert_eq!(code, EXIT_PASS, "j={j}");
    assert_eq!(j["pr"]["ci_checks_observed"], 1);
    assert_eq!(j["pr"]["ci_failed"], 0);

    // 10. Invalid CLI overrides emit structured JSON error
    let (code, j) = run_loop(&["--timeout", "0"]);
    assert_eq!(code, EXIT_TOOL_ERROR, "j={j}");
    assert_eq!(j["status"], "FAIL");
    assert_eq!(j["exit_code"], EXIT_TOOL_ERROR);
}
