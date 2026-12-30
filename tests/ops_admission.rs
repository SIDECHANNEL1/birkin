//! Tests for operational blocker-escalation and live service cutover/reload freshness contracts
//! (`BirkinSpec.OpsAdmission`, Mode A `birkin-kernel`, Mode B `--certify`, and CLI handlers).

use birkin::contracts::ops::{
    certify_blocker, certify_cutover, is_auto_restart_policy, is_edge_auth_redirect,
    parse_http_head, parse_systemd_kv, verify_blocker_admission, verify_cutover_admission,
};
use birkin::workflow_models::{
    BlockerDocument, BlockerKind, BlockerPremiseSpec, CutoverDocument, ServiceReloadStateSpec,
};
use serde_json::Value;
use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn birkin_bin() -> &'static str {
    env!("CARGO_BIN_EXE_birkin")
}

fn observed_premise(stmt: &str) -> BlockerPremiseSpec {
    BlockerPremiseSpec {
        statement: stmt.into(),
        observed: true,
        command: Some("systemctl show -p MainPID,User,Restart demo.service".into()),
        output_excerpt: Some("MainPID=4242\nUser=root\nRestart=no".into()),
    }
}

#[test]
fn ops_helpers_parse_systemd_kv_and_edge_auth_redirect() {
    assert!(is_auto_restart_policy("always"));
    assert!(is_auto_restart_policy("On-Failure"));
    assert!(!is_auto_restart_policy("no"));

    let kv = parse_systemd_kv("MainPID=1234\nUser=hermes\nRestart=always\n");
    assert_eq!(kv.get("MainPID").map(String::as_str), Some("1234"));
    assert_eq!(kv.get("Restart").map(String::as_str), Some("always"));

    let (st, loc) = parse_http_head(
        "HTTP/2 302 \r\nlocation: https://team.cloudflareaccess.com/cdn-cgi/access/login/demo\r\n\r\n",
    );
    assert_eq!(st, Some(302));
    assert!(is_edge_auth_redirect(st, loc.as_deref()));
    assert!(!is_edge_auth_redirect(Some(200), Some("https://example.com/")));
}

#[test]
fn blocker_admission_rejects_unverified_and_self_reloadable_and_admits_verified_exhaustion() {
    // Negative 1: unverified premise (observed=false) -> rejected
    let unverified = BlockerDocument {
        kind: BlockerKind::MissingCredential,
        summary: "missing key".into(),
        premises: vec![BlockerPremiseSpec {
            statement: "probably missing".into(),
            observed: false,
            command: None,
            output_excerpt: None,
        }],
        remaining_authorized_paths: vec![],
        service_state: None,
    };
    let (_, v_unverified, notes) = verify_blocker_admission(&unverified).unwrap();
    assert!(!v_unverified.verdict.admitted);
    assert!(!notes.is_empty());
    assert!(v_unverified
        .verdict
        .reasons
        .iter()
        .any(|r| r.contains("BLOCKER_UNVERIFIED_ASSUMPTION")));

    // Negative 2: service_reload where caller owns auto-restarting process -> rejected
    let self_reload = BlockerDocument {
        kind: BlockerKind::ServiceReload,
        summary: "cannot run systemctl restart".into(),
        premises: vec![observed_premise("unit inspected")],
        remaining_authorized_paths: vec![],
        service_state: Some(ServiceReloadStateSpec {
            service_name: Some("demo.service".into()),
            unit_inspected: true,
            process_owner_inspected: true,
            caller_user: Some("hermes".into()),
            process_user: Some("hermes".into()),
            process_owned_by_caller: None,
            restart_policy: Some("always".into()),
            auto_restart_enabled: None,
            sudo_noninteractive_allowed: false,
            user_unit_manageable: false,
        }),
    };
    let (_, v_self, _) = verify_blocker_admission(&self_reload).unwrap();
    assert!(!v_self.verdict.admitted);
    assert!(v_self.self_reload_available);
    assert!(v_self
        .verdict
        .reasons
        .iter()
        .any(|r| r.contains("BLOCKER_SELF_RELOAD_AVAILABLE")));

    // Positive: root-owned non-restarting service, no sudo, inspected, verified -> admitted + certified
    let genuine = BlockerDocument {
        kind: BlockerKind::ServiceReload,
        summary: "root-owned systemd unit requires owner reload".into(),
        premises: vec![observed_premise("root owns PID 4242, Restart=no, sudo -n denied")],
        remaining_authorized_paths: vec![],
        service_state: Some(ServiceReloadStateSpec {
            service_name: Some("root-only.service".into()),
            unit_inspected: true,
            process_owner_inspected: true,
            caller_user: Some("hermes".into()),
            process_user: Some("root".into()),
            process_owned_by_caller: None,
            restart_policy: Some("no".into()),
            auto_restart_enabled: None,
            sudo_noninteractive_allowed: false,
            user_unit_manageable: false,
        }),
    };
    let (kreq, v_ok, _) = verify_blocker_admission(&genuine).unwrap();
    assert!(v_ok.verdict.admitted, "reasons={:?}", v_ok.verdict.reasons);
    assert!(!v_ok.self_reload_available);

    let cert = certify_blocker(&kreq, None).unwrap();
    assert!(cert.certified, "cert={cert:?}");
}

#[test]
fn cutover_admission_rejects_stale_config_and_edge_redirect_only_and_certifies_fresh_cutover() {
    // Negative: edge returns Cloudflare Access 302, but service predates config mtime -> rejected
    let stale = CutoverDocument {
        service_name: "trauma".into(),
        config_valid: true,
        service_active: true,
        config_mtime_epoch: Some(1_700_000_200),
        service_start_epoch: Some(1_700_000_100),
        config_reloaded: Some(true), // stale boolean must be overridden by timestamps
        origin_status: Some(200),
        origin_healthy: Some(true),
        edge_status: Some(302),
        edge_location: Some("https://haunted.cloudflareaccess.com/cdn-cgi/access/login/trauma".into()),
        edge_probe_ok: Some(true),
        edge_auth_redirect_only: None,
    };
    let (kreq_stale, v_stale, notes) = verify_cutover_admission(&stale).unwrap();
    assert!(!v_stale.admitted);
    assert!(!kreq_stale.config_reloaded);
    assert!(kreq_stale.edge_auth_redirect_only);
    assert!(!notes.is_empty());
    assert!(v_stale
        .reasons
        .iter()
        .any(|r| r.contains("CUTOVER_STALE_CONFIG")));
    assert!(v_stale
        .reasons
        .iter()
        .any(|r| r.contains("CUTOVER_EDGE_REDIRECT_ONLY")));

    // Positive: fresh reload + healthy origin + passing edge probe -> admitted + certified
    let fresh = CutoverDocument {
        service_name: "trauma".into(),
        config_valid: true,
        service_active: true,
        config_mtime_epoch: Some(1_700_000_100),
        service_start_epoch: Some(1_700_000_250),
        config_reloaded: None,
        origin_status: Some(200),
        origin_healthy: None,
        edge_status: Some(200),
        edge_location: None,
        edge_probe_ok: None,
        edge_auth_redirect_only: None,
    };
    let (kreq_ok, v_ok, _) = verify_cutover_admission(&fresh).unwrap();
    assert!(v_ok.admitted, "reasons={:?}", v_ok.reasons);
    let cert = certify_cutover(&kreq_ok, None).unwrap();
    assert!(cert.certified, "cert={cert:?}");
}

#[test]
fn cli_blocker_and_cutover_verify_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let blocker_fail = root.join("blocker-fail.json");
    fs::write(
        &blocker_fail,
        r#"{"kind":"service_reload","premises":[],"remaining_authorized_paths":["kill -TERM"]}"#,
    )
    .unwrap();

    let out = Command::new(birkin_bin())
        .args([
            "blocker",
            "verify",
            &blocker_fail.to_string_lossy(),
            "--repo",
            &root.to_string_lossy(),
            "--no-receipt",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["status"], "FAIL");
    assert_eq!(parsed["admitted"], false);

    let cutover_ok = root.join("cutover-ok.json");
    fs::write(
        &cutover_ok,
        r#"{
          "service_name": "demo",
          "config_valid": true,
          "service_active": true,
          "config_mtime_epoch": 1000,
          "service_start_epoch": 1050,
          "origin_status": 200,
          "edge_status": 200
        }"#,
    )
    .unwrap();

    let out_ok = Command::new(birkin_bin())
        .args([
            "cutover",
            "verify",
            &cutover_ok.to_string_lossy(),
            "--repo",
            &root.to_string_lossy(),
            "--no-receipt",
            "--certify",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out_ok.stdout),
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let parsed_ok: Value = serde_json::from_slice(&out_ok.stdout).unwrap();
    assert_eq!(parsed_ok["status"], "PASS");
    assert_eq!(parsed_ok["admitted"], true);
    assert_eq!(parsed_ok["verification_mode"], "lean_certified");
    assert_eq!(parsed_ok["certification"]["certified"], true);
}
