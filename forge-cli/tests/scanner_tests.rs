use forge_command::{
    dast, governance, risk, sast, DastConfig, DastOptions, Finding, GovernanceConfig, HttpBaseline,
    PtestReport, ScanConfig, ScanReport, Severity,
};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::thread;

#[test]
fn vulnerable_fixture_has_findings() {
    let r = sast::scan(
        Path::new("tests/fixtures/vulnerable_app"),
        &ScanConfig::default(),
    )
    .unwrap();
    assert!(r.findings.iter().any(|f| f.id == "SQL-001"));
    assert!(r.findings.iter().any(|f| f.id == "SEC-001"));
}

#[test]
fn secure_fixture_is_clean() {
    let r = sast::scan(
        Path::new("tests/fixtures/secure_app"),
        &ScanConfig::default(),
    )
    .unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(risk::evaluate(&r).grade, 'A');
    assert_eq!(risk::evaluate(&r).score, 100);
}

#[test]
fn incomplete_scan_not_graded() {
    let r = ScanReport {
        findings: vec![],
        files_scanned: 0,
        files_skipped: 0,
        parse_errors: 0,
    };
    assert_eq!(risk::evaluate(&r).grade, 'N');
}

#[test]
fn policy_rejects_traversal_sensitive_files_and_unsafe_content() {
    let cfg = GovernanceConfig::default();
    assert!(governance::check(Some(Path::new("src/../secrets")), None, &cfg).is_err());
    assert!(governance::check(Some(Path::new(".env")), None, &cfg).is_err());
    assert!(governance::check_with_content(
        Some(Path::new("src/app.py")),
        Some("api_key = \"sk-abcdefghijklmnopqrstuvwxyz123456\""),
        None,
        &cfg,
    )
    .is_err());
    assert!(governance::check_with_content(
        Some(Path::new("src/app.py")),
        Some("def ok():\n    return 42\n"),
        None,
        &cfg,
    )
    .is_ok());
}

#[test]
fn policy_cli_exits_two_on_deny() {
    let out = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args(["policy", "check", "--file", ".env"])
        .output()
        .expect("run forge policy check");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn policy_evaluates_rego_file() {
    let dir = std::env::temp_dir().join(format!("forge-rego-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rego_path = dir.join("policy.rego");
    std::fs::write(
        &rego_path,
        "package forge\nimport rego.v1\ndeny contains \"env\" if { endswith(input.file, \".env\") }\ndeny contains \"blocked\" if { contains(lower(input.command), \"chmod 777\") }\n",
    )
    .unwrap();
    let cfg = GovernanceConfig {
        rego_policies: vec![rego_path.display().to_string()],
        ..Default::default()
    };
    assert!(governance::check_with_content(None, None, Some("chmod 777 /tmp"), &cfg).is_err());
    assert!(governance::check_with_content(None, None, Some("cargo test"), &cfg).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn remote_dast_rejected_and_localhost_allowed() {
    let cfg = DastConfig::default();
    assert!(dast::validate_target("https://example.com", &cfg).is_err());
    assert!(dast::validate_target("http://example.com/", &cfg).is_err());
    assert!(dast::validate_target("http://user:pass@127.0.0.1/", &cfg).is_err());
    assert!(dast::validate_target("http://127.0.0.1:3000/rest/products/search?q=a", &cfg).is_ok());
    assert!(dast::validate_target("http://localhost:3000/health", &cfg).is_ok());
    assert!(dast::validate_target("http://[::1]:3000/health", &cfg).is_ok());
}

#[test]
fn unified_risk_grading_applies_weights_multipliers_and_stress_penalty() {
    let scan = ScanReport {
        findings: vec![Finding {
            id: "SQL-001".into(),
            severity: Severity::High,
            confidence: 0.8,
            title: "Dynamic SQL".into(),
            location: "src/app.ts:10".into(),
            detail: "detail".into(),
            remediation: "fix".into(),
        }],
        files_scanned: 1,
        files_skipped: 0,
        parse_errors: 0,
    };

    let static_only = risk::evaluate_unified(&scan, None);
    // 100 - (15 * 1.0) = 85 -> B
    assert_eq!(static_only.score, 85);
    assert_eq!(static_only.grade, 'B');
    assert_eq!(static_only.coverage_mode, "Static-Only (Incomplete)");

    let ptest = PtestReport {
        target: "http://127.0.0.1:3001/".into(),
        baseline: HttpBaseline {
            status: 200,
            elapsed_ms: 5,
        },
        findings: vec![Finding {
            id: "DAST-STRESS-001".into(),
            severity: Severity::High,
            confidence: 0.9,
            title: "Service errors".into(),
            location: "http://127.0.0.1:3001/".into(),
            detail: "5xx".into(),
            remediation: "fix".into(),
        }],
        stress: None,
        confirmed_categories: vec!["sqli".into()],
    };
    let unified = risk::evaluate_unified(&scan, Some(&ptest));
    // 100 - (15 * 1.5) - 10 (stress) = 67.5 -> 68 -> C
    assert_eq!(unified.score, 68);
    assert_eq!(unified.grade, 'C');
    assert_eq!(unified.confirmed_exploitable, 1);
    assert_eq!(unified.stress_penalty, 10);
    assert_eq!(unified.coverage_mode, "Unified (SAST + DAST)");
}

#[test]
fn sast_covers_mvp_languages_and_expanded_rules_without_false_positives() {
    let dir = std::env::temp_dir().join(format!("forge-lang-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // TypeScript: tainted variable concatenation, eval, open redirect, and clean env var + enum
    std::fs::write(
        dir.join("routes.ts"),
        r#"
export function handler(req: any, res: any) {
  const q = req.query.q;
  db.query("SELECT * FROM items WHERE name = '" + q + "'");
  eval(req.body.expr);
  res.redirect(req.query.next);
  const provider = {
    name: 'safe-app',
    apiKey: process.env.LLM_API_KEY ?? '',
    type: 'password_valid_needs_second_factor_token',
  };
  return provider;
}
"#,
    )
    .unwrap();

    // Java, C#, Swift, Kotlin smoke coverage
    std::fs::write(
        dir.join("App.java"),
        "class App { void f(String u) { stmt.executeQuery(\"SELECT * FROM u WHERE id=\" + u); } }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("Repo.cs"),
        "class Repo { void Run(string q) { new SqlCommand(\"SELECT * FROM t WHERE x=\" + q); } }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("Auth.swift"),
        "let api_key = \"sk-abcdefghijklmnopqrstuvwxyz123456\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("Login.kt"),
        "fun login() { val db_password = \"superSecretPass99!\" }\n",
    )
    .unwrap();

    let report = sast::scan(&dir, &ScanConfig::default()).unwrap();
    assert_eq!(report.files_scanned, 5);
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "SQL-001" && f.location.contains("routes.ts")));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "EXEC-001" && f.location.contains("routes.ts")));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "REDIR-001" && f.location.contains("routes.ts")));
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.id == "SEC-001" && f.location.contains("routes.ts")),
        "expected no SEC-001 false positive in routes.ts: {:?}",
        report.findings
    );
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "SQL-001" && f.location.contains("App.java")));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "SQL-001" && f.location.contains("Repo.cs")));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "SEC-001" && f.location.contains("Auth.swift")));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "SEC-001" && f.location.contains("Login.kt")));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dast_detects_sqli_error_and_runs_bounded_stress_burst() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = stop.clone();

    let server = thread::spawn(move || {
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, body) = if first_line.contains("%27") || first_line.contains("'") {
                        (
                            "500 Internal Server Error",
                            "SequelizeDatabaseError: SQLITE_ERROR: near syntax error",
                        )
                    } else {
                        ("200 OK", "{\"ok\":true}")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = DastConfig::default();
    let opts = DastOptions {
        rps: Some(100),
        requests: Some(10),
        ..Default::default()
    };
    let report =
        dast::run_with_options(&format!("http://{addr}/search?q=test"), &cfg, &opts).unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = server.join();
    assert!(report.findings.iter().any(|f| f.id == "DAST-SQLI-001"));
    assert!(report.confirmed_categories.contains(&"sqli".to_string()));
    assert_eq!(report.stress.unwrap().total_requests, 10);
}

#[test]
fn logout_disconnects_workspace_and_preserves_reports() {
    let dir = std::env::temp_dir().join(format!("forge-logout-test-{}", std::process::id()));
    let forge_dir = dir.join(".forge");
    std::fs::create_dir_all(forge_dir.join("cli-login")).unwrap();
    std::fs::write(
        forge_dir.join("account.json"),
        r#"{"user_id":"u1","provider":"https://example.supabase.co"}"#,
    )
    .unwrap();
    std::fs::write(forge_dir.join("scan.json"), "{}").unwrap();
    std::fs::write(forge_dir.join("cli-login/ticket.json"), "{}").unwrap();

    let first = Command::new(env!("CARGO_BIN_EXE_forge"))
        .current_dir(&dir)
        .arg("logout")
        .output()
        .expect("run forge logout");
    assert!(first.status.success());
    assert!(String::from_utf8_lossy(&first.stdout).contains("Signed out."));
    assert!(!forge_dir.join("account.json").exists());
    assert!(!forge_dir.join("cli-login").exists());
    assert!(forge_dir.join("scan.json").exists());

    let second = Command::new(env!("CARGO_BIN_EXE_forge"))
        .current_dir(&dir)
        .args(["logout", "--json"])
        .output()
        .expect("run idempotent forge logout");
    assert!(second.status.success());
    let json: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(json["signed_out"], true);
    assert_eq!(json["was_connected"], false);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_records_project_metadata_health_and_tests_run() {
    let dir = std::env::temp_dir().join(format!("forge-meta-test-{}", std::process::id()));
    let app_dir = dir.join("my_sample_project");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(
        app_dir.join("app.py"),
        "def f(conn, req):\n    return conn.execute(f\"SELECT * FROM t WHERE id={req.args['id']}\")\n",
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_forge"))
        .current_dir(&dir)
        .args(["scan", app_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run forge scan");
    assert!(out.status.success());

    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join(".forge/project-meta.json")).unwrap())
            .unwrap();
    assert_eq!(meta["project_name"], "my_sample_project");

    let runs: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join(".forge/test-runs.json")).unwrap()).unwrap();
    assert_eq!(runs[0]["kind"], "SAST");
    assert!(runs[0]["tests_run"].as_array().unwrap().len() >= 5);

    let audit_file = std::fs::read_dir(dir.join(".forge/scan-audit"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let audit: serde_json::Value =
        serde_json::from_slice(&std::fs::read(audit_file).unwrap()).unwrap();
    assert_eq!(audit["project_name"], "my_sample_project");
    assert_eq!(audit["health_status"], "Improvement Needed");
    assert_eq!(audit["risk_grade"], "B");

    let _ = std::fs::remove_dir_all(&dir);
}
