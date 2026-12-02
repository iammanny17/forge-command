use super::scan::new_id;
use super::workflow::{append_test_run, report_dir, write_report, TestRunRecord};
use crate::{dast, ui, DastConfig, DastOptions};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize)]
struct HttpCheck<'a> {
    target: &'a str,
    status: u16,
    elapsed_ms: u128,
}

fn build_tests_run(opts: &DastOptions, has_stress: bool) -> Vec<String> {
    let mut tests = vec![
        "DAST: HTTP Availability Baseline".to_string(),
        "DAST: Reflected Canary Probe".to_string(),
        "DAST: Non-Destructive SQLi Probe".to_string(),
    ];
    if opts.auth_header.is_some() {
        tests.push("DAST: IDOR Role Replay".to_string());
    }
    if opts.llm_endpoint {
        tests.push("DAST: LLM Override Canary".to_string());
    }
    if has_stress {
        tests.push("DAST: Bounded Concurrency Stress".to_string());
    }
    tests
}

/// Executes non-destructive DAST checks, persists `.forge/ptest.json` & `.forge/http-check.json`, and prints output.
pub fn run(url: &str, cfg: &DastConfig, opts: &DastOptions, json: bool) -> Result<(), String> {
    let report = dast::run_with_options(url, cfg, opts)?;
    let dir = report_dir();
    write_report(&dir.join("ptest.json"), &report)?;
    write_report(
        &dir.join("http-check.json"),
        &HttpCheck {
            target: &report.target,
            status: report.baseline.status,
            elapsed_ms: report.baseline.elapsed_ms,
        },
    )?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_millis();
    let run_id = new_id()?;
    let tests_run = build_tests_run(opts, report.stress.is_some());
    append_test_run(TestRunRecord {
        run_id,
        kind: "DAST".into(),
        completed_at_ms: now_ms,
        target: report.target.clone(),
        tests_run,
        findings_count: report.findings.len(),
        summary: format!(
            "HTTP {} ({} ms), {} findings, {} confirmed",
            report.baseline.status,
            report.baseline.elapsed_ms,
            report.findings.len(),
            report.confirmed_categories.len()
        ),
    })?;

    ui::reporter::show_ptest(&report, json)
}
