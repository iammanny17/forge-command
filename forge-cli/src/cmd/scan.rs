use super::workflow::{append_test_run, report_dir, write_report, TestRunRecord};
use crate::severity_counts::SeverityCounts;
use crate::{risk, sast, ui, PtestReport, ScanConfig, ScanReport};
use serde::Serialize;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize)]
struct ProjectMeta {
    project_id: String,
    project_name: String,
}

#[derive(Serialize)]
struct AuditEntry<'a> {
    scan_id: &'a str,
    project_id: String,
    project_name: String,
    completed_at_ms: u128,
    files_scanned: usize,
    files_skipped: usize,
    parse_errors: usize,
    #[serde(flatten)]
    severities: SeverityCounts,
    tests_run: Vec<String>,
    health_status: String,
    risk_score: u8,
    risk_grade: String,
}

pub(super) fn new_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|error| error.to_string())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn project_name_for(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = if resolved.is_file() {
        resolved.parent().unwrap_or(&resolved)
    } else {
        resolved.as_path()
    };
    dir.file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(120).collect())
        .unwrap_or_else(|| "workspace".into())
}

fn project_id(dir: &Path, scan_id: &str) -> Result<String, String> {
    let marker = dir.join("project-id.json");
    if let Err(error) = fs::metadata(&marker) {
        if error.kind() != ErrorKind::NotFound {
            return Err(error.to_string());
        }
        let candidate = dir.join(format!(".project-{scan_id}"));
        write_report(&candidate, &new_id()?)?;
        let installed = fs::hard_link(&candidate, &marker);
        let _ = fs::remove_file(&candidate);
        if let Err(error) = installed {
            if error.kind() != ErrorKind::AlreadyExists {
                return Err(format!("could not save project ID: {error}"));
            }
        }
    }
    let bytes = fs::read(&marker).map_err(|error| error.to_string())?;
    serde_json::from_slice(&bytes).map_err(|error| format!("invalid Forge project ID: {error}"))
}

fn health_status(
    counts: &SeverityCounts,
    parse_errors: usize,
    risk_score: u8,
    confirmed: usize,
) -> &'static str {
    if counts.critical > 0 || counts.high >= 5 || confirmed > 0 || risk_score < 60 {
        "Critical"
    } else if counts.high > 0
        || counts.medium > 0
        || counts.low > 0
        || parse_errors > 0
        || risk_score < 90
    {
        "Improvement Needed"
    } else {
        "Launch Ready"
    }
}

fn sast_tests_list() -> Vec<String> {
    vec![
        "SAST: Static Code Crawl".into(),
        "SAST: SQL/NoSQL Injection (SQL-001)".into(),
        "SAST: Hardcoded Secrets & Entropy (SEC-001)".into(),
        "SAST: Unsafe Execution Sinks (EXEC-001)".into(),
        "SAST: Open Redirects (REDIR-001)".into(),
        "SAST: LLM Prompt Injection (LLM-001)".into(),
    ]
}

fn record(path: &Path, report: &ScanReport) -> Result<(), String> {
    let dir = report_dir();
    let scan_id = new_id()?;
    let pid = project_id(&dir, &scan_id)?;
    let pname = project_name_for(path);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_millis();

    let ptest: Option<PtestReport> = fs::read(dir.join("ptest.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let grade = risk::evaluate_unified(report, ptest.as_ref());
    let severities = SeverityCounts::from_findings(&report.findings);
    let health = health_status(
        &severities,
        report.parse_errors,
        grade.score,
        grade.confirmed_exploitable,
    );
    let tests_run = sast_tests_list();

    write_report(
        &dir.join("project-meta.json"),
        &ProjectMeta {
            project_id: pid.clone(),
            project_name: pname.clone(),
        },
    )?;

    let entry = AuditEntry {
        scan_id: &scan_id,
        project_id: pid,
        project_name: pname.clone(),
        completed_at_ms: now_ms,
        files_scanned: report.files_scanned,
        files_skipped: report.files_skipped,
        parse_errors: report.parse_errors,
        severities,
        tests_run: tests_run.clone(),
        health_status: health.into(),
        risk_score: grade.score,
        risk_grade: grade.grade.to_string(),
    };

    write_report(
        &dir.join("scan-audit").join(format!("{scan_id}.json")),
        &entry,
    )?;
    write_report(&dir.join("scan.json"), report)?;
    write_report(&dir.join("grade.json"), &grade)?;
    append_test_run(TestRunRecord {
        run_id: scan_id,
        kind: "SAST".into(),
        completed_at_ms: now_ms,
        target: pname,
        tests_run,
        findings_count: report.findings.len(),
        summary: format!(
            "{} files scanned, {} findings ({health})",
            report.files_scanned,
            report.findings.len()
        ),
    })
}

pub fn run(path: &Path, cfg: &ScanConfig, json: bool) -> Result<(), String> {
    let report = sast::scan(path, cfg)?;
    record(path, &report)?;
    ui::reporter::show_scan(&report, json)
}
