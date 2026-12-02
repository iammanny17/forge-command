use super::workflow::{report_dir, write_report};
use crate::{sast, ui, ScanConfig, ScanReport, Severity};
use serde::Serialize;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default, Serialize)]
struct SeverityCounts {
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
    info: usize,
}

#[derive(Serialize)]
struct AuditEntry<'a> {
    scan_id: &'a str,
    project_id: String,
    completed_at_ms: u128,
    files_scanned: usize,
    files_skipped: usize,
    parse_errors: usize,
    #[serde(flatten)]
    severities: SeverityCounts,
}

pub(super) fn new_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|error| error.to_string())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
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

fn record(report: &ScanReport) -> Result<(), String> {
    let dir = report_dir();
    let scan_id = new_id()?;
    let mut severities = SeverityCounts::default();
    for finding in &report.findings {
        let count = match finding.severity {
            Severity::Critical => &mut severities.critical,
            Severity::High => &mut severities.high,
            Severity::Medium => &mut severities.medium,
            Severity::Low => &mut severities.low,
            Severity::Info => &mut severities.info,
        };
        *count += 1;
    }
    let entry = AuditEntry {
        scan_id: &scan_id,
        project_id: project_id(&dir, &scan_id)?,
        completed_at_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_millis(),
        files_scanned: report.files_scanned,
        files_skipped: report.files_skipped,
        parse_errors: report.parse_errors,
        severities,
    };
    write_report(
        &dir.join("scan-audit").join(format!("{scan_id}.json")),
        &entry,
    )?;
    write_report(&dir.join("scan.json"), report)
}

pub fn run(path: &Path, cfg: &ScanConfig, json: bool) -> Result<(), String> {
    let report = sast::scan(path, cfg)?;
    record(&report)?;
    ui::reporter::show_scan(&report, json)
}
