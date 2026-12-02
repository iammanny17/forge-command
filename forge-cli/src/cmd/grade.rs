use super::scan::new_id;
use super::workflow::{append_test_run, report_dir, write_report, TestRunRecord};
use crate::{risk, sast, ui, PtestReport, ScanConfig};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn load_latest_ptest() -> Option<PtestReport> {
    let bytes = fs::read(report_dir().join("ptest.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn run(path: &Path, cfg: &ScanConfig, json: bool) -> Result<(), String> {
    let scan = sast::scan(path, cfg)?;
    let ptest = load_latest_ptest();
    let grade = risk::evaluate_unified(&scan, ptest.as_ref());
    write_report(&report_dir().join("grade.json"), &grade)?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_millis();
    let run_id = new_id()?;
    let test_label = if ptest.is_some() {
        "RISK: Unified Posture Grade (SAST + DAST)"
    } else {
        "RISK: Static-Only Posture Grade"
    };
    append_test_run(TestRunRecord {
        run_id,
        kind: "RISK".into(),
        completed_at_ms: now_ms,
        target: path.display().to_string(),
        tests_run: vec![test_label.into()],
        findings_count: grade.findings,
        summary: format!(
            "Grade {} ({}/100) · {}",
            grade.grade, grade.score, grade.coverage_mode
        ),
    })?;

    ui::reporter::show_grade(&grade, json)
}
