use super::workflow::{report_dir, write_report};
use crate::{risk, sast, ui, PtestReport, ScanConfig};
use std::fs;
use std::path::Path;

fn load_latest_ptest() -> Option<PtestReport> {
    let bytes = fs::read(report_dir().join("ptest.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn run(path: &Path, cfg: &ScanConfig, json: bool) -> Result<(), String> {
    let scan = sast::scan(path, cfg)?;
    let ptest = load_latest_ptest();
    let grade = risk::evaluate_unified(&scan, ptest.as_ref());
    write_report(&report_dir().join("grade.json"), &grade)?;
    ui::reporter::show_grade(&grade, json)
}
