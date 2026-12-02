use super::workflow::{report_dir, write_report};
use crate::{dast, ui, DastConfig, DastOptions};
use serde::Serialize;

#[derive(Serialize)]
struct HttpCheck<'a> {
    target: &'a str,
    status: u16,
    elapsed_ms: u128,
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
    ui::reporter::show_ptest(&report, json)
}
