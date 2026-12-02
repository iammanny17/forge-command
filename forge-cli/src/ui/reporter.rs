use crate::severity_counts::SeverityCounts;
use crate::{Finding, GradeReport, PtestReport, ScanReport};
use std::io::{self, ErrorKind, Write};

const CHART_WIDTH: usize = 24;

fn out(line: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    match writeln!(stdout, "{line}") {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Err(e),
        Err(e) => Err(e),
    }
}

fn finish_print(res: io::Result<()>) -> Result<(), String> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) fn banner(title: &str) -> io::Result<()> {
    out(&format!(
        r"+----------------------------------+
|                                  |
|            FORGE COMMAND         |
|                                  |
|                                  |
+----------------------------------+
{title}"
    ))
}

fn chart_bar(value: usize, total: usize) -> String {
    let filled = if total == 0 {
        0
    } else {
        ((value.min(total) as u128 * CHART_WIDTH as u128).div_ceil(total as u128)) as usize
    };
    format!(
        "[{}{}]",
        "#".repeat(filled),
        ".".repeat(CHART_WIDTH - filled)
    )
}

fn print_findings(findings: &[Finding]) -> io::Result<()> {
    let counts = SeverityCounts::from_findings(findings);
    out("\nFindings by severity")?;
    for (label, count) in [
        ("Critical", counts.critical),
        ("High", counts.high),
        ("Medium", counts.medium),
        ("Low", counts.low),
        ("Info", counts.info),
    ] {
        out(&format!(
            "  {label:<8} {} {count}",
            chart_bar(count, findings.len())
        ))?;
    }
    if findings.is_empty() {
        out("\nNo findings reported.")?;
        return Ok(());
    }
    out("\nFinding details")?;
    for f in findings {
        out(&format!(
            "\n  {:?} [{}] {}\n  {}\n  {}\n  Fix: {}",
            f.severity, f.id, f.title, f.location, f.detail, f.remediation
        ))?;
    }
    Ok(())
}

pub fn show_findings(findings: &[Finding], json: bool) -> Result<(), String> {
    if json {
        let body = serde_json::to_string_pretty(findings).map_err(|e| e.to_string())?;
        return finish_print(out(&body));
    }
    finish_print((|| {
        banner("Findings report")?;
        out(&format!("  Total findings    {}", findings.len()))?;
        print_findings(findings)
    })())
}

pub fn show_ptest(report: &PtestReport, json: bool) -> Result<(), String> {
    if json {
        let body = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
        return finish_print(out(&body));
    }
    finish_print((|| {
        banner("Penetration test report")?;
        out(&format!("  Target            {}", report.target))?;
        out(&format!(
            "  Baseline status   HTTP {}",
            report.baseline.status
        ))?;
        out(&format!(
            "  Baseline time     {} ms",
            report.baseline.elapsed_ms
        ))?;
        if let Some(stress) = &report.stress {
            out(&format!(
                "  Stress burst      {}/{} ok ({:.1} req/s, target {} req/s)",
                stress.success_count, stress.total_requests, stress.achieved_rps, stress.target_rps
            ))?;
            out(&format!(
                "  Latency (p50/p95) {} ms / {} ms (max {} ms)",
                stress.p50_ms, stress.p95_ms, stress.max_ms
            ))?;
            if stress.error_5xx_count > 0 || stress.error_429_count > 0 {
                out(&format!(
                    "  Throttled/Errors  {} HTTP 429, {} HTTP 5xx",
                    stress.error_429_count, stress.error_5xx_count
                ))?;
            }
        }
        print_findings(&report.findings)
    })())
}

pub fn show_scan(report: &ScanReport, json: bool) -> Result<(), String> {
    if json {
        let body = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
        return finish_print(out(&body));
    }
    finish_print((|| {
        banner("Static analysis")?;
        out(&format!("  Files scanned     {}", report.files_scanned))?;
        out(&format!("  Files skipped     {}", report.files_skipped))?;
        out(&format!("  Parse errors      {}", report.parse_errors))?;
        out(&format!("  Total findings    {}", report.findings.len()))?;
        print_findings(&report.findings)
    })())
}

pub fn show_grade(grade: &GradeReport, json: bool) -> Result<(), String> {
    if json {
        let body = serde_json::to_string_pretty(grade).map_err(|e| e.to_string())?;
        return finish_print(out(&body));
    }
    finish_print((|| {
        banner("Risk assessment")?;
        out(&format!("  Grade             {}", grade.grade))?;
        out(&format!("  Findings          {}", grade.findings))?;
        if !grade.coverage_mode.is_empty() {
            out(&format!("  Coverage          {}", grade.coverage_mode))?;
        }
        if grade.confirmed_exploitable > 0 {
            out(&format!(
                "  Confirmed DAST    {} (1.5x)",
                grade.confirmed_exploitable
            ))?;
        }
        if grade.stress_penalty > 0 {
            out(&format!("  Stress penalty    -{}", grade.stress_penalty))?;
        }
        if grade.grade != 'N' {
            out(&format!(
                "  Score             {} {}/100",
                chart_bar(usize::from(grade.score), 100),
                grade.score
            ))?;
        }
        out(&format!("\n{}", grade.coverage_note))
    })())
}
