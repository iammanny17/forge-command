use crate::severity_counts::SeverityCounts;
use crate::{Finding, GradeReport, ScanReport};

const CHART_WIDTH: usize = 24;

pub(crate) fn banner(title: &str) {
    println!(
        r"+----------------------------------+
|                                  |
|            FORGE COMMAND         |
|                                  |
|                                  |
+----------------------------------+
{title}"
    );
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

fn print_findings(findings: &[Finding]) {
    let counts = SeverityCounts::from_findings(findings);
    println!("\nFindings by severity");
    for (label, count) in [
        ("Critical", counts.critical),
        ("High", counts.high),
        ("Medium", counts.medium),
        ("Low", counts.low),
        ("Info", counts.info),
    ] {
        println!("  {label:<8} {} {count}", chart_bar(count, findings.len()));
    }
    if findings.is_empty() {
        println!("\nNo findings reported.");
        return;
    }
    println!("\nFinding details");
    for f in findings {
        println!(
            "\n  {:?} [{}] {}\n  {}\n  {}\n  Fix: {}",
            f.severity, f.id, f.title, f.location, f.detail, f.remediation
        );
    }
}

pub fn show_findings(findings: &[Finding], json: bool) -> Result<(), String> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(findings).map_err(|e| e.to_string())?
        );
    } else {
        banner("Findings report");
        println!("  Total findings    {}", findings.len());
        print_findings(findings);
    }
    Ok(())
}

pub fn show_scan(report: &ScanReport, json: bool) -> Result<(), String> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).map_err(|e| e.to_string())?
        );
    } else {
        banner("Static analysis");
        println!("  Files scanned     {}", report.files_scanned);
        println!("  Files skipped     {}", report.files_skipped);
        println!("  Parse errors      {}", report.parse_errors);
        println!("  Total findings    {}", report.findings.len());
        print_findings(&report.findings);
    }
    Ok(())
}

pub fn show_grade(grade: &GradeReport, json: bool) -> Result<(), String> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(grade).map_err(|e| e.to_string())?
        );
    } else {
        banner("Risk assessment");
        println!("  Grade             {}", grade.grade);
        println!("  Findings          {}", grade.findings);
        if grade.grade != 'N' {
            println!(
                "  Score             {} {}/100",
                chart_bar(usize::from(grade.score), 100),
                grade.score
            );
        }
        println!("\n{}", grade.coverage_note);
    }
    Ok(())
}
