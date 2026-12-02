use crate::{Finding, GradeReport, PtestReport, ScanReport};

fn finding_category(id: &str) -> Option<&'static str> {
    if id.starts_with("SQL") || id.starts_with("DAST-SQLI") {
        Some("sqli")
    } else if id.starts_with("LLM") || id.starts_with("DAST-LLM") {
        Some("llm")
    } else if id.starts_with("DAST-IDOR") {
        Some("idor")
    } else if id.starts_with("DAST-REFLECT") {
        Some("reflect")
    } else {
        None
    }
}

fn is_confirmed(f: &Finding, confirmed_categories: &[String]) -> bool {
    finding_category(&f.id).is_some_and(|cat| confirmed_categories.iter().any(|c| c == cat))
}

/// Evaluates static-only scan results using the specification formula.
pub fn evaluate(scan: &ScanReport) -> GradeReport {
    evaluate_unified(scan, None)
}

/// Evaluates combined SAST and optional DAST (`ptest`) results into a `0..=100` risk grade (`A–F`).
pub fn evaluate_unified(scan: &ScanReport, ptest: Option<&PtestReport>) -> GradeReport {
    if scan.files_scanned == 0 {
        return GradeReport {
            grade: 'N',
            score: 0,
            findings: scan.findings.len(),
            coverage_note: format!(
                "Static-Only (Incomplete): 0 files scanned ({} skipped); grade N (not rated).",
                scan.files_skipped
            ),
            coverage_mode: "Static-Only (Incomplete)".into(),
            confirmed_exploitable: 0,
            stress_penalty: 0,
        };
    }

    let confirmed_cats: &[String] = ptest
        .map(|p| p.confirmed_categories.as_slice())
        .unwrap_or(&[]);

    let mut confirmed_exploitable = 0usize;
    let mut penalty: f64 = 0.0;

    for f in &scan.findings {
        let coeff = if is_confirmed(f, confirmed_cats) {
            confirmed_exploitable += 1;
            1.5
        } else {
            1.0
        };
        penalty += f.severity.weight() * coeff;
    }

    let mut total_findings = scan.findings.len();
    let mut stress_penalty: u8 = 0;

    if let Some(dast) = ptest {
        for df in &dast.findings {
            if df.id == "DAST-RATE-INFO" || df.id == "DAST-REFLECT-001" {
                continue;
            }
            if df.id == "DAST-STRESS-001" {
                stress_penalty = stress_penalty.saturating_add(10);
                total_findings += 1;
                continue;
            }
            let already_paired = finding_category(&df.id).is_some_and(|cat| {
                scan.findings
                    .iter()
                    .any(|sf| finding_category(&sf.id) == Some(cat))
            });
            if !already_paired {
                confirmed_exploitable += 1;
                total_findings += 1;
                penalty += df.severity.weight() * 1.5;
            }
        }
        if let Some(stress) = &dast.stress {
            if stress.degraded_below_target && stress_penalty == 0 {
                stress_penalty = 10;
            }
        }
    }

    penalty += f64::from(stress_penalty);
    let score = (100.0 - penalty).clamp(0.0, 100.0).round() as u8;
    let grade = match score {
        90..=100 => 'A',
        75..=89 => 'B',
        60..=74 => 'C',
        _ => 'F',
    };

    let coverage_mode = if ptest.is_some() {
        "Unified (SAST + DAST)".to_string()
    } else {
        "Static-Only (Incomplete)".to_string()
    };

    let partial_suffix = if scan.files_skipped > 0 || scan.parse_errors > 0 {
        format!(
            " ({} skipped, {} files with partial parse errors)",
            scan.files_skipped, scan.parse_errors
        )
    } else {
        String::new()
    };

    let coverage_note = if let Some(dast) = ptest {
        format!(
            "Unified (SAST + DAST) against {}: {} confirmed exploitable, {} stress penalty{partial_suffix}.",
            dast.target, confirmed_exploitable, stress_penalty
        )
    } else {
        format!(
            "Static-Only (Incomplete): run `forge ptest <URL>` for unified SAST + DAST posture{partial_suffix}."
        )
    };

    GradeReport {
        grade,
        score,
        findings: total_findings,
        coverage_note,
        coverage_mode,
        confirmed_exploitable,
        stress_penalty,
    }
}
