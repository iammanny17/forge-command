pub mod fuzzer;
pub mod payloads;
pub mod stress;

use crate::{DastConfig, DastOptions, Finding, HttpBaseline, PtestReport};
use std::time::Instant;
use url::{Host, Url};

/// Validates that `raw` is a plain HTTP loopback or policy-allowlisted target without credentials.
pub fn validate_target(raw: &str, cfg: &DastConfig) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| e.to_string())?;

    if url.scheme() != "http" {
        return Err("only plain HTTP local or allowlisted targets are supported".into());
    }

    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err("URL credentials and fragments are not allowed".into());
    }

    let host = url.host_str().ok_or("target has no host")?;
    let is_loopback_ip = match url.host() {
        Some(Host::Ipv4(addr)) => addr.is_loopback(),
        Some(Host::Ipv6(addr)) => addr.is_loopback(),
        _ => false,
    };
    let allowlisted = cfg.allow_hosts.iter().any(|h| {
        h.trim_matches(&['[', ']'][..])
            .eq_ignore_ascii_case(host.trim_matches(&['[', ']'][..]))
    });
    if !is_loopback_ip && !allowlisted {
        return Err(format!(
            "target host '{host}' is not loopback or in dast.allow_hosts"
        ));
    }

    if cfg.max_requests == 0
        || cfg.max_requests > 1000
        || cfg.max_concurrency == 0
        || cfg.max_concurrency > 32
        || cfg.timeout_ms == 0
        || cfg.timeout_ms > 10_000
        || cfg.target_rps == 0
        || cfg.target_rps > 500
    {
        return Err(
            "unsafe DAST config: requests 1..1000, concurrency 1..32, timeout 1..10000ms, rps 1..500"
                .into(),
        );
    }

    Ok(url)
}

fn build_client(timeout_ms: u64) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_millis(timeout_ms))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

fn measure_baseline(client: &reqwest::blocking::Client, url: &Url) -> Result<HttpBaseline, String> {
    let started = Instant::now();
    let response = client.head(url.clone()).send().map_err(|e| e.to_string())?;
    let mut status = response.status().as_u16();
    if status == 405 {
        let get_resp = client.get(url.clone()).send().map_err(|e| e.to_string())?;
        status = get_resp.status().as_u16();
    }
    Ok(HttpBaseline {
        status,
        elapsed_ms: started.elapsed().as_millis(),
    })
}

/// Runs baseline latency check, non-destructive probes, and bounded stress burst.
pub fn run_with_options(
    raw: &str,
    cfg: &DastConfig,
    opts: &DastOptions,
) -> Result<PtestReport, String> {
    let url = validate_target(raw, cfg)?;
    let client = build_client(cfg.timeout_ms)?;
    let baseline = measure_baseline(&client, &url)?;
    let (mut findings, confirmed_categories) = fuzzer::probe(&client, &url, cfg, opts)?;
    let stress = if opts.skip_stress {
        None
    } else {
        let (stress_report, stress_finding) =
            stress::check(&client, &url, baseline.elapsed_ms, cfg, opts)?;
        if let Some(finding) = stress_finding {
            findings.push(finding);
        }
        Some(stress_report)
    };
    Ok(PtestReport {
        target: url.to_string(),
        baseline,
        findings,
        stress,
        confirmed_categories,
    })
}

pub fn run(raw: &str, cfg: &DastConfig) -> Result<Vec<Finding>, String> {
    Ok(run_with_options(raw, cfg, &DastOptions::default())?.findings)
}
