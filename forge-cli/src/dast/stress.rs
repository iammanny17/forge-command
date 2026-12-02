use crate::{DastConfig, DastOptions, Finding, Severity, StressReport};
use reqwest::blocking::Client;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use url::Url;

/// Runs a bounded worker-pool burst up to `target_rps` and `max_requests` on `url`.
pub fn check(
    client: &Client,
    url: &Url,
    baseline_ms: u128,
    cfg: &DastConfig,
    opts: &DastOptions,
) -> Result<(StressReport, Option<Finding>), String> {
    let target_rps = opts.rps.unwrap_or(cfg.target_rps).clamp(1, 500);
    let total_requests = opts.requests.unwrap_or(cfg.max_requests).clamp(1, 1000);
    let workers = cfg.max_concurrency.clamp(1, 32).min(total_requests);

    let next_index = AtomicUsize::new(0);
    let results: Mutex<Vec<(Option<u16>, u128)>> = Mutex::new(Vec::with_capacity(total_requests));
    let started = Instant::now();

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = next_index.fetch_add(1, Ordering::Relaxed);
                if idx >= total_requests {
                    break;
                }
                let scheduled = Duration::from_secs_f64(idx as f64 / target_rps as f64);
                let elapsed = started.elapsed();
                if scheduled > elapsed {
                    thread::sleep(scheduled - elapsed);
                }
                let req_start = Instant::now();
                let status = client
                    .get(url.clone())
                    .send()
                    .ok()
                    .map(|r| r.status().as_u16());
                let req_ms = req_start.elapsed().as_millis();
                if let Ok(mut guard) = results.lock() {
                    guard.push((status, req_ms));
                }
            });
        }
    });

    let total_elapsed = started.elapsed().as_secs_f64().max(0.001);
    let samples = results.into_inner().unwrap_or_default();

    let mut success_count = 0usize;
    let mut error_5xx_count = 0usize;
    let mut error_429_count = 0usize;
    let mut other_error_count = 0usize;
    let mut latencies = Vec::with_capacity(samples.len());

    for (status, ms) in samples {
        latencies.push(ms);
        match status {
            Some(200..=399) => success_count += 1,
            Some(429) => error_429_count += 1,
            Some(500..=599) => error_5xx_count += 1,
            _ => other_error_count += 1,
        }
    }

    latencies.sort_unstable();
    let percentile = |pct: usize| -> u128 {
        if latencies.is_empty() {
            return 0;
        }
        let idx = ((latencies.len() - 1) * pct) / 100;
        latencies[idx]
    };

    let p50_ms = percentile(50);
    let p95_ms = percentile(95);
    let max_ms = latencies.last().copied().unwrap_or(0);
    let achieved_rps = (total_requests as f64 / total_elapsed * 10.0).round() / 10.0;

    let latency_spike = baseline_ms > 0 && p95_ms > baseline_ms.saturating_mul(6).max(500);
    let rps_shortfall = total_requests >= 20 && achieved_rps < (target_rps as f64) * 0.60;
    let degraded_below_target =
        error_5xx_count > 0 || other_error_count > 0 || latency_spike || rps_shortfall;
    let breaking_rps = (error_5xx_count > 0 || other_error_count > 0).then_some(achieved_rps);

    let report = StressReport {
        target_rps,
        achieved_rps,
        total_requests,
        success_count,
        error_5xx_count,
        error_429_count,
        other_error_count,
        p50_ms,
        p95_ms,
        max_ms,
        degraded_below_target,
        breaking_rps,
    };

    let finding = if error_5xx_count > 0 || other_error_count > 0 {
        Some(Finding {
            id: "DAST-STRESS-001".into(),
            severity: Severity::High,
            confidence: 0.90,
            title: "Service errors under bounded concurrency burst".into(),
            location: url.to_string(),
            detail: format!(
                "{error_5xx_count} HTTP 5xx and {other_error_count} transport errors in {total_requests} requests at {achieved_rps:.1} req/s (target {target_rps} req/s; p95={p95_ms}ms)."
            ),
            remediation: "Investigate connection pool limits, worker timeouts, and backpressure under burst load.".into(),
        })
    } else if degraded_below_target {
        Some(Finding {
            id: "DAST-STRESS-001".into(),
            severity: Severity::Medium,
            confidence: 0.80,
            title: "Latency or throughput degradation below target RPS".into(),
            location: url.to_string(),
            detail: format!(
                "Achieved {achieved_rps:.1} req/s (target {target_rps} req/s), p50={p50_ms}ms, p95={p95_ms}ms, max={max_ms}ms across {total_requests} requests."
            ),
            remediation: "Profile slow handlers, add caching/rate limiting, and size worker concurrency.".into(),
        })
    } else {
        Some(Finding {
            id: "DAST-RATE-INFO".into(),
            severity: Severity::Info,
            confidence: 1.0,
            title: "Bounded concurrency stress check completed".into(),
            location: url.to_string(),
            detail: format!(
                "Completed {total_requests} requests at {achieved_rps:.1} req/s (target {target_rps} req/s): {success_count} ok, {error_429_count} HTTP 429, {error_5xx_count} HTTP 5xx; p50={p50_ms}ms, p95={p95_ms}ms."
            ),
            remediation: "Review server-side rate limits and capacity headroom for production traffic.".into(),
        })
    };

    Ok((report, finding))
}
