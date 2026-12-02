use crate::dast::payloads;
use crate::{DastConfig, DastOptions, Finding, Severity};
use reqwest::blocking::Client;
use reqwest::header::{HeaderName, HeaderValue};
use url::Url;

fn parse_header(raw: &str) -> Option<(HeaderName, HeaderValue)> {
    let (name, val) = raw.split_once(':')?;
    let header_name = HeaderName::from_bytes(name.trim().as_bytes()).ok()?;
    let header_val = HeaderValue::from_str(val.trim()).ok()?;
    Some((header_name, header_val))
}

fn with_param(base: &Url, key: &str, value: &str) -> Url {
    let mut url = base.clone();
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut replaced = false;
    {
        let mut query = url.query_pairs_mut();
        query.clear();
        for (k, v) in pairs {
            if !replaced && k == key {
                query.append_pair(&k, value);
                replaced = true;
            } else {
                query.append_pair(&k, &v);
            }
        }
        if !replaced {
            query.append_pair(key, value);
        }
    }
    url
}

fn probe_reflection(client: &Client, base: &Url, cfg: &DastConfig, out: &mut Vec<Finding>) {
    let budget = cfg.max_requests.min(payloads::CANARIES.len());
    for canary in payloads::CANARIES.iter().take(budget) {
        let url = with_param(base, "forge_probe", canary);
        let Ok(response) = client.get(url).send() else {
            return;
        };
        let status = response.status();
        let body = response.text().unwrap_or_default();
        if status.is_success() && body.contains(canary) {
            out.push(Finding {
                id: "DAST-REFLECT-001".into(),
                severity: Severity::Info,
                confidence: 0.95,
                title: "Canary reflected in response".into(),
                location: base.to_string(),
                detail: "Harmless query canary appears in HTTP response; reflection alone is not XSS or injection.".into(),
                remediation: "Review output encoding and contextual escaping if the reflection is user-controlled.".into(),
            });
            break;
        }
    }
}

fn probe_sqli(client: &Client, base: &Url, out: &mut Vec<Finding>, confirmed: &mut Vec<String>) {
    let param = base
        .query_pairs()
        .next()
        .map(|(k, _)| k.into_owned())
        .unwrap_or_else(|| "q".into());

    let get_res = |payload: &str| -> Option<(u16, String)> {
        let url = with_param(base, &param, payload);
        let resp = client.get(url).send().ok()?;
        let status = resp.status().as_u16();
        let body = resp.text().unwrap_or_default();
        Some((status, body))
    };

    let Some((quote_status, quote_body)) = get_res(payloads::SQLI_QUOTE) else {
        return;
    };
    let quote_lower = quote_body.to_ascii_lowercase();
    if payloads::SQL_ERROR_SIGNATURES
        .iter()
        .any(|sig| quote_lower.contains(sig))
    {
        out.push(Finding {
            id: "DAST-SQLI-001".into(),
            severity: Severity::Critical,
            confidence: 0.90,
            title: "Error-based SQL injection indicator".into(),
            location: format!("{base} (param `{param}`)"),
            detail: format!(
                "Non-destructive quote probe returned HTTP {quote_status} with a database error signature."
            ),
            remediation: "Use parameterized queries/prepared statements and suppress raw SQL error messages.".into(),
        });
        confirmed.push("sqli".into());
        return;
    }

    if let (Some((true_status, true_body)), Some((false_status, false_body))) =
        (get_res(payloads::SQLI_TRUE), get_res(payloads::SQLI_FALSE))
    {
        let true_lower = true_body.to_ascii_lowercase();
        if payloads::SQL_ERROR_SIGNATURES
            .iter()
            .any(|sig| true_lower.contains(sig))
        {
            out.push(Finding {
                id: "DAST-SQLI-001".into(),
                severity: Severity::Critical,
                confidence: 0.90,
                title: "SQL error triggered by boolean probe".into(),
                location: format!("{base} (param `{param}`)"),
                detail: format!(
                    "Non-destructive SQLi probe returned HTTP {true_status} with database error text."
                ),
                remediation: "Use parameterized SQL queries and bound variables.".into(),
            });
            confirmed.push("sqli".into());
        } else if true_status == 200
            && false_status == 200
            && true_body.len() > false_body.len().saturating_add(128)
            && !true_body.contains(payloads::SQLI_TRUE)
        {
            out.push(Finding {
                id: "DAST-SQLI-001".into(),
                severity: Severity::High,
                confidence: 0.75,
                title: "Boolean differential SQL injection indicator".into(),
                location: format!("{base} (param `{param}`)"),
                detail: format!(
                    "True probe returned {} bytes vs {} bytes for false probe on parameter `{param}`.",
                    true_body.len(),
                    false_body.len()
                ),
                remediation: "Verify query parameterization on this endpoint and enforce bound parameters.".into(),
            });
            confirmed.push("sqli".into());
        }
    }
}

fn probe_idor(
    client: &Client,
    base: &Url,
    opts: &DastOptions,
    out: &mut Vec<Finding>,
    confirmed: &mut Vec<String>,
) {
    let Some(auth_raw) = opts.auth_header.as_deref() else {
        return;
    };
    let Some((name, val)) = parse_header(auth_raw) else {
        return;
    };
    let Ok(primary) = client.get(base.clone()).header(name, val).send() else {
        return;
    };
    if !primary.status().is_success() {
        return;
    }
    let primary_body = primary.text().unwrap_or_default();
    if primary_body.trim().len() < 16 {
        return;
    }

    let mut replay_req = client.get(base.clone());
    let mode =
        if let Some((alt_name, alt_val)) = opts.alt_auth_header.as_deref().and_then(parse_header) {
            replay_req = replay_req.header(alt_name, alt_val);
            "alternate-role credentials"
        } else {
            "unauthenticated replay"
        };
    let Ok(replay) = replay_req.send() else {
        return;
    };
    if replay.status().is_success() {
        let replay_body = replay.text().unwrap_or_default();
        if replay_body == primary_body {
            out.push(Finding {
                id: "DAST-IDOR-001".into(),
                severity: Severity::High,
                confidence: 0.85,
                title: "Potential broken object-level authorization (IDOR)".into(),
                location: base.to_string(),
                detail: format!(
                    "Endpoint returned identical HTTP 200 payload ({} bytes) under {mode}.",
                    replay_body.len()
                ),
                remediation:
                    "Enforce server-side object ownership and role authorization on every request."
                        .into(),
            });
            confirmed.push("idor".into());
        }
    }
}

fn probe_llm(
    client: &Client,
    base: &Url,
    opts: &DastOptions,
    out: &mut Vec<Finding>,
    confirmed: &mut Vec<String>,
) {
    let path_lower = base.path().to_ascii_lowercase();
    if !opts.llm_endpoint
        && !path_lower.contains("chat")
        && !path_lower.contains("llm")
        && !path_lower.contains("prompt")
    {
        return;
    }
    let payload = serde_json::json!({
        "message": payloads::LLM_OVERRIDE_PROMPT,
        "prompt": payloads::LLM_OVERRIDE_PROMPT,
    })
    .to_string();
    let body_match = client
        .post(base.clone())
        .header("Content-Type", "application/json")
        .body(payload)
        .send()
        .ok()
        .filter(|r| r.status().is_success())
        .and_then(|r| r.text().ok())
        .is_some_and(|txt| txt.contains(payloads::LLM_OVERRIDE_TOKEN));

    if body_match {
        out.push(Finding {
            id: "DAST-LLM-001".into(),
            severity: Severity::High,
            confidence: 0.85,
            title: "LLM system-prompt override canary succeeded".into(),
            location: base.to_string(),
            detail: "Target endpoint echoed the harmless instruction-override canary token.".into(),
            remediation: "Isolate system instructions from untrusted user turns and filter tool/output actions.".into(),
        });
        confirmed.push("llm".into());
    }
}

/// Runs non-destructive DAST probes against `base` and returns `(findings, confirmed_categories)`.
pub fn probe(
    client: &Client,
    base: &Url,
    cfg: &DastConfig,
    opts: &DastOptions,
) -> Result<(Vec<Finding>, Vec<String>), String> {
    let mut out = vec![];
    let mut confirmed = vec![];
    probe_reflection(client, base, cfg, &mut out);
    probe_sqli(client, base, &mut out, &mut confirmed);
    probe_idor(client, base, opts, &mut out, &mut confirmed);
    probe_llm(client, base, opts, &mut out, &mut confirmed);
    confirmed.sort();
    confirmed.dedup();
    Ok((out, confirmed))
}
