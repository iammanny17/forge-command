# Project Forge (`Forge.Command`) — Verification & Benchmark Report

**Date:** December 2, 2026  
**Repository:** `forge-command` (`/Users/iammanny17/DevSpace/code/school_personal/forge-command`)  
**CLI Binary Tested:** `forge 0.1.0` (Rust release build at `/Users/iammanny17/.cargo/bin/forge`)  

---

## 1. Executive Summary

Project Forge (`forge` CLI + `forge-webapp` Next.js dashboard + Supabase RLS audit backend) operates within its defined scope across all five subsystems while maintaining strict non-destructive and privacy-first boundaries:

1. **Static Application Security Testing (`forge scan` / `forge run scan`):** Tree-sitter-assisted intra-procedural taint tracking and rule matching across **10 languages** (`Python`, `JavaScript`, `TypeScript`, `Go`, `C/C++`, `Java`, `C#`, `Swift`, `Kotlin`, `Rust`), completing full scans of OWASP Juice Shop (`676` files) in **1.45s** and NodeGoat (`50` files) in **0.11s**.
2. **Dynamic Penetration Testing (`forge ptest` / `forge run ptest`):** Loopback/allowlist-enforced, non-destructive HTTP probing (baseline availability, reflected canary, error/boolean SQLi, IDOR role replay, LLM override canary) and bounded concurrency stress bursts (`1–500 req/s`).
3. **Unified Risk Grading (`forge grade risk`):** Deterministic `0–100` (`A–F`) scoring using specification severity weights (`25/15/8/2`), `1.0x`/`1.5x` DAST confirmation multipliers, `-10` RPS stress penalties, and explicit `Static-Only (Incomplete)` vs. `Unified (SAST + DAST)` coverage tracking.
4. **Privacy-First Reporting & Project Health (`forge login`, `forge logout`, `forge preview`):** PKCE browser authentication to `https://forge-command-demo.vercel.app`, local preview (`http://127.0.0.1:38765`), folder-grouped project health cards (`Critical`, `Improvement Needed`, `Launch Ready`), `/projects/[projectId]` overview & report download, and Supabase RLS isolation.
5. **Local Policy & AI Agent Governance (`forge policy check`):** Deterministic pre-execution enforcement (`Exit 0 = ALLOW`, `Exit 2 = DENY`) covering path traversal, `.env`/key blocks, command blocklists, proposed file content scanning, `.agent-governance.yaml`, and embedded OPA Rego (`regorus`) with **`5.4 ms` average** overhead.

---

## 2. SAST Benchmark Metrics

> **Comparator Note:** Neither `snyk` CLI nor the external OWASP Benchmark repository is installed in the test environment, so no external Snyk Code / OWASP Benchmark numbers are claimed or extrapolated here. All metrics below were measured directly with `/Users/iammanny17/.cargo/bin/forge`.

### 2.1 `Test_Cases` Benchmark Repositories
Measured against `/Users/iammanny17/DevSpace/code/school_personal/Test_Cases`:

| Target | Supported Files | Parse Errors | Wall-Clock Time | Findings | Rule Breakdown |
| --- | ---: | ---: | ---: | ---: | --- |
| `juice-shop-master` | 676 | 39 *(partial snippets in `data/`)* | **1,451.6 ms** | 244 | `SQL-001`: 21, `SEC-001`: 210, `EXEC-001`: 11, `LLM-001`: 1, `REDIR-001`: 1 |
| `NodeGoat-master` | 50 | 0 | **111.0 ms** | 13 | `EXEC-001`: 6, `REDIR-001`: 1, `SEC-001`: 6 |
| `Test_Cases/SAST` *(all)* | 28 | 0 | **19.2 ms** | 5 | `EXEC-001`: 3, `REDIR-001`: 1, `SEC-001`: 1 |
| `Test_Cases/SAST/python` | 13 | 0 | **10.5 ms** | 3 | `EXEC-001`: 2, `REDIR-001`: 1 |
| `Test_Cases/SAST/typescript` | 7 | 0 | **9.0 ms** | 1 | `EXEC-001`: 1 |
| `Test_Cases/SAST/java` | 1 | 0 | **8.3 ms** | 1 | `SEC-001`: 1 |
| `Test_Cases/SAST/csharp` | 3 | 0 | **8.4 ms** | 0 | *—* |
| `Test_Cases/SAST/javascript` | 1 | 0 | **8.1 ms** | 0 | *—* |
| `Test_Cases/SAST/cpp` | 3 | 0 | **8.2 ms** | 0 | *—* |

**Scope Observation on `Test_Cases/SAST`:** Many samples inside `Test_Cases/SAST` focus on weak ciphers (`pyca`/`pycrypto`), DOM XSS (`xss.ts`), C++ memory/buffer overflows (`posix-buffer-overflow.cpp`), LDAP/SSTI, or un-signed JWT verification—categories outside Forge's five active SAST rules (`SQL-001`, `SEC-001`, `EXEC-001`, `REDIR-001`, `LLM-001`). On `juice-shop-master/routes/` (`63` files, `0` parse errors), Forge detected **14** findings covering SQLi (`routes/login.ts:34`, `routes/search.ts:23`), NoSQL `$where` injection (`routes/trackOrder.ts:18`, `routes/showProductReviews.ts:36`, `routes/chat.ts:150`), unsafe `eval()`/`vm.runInContext()` (`routes/userProfile.ts:65`, `routes/captcha.ts:22`, `routes/fileUpload.ts:114`, `routes/b2bOrder.ts:23`), open redirect (`routes/redirect.ts:18`), and prompt injection (`routes/chat.ts:204`).

### 2.2 10-Language Labeled Benchmark (All Supported Tree-sitter Languages)
Measured across 20 files (1 vulnerable sample + 1 clean control sample per supported language in `forge-cli/src/sast/taint_engine.rs`):

| Language | Extension | Wall-Clock Time | Vulnerable Detected (`TP`) | Clean Control False Positive (`FP`) |
| --- | --- | ---: | :---: | :---: |
| Python | `.py` | 7.7 ms | Yes | No |
| JavaScript | `.js` | 7.3 ms | Yes | No |
| TypeScript | `.ts` | 7.7 ms | Yes | No |
| Go | `.go` | 6.9 ms | Yes | No |
| C++ | `.cpp` | 8.1 ms | Yes | No |
| Java | `.java` | 7.5 ms | Yes | No |
| C# | `.cs` | 7.9 ms | Yes | No |
| Swift | `.swift` | 8.2 ms | Yes | No |
| Kotlin | `.kt` | 8.2 ms | Yes | No |
| Rust | `.rs` | 8.8 ms | Yes | No |

* **Aggregate (`n = 20` files):** `TP = 10`, `FP = 0`, `FN = 0`, `TN = 10`
* **Precision:** **`1.00`**
* **Recall:** **`1.00`**
* **$F_1$-score:** **`1.00`**

---

## 3. DAST & Stress Test Telemetry (Live OWASP Juice Shop)

Executed against a running local OWASP Juice Shop container bound to loopback (`http://127.0.0.1:3001/rest/products/search?q=apple`) following a static scan of `juice-shop-master/routes/`.

### 3.1 Captured `.forge/ptest.json` (`710.4 ms` total runtime)
Command: `forge ptest "http://127.0.0.1:3001/rest/products/search?q=apple" --rps 100 --requests 30 --json`

```json
{
  "target": "http://127.0.0.1:3001/rest/products/search?q=apple",
  "baseline": {
    "status": 200,
    "elapsed_ms": 26
  },
  "findings": [
    {
      "id": "DAST-SQLI-001",
      "severity": "high",
      "confidence": 0.75,
      "title": "Boolean differential SQL injection indicator",
      "location": "http://127.0.0.1:3001/rest/products/search?q=apple (param `q`)",
      "detail": "True probe returned 26963 bytes vs 30 bytes for false probe on parameter `q`.",
      "remediation": "Verify query parameterization on this endpoint and enforce bound parameters."
    },
    {
      "id": "DAST-STRESS-001",
      "severity": "medium",
      "confidence": 0.8,
      "title": "Latency or throughput degradation below target RPS",
      "location": "http://127.0.0.1:3001/rest/products/search?q=apple",
      "detail": "Achieved 52.8 req/s (target 100 req/s), p50=132ms, p95=156ms, max=161ms across 30 requests.",
      "remediation": "Profile slow handlers, add caching/rate limiting, and size worker concurrency."
    }
  ],
  "stress": {
    "target_rps": 100,
    "achieved_rps": 52.8,
    "total_requests": 30,
    "success_count": 30,
    "error_5xx_count": 0,
    "error_429_count": 0,
    "other_error_count": 0,
    "p50_ms": 132,
    "p95_ms": 156,
    "max_ms": 161,
    "degraded_below_target": true,
    "breaking_rps": null
  },
  "confirmed_categories": [
    "sqli"
  ]
}
```

### 3.2 Captured `.forge/grade.json` (`37.8 ms` total runtime)
Command: `forge grade risk /Users/iammanny17/DevSpace/code/school_personal/Test_Cases/juice-shop-master/routes --json`

```json
{
  "grade": "F",
  "score": 0,
  "findings": 15,
  "coverage_note": "Unified (SAST + DAST) against http://127.0.0.1:3001/rest/products/search?q=apple: 5 confirmed exploitable, 10 stress penalty.",
  "coverage_mode": "Unified (SAST + DAST)",
  "confirmed_exploitable": 5,
  "stress_penalty": 10
}
```

**Telemetry Highlights:**
* **Exploit Confirmation:** Non-destructive boolean SQLi probing confirmed live `sqli` on `?q=`, elevating all `5` matching static SQL/NoSQL findings in `routes/` from `1.0x` to `1.5x` weight.
* **Latency & Throughput:** Baseline `26 ms` degraded to **`p50 = 132 ms`**, **`p95 = 156 ms`**, **`max = 161 ms`** under burst concurrency, achieving **`52.8 req/s`** vs. the `100 req/s` target (`0` HTTP `5xx`, `30/30` HTTP `200`, `-10` stress penalty applied).

---

## 4. Agent Governance Interception & Latency Overhead

Tested using `forge-cli/examples/hooks/agent-governance.example.yaml` (`.agent-governance.yaml` referencing `policy.rego`) and `forge-cli/examples/hooks/policy.example.rego`.

### 4.1 Policy Configuration
**`.agent-governance.yaml`:**
```yaml
allowed_paths:
  - src
  - tests
  - app
blocked_paths:
  - .env
  - .env.*
  - '*.pem'
  - '*.key'
  - id_rsa
  - id_ed25519
blocked_commands:
  - rm -rf
  - git push --force
  - curl | sh
  - wget | sh
scan_content: true
rego_policies:
  - policy.rego
```

**`policy.rego` (`forge-cli/examples/hooks/policy.example.rego`):**
```rego
package forge

import rego.v1

default allow := true

deny contains msg if {
    endswith(input.file, ".env")
    msg := "Cannot write to .env files"
}

deny contains msg if {
    contains(lower(input.command), "chmod 777")
    msg := "Overly permissive chmod 777 is forbidden"
}
```

### 4.2 Simulated Rogue Agent Interception Results
| Simulated Agent Tool Call | Exit Code | Wall-Clock Time | CLI Output |
| --- | :---: | ---: | --- |
| `forge policy check --file .env` | **`2`** | 9.3 ms | `forge: DENY: sensitive path '.env' is blocked by policy` |
| `forge policy check --file src/app.py --content "api_key = 'sk-abcdefghijklmnopqrstuvwxyz123456'"` | **`2`** | 5.3 ms | `forge: DENY: proposed content triggers [SEC-001] Hard-coded API token or private key at src/app.py:1` |
| `forge policy check --command "chmod 777 /tmp/out"` | **`2`** | 5.5 ms | `forge: DENY: OPA Rego policy violation: {String("Overly permissive chmod 777 is forbidden")}` |
| `forge policy check --file src/main.rs --content "fn ok() -> i32 { 42 }"` | **`0`** | 5.1 ms | `ALLOW: policy checks passed` |

### 4.3 Per-Invocation Latency Overhead (20 Runs with YAML + OPA Rego)
* **Min:** `4.2 ms`
* **Average:** `5.4 ms`
* **p50:** `5.1 ms`
* **p95:** `8.3 ms`
* **Max:** `8.3 ms`

---

## 5. Automated Suite & Build Verification Summary

| Check | Result | Notes |
| --- | --- | --- |
| `cargo fmt --all -- --check` | **Passed** | Clean formatting across workspace |
| `cargo clippy --locked --all-targets -- -D warnings` | **Passed** | Zero strict Clippy warnings |
| `cargo test --locked` | **Passed (14/14)** | `1` unit test (`login.rs` non-blocking callback regression), `1` config precedence test, `12` scanner/DAST/risk/governance/logout tests |
| `npm --prefix forge-webapp run build` | **Passed** | Next.js 16.4.6 build including `/projects/[projectId]` and `/api/projects/[projectId]/download` |
| `FORGE_TEST_PORT=38766 python3 forge-webapp/tests/scan_audit_integration.py` | **Passed (1/1)** | Verified auth isolation, retry-safe `.forge/scan-audit/` sync, `project_name`, `health_status`, and `/api/projects/[projectId]/download` |
