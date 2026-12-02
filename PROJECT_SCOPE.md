# Project Forge (`Forge.Command`) — Full Project Scope & Architecture

## 1. Overview & Problem Statement
Project Forge (`forge`) is an offline-first, developer-centric CLI security assessment tool paired with a Next.js reporting dashboard (`forge-webapp`) and Supabase Row-Level Security (RLS) audit sync. It inspects application codebases locally, simulates non-destructive dynamic probes and bounded concurrency checks against local or explicitly allowlisted HTTP targets, computes a deterministic risk posture grade (`A–F`), enforces pre-execution governance checks for developers and AI coding agents, and tracks project health across workspaces without uploading source code or line-level findings to the cloud.

### Repository Components
| Component | Path | Purpose |
| --- | --- | --- |
| **Rust CLI (`forge`)** | `forge-cli/` | SAST engine, bounded DAST engine, unified risk grader, governance policy engine, and auth/sync workflow commands |
| **Web Dashboard (`forge-webapp`)** | `forge-webapp/` | Next.js 16.4.6 local preview (`127.0.0.1:38765`) & hosted Vercel dashboard (`https://forge-command-demo.vercel.app`) |
| **Database Schema** | `forge-webapp/supabase/migrations/` | `forge_scan_audit` table, RLS policies, and `forge_project_summary` view |
| **Hook Templates** | `forge-cli/examples/hooks/` | Sample `.agent-governance.yaml`, OPA `.rego` policy, and shell pre-execution hook wrapper |

---

## 2. Subsystems & Capabilities

### 2.1 Static Application Security Testing (`forge scan` / `forge run scan`)
* **Directory Traversal & Filtering:** Recursively walks target paths using `ignore::WalkBuilder` (honoring `.gitignore`, global/repo git excludes, `scan.max_file_bytes` defaulting to `1 MiB`, and `scan.exclude` defaulting to `node_modules`, `target`, `dist`).
* **Language Coverage (Tree-sitter Parsers):**
  * Python (`.py`)
  * JavaScript & JSX (`.js`, `.jsx`)
  * TypeScript & TSX (`.ts`, `.tsx`)
  * Go (`.go`)
  * C / C++ (`.cpp`, `.cc`, `.cxx`, `.hpp`, `.h`)
  * Java (`.java`)
  * C# (`.cs`)
  * Swift (`.swift`)
  * Kotlin (`.kt`, `.kts`)
  * Rust (`.rs`)
* **Analysis Engine (`forge-cli/src/sast/`):**
  * Function-scoped intra-procedural taint tracking from untrusted request/input sources (`req.body`, `req.query`, `req.params`, `req.headers`, `req.cookies`, `request.args`, `request.json`, `request.form`, `getParameter(`, `r.URL.Query`, `HttpContext.Request`, CLI args) into security sinks.
  * Per-expression AST inspection (avoiding multi-line outer block false positives).
  * **Detection Rules:**
    * `SQL-001` (*High*): Dynamic SQL string interpolation/concatenation and NoSQL `$where` query injection (excluding parameterized/bound queries).
    * `SEC-001` (*Critical / High*): Known secret token prefixes & private keys (`AKIA...`, `ghp_...`, `github_pat_...`, `sk-...`, `AIza...`, `xox*`, PEM private key headers), credential-variable string literals, and high-entropy secret literals (Shannon entropy $\ge 3.8$), while ignoring environment-variable lookups and non-secret enum/UI strings.
    * `EXEC-001` (*Critical*): Unsafe execution and deserialization sinks (`eval`, `exec`, `new Function`, `vm.runInContext` / `runInNewContext` / `runInThisContext`, `child_process.exec`/`execSync`, `os.system`, `subprocess.*(shell=True)`, `pickle.loads`, unsafe `yaml.load`, `Runtime.getRuntime().exec`, `Process.Start`, `BinaryFormatter.Deserialize`).
    * `REDIR-001` (*Medium*): Potential open redirects (`redirect`, `res.redirect`, `sendRedirect`) with tainted or untrusted target expressions.
    * `LLM-001` (*Medium*): Untrusted request data entering privileged system/developer LLM prompt construction.
* **Outputs:**
  * Terminal *Static analysis* report with file/parse metrics, severity bar chart, file/line locations, and remediation guidance (gracefully handles broken pipes).
  * `--json` machine-readable output.
  * Local artifacts under `.forge/`: `scan.json`, `grade.json`, `project-id.json`, `project-meta.json` (folder name recognition), `test-runs.json` (tracked checks), and queued `scan-audit/<scan_id>.json`.

### 2.2 Dynamic Penetration Testing (`forge ptest <URL>` / `forge run ptest <URL>`)
* **Safety & Target Guardrails (`forge-cli/src/dast/`):**
  * Accepts plain `http://` URLs targeting loopback (`127.0.0.1`, `[::1]`, `localhost`) or hosts explicitly listed in `dast.allow_hosts`.
  * Rejects non-HTTP schemes, non-allowlisted remote hosts, embedded URL credentials, and fragments immediately (`Exit 1`).
  * Zero destructive payloads (no `DROP`, `DELETE`, `INSERT`, `UPDATE`, or data exfiltration).
  * Enforces safe execution caps (`max_requests` `1..=1000`, `max_concurrency` `1..=32`, `timeout_ms` `1..=10000`, `target_rps` `1..=500`).
* **Probes & Bounded Stress Testing:**
  * **HTTP Baseline:** Measures status code and elapsed response time (`HEAD` with `GET` fallback on `405`).
  * **Reflected Canary (`DAST-REFLECT-001`, *Info*):** Harmless query parameter reflection check (`forge_canary_*`).
  * **Non-Destructive SQLi Probe (`DAST-SQLI-001`, *Critical / High*):** Error signature matching (`'`) and boolean differential comparison (`' OR '1'='1` vs `' AND '1'='2`).
  * **IDOR Role Replay (`DAST-IDOR-001`, *High*):** Optional `--auth-header` vs unauthenticated / `--alt-auth-header` comparison.
  * **LLM Override Canary (`DAST-LLM-001`, *High*):** Triggered via `--llm-endpoint` or `chat`/`llm`/`prompt` routes using harmless instruction-override canary tokens.
  * **Bounded Worker-Pool Stress Burst (`DAST-STRESS-001` / `DAST-RATE-INFO`):** Rate-paced multi-threaded `GET` burst (`--rps`, `--requests`, `--skip-stress`) measuring achieved RPS, `p50`/`p95`/max latency, HTTP `429`/`5xx` counts, and latency/throughput degradation.
* **Outputs:** Terminal *Penetration test report*, `--json`, `.forge/ptest.json`, `.forge/http-check.json`, and a `DAST` entry in `.forge/test-runs.json`.

### 2.3 Risk Grading & Posture Engine (`forge grade risk`)
* **Unified Scoring Formula:**
  $$\text{Risk Score} = \max\left(0,\ \text{round}\left(100 - \sum \left( w_{\text{severity}} \times c_{\text{exploitability}} \right) - \text{stress\_penalty}\right)\right)$$
  * **Severity Weights ($w_{\text{severity}}$):** Critical = `25`, High = `15`, Medium = `8`, Low = `2`, Info = `0`.
  * **Exploitability Coefficient ($c_{\text{exploitability}}$):** `1.0` for static-only findings; `1.5` when a matching vulnerability category (`sqli`, `llm`, `idor`) is confirmed by `.forge/ptest.json` (plus standalone DAST findings).
  * **Stress Penalty:** `10` points deducted when `.forge/ptest.json` reports `DAST-STRESS-001` or `degraded_below_target`.
* **Grade Scale & Coverage Modes:**
  * `A` (`90–100`), `B` (`75–89`), `C` (`60–74`), `F` (`< 60`), `N` (`0` files scanned).
  * Explicitly marks **`Static-Only (Incomplete)`** when no `ptest.json` is present vs **`Unified (SAST + DAST)`** when combined with DAST results.
* **Outputs:** Terminal *Risk assessment* report with score bar, `--json`, `.forge/grade.json`, and a `RISK` entry in `.forge/test-runs.json`.

### 2.4 Auth, Local Preview, Project Health Dashboard & Cloud Sync (`forge login`, `forge logout`, `forge preview`)
* **CLI Authentication:**
  * `forge login [--no-open]`: Binds an ephemeral `127.0.0.1:0` callback listener, opens `https://forge-command-demo.vercel.app/cli-auth/start` with PKCE `state` and SHA-256 `challenge`, verifies the signed callback code via `/cli-auth/exchange`, writes `.forge/account.json`, and redirects the browser back to `https://forge-command-demo.vercel.app/`.
  * `forge logout [--json]`: Removes `.forge/account.json` and `.forge/cli-login/` to disconnect the workspace (enabling account switching) while preserving all local scan/DAST/grade reports.
* **Privacy-First Cloud Data Boundary:**
  * Source code, file paths, target URLs, and line-level vulnerability findings stay strictly on the local machine.
  * Queued `.forge/scan-audit/<scan_id>.json` events contain only aggregate metadata (`scan_id`, `project_id`, folder `project_name`, completion timestamp, file/parse counts, severity counts, `tests_run`, `health_status`, `risk_score`, `risk_grade`).
  * Supabase `public.forge_scan_audit` and `public.forge_project_summary` enforce Row-Level Security (`owner_id = auth.uid()`), preventing anonymous or cross-account reads.
* **Webapp Portfolio & Project Overview (`forge-webapp`):**
  * **Home Dashboard (`/`):** Groups scans by project/folder and displays a clean **Project Health** card per project with status badge (**`Critical`**, **`Improvement Needed`**, or **`Launch Ready`**), scan count, latest timestamp, and tracked test tags—without dumping raw vulnerability lines.
  * **Project Overview Page (`/projects/[projectId]`):** Displays the project's health status and reason, severity/file metrics, **Summary of recent tests done**, local detailed findings & DAST metrics (when running `forge preview --local` in that workspace), and a **Download latest scan results** button (`GET /api/projects/[projectId]/download`).
  * **Local Preview (`forge preview --local`):** Serves the Next.js app locally on `http://127.0.0.1:38765` and drains `.forge/scan-audit/` to Supabase with idempotent duplicate protection and retry safety.

### 2.5 Local Policy & AI Agent Governance (`forge policy check`)
* **Configuration Precedence:** Loads `.agent-governance.yaml` (when present and `--config` is omitted), or `.forgerc.yaml` -> `.forgec.yaml`.
* **Enforcement Rules:**
  * Blocks absolute paths, parent traversal (`..`), and sensitive file patterns (`.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`).
  * Enforces `allowed_paths` prefixes and case-insensitive `blocked_commands` patterns.
  * Inspects proposed file writes (`--content`, `--stdin`, or readable target file) using the SAST analyzer + raw-line secret scanner to block secrets/SQLi/unsafe sinks before commit.
  * Evaluates configured OPA Rego policy files (`.rego`) via embedded `regorus` (`data.forge.deny` / `data.forge.allow`).
* **Exit Codes:** `0` = `ALLOW`, `2` = `DENY`, `1` = CLI/configuration error.

---

## 3. Explicit Scope Boundaries & Non-Goals
* **No Automatic Source Mutation:** `forge` never edits or rewrites user source files.
* **No Destructive Exploitation:** DAST probes are strictly non-destructive and never drop tables, modify records, or exfiltrate application data.
* **No Unauthorized Remote Scanning:** `forge ptest` blocks external internet hosts unless explicitly configured in local `dast.allow_hosts`.
* **No Cloud Storage of Source or Findings:** Only aggregate project/scan metadata is synced to Supabase.

---

## 4. CLI Command Summary
| Command | Purpose |
| --- | --- |
| `forge scan [PATH] [--json]` | Run SAST scan, save local reports, queue aggregate audit metadata |
| `forge run scan [PATH] [--json]` | Alias for `forge scan` |
| `forge ptest <URL> [--rps N] [--requests N] [--auth-header H] [--alt-auth-header H] [--llm-endpoint] [--skip-stress] [--json]` | Run non-destructive DAST probes and bounded concurrency stress burst |
| `forge run ptest <URL> [...]` | Alias for `forge ptest` |
| `forge grade risk [PATH] [--json]` | Compute unified (`SAST + DAST`) or `Static-Only` risk posture score and `A–F` grade |
| `forge policy check [--file P] [--command C] [--content S \| --stdin]` | Validate paths, commands, proposed file contents, and OPA Rego rules (`Exit 0 / 2`) |
| `forge login [--no-open]` | Authenticate workspace against hosted Vercel/Supabase account via PKCE |
| `forge logout [--json]` | Disconnect workspace from Forge account while keeping local reports |
| `forge preview [--local] [--no-open]` | Open hosted Vercel dashboard (`forge preview`) or local detailed UI + sync (`--local`) |

---

## 5. Configuration Precedence
1. Explicit `--config <FILE>` (YAML)
2. `.forgerc.yaml` in working directory
3. `.forgec.yaml` in working directory
4. `.agent-governance.yaml` (checked for `governance` rules when `--config` is not passed)
5. Built-in defaults
