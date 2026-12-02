# Project Forge status and handoff

**As of December 2, 2026**

Project Forge scans source code locally, presents findings and suggested fixes in a browser, and syncs aggregate scan history to a signed-in account. The production web app is live on Vercel. The Rust CLI is installed on the development Mac, and OWASP Juice Shop is the current application test case.

## Project locations

| Component | Location |
| --- | --- |
| Rust CLI | [forge-cli](forge-cli/) |
| Next.js web app | [forge-webapp](forge-webapp/) |
| Configuration, setup, and quickstart | [README.md](README.md) |
| Hosted Forge dashboard | [forge-command-demo.vercel.app](https://forge-command-demo.vercel.app/) |
| Hosted CLI installation guide | [Install Forge CLI](https://forge-command-demo.vercel.app/install) |
| Supabase audit schema | [Scan audit migration](forge-webapp/supabase/migrations/20261202160000_forge_scan_audit.sql) |

The repository root is a Cargo workspace. Vercel builds the Next.js app from `forge-webapp`. Forge retained Rust for the CLI, which already had the scanner and test fixtures when development began.

## What is built

| Area | Current behavior |
| --- | --- |
| Local source analysis | `forge scan [path]` walks supported source files, applies Tree-sitter-assisted rules, and reports locations and remediation. It writes the latest detailed report to the working directory's `.forge/` folder. `forge run scan` is an alternate entry point. |
| Scanner coverage | Python, JavaScript, TypeScript, Go, and C/C++ source extensions are supported. Rules flag patterns such as possible dynamic SQL and hard-coded credentials. |
| CLI visuals | Human-readable reports show a FORGE COMMAND anvil banner. Static scan output includes file metrics and a severity chart. Risk output includes a score bar when the scan can be graded. JSON output retains its machine-readable format. |
| Local HTTP check | `forge ptest <URL>` sends one HEAD request to a plain HTTP loopback IP and displays status and elapsed time. Running it without a URL shows a usage example. |
| Risk and policy | `forge grade risk [path]` gives a heuristic static-analysis grade and marks incomplete coverage. `forge policy check` provides a basic local path or command policy check. |
| Web accounts | The Next.js app provides registration, email confirmation, password sign-in, sign-out, and session refresh through Supabase Auth. The account email is entered by the user. |
| CLI login | `forge login` opens the hosted Vercel app in the default browser. An existing browser session can complete the handoff immediately. Otherwise, the browser shows the sign-in form and returns after sign-in. The CLI binds the workspace to the verified account and exits. |
| Hosted preview | `forge preview` opens the Vercel dashboard in the default browser. The dashboard shows synced scan summaries and history for the signed-in account. |
| Local preview | `forge preview --local` serves detailed reports on loopback at port 38765. It can prompt for a separate browser sign-in to the same account and uploads queued scan summaries while open. |
| Installation | The hosted install page explains how to clone the repository, build the CLI with Cargo, and set up the local preview. |

## Data flow and access

1. When a static scan completes, the CLI saves the detailed findings locally and queues a separate audit event under `.forge/scan-audit/`.
2. The signed-in local preview sends the event to Supabase. The event contains a random project ID, a scan ID, completion time, file counts, and finding counts by severity. Retries preserve queued events until the upload succeeds, and duplicate scan IDs are ignored for the account.
3. Supabase stores the history and derives each project's severity summary from its latest completed scan. The hosted dashboard shows up to 25 recent project summaries and 10 recent scans.
4. The authenticated account can view its own cloud records. Local workspace ownership is stored separately. Source code, paths, target URLs, and detailed findings remain on the machine.

The production Supabase migration is applied. It creates `forge_scan_audit` and `forge_project_summary`. The audit table uses row-level security, and the summary view uses the caller's underlying permissions. Hosted and loopback email confirmation callbacks are configured. The Vercel project uses the Supabase public client settings and a production-only secret for verifying the CLI login handoff.

## Run Forge

From the Forge checkout, install or update the CLI. Rust and native build tools are required.

```sh
cargo install --path forge-cli --locked --force
forge --version
```

For the local preview, also install Node.js 22 or newer, install the web app dependencies, and configure the public Supabase settings in `forge-webapp/.env.local`. The hosted installation page provides those public settings.

```sh
npm --prefix forge-webapp ci
```

From the project you want to inspect:

```sh
forge login
forge scan
forge preview
```

To open the detailed report and sync queued summaries, run the following from the same project. Keep that terminal open while the local preview runs. Use **Ctrl-C** to stop it.

```sh
forge preview --local
```

After syncing, refresh the hosted dashboard to see the scan summary. Add `.forge/` to the scanned project's Git ignore file if needed.

## Juice Shop demo

The current test case is **OWASP Juice Shop 20.5.0**, a TypeScript and JavaScript web application. The checkout is on the development Mac at:

```text
/Users/iammanny17/DevSpace/code/school_personal/Test_Cases/juice-shop-master
```

### Scan the source

Run these commands from that checkout. Juice Shop can stay stopped for this step.

```sh
cd "/Users/iammanny17/DevSpace/code/school_personal/Test_Cases/juice-shop-master"
forge login
forge scan
forge preview --local
```

Show the terminal metrics and severity chart. Then open a finding in the local preview to show its file location and suggested fix. Refresh the hosted dashboard after syncing to show the corresponding audit entry and project summary.

### Start the application locally

Start Docker Desktop. From the same Juice Shop checkout, build and run the supplied Dockerfile. The port mapping binds the test app to loopback.

```sh
docker build -t juice-shop-local .
docker run --rm --name juice-shop-local -p 127.0.0.1:3001:3000 juice-shop-local
```

Open [Juice Shop](http://127.0.0.1:3001/) and run the following from a second terminal:

```sh
forge ptest http://127.0.0.1:3001/
```

Show the returned HTTP status and elapsed time. This is an availability check. Press **Ctrl-C** in the Docker terminal to stop Juice Shop. The startup commands were checked against the checkout. The Docker build and hosted sync were not performed for this run. A complete static scan of the checkout inspected 676 files and reported 39 parse errors, 234 high findings, and one medium finding. The rule matches need review before treating them as confirmed vulnerabilities.

## Verification completed

- All seven Rust tests passed in the latest CLI verification, along with formatting checks on the changed code.
- The Next.js build passed. The live Vercel dashboard, sign-in, signup, and install routes were checked. The production callback returned to the hosted sign-in page on an invalid confirmation request.
- Browser registration, session refresh, CLI authorization, and automatic return for an existing session were exercised with local Auth tests. The installed CLI was also checked against the live hosted sign-in page.
- Audit queue retention, duplicate-safe retry, and account isolation were tested locally. Production audit objects exist and anonymous reads are denied.
- A Forge self-scan checked 21 supported files and flagged two expected issues in the bundled vulnerable Python fixture. Rust CLI source was outside that scanner run's coverage.
- The dependency audit reported no npm advisories at the time. The earlier Rust audit flagged `url 2.5.8` and the unmaintained `unsafe-libyaml`. The current CLI uses `url 2.5.9` and `serde-saphyr`. [URL advisory](https://rustsec.org/advisories/RUSTSEC-2026-0592.html) · [YAML advisory](https://rustsec.org/advisories/RUSTSEC-2024-0449.html)

## What remains

| Priority | Remaining work |
| --- | --- |
| Release readiness | The dependency changes and loopback-only command consolidation are implemented. Confirm release workflows pass on GitHub before promoting the first binary release. |
| Hosted acceptance test | Confirm real production signup email delivery and complete a fresh account-to-scan walkthrough through the hosted dashboard. Confirm that the recorded Juice Shop summary appears under the correct hosted account. |
| CI and scanner coverage | The CI workflow and strict Clippy fixes are implemented. Add broader fixtures and Rust source coverage. |
| Distribution | Build and verify standalone CLI packages on clean machines. Publish versioned binaries and checksums, then link them from the Vercel install page. Today's installation is from source. |
| Product scope | The plan's general-purpose live proxy and enforcement features remain future work. The current hosted app provides accounts, project summaries, and audit history. |

The latest local CLI and deployed web app were verified independently. At this handoff, the local branch has commits and working-tree changes that are not on the tracked remote. Reconcile those changes before treating a fresh checkout as a reproduction of the current installation.
