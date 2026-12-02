# Project Forge

Forge runs local security checks and opens the results in a browser.

| Folder | Purpose |
| --- | --- |
| [forge-cli](forge-cli/) | Rust CLI, scanner configuration, tests, and fixtures |
| [forge-webapp](forge-webapp/) | Next.js dashboard and local Supabase Auth setup |

## Supabase Auth setup

Set `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`
in `forge-webapp/.env.local`. Forge uses the account you create and sign in
with. No account email belongs in the environment file.

1. Enable email sign-ups and **Confirm email** in Supabase Auth. Add
   `http://127.0.0.1:38765/auth/confirm` to the redirect allowlist and use
   the standard confirmation-link template.
2. Open the web app, choose **Create account**, and confirm your email in
   the same browser you used to register.
3. In your project, run `forge login`. Forge opens the hosted site and
   returns control to your terminal after it verifies the browser session.

If you run the web app independently, set `FORGE_WEB_ORIGIN` to its exact
origin and allow that origin's `/auth/confirm` URL in Supabase. The CLI
sets its own loopback origin. Hosted web sign-in uses the same Supabase account
as the local CLI.

### Local Auth alternative

From the repository root, with Rust, Node.js 22 or newer, npm, and the
Supabase CLI installed:

```sh
cargo install --path forge-cli --locked
npm --prefix forge-webapp ci
cp -n forge-webapp/.env.example forge-webapp/.env.local
supabase --workdir forge-webapp start
```

Run Supabase with a Docker-compatible runtime. On supported machines, the
experimental native runtime can start it without Docker:

```sh
SUPABASE_EXPERIMENTAL_STACK=1 supabase --workdir forge-webapp stack start --runtime native
```

Set the local public client key (`NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`)
in `forge-webapp/.env.local`.
Create the account in Forge and open the confirmation message in the local
mail inbox shown by the Supabase CLI. If a local stack was already running
before these Auth settings changed, restart it to load them.

## Vercel deployment

Use `forge-webapp` as the Vercel project root. Set
`NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`
for the deployment. Vercel's production domain supplies the default sign-up
callback origin. Set `FORGE_WEB_ORIGIN` if you want a specific custom domain.
Allow the deployed `/auth/confirm` URL in Supabase alongside the CLI's
loopback callback.

The deployed dashboard reads account-scoped scan history from Supabase.
Detailed reports stay in each workspace on your machine.

## Scan audit and project summaries

Apply the [scan audit migration](forge-webapp/supabase/migrations/20261202160000_forge_scan_audit.sql)
to the Supabase database used by Forge. For hosted Supabase, run the SQL in
that project's SQL Editor or apply it through its migration workflow.

Each completed `forge scan` or `forge run scan` adds an audit record to
`.forge/scan-audit/`. The signed-in local preview syncs queued records when opened
and retries while it remains open. Each working directory receives a stable,
random project ID. Supabase stores that ID, scan time, file counts, and finding
counts by severity. Source, filenames, target URLs, and finding details stay
local. Supabase stores all synchronized scans and derives each project's
summary from its latest completed scan. The dashboard shows the 25 most recent
project summaries and the 10 most recent scan entries.

## Local workflow

From the project you want to inspect, run `forge login`. It opens
<https://forge-command-demo.vercel.app> and reuses an existing browser session.
The CLI connects the workspace to your verified Supabase user ID and exits.
It stores no Supabase passwords or tokens and does not start Next.js.
From the same terminal:

```sh
forge scan
forge ptest http://127.0.0.1:8000/health
forge preview
```

The HTTP check is optional. `forge run ptest` is an alias with the same loopback-only behavior. Replace the example URL with a running loopback
health endpoint you own. Forge sends one HEAD request and records its status
and timing. The preview reads the latest reports from the project's `.forge/`
directory. Add that directory to the project's ignore file if you use Git.

`forge preview` opens the [hosted dashboard](https://forge-command-demo.vercel.app/)
and uses your existing browser session. Run `forge preview --local` to open
detailed results and sync pending summaries. The local preview runs at
<http://127.0.0.1:38765>. Stop it with Ctrl-C before switching projects. Set `FORGE_PREVIEW_DIR` to the absolute path of
`forge-webapp` if you move the checkout after installing the CLI.

## Demo and verification

From the repository root:

```sh
forge scan forge-cli/tests/fixtures/vulnerable_app
forge preview --local
cargo test --locked
npm --prefix forge-webapp run build
```

The original Python fixture demo is available at
[forge-webapp/examples/fixture-demo](forge-webapp/examples/fixture-demo/).
Run `cargo build --locked` followed by
`python3 forge-webapp/examples/fixture-demo/server.py` to open it locally.


## Release builds

CI runs the Rust tests, strict Clippy, the web build, dependency checks, and a
local Auth and audit-sync integration test. Push a version tag such as
`v0.1.0` to build and publish CLI archives for macOS (Apple silicon and Intel),
Linux x64, and Windows x64. The workflow runs the locked Rust tests on each
platform and publishes a SHA-256 checksum alongside each archive. A manually
dispatched workflow produces downloadable workflow artifacts.

The hosted install page shows a download when the latest public GitHub release
has both the archive and its checksum. A prebuilt CLI supports hosted sign-in,
source scanning, and the hosted dashboard. The detailed local preview also
requires the web app checkout and Node.js.
