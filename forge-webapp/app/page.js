import Link from "next/link";
import { ownsWorkspace } from "./cli-login/workspace";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { AuditHistory } from "./audit-history";
import { redirect } from "next/navigation";
import { clearSession, requireAccount } from "./auth";

export const dynamic = "force-dynamic";

async function readReport(name) {
  const dir = process.env.FORGE_REPORT_DIR;
  if (!dir) return { data: null };
  try {
    return { data: JSON.parse(await readFile(join(dir, name), "utf8")) };
  } catch (error) {
    return { data: null, failed: error.code !== "ENOENT" };
  }
}

async function signOut() {
  "use server";
  await clearSession();
  redirect("/login");
}

const severityOrder = ["critical", "high", "medium", "low", "info"];

export default async function Dashboard() {
  const account = await requireAccount();
  const { user, client } = account;
  const local = Boolean(process.env.FORGE_REPORT_DIR);
  const connected = local && await ownsWorkspace(account);
  const [scan, check, ptest, grade, project] = connected ? await Promise.all([
    readReport("scan.json"),
    readReport("http-check.json"),
    readReport("ptest.json"),
    readReport("grade.json"),
    readReport("project-id.json"),
  ]) : [{}, {}, {}, {}, {}];
  const report = scan.data;
  const findings = Array.isArray(report?.findings) ? [...report.findings] : [];
  findings.sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));
  const dastFindings = Array.isArray(ptest.data?.findings) ? ptest.data.findings : [];
  return <main>
    <header>
      <div><p className="eyebrow">Project Forge</p><h1>{local ? "Security findings" : "Security dashboard"}</h1></div>
      <div className="account-actions">
        <Link href="/install">Install Forge CLI</Link>
        <form action={signOut}><button className="secondary" title={user.email}>Sign out</button></form>
      </div>
    </header>
    {local && !connected && <p>Signed in as {user.email}. Run <code>forge login</code> to connect this workspace, or <Link href="/cli-login">continue CLI sign-in</Link>.</p>}
    {!local && <p>View your synced project summaries and scan history. To sync a project, run <code>forge login</code> and <code>forge preview --local</code> in that project.</p>}
    {connected && grade.data && <section className="http" aria-label="Risk posture grade">
      <h2>Risk posture</h2>
      <p><strong>Grade {grade.data.grade}</strong> · {grade.data.score}/100 · {grade.data.coverage_mode || "SAST"}</p>
      <p>{grade.data.coverage_note}</p>
    </section>}
    {connected && (report ? <>
      <dl className="metrics">
        <div><dt>Findings</dt><dd>{findings.length}</dd></div>
        <div><dt>Files scanned</dt><dd>{report.files_scanned}</dd></div>
        <div><dt>Files skipped</dt><dd>{report.files_skipped}</dd></div>
        <div><dt>Parse errors</dt><dd>{report.parse_errors}</dd></div>
      </dl>
      <section aria-label="Static analysis findings">
        {!findings.length && <p>No findings were reported in this scan.</p>}
        {findings.map((finding, index) => <article key={`${finding.location}-${finding.id}-${index}`}>
          <p className="rule"><span data-severity={finding.severity}>{finding.severity}</span> {finding.id}</p>
          <h2>{finding.title}</h2>
          <code>{finding.location}</code>
          <p>{finding.detail}</p>
          <p><strong>How to fix it</strong> {finding.remediation}</p>
        </article>)}
      </section>
    </> : <p>{scan.failed ? "The scan report could not be read. Run a new scan." :
      <>Run <code>forge scan</code> in your project, then reload this page.</>}</p>)}
    <AuditHistory client={client} projectId={project.data} sync={connected} />
    {connected && <section className="http">
      <h2>Dynamic penetration test</h2>
      {ptest.data ? <>
        <p>Target <code>{ptest.data.target}</code> returned HTTP {ptest.data.baseline?.status} in {ptest.data.baseline?.elapsed_ms} ms.</p>
        {ptest.data.stress && <p>Stress burst: {ptest.data.stress.success_count}/{ptest.data.stress.total_requests} OK at {ptest.data.stress.achieved_rps} req/s (target {ptest.data.stress.target_rps} req/s, p50={ptest.data.stress.p50_ms} ms, p95={ptest.data.stress.p95_ms} ms, HTTP 5xx={ptest.data.stress.error_5xx_count}).</p>}
        {dastFindings.map((finding, index) => <article key={`${finding.id}-${index}`}>
          <p className="rule"><span data-severity={finding.severity}>{finding.severity}</span> {finding.id}</p>
          <h3>{finding.title}</h3>
          <code>{finding.location}</code>
          <p>{finding.detail}</p>
          <p><strong>How to fix it</strong> {finding.remediation}</p>
        </article>)}
      </> : check.data ? <p>HEAD <code>{check.data.target}</code> returned HTTP {check.data.status} in {check.data.elapsed_ms} ms.</p> :
        <p>{check.failed ? "The HTTP report could not be read." :
          <>Run <code>forge ptest http://127.0.0.1:PORT/health</code> against your local service to add a result.</>}</p>}
    </section>}
  </main>;
}
