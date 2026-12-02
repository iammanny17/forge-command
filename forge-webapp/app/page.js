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
  const [scan, check, project] = connected ? await Promise.all([
    readReport("scan.json"), readReport("http-check.json"), readReport("project-id.json"),
  ]) : [{}, {}, {}];
  const report = scan.data;
  const findings = Array.isArray(report?.findings) ? [...report.findings] : [];
  findings.sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));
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
      <h2>Local HTTP check</h2>
      {check.data ? <p>HEAD <code>{check.data.target}</code> returned HTTP {check.data.status} in {check.data.elapsed_ms} ms.</p> :
        <p>{check.failed ? "The HTTP report could not be read." :
          <>Run <code>forge ptest http://127.0.0.1:PORT/health</code> against your local service to add a result.</>}</p>}
    </section>}
  </main>;
}
