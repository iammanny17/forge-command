import Link from "next/link";
import { notFound } from "next/navigation";
import { requireAccount } from "../../auth";
import { ownsWorkspace } from "../../cli-login/workspace";
import { AuditSync } from "../../audit-sync";
import {
  computeHealthStatus,
  displayProjectName,
  formatUtc,
  summarizeSeverities,
} from "../../../utils/health";
import { countLocalSeverities, loadLocalWorkspaceBundle } from "../../../utils/local-reports";

export const dynamic = "force-dynamic";

const idPattern = /^[0-9a-f]{32}$/;
const baseFields = "project_id,scan_id,completed_at_ms,files_scanned,files_skipped,parse_errors,critical,high,medium,low,info";
const extendedFields = baseFields + ",project_name,tests_run,health_status,risk_score,risk_grade";
const severityOrder = ["critical", "high", "medium", "low", "info"];

async function fetchProjectHistory(client, projectId) {
  let res = await client
    .from("forge_scan_audit")
    .select(extendedFields)
    .eq("project_id", projectId)
    .order("completed_at_ms", { ascending: false })
    .order("received_at", { ascending: false })
    .order("scan_id", { ascending: false })
    .limit(25)
    .abortSignal(AbortSignal.timeout(8000));
  if (res.error) {
    res = await client
      .from("forge_scan_audit")
      .select(baseFields)
      .eq("project_id", projectId)
      .order("completed_at_ms", { ascending: false })
      .order("received_at", { ascending: false })
      .order("scan_id", { ascending: false })
      .limit(25)
      .abortSignal(AbortSignal.timeout(8000));
  }
  return res.error ? [] : (res.data ?? []);
}

export default async function ProjectOverviewPage({ params }) {
  const { projectId } = await params;
  if (!idPattern.test(projectId ?? "")) notFound();

  const account = await requireAccount();
  const local = Boolean(process.env.FORGE_REPORT_DIR);
  const connected = local && await ownsWorkspace(account);
  const localBundle = connected ? await loadLocalWorkspaceBundle() : null;
  const matchesLocal = connected && localBundle?.project?.data === projectId;

  const history = await fetchProjectHistory(account.client, projectId);
  if (!matchesLocal && !history.length) notFound();

  const latestSynced = history[0] ?? null;
  const localScan = matchesLocal ? localBundle?.scan?.data ?? null : null;
  const localPtest = matchesLocal ? localBundle?.ptest?.data ?? null : null;
  const localGrade = matchesLocal ? localBundle?.grade?.data ?? null : null;
  const localTestRuns = matchesLocal && Array.isArray(localBundle?.testRuns?.data)
    ? localBundle.testRuns.data
    : [];
  const localMeta = matchesLocal ? localBundle?.meta?.data ?? null : null;

  const localFindings = Array.isArray(localScan?.findings) ? [...localScan.findings] : [];
  localFindings.sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));

  const latestCounts = localScan
    ? {
        files_scanned: localScan.files_scanned ?? 0,
        files_skipped: localScan.files_skipped ?? 0,
        parse_errors: localScan.parse_errors ?? 0,
        ...countLocalSeverities(localFindings),
        risk_score: localGrade?.score ?? latestSynced?.risk_score ?? null,
        confirmed_exploitable: localGrade?.confirmed_exploitable ?? 0,
      }
    : latestSynced;

  const health = computeHealthStatus(latestCounts ?? {});
  const name = displayProjectName(
    { project_id: projectId, project_name: latestSynced?.project_name },
    localMeta,
  );

  // Merge local detailed test runs with synced scan audit entries
  const seenRunIds = new Set(localTestRuns.map(r => r.run_id));
  const combinedRuns = [
    ...localTestRuns.map(run => ({
      id: run.run_id,
      kind: run.kind,
      completed_at_ms: run.completed_at_ms,
      target: run.target,
      tests_run: Array.isArray(run.tests_run) ? run.tests_run : [],
      summary: run.summary,
    })),
    ...history
      .filter(scan => !seenRunIds.has(scan.scan_id))
      .map(scan => ({
        id: scan.scan_id,
        kind: "SAST",
        completed_at_ms: scan.completed_at_ms,
        target: name,
        tests_run: Array.isArray(scan.tests_run) && scan.tests_run.length
          ? scan.tests_run
          : ["SAST: Static Code Scan"],
        summary: `${summarizeSeverities(scan)} · ${scan.files_scanned} scanned`,
      })),
  ];

  return (
    <main>
      <p className="breadcrumb"><Link href="/">← All projects</Link></p>
      <header>
        <div>
          <p className="eyebrow">Project overview · {projectId}</p>
          <h1>{name}</h1>
        </div>
        <div className="account-actions">
          <span className="health-badge large" data-health={health.tone}>{health.label}</span>
          <a className="button-link" href={`/api/projects/${projectId}/download`}>
            Download latest scan results
          </a>
        </div>
      </header>

      {matchesLocal && <AuditSync />}

      <section className="http" aria-label="Health summary">
        <h2>Health status: {health.label}</h2>
        <p>{health.reason}</p>
        {localGrade && (
          <p className="muted">
            Risk grade <strong>{localGrade.grade}</strong> ({localGrade.score}/100) · {localGrade.coverage_mode || "Static"} · {localGrade.coverage_note}
          </p>
        )}
      </section>

      {latestCounts && (
        <dl className="metrics" aria-label="Latest scan metrics">
          <div><dt>Critical</dt><dd>{latestCounts.critical ?? 0}</dd></div>
          <div><dt>High</dt><dd>{latestCounts.high ?? 0}</dd></div>
          <div><dt>Medium</dt><dd>{latestCounts.medium ?? 0}</dd></div>
          <div><dt>Low</dt><dd>{latestCounts.low ?? 0}</dd></div>
          <div><dt>Files scanned</dt><dd>{latestCounts.files_scanned ?? 0}</dd></div>
          <div><dt>Parse errors</dt><dd>{latestCounts.parse_errors ?? 0}</dd></div>
        </dl>
      )}

      <section className="http" aria-label="Recent tests executed">
        <h2>Summary of recent tests done</h2>
        {combinedRuns.length ? (
          <ul className="runs-list">
            {combinedRuns.map(run => (
              <li key={`${run.kind}-${run.id}`} className="run-item">
                <div className="run-head">
                  <strong>{run.kind}</strong>
                  <span>{formatUtc(run.completed_at_ms)}</span>
                </div>
                <p>{run.summary}</p>
                {run.tests_run.length > 0 && (
                  <ul className="test-tags">
                    {run.tests_run.map(test => <li key={test}>{test}</li>)}
                  </ul>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p>No test runs recorded yet for this project.</p>
        )}
      </section>

      {matchesLocal && localPtest && (
        <section className="http" aria-label="Latest dynamic penetration test">
          <h2>Latest dynamic test ({localPtest.target})</h2>
          <p>Baseline HTTP {localPtest.baseline?.status} in {localPtest.baseline?.elapsed_ms} ms.</p>
          {localPtest.stress && (
            <p>
              Stress burst: {localPtest.stress.success_count}/{localPtest.stress.total_requests} OK at {localPtest.stress.achieved_rps} req/s
              (target {localPtest.stress.target_rps} req/s, p50={localPtest.stress.p50_ms} ms, p95={localPtest.stress.p95_ms} ms).
            </p>
          )}
        </section>
      )}

      {matchesLocal && localScan ? (
        <section aria-label="Latest local scan findings">
          <h2>Latest local scan results ({localFindings.length})</h2>
          {!localFindings.length && <p className="http">No findings were reported in the latest local scan.</p>}
          {localFindings.map((finding, index) => (
            <article key={`${finding.location}-${finding.id}-${index}`}>
              <p className="rule"><span data-severity={finding.severity}>{finding.severity}</span> {finding.id}</p>
              <h3>{finding.title}</h3>
              <code>{finding.location}</code>
              <p>{finding.detail}</p>
              <p><strong>How to fix it</strong> {finding.remediation}</p>
            </article>
          ))}
        </section>
      ) : (
        <section className="http">
          <h2>Detailed line-level findings</h2>
          <p>
            Line-level findings stay on your machine for privacy. Download the JSON summary above, or run <code>forge preview --local</code> inside this project folder to inspect line-by-line findings locally.
          </p>
        </section>
      )}
    </main>
  );
}
