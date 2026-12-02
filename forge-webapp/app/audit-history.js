import Link from "next/link";
import { AuditSync } from "./audit-sync";
import { computeHealthStatus, displayProjectName, formatUtc } from "../utils/health";
import { countLocalSeverities } from "../utils/local-reports";

const baseSummaryFields = "project_id,scan_id,completed_at_ms,critical,high,medium,low,info,files_scanned,files_skipped,parse_errors,scan_count";
const extendedSummaryFields = baseSummaryFields + ",project_name,tests_run,health_status,risk_score,risk_grade";
const baseHistoryFields = "project_id,scan_id,completed_at_ms,critical,high,medium,low,info,files_scanned,files_skipped,parse_errors";
const extendedHistoryFields = baseHistoryFields + ",project_name,tests_run,health_status,risk_score,risk_grade";

async function queryProjects(client) {
  let res = await client
    .from("forge_project_summary")
    .select(extendedSummaryFields)
    .order("completed_at_ms", { ascending: false })
    .order("project_id")
    .limit(25)
    .abortSignal(AbortSignal.timeout(8000));
  if (res.error) {
    res = await client
      .from("forge_project_summary")
      .select(baseSummaryFields)
      .order("completed_at_ms", { ascending: false })
      .order("project_id")
      .limit(25)
      .abortSignal(AbortSignal.timeout(8000));
  }
  return res;
}

async function queryRecentScans(client) {
  let res = await client
    .from("forge_scan_audit")
    .select(extendedHistoryFields)
    .order("completed_at_ms", { ascending: false })
    .order("received_at", { ascending: false })
    .order("scan_id", { ascending: false })
    .limit(25)
    .abortSignal(AbortSignal.timeout(8000));
  if (res.error) {
    res = await client
      .from("forge_scan_audit")
      .select(baseHistoryFields)
      .order("completed_at_ms", { ascending: false })
      .order("received_at", { ascending: false })
      .order("scan_id", { ascending: false })
      .limit(25)
      .abortSignal(AbortSignal.timeout(8000));
  }
  return res;
}

export async function AuditHistory({ client, projectId, sync, localBundle }) {
  const [projectsRes, historyRes] = await Promise.all([
    queryProjects(client),
    queryRecentScans(client),
  ]);

  const syncedProjects = projectsRes.error ? [] : (projectsRes.data ?? []);
  const recentScans = historyRes.error ? [] : (historyRes.data ?? []);

  // Group tests tracked per project from recent synced scans + local test-runs.json
  const testsByProject = new Map();
  for (const scan of recentScans) {
    const existing = testsByProject.get(scan.project_id) ?? new Set();
    if (Array.isArray(scan.tests_run) && scan.tests_run.length) {
      for (const testName of scan.tests_run) existing.add(testName);
    } else {
      existing.add("SAST: Static Code Scan");
    }
    testsByProject.set(scan.project_id, existing);
  }

  const projectList = [...syncedProjects];
  const localMeta = localBundle?.meta?.data ?? null;
  const localScan = localBundle?.scan?.data ?? null;
  const localGrade = localBundle?.grade?.data ?? null;
  const localRuns = Array.isArray(localBundle?.testRuns?.data) ? localBundle.testRuns.data : [];

  if (sync && projectId && localScan && !projectList.some(p => p.project_id === projectId)) {
    const counts = countLocalSeverities(localScan.findings ?? []);
    projectList.unshift({
      project_id: projectId,
      project_name: localMeta?.project_name ?? null,
      completed_at_ms: localRuns[0]?.completed_at_ms ?? Date.now(),
      scan_count: Math.max(1, localRuns.filter(r => r.kind === "SAST").length),
      files_scanned: localScan.files_scanned ?? 0,
      files_skipped: localScan.files_skipped ?? 0,
      parse_errors: localScan.parse_errors ?? 0,
      risk_score: localGrade?.score ?? null,
      confirmed_exploitable: localGrade?.confirmed_exploitable ?? 0,
      ...counts,
    });
  }

  if (sync && projectId && localRuns.length) {
    const existing = testsByProject.get(projectId) ?? new Set();
    for (const run of localRuns) {
      for (const t of run.tests_run ?? []) existing.add(t);
    }
    testsByProject.set(projectId, existing);
  }

  return (
    <section aria-label="Projects health overview">
      <div className="section-head">
        <h2>Projects</h2>
        {sync && <AuditSync />}
      </div>
      {projectsRes.error ? (
        <p className="http">Supabase history is unavailable. Check the database migration and connection.</p>
      ) : projectList.length ? (
        <div className="project-grid">
          {projectList.map(project => {
            const isCurrent = project.project_id === projectId;
            const summaryInput = isCurrent && sync && localScan
              ? {
                  ...project,
                  ...countLocalSeverities(localScan.findings ?? []),
                  parse_errors: localScan.parse_errors ?? project.parse_errors,
                  risk_score: localGrade?.score ?? project.risk_score ?? null,
                  confirmed_exploitable: localGrade?.confirmed_exploitable ?? 0,
                }
              : project;
            const health = computeHealthStatus(summaryInput);
            const name = displayProjectName(project, localMeta);
            const trackedTests = [...(testsByProject.get(project.project_id) ?? [])];

            return (
              <Link
                key={project.project_id}
                href={`/projects/${project.project_id}`}
                className="project-card"
              >
                <div className="project-card-top">
                  <div>
                    <p className="eyebrow">{isCurrent ? "Current workspace" : `ID ${project.project_id.slice(0, 8)}`}</p>
                    <h3>{name}</h3>
                  </div>
                  <span className="health-badge" data-health={health.tone}>{health.label}</span>
                </div>
                <p className="muted">{health.reason}</p>
                <p className="project-meta">
                  {project.scan_count ?? 1} {(project.scan_count ?? 1) === 1 ? "scan" : "scans"} · latest {formatUtc(project.completed_at_ms)}
                </p>
                {trackedTests.length > 0 && (
                  <ul className="test-tags" aria-label="Tests tracked">
                    {trackedTests.slice(0, 4).map(t => <li key={t}>{t}</li>)}
                    {trackedTests.length > 4 && <li>+{trackedTests.length - 4} more</li>}
                  </ul>
                )}
              </Link>
            );
          })}
        </div>
      ) : (
        <p className="http">No projects scanned yet. Run <code>forge scan</code> in a project to track its health status.</p>
      )}
    </section>
  );
}
