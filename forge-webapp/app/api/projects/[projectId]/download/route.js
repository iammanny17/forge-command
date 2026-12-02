import { verifiedAccount } from "../../../../auth";
import { ownsWorkspace } from "../../../../cli-login/workspace";
import { computeHealthStatus, displayProjectName } from "../../../../../utils/health";
import { countLocalSeverities, loadLocalWorkspaceBundle } from "../../../../../utils/local-reports";

const idPattern = /^[0-9a-f]{32}$/;
const baseFields = "project_id,scan_id,completed_at_ms,files_scanned,files_skipped,parse_errors,critical,high,medium,low,info";
const extendedFields = baseFields + ",project_name,tests_run,health_status,risk_score,risk_grade";

async function fetchProjectScans(client, projectId) {
  let result = await client
    .from("forge_scan_audit")
    .select(extendedFields)
    .eq("project_id", projectId)
    .order("completed_at_ms", { ascending: false })
    .order("scan_id", { ascending: false })
    .limit(25)
    .abortSignal(AbortSignal.timeout(8000));
  if (result.error) {
    result = await client
      .from("forge_scan_audit")
      .select(baseFields)
      .eq("project_id", projectId)
      .order("completed_at_ms", { ascending: false })
      .order("scan_id", { ascending: false })
      .limit(25)
      .abortSignal(AbortSignal.timeout(8000));
  }
  return result.error ? [] : (result.data ?? []);
}

export async function GET(_request, { params }) {
  const { projectId } = await params;
  if (!idPattern.test(projectId ?? "")) {
    return Response.json({ error: "Invalid project ID." }, { status: 400 });
  }
  const account = await verifiedAccount();
  if (!account) {
    return Response.json({ error: "Unauthorized." }, { status: 401 });
  }

  const localActive = Boolean(process.env.FORGE_REPORT_DIR) && await ownsWorkspace(account);
  const local = localActive ? await loadLocalWorkspaceBundle() : null;
  const matchesLocal = localActive && local?.project?.data === projectId;

  const history = await fetchProjectScans(account.client, projectId);
  if (!matchesLocal && !history.length) {
    return Response.json({ error: "Project not found." }, { status: 404 });
  }

  const latestSynced = history[0] ?? null;
  const localFindings = Array.isArray(local?.scan?.data?.findings) ? local.scan.data.findings : [];
  const localCounts = matchesLocal && local?.scan?.data ? {
    files_scanned: local.scan.data.files_scanned ?? 0,
    files_skipped: local.scan.data.files_skipped ?? 0,
    parse_errors: local.scan.data.parse_errors ?? 0,
    ...countLocalSeverities(localFindings),
    risk_score: local?.grade?.data?.score ?? latestSynced?.risk_score ?? null,
    confirmed_exploitable: local?.grade?.data?.confirmed_exploitable ?? 0,
  } : null;

  const health = computeHealthStatus(localCounts ?? latestSynced ?? {});
  const name = displayProjectName(
    { project_id: projectId, project_name: latestSynced?.project_name },
    local?.meta?.data,
  );
  const safeFile = name.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || projectId.slice(0, 8);

  const payload = {
    project_id: projectId,
    project_name: name,
    health_status: health.label,
    health_reason: health.reason,
    source: matchesLocal ? "local+synced" : "synced-audit",
    exported_at: new Date().toISOString(),
    latest_scan_summary: latestSynced,
    recent_scans: history,
    ...(matchesLocal ? {
      local_latest_scan: local.scan.data,
      local_latest_ptest: local.ptest.data,
      local_latest_grade: local.grade.data,
      local_recent_test_runs: local.testRuns.data,
    } : {}),
  };

  return new Response(JSON.stringify(payload, null, 2), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Disposition": `attachment; filename="forge-report-${safeFile}.json"`,
      "Cache-Control": "no-store",
    },
  });
}
