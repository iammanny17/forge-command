import { AuditSync } from "./audit-sync";

const fields = "project_id,scan_id,completed_at_ms,critical,high,medium,low,info";
const timestamp = ms => new Date(ms).toISOString().replace("T", " ").slice(0, 16) + " UTC";

function severitySummary(scan) {
  return `${scan.critical} critical · ${scan.high} high · ${scan.medium} medium · ${scan.low} low · ${scan.info} info`;
}

export async function AuditHistory({ client, projectId, sync }) {
  const [projects, history] = await Promise.all([
    client.from("forge_project_summary").select(fields + ",scan_count")
      .order("completed_at_ms", { ascending: false }).order("project_id").limit(25)
      .abortSignal(AbortSignal.timeout(8000)),
    client.from("forge_scan_audit").select(fields + ",files_scanned,files_skipped,parse_errors")
      .order("completed_at_ms", { ascending: false }).order("received_at", { ascending: false })
      .order("scan_id", { ascending: false }).limit(10).abortSignal(AbortSignal.timeout(8000)),
  ]);

  return <section className="http" aria-label="Supabase scan audit">
    <h2>Project vulnerability summaries</h2>
    {sync && <AuditSync />}
    {projects.error ? <p>Supabase history is unavailable. Check the database migration and connection.</p> :
      projects.data.length ? <ul>{projects.data.map(project =>
        <li key={project.project_id}>
          {project.project_id === projectId ? "Current project" : <>Project <code>{project.project_id}</code></>}
          {" · "}{project.scan_count} scans · latest {timestamp(project.completed_at_ms)}
          <br />{severitySummary(project)}
        </li>)}</ul> : <p>No synchronized project summaries yet.</p>}
    <h2>Recent scans</h2>
    {history.error ? <p>Could not read recent scans.</p> :
      history.data.length ? <ul>{history.data.map(scan =>
        <li key={scan.scan_id}>
          {timestamp(scan.completed_at_ms)} · {scan.project_id === projectId ? "Current project" :
            <>Project <code>{scan.project_id}</code></>}
          <br />{severitySummary(scan)}
          <br />{scan.files_scanned} scanned · {scan.files_skipped} skipped · {scan.parse_errors} parse errors
        </li>)}</ul> : <p>No synchronized scans yet.</p>}
  </section>;
}
