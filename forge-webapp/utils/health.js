export function computeHealthStatus(summary = {}) {
  const critical = Number(summary.critical ?? 0);
  const high = Number(summary.high ?? 0);
  const medium = Number(summary.medium ?? 0);
  const low = Number(summary.low ?? 0);
  const parseErrors = Number(summary.parse_errors ?? 0);
  const riskScore = typeof summary.risk_score === "number" ? summary.risk_score : null;
  const confirmed = Number(summary.confirmed_exploitable ?? 0);

  if (summary.health_status === "Critical" || critical > 0 || high >= 5 || confirmed > 0 ||
      (riskScore !== null && riskScore < 60)) {
    const parts = [];
    if (critical > 0) parts.push(`${critical} critical`);
    if (high > 0) parts.push(`${high} high`);
    if (confirmed > 0) parts.push(`${confirmed} confirmed DAST`);
    if (riskScore !== null && riskScore < 60) parts.push(`score ${riskScore}/100`);
    return {
      label: "Critical",
      tone: "critical",
      reason: parts.length ? parts.join(" · ") : "Critical exposure detected",
    };
  }

  if (summary.health_status === "Improvement Needed" || high > 0 || medium > 0 || low > 0 ||
      parseErrors > 0 || (riskScore !== null && riskScore < 90)) {
    const parts = [];
    if (high > 0) parts.push(`${high} high`);
    if (medium > 0) parts.push(`${medium} medium`);
    if (low > 0) parts.push(`${low} low`);
    if (parseErrors > 0) parts.push(`${parseErrors} parse errors`);
    if (riskScore !== null && riskScore < 90) parts.push(`score ${riskScore}/100`);
    return {
      label: "Improvement Needed",
      tone: "warning",
      reason: parts.length ? parts.join(" · ") : "Findings or incomplete coverage need attention",
    };
  }

  return {
    label: "Launch Ready",
    tone: "ready",
    reason: riskScore !== null ? `Score ${riskScore}/100 · No blocking findings` : "No critical, high, medium, or low findings",
  };
}

export function displayProjectName(project, localMeta) {
  const name = typeof project?.project_name === "string" ? project.project_name.trim() : "";
  if (name) return name;
  if (localMeta?.project_id && localMeta.project_id === project?.project_id && localMeta.project_name) {
    return localMeta.project_name;
  }
  return project?.project_id ? `Project ${project.project_id.slice(0, 8)}` : "Current workspace";
}

export function formatUtc(ms) {
  if (!Number.isFinite(ms)) return "Unknown time";
  return new Date(ms).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export function summarizeSeverities(scan = {}) {
  return `${scan.critical ?? 0} critical · ${scan.high ?? 0} high · ${scan.medium ?? 0} medium · ${scan.low ?? 0} low · ${scan.info ?? 0} info`;
}
