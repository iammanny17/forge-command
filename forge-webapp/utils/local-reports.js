import { readFile } from "node:fs/promises";
import { join } from "node:path";

export async function readLocalReport(name) {
  const dir = process.env.FORGE_REPORT_DIR;
  if (!dir) return { data: null };
  try {
    return { data: JSON.parse(await readFile(join(dir, name), "utf8")) };
  } catch (error) {
    return { data: null, failed: error.code !== "ENOENT" };
  }
}

export async function loadLocalWorkspaceBundle() {
  const [scan, check, ptest, grade, project, meta, testRuns] = await Promise.all([
    readLocalReport("scan.json"),
    readLocalReport("http-check.json"),
    readLocalReport("ptest.json"),
    readLocalReport("grade.json"),
    readLocalReport("project-id.json"),
    readLocalReport("project-meta.json"),
    readLocalReport("test-runs.json"),
  ]);
  return { scan, check, ptest, grade, project, meta, testRuns };
}

export function countLocalSeverities(findings = []) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    if (Object.hasOwn(counts, f?.severity)) {
      counts[f.severity] += 1;
    }
  }
  return counts;
}
