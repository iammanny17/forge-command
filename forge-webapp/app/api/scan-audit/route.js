import { readdir, readFile, unlink } from "node:fs/promises";
import { join } from "node:path";
import { verifiedOwner } from "../../auth";

const batchSize = 50;
const counts = ["files_scanned", "files_skipped", "parse_errors", "critical", "high", "medium", "low", "info"];
const id = /^[0-9a-f]{32}$/;
const allowedHealth = new Set(["Critical", "Improvement Needed", "Launch Ready"]);
const allowedGrades = new Set(["A", "B", "C", "F", "N"]);

function sanitizeProjectName(raw) {
  if (typeof raw !== "string") return null;
  const clean = raw.replace(/[/\\]/g, "").trim().slice(0, 120);
  return clean || null;
}

function sanitizeTestsRun(raw) {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter(item => typeof item === "string" && item.trim().length > 0)
    .slice(0, 24)
    .map(item => item.trim().slice(0, 120));
}

function decodeEntry(body, scanId) {
  const entry = JSON.parse(body);
  if (entry?.scan_id !== scanId || !id.test(entry?.project_id ?? "") ||
      !Number.isSafeInteger(entry.completed_at_ms) ||
      entry.completed_at_ms < 0 || entry.completed_at_ms > 8640000000000000 ||
      !counts.every(field => Number.isInteger(entry[field]) && entry[field] >= 0 && entry[field] <= 2147483647) ||
      entry.parse_errors > entry.files_scanned) {
    throw new Error("Invalid scan audit event");
  }
  const base = {
    scan_id: scanId,
    project_id: entry.project_id,
    completed_at_ms: entry.completed_at_ms,
    ...Object.fromEntries(counts.map(field => [field, entry[field]])),
  };
  const extended = {};
  const projectName = sanitizeProjectName(entry.project_name);
  if (projectName) extended.project_name = projectName;
  const testsRun = sanitizeTestsRun(entry.tests_run);
  if (testsRun.length) extended.tests_run = testsRun;
  if (allowedHealth.has(entry.health_status)) extended.health_status = entry.health_status;
  if (Number.isInteger(entry.risk_score) && entry.risk_score >= 0 && entry.risk_score <= 100) {
    extended.risk_score = entry.risk_score;
  }
  if (allowedGrades.has(entry.risk_grade)) extended.risk_grade = entry.risk_grade;

  return { base, extended };
}

async function upsertAuditBatch(client, ownerId, pending) {
  const hasExtended = pending.some(({ row }) => Object.keys(row.extended).length > 0);
  if (hasExtended) {
    const fullRows = pending.map(({ row }) => ({
      ...row.base,
      ...row.extended,
      owner_id: ownerId,
    }));
    const first = await client.from("forge_scan_audit").upsert(
      fullRows,
      { onConflict: "owner_id,scan_id", ignoreDuplicates: true },
    ).abortSignal(AbortSignal.timeout(8000));
    if (!first.error) return null;
    // Fall back to base schema if hosted Supabase hasn't applied the extended columns migration yet.
    const fallbackStatus = first.status ?? 0;
    if (fallbackStatus < 400 || fallbackStatus >= 500) return first.error;
  }
  const baseRows = pending.map(({ row }) => ({ ...row.base, owner_id: ownerId }));
  const second = await client.from("forge_scan_audit").upsert(
    baseRows,
    { onConflict: "owner_id,scan_id", ignoreDuplicates: true },
  ).abortSignal(AbortSignal.timeout(8000));
  return second.error ?? null;
}

export async function POST(request) {
  const allowedOrigin = process.env.FORGE_WEB_ORIGIN || "http://127.0.0.1:38765";
  if (request.headers.get("origin") !== allowedOrigin) {
    return Response.json({}, { status: 403 });
  }
  const owner = await verifiedOwner();
  if (!owner) return Response.json({}, { status: 401 });

  const reportDir = process.env.FORGE_REPORT_DIR;
  if (!reportDir) return Response.json({}, { status: 503 });
  const queue = join(reportDir, "scan-audit");
  try {
    const files = (await readdir(queue, { withFileTypes: true }).catch(error => {
      if (error.code === "ENOENT") return [];
      throw error;
    }))
      .filter(entry => entry.isFile() && /^[0-9a-f]{32}\.json$/.test(entry.name))
      .map(entry => entry.name);
    const batch = files.slice(0, batchSize);
    if (!batch.length) return Response.json({ count: 0, more: false });
    const pending = (await Promise.all(batch.map(async name => {
      const path = join(queue, name);
      const body = await readFile(path, "utf8").catch(error => {
        if (error.code === "ENOENT") return null;
        throw error;
      });
      return body === null ? null : { path, row: decodeEntry(body, name.slice(0, -5)) };
    }))).filter(Boolean);

    if (pending.length) {
      const error = await upsertAuditBatch(owner.client, owner.user.id, pending);
      if (error) return Response.json({}, { status: 503 });

      await Promise.all(pending.map(({ path }) => unlink(path).catch(error => {
        if (error.code !== "ENOENT") throw error;
      })));
    }
    return Response.json({ count: pending.length, more: files.length > batch.length });
  } catch {
    return Response.json({}, { status: 503 });
  }
}
