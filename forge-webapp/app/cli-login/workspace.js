import { link, mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { cookies } from "next/headers";

export const ticketCookie = "forge_cli_ticket";
const ticketPattern = /^[a-f0-9]{32}$/;

async function readJson(path) {
  try {
    return JSON.parse(await readFile(path, "utf8"));
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

export async function pendingTicket(value) {
  const dir = process.env.FORGE_REPORT_DIR;
  if (!dir || typeof value !== "string" || !ticketPattern.test(value)) return null;
  const path = join(dir, "cli-login", value + ".json");
  const ticket = await readJson(path);
  return Number.isSafeInteger(ticket?.expires_at_ms) &&
    ticket.expires_at_ms > Date.now() && !ticket.approved ? { path, ticket } : null;
}

export async function browserTicket() {
  return pendingTicket((await cookies()).get(ticketCookie)?.value);
}

export async function ownsWorkspace(account) {
  const dir = process.env.FORGE_REPORT_DIR;
  if (!dir) return false;
  const owner = await readJson(join(dir, "account.json"));
  return owner?.user_id === account.user.id && owner.provider === account.provider;
}

export async function approveWorkspace(account, pending) {
  const dir = process.env.FORGE_REPORT_DIR;
  if (!dir) return false;
  const owner = join(dir, "account.json");
  const scratch = join(dir, ".account-" + randomUUID());
  await mkdir(dir, { recursive: true });
  await writeFile(scratch, JSON.stringify({
    user_id: account.user.id,
    provider: account.provider,
  }), { flag: "wx", mode: 0o600 });
  try {
    await link(scratch, owner);
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
  } finally {
    await unlink(scratch);
  }
  if (!await ownsWorkspace(account)) return false;
  const receipt = pending.path + "." + randomUUID();
  await writeFile(receipt, JSON.stringify({ ...pending.ticket, approved: true }), {
    flag: "wx", mode: 0o600,
  });
  try {
    await rename(receipt, pending.path);
  } finally {
    await unlink(receipt).catch(error => {
      if (error.code !== "ENOENT") throw error;
    });
  }
  return true;
}
