import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { cookies } from "next/headers";

export const requestCookie = "forge_hosted_cli";
export const hex32 = /^[0-9a-f]{32}$/;
export const hex64 = /^[0-9a-f]{64}$/;
const requestLifetime = 600;
const codeLifetime = 60;

function signingKey() {
  const key = process.env.FORGE_CLI_HANDOFF_SECRET;
  return typeof key === "string" && hex64.test(key) ? Buffer.from(key, "hex") : null;
}

export function validRequest(value) {
  return value && Number.isInteger(value.port) && value.port >= 1024 && value.port <= 65535 &&
    typeof value.state === "string" && hex32.test(value.state) &&
    typeof value.challenge === "string" && hex64.test(value.challenge);
}

export function encodeRequest(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

export async function pendingHostedLogin() {
  const cookie = (await cookies()).get(requestCookie)?.value;
  if (!cookie || cookie.length > 512) return null;
  try {
    const request = JSON.parse(Buffer.from(cookie, "base64url").toString());
    return validRequest(request) ? request : null;
  } catch {
    return null;
  }
}

export function rememberRequest(response, request) {
  response.cookies.set(requestCookie, encodeRequest(request), {
    httpOnly: true, sameSite: "lax", secure: process.env.VERCEL === "1",
    path: "/", maxAge: requestLifetime,
  });
}

export function handoffAvailable() { return Boolean(signingKey()); }

export function makeCallback(request, account) {
  const key = signingKey();
  if (!key) return null;
  const payload = encodeRequest({
    user_id: account.user.id, provider: account.provider, challenge: request.challenge,
    expires: Math.floor(Date.now() / 1000) + codeLifetime,
  });
  const signature = createHmac("sha256", key).update(payload).digest("base64url");
  const callback = new URL(`http://127.0.0.1:${request.port}/callback`);
  callback.searchParams.set("code", `${payload}.${signature}`);
  callback.searchParams.set("state", request.state);
  return callback;
}

export function exchangeCode(code, verifier) {
  const key = signingKey();
  if (!key || typeof code !== "string" || code.length > 2048 ||
      typeof verifier !== "string" || !hex64.test(verifier)) return null;
  const parts = code.split(".");
  if (parts.length !== 2 || !/^[A-Za-z0-9_-]+$/.test(parts[0]) ||
      !/^[A-Za-z0-9_-]{43}$/.test(parts[1])) return null;
  const [payload, signature] = parts;
  const expected = createHmac("sha256", key).update(payload).digest();
  const received = Buffer.from(signature, "base64url");
  if (received.length !== expected.length || !timingSafeEqual(expected, received)) return null;
  try {
    const { user_id, provider, challenge, expires } = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (!Number.isSafeInteger(expires) || expires <= Math.floor(Date.now() / 1000) ||
        createHash("sha256").update(verifier).digest("hex") !== challenge) return null;
    return { user_id, provider };
  } catch {
    return null;
  }
}
