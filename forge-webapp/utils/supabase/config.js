export function publicConfig() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;
  return url && key ? { url, key } : null;
}

export function serverConfig() {
  const runtimeOverride = process.env.VERCEL !== "1" &&
    process.env.SUPABASE_URL && process.env.SUPABASE_PUBLISHABLE_KEY
    ? { url: process.env.SUPABASE_URL, key: process.env.SUPABASE_PUBLISHABLE_KEY }
    : null;
  const settings = runtimeOverride ?? publicConfig() ?? {
    url: process.env.SUPABASE_URL,
    key: process.env.SUPABASE_PUBLISHABLE_KEY,
  };
  if (!settings.key) return null;

  let url;
  try {
    url = new URL(settings.url);
  } catch {
    return null;
  }
  const hosted = url.protocol === "https:" &&
    /^[a-z0-9-]+\.supabase\.co$/.test(url.hostname) && !url.port;
  const local = url.protocol === "http:" &&
    ["127.0.0.1", "[::1]"].includes(url.hostname);
  if ((!hosted && (!local || process.env.VERCEL === "1")) || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash) return null;

  return { url: url.origin, key: settings.key };
}

export const cookieOptions = {
  httpOnly: true, sameSite: "strict", secure: process.env.VERCEL === "1",
};

export const cliOrigin = "http://127.0.0.1:38765";

export function confirmationUrl() {
  const vercelHost = process.env.VERCEL_ENV === "production"
    ? process.env.VERCEL_PROJECT_PRODUCTION_URL || process.env.VERCEL_URL
    : process.env.VERCEL_URL;
  const fallback = vercelHost ? `https://${vercelHost}` : cliOrigin;
  const origin = new URL(process.env.FORGE_WEB_ORIGIN || fallback);
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(origin.hostname);
  if ((origin.protocol !== "https:" && !(loopback && origin.protocol === "http:" && process.env.VERCEL !== "1")) ||
      origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) {
    throw new Error("FORGE_WEB_ORIGIN must be an HTTPS origin or a local loopback origin.");
  }
  return new URL("/auth/confirm", origin).href;
}
