import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";
import { cookieOptions, serverConfig } from "./config";

export async function createClient(settings = serverConfig(), writable = false) {
  if (!settings) return null;
  const store = await cookies();
  return createServerClient(settings.url, settings.key, {
    cookieOptions,
    cookies: {
      getAll: () => store.getAll(),
      setAll(values) {
        if (writable) {
          for (const { name, value, options } of values) {
            // The verification link arrives from Supabase, so the PKCE cookie needs Lax.
            const verifier = /-code-verifier(?:\.\d+)?$/.test(name);
            store.set(name, value, verifier ? { ...options, sameSite: "lax" } : options);
          }
        }
      },
    },
  });
}
