import { refreshSession } from "./utils/supabase/middleware";

export async function proxy(request) {
  return refreshSession(request);
}

export const config = { matcher: ["/", "/login", "/cli-login", "/cli-auth/start", "/cli-auth/complete", "/api/scan-audit"] };
