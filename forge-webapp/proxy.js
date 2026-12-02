import { refreshSession } from "./utils/supabase/middleware";

export async function proxy(request) {
  return refreshSession(request);
}

export const config = {
  matcher: [
    "/",
    "/login",
    "/cli-login",
    "/cli-auth/start",
    "/cli-auth/complete",
    "/projects/:path*",
    "/api/scan-audit",
    "/api/projects/:path*",
  ],
};
