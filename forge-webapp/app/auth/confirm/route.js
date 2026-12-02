import { NextResponse } from "next/server";
import { confirmationUrl, serverConfig } from "../../../utils/supabase/config";
import { createClient } from "../../../utils/supabase/server";

export async function GET(request) {
  const settings = serverConfig();
  const code = request.nextUrl.searchParams.get("code");
  const login = new URL("/login", confirmationUrl());
  if (settings && code && !request.nextUrl.searchParams.has("error")) {
    const client = await createClient(settings, true);
    const { data: { user }, error } = await client.auth.exchangeCodeForSession(code);
    if (!error && user?.email_confirmed_at) {
      login.searchParams.set("status", "confirmed");
      return NextResponse.redirect(login);
    }
    if (!error) await client.auth.signOut({ scope: "local" });
  }
  login.searchParams.set("error", "confirmation");
  return NextResponse.redirect(login);
}
