import { NextResponse } from "next/server";
import { confirmationUrl } from "../../../utils/supabase/config";
import { verifiedAccount } from "../../auth";
import { makeCallback, pendingHostedLogin, requestCookie } from "../handoff";

export async function GET() {
  const pending = await pendingHostedLogin();
  if (!pending) return NextResponse.redirect(new URL("/", confirmationUrl()));
  const account = await verifiedAccount();
  if (!account) return NextResponse.redirect(new URL("/login", confirmationUrl()));
  const callback = makeCallback(pending, account);
  if (!callback) return new Response("Forge CLI sign-in is unavailable.", { status: 503 });
  const response = NextResponse.redirect(callback);
  response.cookies.delete(requestCookie);
  response.headers.set("Referrer-Policy", "no-referrer");
  response.headers.set("Cache-Control", "no-store");
  return response;
}
