import { NextResponse } from "next/server";
import { confirmationUrl } from "../../../utils/supabase/config";
import { verifiedAccount } from "../../auth";
import { handoffAvailable, makeCallback, rememberRequest, validRequest } from "../handoff";

export async function GET(request) {
  const params = request.nextUrl.searchParams;
  const value = { port: Number(params.get("port")), state: params.get("state"), challenge: params.get("challenge") };
  if (!validRequest(value)) return new Response("Invalid Forge CLI sign-in request.", { status: 400 });
  if (!handoffAvailable()) return new Response("Forge CLI sign-in is unavailable.", { status: 503 });
  const account = await verifiedAccount();
  const response = NextResponse.redirect(account ? makeCallback(value, account) : new URL("/login", confirmationUrl()));
  if (!account) rememberRequest(response, value);
  response.headers.set("Referrer-Policy", "no-referrer");
  response.headers.set("Cache-Control", "no-store");
  return response;
}
