import { NextResponse } from "next/server";
import { cliOrigin } from "../../../utils/supabase/config";
import { pendingTicket, ticketCookie } from "../workspace";

export async function GET(request) {
  const value = request.nextUrl.searchParams.get("ticket");
  if (!await pendingTicket(value)) {
    return NextResponse.redirect(new URL("/cli-login?error=expired", cliOrigin));
  }
  const response = NextResponse.redirect(new URL("/login", cliOrigin));
  response.cookies.set(ticketCookie, value, {
    httpOnly: true, sameSite: "lax", path: "/", maxAge: 600,
  });
  response.headers.set("Referrer-Policy", "no-referrer");
  return response;
}
