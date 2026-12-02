import { exchangeCode } from "../handoff";

export async function POST(request) {
  const body = await request.json().catch(() => null);
  const account = exchangeCode(body?.code, body?.verifier);
  return Response.json(account ?? { error: "Invalid or expired Forge CLI sign-in." }, {
    status: account ? 200 : 400,
    headers: { "Cache-Control": "no-store" },
  });
}
