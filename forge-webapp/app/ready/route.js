export const dynamic = "force-dynamic";

export function GET() {
  return Response.json({
    project: process.env.FORGE_PREVIEW_PROJECT,
    launch: process.env.FORGE_PREVIEW_LAUNCH,
  }, { headers: { "Cache-Control": "no-store" } });
}
