import { NextResponse } from "next/server";
import { controlPlaneBase } from "../../../../lib/control-plane";
import { hasNoBody, sameOriginWrite } from "../../../../lib/proxy-guard";

// Public: the person holding an invitation link has no session yet. Only the
// two invitation calls are forwarded, and only from the console's own pages.
const ACTIONS = new Set(["lookup", "accept"]);

export async function POST(request: Request, context: { params: Promise<{ action: string }> }): Promise<Response> {
  const { action } = await context.params;
  if (!ACTIONS.has(action)) {
    return NextResponse.json({ error: { code: "not_found", message: "route not found" } }, { status: 404 });
  }
  if (!sameOriginWrite(request.method, request.url, request.headers)) {
    return NextResponse.json({ error: { code: "forbidden", message: "cross-origin request refused" } }, { status: 403 });
  }
  const response = await fetch(`${controlPlaneBase()}/api/v1/invitations/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: await request.text(),
    cache: "no-store",
  });
  if (hasNoBody(response.status)) {
    return new NextResponse(null, { status: response.status });
  }
  return new NextResponse(await response.text(), {
    status: response.status,
    headers: { "Content-Type": response.headers.get("Content-Type") ?? "application/json", "Cache-Control": "no-store" },
  });
}
