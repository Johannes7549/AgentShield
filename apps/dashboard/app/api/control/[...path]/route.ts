import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { controlPlaneFetch } from "../../../../lib/control-plane";
import { controlPlanePath, hasNoBody, sameOriginWrite } from "../../../../lib/proxy-guard";

type Context = { params: Promise<{ path: string[] }> };

function error(status: number, code: string, message: string): Response {
  return NextResponse.json({ error: { code, message } }, { status });
}

async function proxy(request: Request, context: Context): Promise<Response> {
  const { path } = await context.params;
  const target = controlPlanePath(path);
  if (!target) {
    return error(404, "not_found", "route not found");
  }
  if (!sameOriginWrite(request.method, request.url, request.headers)) {
    return error(403, "forbidden", "cross-origin request refused");
  }
  const jar = await cookies();
  const token = jar.get("agentshield_session")?.value ?? process.env.CONTROL_PLANE_TOKEN;
  if (!token) {
    return error(401, "unauthenticated", "sign in required");
  }
  const search = new URL(request.url).search;
  const response = await controlPlaneFetch(`${target}${search}`, token, {
    method: request.method,
    body: request.method === "GET" || request.method === "HEAD" ? undefined : await request.text(),
    signal: request.signal,
  });
  const contentType = response.headers.get("Content-Type") ?? "application/json";
  if (contentType.startsWith("text/event-stream") && response.body) {
    // Pass the event stream through as it arrives instead of buffering it.
    return new Response(response.body, {
      status: response.status,
      headers: { "Content-Type": contentType, "Cache-Control": "no-store", "X-Accel-Buffering": "no" },
    });
  }
  if (hasNoBody(response.status)) {
    return new NextResponse(null, { status: response.status, headers: { "Cache-Control": "no-store" } });
  }
  const text = await response.text();
  return new NextResponse(text, {
    status: response.status,
    headers: { "Content-Type": contentType, "Cache-Control": "no-store" },
  });
}

export const GET = proxy;
export const POST = proxy;
export const PUT = proxy;
export const PATCH = proxy;
export const DELETE = proxy;
