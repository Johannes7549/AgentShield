import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import { controlPlaneBase, controlPlaneFetch } from "../../../lib/control-plane";
import { sameOriginWrite } from "../../../lib/proxy-guard";

const COOKIE = "agentshield_session";

function refused(): Response {
  return NextResponse.json({ error: { code: "forbidden", message: "cross-origin request refused" } }, { status: 403 });
}

export async function POST(request: Request): Promise<Response> {
  if (!sameOriginWrite(request.method, request.url, request.headers)) {
    return refused();
  }
  const body = await request.json().catch(() => null);
  if (!body || typeof body !== "object") {
    return NextResponse.json({ error: { code: "validation_failed", message: "request body is invalid" } }, { status: 400 });
  }
  const response = await fetch(`${controlPlaneBase()}/api/v1/sessions`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  const payload = await response.json().catch(() => ({ error: { code: "internal_error", message: "internal error" } }));
  if (!response.ok) {
    return NextResponse.json(payload, { status: response.status });
  }
  const result = NextResponse.json({ organization_id: payload.organization_id, expires_at: payload.expires_at });
  const expires = new Date(payload.expires_at);
  result.cookies.set(COOKIE, payload.token, {
    httpOnly: true,
    sameSite: "strict",
    path: "/",
    secure: process.env.NODE_ENV === "production",
    ...(Number.isNaN(expires.getTime()) ? {} : { expires }),
  });
  return result;
}

export async function DELETE(request: Request): Promise<Response> {
  if (!sameOriginWrite(request.method, request.url, request.headers)) {
    return refused();
  }
  // End the session on the control plane too, so a copied cookie stops working.
  const token = (await cookies()).get(COOKIE)?.value;
  if (token) {
    await controlPlaneFetch("/api/v1/sessions/current", token, { method: "DELETE" }).catch(() => undefined);
  }
  const result = NextResponse.json({ status: "ok" });
  result.cookies.set(COOKIE, "", { httpOnly: true, sameSite: "strict", path: "/", maxAge: 0 });
  return result;
}
