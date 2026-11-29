// Browser-side calls to the console's control-plane proxy.

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

const BASE = "/api/control/v1";

async function read<T>(response: Response): Promise<T> {
  const text = await response.text();
  let body: unknown = undefined;
  try {
    body = text ? JSON.parse(text) : undefined;
  } catch {
    body = undefined;
  }
  if (!response.ok) {
    const error = (body as { error?: { code?: string; message?: string } } | undefined)?.error;
    throw new ApiError(response.status, error?.code ?? "request_failed", error?.message ?? `request failed (${response.status})`);
  }
  return body as T;
}

export async function getJson<T>(path: string): Promise<T> {
  return read<T>(await fetch(`${BASE}${path}`, { cache: "no-store" }));
}

export async function sendJson<T>(method: "POST" | "PUT" | "PATCH" | "DELETE", path: string, body?: unknown): Promise<T> {
  return read<T>(
    await fetch(`${BASE}${path}`, {
      method,
      headers: { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
  );
}

/** A short, human message for an error from a query or mutation. */
export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return "Your session has ended. Sign in again.";
    }
    if (error.status === 403 && error.code !== "self_approval") {
      return `Your role cannot do this (${error.message}).`;
    }
    return error.message;
  }
  return error instanceof Error ? error.message : "Something went wrong.";
}
