// Checks for the console's control-plane proxy.
//
// The proxy turns the browser's session cookie into a bearer token. A page on
// another site must not be able to make the browser send a state-changing
// request through it, and the proxy must only reach the versioned API.

const SAFE_METHODS = new Set(["GET", "HEAD"]);

/**
 * True when a request may change state on behalf of the signed-in user.
 * Safe methods always pass. Other methods need an Origin header equal to the
 * console's own origin, or, when a browser omits Origin, Sec-Fetch-Site of
 * same-origin.
 *
 * The console's origin is the scheme of the request plus the Host header the
 * browser sent. Next.js may rewrite request.url to localhost, so the URL's own
 * host is not used. Behind a proxy that changes Host, set DASHBOARD_ORIGIN.
 */
export function sameOriginWrite(
  method: string,
  requestUrl: string,
  headers: Headers,
  configuredOrigin: string | undefined = process.env.DASHBOARD_ORIGIN,
): boolean {
  if (SAFE_METHODS.has(method.toUpperCase())) {
    return true;
  }
  const allowed = new Set<string>();
  if (configuredOrigin) {
    allowed.add(configuredOrigin.replace(/\/$/, ""));
  }
  const host = headers.get("host");
  if (host) {
    allowed.add(`${new URL(requestUrl).protocol}//${host}`);
  }
  const origin = headers.get("origin");
  if (origin !== null) {
    return allowed.has(origin);
  }
  return headers.get("sec-fetch-site") === "same-origin";
}

/** Statuses that must not carry a body. A Response with one throws. */
export function hasNoBody(status: number): boolean {
  return status === 204 || status === 205 || status === 304;
}

const SEGMENT = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * Maps the proxied path segments to a control-plane path, or returns null
 * when the path is outside /api/v1 or a segment is not a plain identifier.
 */
export function controlPlanePath(segments: string[]): string | null {
  if (segments.length < 2 || segments.length > 6 || segments[0] !== "v1") {
    return null;
  }
  if (!segments.every((segment) => SEGMENT.test(segment))) {
    return null;
  }
  return `/api/${segments.join("/")}`;
}
