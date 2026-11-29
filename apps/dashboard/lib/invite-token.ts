// The invitation link is /invite#token=<43 base64url characters>. The token
// rides in the fragment so it never reaches a server log.

const TOKEN = /^[A-Za-z0-9_-]{43}$/;

export function tokenFromHash(hash: string): string | null {
  const params = new URLSearchParams(hash.startsWith("#") ? hash.slice(1) : hash);
  const token = params.get("token");
  return token && TOKEN.test(token) ? token : null;
}
