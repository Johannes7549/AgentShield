# Dashboard

Next.js operations console. It calls the control plane through its own server routes, so the browser never sees a bearer token, and it never holds agent keys.

```powershell
npm run dev --workspace @agentshield/dashboard
```

The console is at `http://127.0.0.1:3000`. Sign in with a control-plane user. `CONTROL_PLANE_URL` defaults to `http://127.0.0.1:8080`.

## Sections

| Section | What it does |
| --- | --- |
| Overview | Active agents, waiting approvals, open incidents, and the event mix. Events stream from `GET /api/v1/events/stream`. If the stream drops, the console falls back to polling every five seconds. |
| Approvals | Pending requests with the tool, operation, resource, redacted arguments, policy reason, and expiry. Approve asks for confirmation. Recent decisions are listed below. |
| Agents | Register a public key, rotate it, suspend, resume, or revoke. Revoke asks for confirmation because it cannot be undone. |
| Policies | Read a policy's current document, edit it as JSON, and save a new version, or create a policy for the organization or one agent. The editor checks the lists before sending, and the control plane checks again. |
| Chaos | Run a catalog scenario against the gateway and read recent results. |
| Audit | The latest audit links, and an export of the head. |
| Members | Owners and admins add people, change roles, and disable or enable access. A new member's temporary password is shown once. |
| Account | Your name, role, and session expiry, and a password change that signs out your other sessions. |

The console reads the caller's role from `GET /api/v1/sessions/current` and shows only the sections and actions that role may use. `lib/permissions.ts` mirrors the control plane's `@Roles` decorators and has a test for every role. The control plane still enforces every rule. Analytics is not built.

## Server routes

- `POST /api/session` signs in and sets an `HttpOnly`, `SameSite=Strict` cookie that expires with the session. It is `Secure` when `NODE_ENV=production`. `DELETE /api/session` ends the session on the control plane, then clears the cookie, so a copied cookie stops working.
- `/api/control/v1/...` forwards GET, POST, PUT, PATCH, and DELETE to `/api/v1/...` on the control plane with the session as a bearer token. Paths outside `v1`, or with segments that are not plain identifiers, return 404. Event streams pass through without buffering.
- `GET /api/health` returns the console's own status.

A POST, PUT, or DELETE must carry an `Origin` equal to the console's origin, or `Sec-Fetch-Site: same-origin` when the browser sends no `Origin`. Otherwise the request is refused with 403 before the control plane is called. The origin is taken from the `Host` header because Next.js can rewrite the request URL to `localhost`. Behind a proxy that changes `Host`, set `DASHBOARD_ORIGIN` to the public origin.

## Tests

```powershell
npm test --workspace @agentshield/dashboard
npm run lint --workspace @agentshield/dashboard
```

The tests cover the origin and path checks, bodiless statuses, the policy draft checks, the role map, and the section list.
