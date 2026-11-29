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
| Agents | Register a public key, rotate it, suspend, or revoke. Revoke asks for confirmation because it cannot be undone. |
| Policies | Read a policy's current document, edit it as JSON, and save a new version, or create a policy for the organization or one agent. The editor checks the lists before sending, and the control plane checks again. |
| Chaos | Run a catalog scenario against the gateway and read recent results. |
| Audit | The latest audit links, and an export of the head. |

The control plane decides what each role may do. The console shows every action, and when a role is refused it displays the control plane's 403 message. Resuming a suspended agent, user administration, and analytics are not built.

## Server routes

- `POST /api/session` signs in and sets an `HttpOnly`, `SameSite=Strict` cookie that expires with the session. It is `Secure` when `NODE_ENV=production`. `DELETE /api/session` signs out.
- `/api/control/v1/...` forwards GET, POST, and PUT to `/api/v1/...` on the control plane with the session as a bearer token. Paths outside `v1`, or with segments that are not plain identifiers, return 404. Event streams pass through without buffering.
- `GET /api/health` returns the console's own status.

A POST, PUT, or DELETE must carry an `Origin` equal to the console's origin, or `Sec-Fetch-Site: same-origin` when the browser sends no `Origin`. Otherwise the request is refused with 403 before the control plane is called. The origin is taken from the `Host` header because Next.js can rewrite the request URL to `localhost`. Behind a proxy that changes `Host`, set `DASHBOARD_ORIGIN` to the public origin.

## Tests

```powershell
npm test --workspace @agentshield/dashboard
npm run lint --workspace @agentshield/dashboard
```

The tests cover the origin and path checks, the policy draft checks, and the section list.
