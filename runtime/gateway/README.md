# Runtime gateway

Go process that authenticates agent requests, authorizes tool calls, and runs registered tool adapters.

- `GET /health/live` returns 200.
- `GET /health/ready` returns 200 when PostgreSQL and Redis answer, and 503 otherwise.
- `POST /api/v1/runtime/authorize` verifies the signature and nonce, applies budgets, evaluates policy, and records the decision.
- `POST /api/v1/runtime/execute` runs an allowed or approved decision through its adapter, at most once.

```powershell
go run ./runtime/gateway/cmd/gateway
```

Default address is `127.0.0.1:8081`. The body limit defaults to 1 MiB and cannot be raised above that.

## Event relay

`go run ./runtime/gateway/cmd/event-relay` publishes committed security events from the PostgreSQL outbox to NATS JetStream, stores evidence bundles in MinIO, and computes reliability metrics. It needs `DATABASE_URL` and `NATS_URL`. `MINIO_ENDPOINT` with `MINIO_ACCESS_KEY` and `MINIO_SECRET_KEY` (or `MINIO_ROOT_USER` and `MINIO_ROOT_PASSWORD`) enables evidence. See `docs/adr/0016-phase-9-event-pipeline.md`.

## Tool adapters

`sample.echo` is always registered. It has no external side effect. Other adapters are enabled by a JSON file:

```powershell
$env:GATEWAY_TOOLS_CONFIG = "docs/examples/gateway-tools.json"
```

The example file injects a GitHub credential, so the gateway refuses to start until `AGENTSHIELD_GITHUB_AUTHORIZATION` is set, for example to `Bearer <token>`. A tool with no adapter returns 501. See `docs/adr/0014-phase-7-tool-adapters.md`.

### `http.request`

| Field | Meaning |
| --- | --- |
| `operation` | `http.get`, `http.head`, `http.post`, `http.put`, `http.patch`, or `http.delete` |
| `resource` | Canonical URL, for example `https://api.github.com/repos/octo/hello`. No query, fragment, or userinfo. |
| `arguments.query` | Object of string or string-list values |
| `arguments.headers` | Only `Accept`, `Accept-Language`, `If-Match`, `If-None-Match` |
| `arguments.body` | JSON body for post, put, and patch, at most 256 KiB |

The tools file lists the reachable hosts. Each host can inject headers from environment variables, so the agent never holds the credential:

```json
{ "http": { "hosts": [ { "host": "api.github.com", "headers": { "Authorization": { "env": "AGENTSHIELD_GITHUB_AUTHORIZATION" } } } ] } }
```

The adapter refuses plain HTTP and addresses on loopback, private, link-local, and other internal ranges, which it checks after DNS resolution. It does not follow redirects, caps the response size, and has a 5-second deadline by default. `allow_insecure_http` and `allow_private_networks` exist for local development and are refused when `AGENTSHIELD_ENV=production`.

## Content analysis

With `INTELLIGENCE_URL` set, the gateway sends the strings in a successful run's arguments and result to the intelligence engine. The execute response then carries `analysis` with `status` `clean`, `flagged`, or `unavailable`. A flagged report opens one alert per rule and appends `content.flagged` in the same transaction as the result. The decision never changes, and a slow or stopped analyzer returns `unavailable` within `INTELLIGENCE_TIMEOUT` (default 500ms, at most 5s) instead of blocking. Production requires `INTELLIGENCE_TOKEN`, and https unless the analyzer is on loopback.

Execute must carry the same `arguments` that were authorized. The gateway compares their canonical hash with the decision and returns 409 on a mismatch. The Python and TypeScript `call_tool` do this for you.
