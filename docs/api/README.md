# API contracts

These OpenAPI documents are the target contract. Implementation status is separate from the contract so a generated client cannot be mistaken for a working server.

| Operation | Service | Status |
| --- | --- | --- |
| `GET /health/live` | control plane, gateway, intelligence | Implemented |
| `GET /health/ready` | control plane, gateway | Implemented. 200 when dependencies answer, otherwise 503 |
| `GET /health/ready` | intelligence | Implemented. 200 once the ruleset is loaded |
| `POST /v1/analyze`, `GET /v1/rules` | intelligence | Implemented. Bearer token required when `INTELLIGENCE_TOKEN` is set |
| `GET /api/v1/evidence`, `GET /api/v1/evidence/{evidenceId}` | control plane | Implemented for owner, admin, and auditor. The bundle is returned only when its SHA-256 still matches. Every read is audited |
| `GET /api/v1/metrics/reliability` | control plane | Implemented for owner, admin, auditor, and operator. Per-tool calls, failures, success rate, and latency from the relay's minute rows |
| `GET /health/live`, `GET /health/ready` | event relay | Implemented. Readiness reports the outbox backlog |
| `GET /metrics` | gateway, control plane, intelligence, event relay | Implemented on a separate metrics port, never the API port. Prometheus text format with no tenant labels. See `infrastructure/monitoring/README.md` |
| `GET /api/v1/alerts`, `PATCH /api/v1/alerts/{alertId}` | control plane | Implemented. List for owner, admin, and auditor. Acknowledge or resolve for owner and admin |
| `GET /api/health` | dashboard | Implemented, shell status |
| `POST /api/v1/sessions` | control plane | Implemented for a bootstrapped or added user |
| `GET/DELETE /api/v1/sessions/current`, `POST /api/v1/sessions/current/password` | control plane | Implemented. GET reports the caller's role. DELETE ends the session. A password change ends the user's other sessions |
| `GET/POST /api/v1/members`, `PATCH /api/v1/members/{userId}`, `POST /api/v1/members/{userId}/invitation` | control plane | Implemented for owner and admin. With `SMTP_URL`, new members are invited by email. Otherwise they get a one-time temporary password they must replace |
| `POST /api/v1/invitations/lookup`, `POST /api/v1/invitations/accept` | control plane | Implemented. Public. Every invalid, used, or expired token returns the same 404 |
| `GET/POST /api/v1/agents`, `GET /api/v1/agents/{agentId}` | control plane | Implemented |
| `GET/POST /api/v1/policies`, `GET/PUT /api/v1/policies/{policyId}` | control plane | Implemented. GET by id returns the current document |
| Agent revoke, suspend, resume, and rotate | control plane | Implemented. Resume refuses a revoked agent |
| `GET /api/v1/approvals`, approve, and reject | control plane | Implemented. The list carries the tool, operation, resource, redacted arguments, and policy reason. `POST /api/v1/approvals` stays closed because the gateway inserts the row |
| `GET /api/v1/incidents` | control plane | Implemented for owner, admin, and auditor |
| `GET /api/v1/events` | control plane | Implemented for owner, admin, auditor, and operator. `type=` filters by event type, for example `request.rejected,execute.refused` |
| `GET /api/v1/events/{eventId}`, `GET /api/v1/journeys/{executionId}` | control plane | Implemented for owner, admin, auditor, and operator. A journey is the stored call, decision, approval, and every event with its checkpoints and audit link |
| `GET /api/v1/lab`, `POST /api/v1/lab/runs` | control plane | Development only, owner and admin. 404 when `AGENTSHIELD_ENV=production` or `GATEWAY_URL` is unset |
| `GET /api/v1/audit`, audit head export | control plane | Implemented for owner, admin, and auditor |
| `POST /api/v1/runtime/authorize` | gateway | Implemented |
| `POST /api/v1/runtime/execute` | gateway | Implemented for `sample.echo` and, when `GATEWAY_TOOLS_CONFIG` enables it, `http.request`. Other tools return 501 |
| `GET/POST /api/v1/chaos/experiments`, `GET /api/v1/chaos/experiments/{experimentId}`, `GET /api/v1/chaos/scenarios` | control plane | Implemented for owner and admin. A missing observation is failed |

Execute responses carry `analysis` when the gateway has `INTELLIGENCE_URL`. It is advice and never changes the outcome.

Request and response errors use `error.code`, `error.message`, and `error.request_id`. Messages must not include stack traces, SQL text, or secret values.
