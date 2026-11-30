# Development roadmap

Status reflects this repository, not the intended product. An item is done only when the code and tests exist.

## Phase 0 — Foundation

Done in this revision:

- Monorepo layout and service boundaries.
- Architecture, security model, and ADRs.
- PostgreSQL schema, including composite organization foreign keys and the audit-chain triggers.
- OpenAPI contracts, with implementation status recorded separately.
- Docker Compose for PostgreSQL, Redis, NATS, and MinIO, loopback ports, private evidence bucket.
- Go gateway, NestJS control plane, Python intelligence process, and Next.js shell.
- Liveness, and readiness that returns 503 where the security function is absent.
- Signature, redaction, and audit-hash primitives with unit tests.
- Lint and test entry points, plus a CI workflow.

Still open before calling the foundation finished in a shared environment:

- Confirm MinIO after a fresh clone if `cgr.dev` is unreachable, and pin Chainguard digests when a registry answer is available.
- Apply `0004_app_role_rls.sql` on existing volumes before using `agentshield_app`.

## Phase 1 — Minimum viable enforcement

Done in this revision:

- Bootstrap of one organization, one owner, and an Argon2id password hash. There is still no public registration route.
- Human session tokens. Only the SHA-256 is stored.
- Agent registration of an Ed25519 public key.
- Immutable policy versions, loaded by the gateway.
- Signature checks, Redis nonce reservation, and `allow` / `deny` / `require_approval`.
- Invocation, decision, redacted event, and audit link in one transaction.
- `sample.echo`, labeled as having no external side effect. Other tools return 501.
- A sample Python caller in `examples/sample-agent/`.
- Security tests for default deny, explicit deny, organization mismatch, bad signatures, replay, and a PostgreSQL rollback of the audit insert.

Deferred items from this phase are covered by Phase 3 and Phase 4.

## Phase 2 — SDKs and integrations

Done in this revision:

- Python and TypeScript clients that sign the raw body bytes they send. Both match the Go signature vector in `runtime/identity`.
- `call_tool` executes only after the gateway returns allow. Deny and require_approval stop before execute.
- A LangGraph node and an MCP server that forward tool calls through that client. Neither accepts a local function.
- LangChain and CrewAI stay unsupported. No wrapper is installed for them. Done in Phase 12.

Still out of scope:

- Any gateway adapter other than `sample.echo`. Done in Phase 7.

## Phase 3 — Approval and credential lifecycle

Done in this revision:

- Rotation replaces the active public key and marks the previous key rotated. Revocation retires the agent and its keys. Suspension blocks the agent and leaves the key in place.
- A human owner, admin, or approver can approve or reject the pending row the gateway already inserted. The row keeps the raw-body hash, expires, and can be consumed once.
- The approving user cannot have the same id as the agent. An agent credential cannot call the approval routes. Execute refuses a pending, expired, rejected, or self-approved row.

Still out of scope:

- Resuming a suspended agent. Done in Phase 11.
- Any gateway adapter other than `sample.echo`. Done in Phase 7.

## Phase 4 — Reliability and behavior

Done in this revision:

- Redis request, tool-call, and token budgets. A breach returns 429 and does not store a decision.
- A two-second adapter deadline, and a circuit that opens for 30 seconds after five adapter failures. A completed execution still returns its stored result.
- Deterministic incidents for oversized arguments and a burst of denies. The policy outcome does not change. Owner, admin, and auditor can list incidents.

Still out of scope:

- Model scoring. It stays non-authoritative and is not called.
- Any gateway adapter other than `sample.echo`. Done in Phase 7.

## Phase 5 — Chaos harness

Done in this revision:

- The twelve catalog scenarios run against the gateway's authorization, budget, timeout, and body-limit behavior.
- A missing observation is stored as failed. Status passed is stored only when the defensive behavior was observed.
- Owner and admin can start and read an experiment. Disabled scenarios are rejected.

Still out of scope:

- The harness does not include attack payloads.

## Phase 6 — Console and operations

Done in this revision:

- Dashboard live reads for agents, incidents, events, and audit links through a local BFF and React Query.
- Interval refresh and a simple event-mix chart. SSE stream route exists on the control plane for events.
- Structured OpenTelemetry-style spans on control-plane, gateway, and intelligence HTTP handling.
- Audit head export stored outside the live head row.
- `agentshield_app` role, organization RLS, and production mode only when `DATABASE_URL` uses that role.
- Digests for PostgreSQL, Redis, NATS, and Busybox. Chainguard MinIO remains on floating tags until a digest is recorded.
- ADR 0013 keeps ClickHouse undeployed until a committing event stream needs it.

Still out of scope:

- Intelligence analysis routes. Done in Phase 8.
- NATS event publishing. Done in Phase 9.
- Pinning Chainguard MinIO by digest from an unreachable registry. Done in Phase 13a.

## Phase 7 — Tool adapters

Done in this revision:

- An adapter registry in the gateway. A tool or operation with no adapter stays 501.
- Execute binds the authorized arguments by canonical hash. Raw arguments are not stored.
- Execution is claimed before the adapter runs. A failed or interrupted execution is refused on retry, and `tool.failed` is appended to the audit chain.
- `http.request`, enabled by `GATEWAY_TOOLS_CONFIG`. It reaches listed hosts only, requires HTTPS, refuses internal addresses after DNS resolution, does not follow redirects, caps the response size, and injects per-host credentials from environment variables.
- The Python and TypeScript `call_tool` send the authorized arguments to execute.

Still out of scope:

- Prefix or wildcard resource rules in policy. Rules stay exact.
- SQL, file, and shell adapters.

## Phase 10 — Console actions

Done in this revision:

- Approvals, agents, policies, chaos, and audit sections in the dashboard, with confirmation before approve, suspend, and revoke.
- The approvals list carries the tool, operation, resource, redacted arguments, and policy reason, so an approver can see what they approve.
- `GET /api/v1/policies/{policyId}` returns the current document. `GET /api/v1/chaos/scenarios` and `GET /api/v1/chaos/experiments` list the catalog and recent runs.
- The overview streams events and falls back to polling.
- The console proxy refuses cross-origin writes, only forwards `/api/v1` paths, and passes event streams through. The session cookie is `SameSite=Strict` and expires with the session.
- Suspend, revoke, approve, and reject return 200 as the contract says. The integration suites pass against PostgreSQL.

Still out of scope:

- Resuming a suspended agent and user administration. Done in Phase 11.
- Role-aware hiding of actions. Done in Phase 11.

## Phase 11 — Accounts and agent lifecycle

Done in this revision:

- `POST /api/v1/agents/{agentId}/resume` returns a suspended agent to active and appends `agent.resumed`. A revoked agent stays revoked.
- Owners and admins list, add, and change members. New members get a one-time temporary password. The member rules are a pure function with unit tests, and owner rows are locked while they are checked.
- `GET /api/v1/sessions/current` reports the caller's role. `DELETE` ends the session on the server. `POST /api/v1/sessions/current/password` changes the caller's password and ends their other sessions.
- The console shows only what the caller's role may use, adds Members and Account sections, and signs out on the server.

Still out of scope:

- Invitations by email, a forced password change at first sign-in, and an audit event for agent registration. Done in Phase 11b.
- More than one organization per user.

## Phase 11b — Invitations and first sign-in

Done in this revision:

- Migration `0005_invitations.sql`: `users.must_change_password`, `member_invitations` with RLS, and functions to resolve a session with that flag and to find an open invitation before sign-in.
- With `SMTP_URL`, adding a member emails a single-use link that expires in 72 hours. The token is in the URL fragment and only its SHA-256 is stored. A mail failure adds nobody. Owners and admins can resend, which closes the previous link.
- Without `SMTP_URL`, the temporary password still works, and its session is limited to reading the session, signing out, and changing the password.
- Production requires `smtps://` or `require_tls=true`, and an https `DASHBOARD_URL` when mail is configured.
- Mailpit in Compose catches local mail.
- Registering an agent appends `agent.registered`.

Still out of scope:

- More than one organization per user.
- Password reset by email for someone who forgot their password.

## Phase 8 — Content analysis

Done in this revision:

- The intelligence engine checks tool results for prompt injection (PI001–PI010) and tool arguments for secrets (EX001–EX003) with deterministic, versioned rules. It undoes common obfuscation first, keeps matching linear, and has attack and benign test corpora.
- The gateway sends a successful run's content to the analyzer when `INTELLIGENCE_URL` is set. The report comes back with the result as `analysis`, never changes the decision, and is `unavailable` instead of blocking when the analyzer is slow or down.
- A flagged report opens one `anomaly_alerts` row per rule and appends `content.flagged`, in the completion transaction.
- `GET/PATCH /api/v1/alerts` and an Alerts section in the console. Alerts move forward only and each change is audited.
- The SDKs expose `analysis` and add a warning for the model when content is flagged. The LangGraph node and MCP server pass it through.
- Production requires a shared token between the gateway and the analyzer.

Still out of scope:

- A model-based classifier. It can sit behind the same `/v1/analyze` contract.
- Analysis of authorize arguments before a decision, and of content an agent reads outside AgentShield.
- Moving analysis onto the event stream. See Phase 9.

## Phase 9 — Event pipeline

Done in this revision:

- Migration `0006_event_pipeline.sql`: a trigger queues each committed security event in `event_outbox` inside the writer's transaction, plus `evidence_objects`, a unique key for reliability rows, and `SECURITY DEFINER` functions for the relay.
- `runtime/gateway/cmd/event-relay` publishes the outbox to JetStream stream `AGENTSHIELD_EVENTS` with the event id as the deduplication key, and deletes only acknowledged rows. A stopped relay loses nothing.
- A durable consumer stores evidence bundles for `content.flagged` and `tool.failed` in MinIO with their SHA-256. The control plane verifies the hash on every read, refuses a mismatch, and audits each read.
- Per-minute reliability metrics per tool, computed from executions and idempotent. Completion now keeps `dispatched_at`, so latency can be measured.
- The console shows tool reliability on the overview and lets owners, admins, and auditors open and verify evidence from an alert.

Still out of scope:

- An intelligence consumer on the stream. Analysis stays a direct call from the gateway.
- Object Lock or versioning on the evidence bucket.
- Publishing events written before migration 0006.

## Phase 12 — LangChain and CrewAI

Done in this revision:

- `agentshield_sdk.tools`: `ToolSpec` and `invoke()`, a framework-neutral path that authorizes and executes through the gateway and turns allow, deny, approval, and errors into JSON the model can read. A fixed resource cannot be changed by the model.
- Optional waiting for approval: a held call polls until a person approves, rejects, or the request expires, up to `approval_timeout`.
- `GatewayTool` for LangChain and LangGraph, sync and async. `GatewayCrewTool` for CrewAI, with an argument model built from the spec. Neither accepts a local function.
- A CI job that installs both frameworks and fails if their tests skip.

Still out of scope:

- TypeScript wrappers for LangChain.js and similar frameworks.
- Waiting for approval in the LangGraph node and MCP server, which still return at once.

## Phase 13a — Containers

Done in this revision:

- Multi-stage Dockerfiles for the gateway, event relay, control plane, dashboard, and intelligence engine, on digest-pinned bases, running as non-root with health checks. Go images are about 22 MB on distroless.
- `docker compose --profile app` runs the whole stack with read-only filesystems, no new privileges, and all capabilities dropped. Without the profile, Compose still starts only the data services.
- `gateway healthcheck` and `event-relay healthcheck` subcommands for images without a shell.
- A CI job that builds every image, starts the stack, waits for readiness, checks users and read-only filesystems, bootstraps an owner, and signs in.
- Chainguard MinIO images pinned by digest. Node 22 in CI and `.nvmrc`, since Node 20 is past end of life.

Still out of scope (Phase 13b and 13c):

- Prometheus metrics and Grafana dashboards. Done in Phase 13b.
- Benchmarks. Done in Phase 13b.
- Kubernetes manifests.
- Publishing images to a registry, and signing them.

## Phase 13b — Metrics and benchmarks

Done in this revision:

- Prometheus metrics from the gateway, event relay, control plane, and intelligence engine. Each is on its own port, never the API port. No metric carries an organization, agent, or resource, and every label comes from a fixed set.
- Prometheus and Grafana in the Compose `observability` profile, with a provisioned dashboard and eight alert rules.
- Go benchmarks for policy evaluation, signature verification, and in-memory authorization. An analyzer benchmark, and a recorded baseline in `benchmarks/README.md`.

Still out of scope (Phase 13c and later):

- Kubernetes manifests. Done in Phase 13c.
- Publishing images to a registry, and signing them. Done in Phase 13c.
- OpenTelemetry tracing, log shipping, and an Alertmanager.

## Phase 13c — Kubernetes and signed images

Done in this revision:

- Kustomize manifests in `infrastructure/kubernetes`:
  - a base
  - a dev overlay that runs the whole stack on a local cluster
  - a production overlay with published images, two replicas, disruption budgets, and an ingress
- The namespace enforces the restricted Pod Security Standard. A default-deny NetworkPolicy, with per-service rules on top, isolates every service. Every service connects as `agentshield_app`.
- A release workflow publishes multi-architecture images to GitHub Container Registry with an SBOM and provenance on each version tag. It signs them with cosign keyless signing.
- A CI job deploys the dev overlay to a kind cluster and signs in.

Still out of scope:

- A Helm chart, autoscaling, and operators for the data stores.
- Admission-time signature enforcement, which is the operator's policy controller.
- Dependency and image vulnerability scanning.
