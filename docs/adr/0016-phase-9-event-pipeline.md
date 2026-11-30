# ADR 0016: Phase 9 event pipeline

- Status: Accepted
- Date: 2026-11-30

## Context

Every decision, execution, approval, and member change appends a row to `security_events` inside the transaction that made the change, and links it into the audit hash chain. NATS ran in Compose with nothing publishing to it. The MinIO evidence bucket existed with nothing writing to it. `reliability_metrics` was in the schema and empty.

Publishing straight from the gateway or control plane after commit would lose an event whenever the process died between commit and publish, and publishing before commit would announce changes that then rolled back.

## Decision

**Transactional outbox.** An `AFTER INSERT` trigger on `security_events` writes the event id to `event_outbox` in the same transaction. No writer had to change. A rolled-back change leaves no outbox row.

**One relay process.** `runtime/gateway/cmd/event-relay`:

1. Claims up to `RELAY_BATCH` outbox rows with `FOR UPDATE SKIP LOCKED`, oldest first.
2. Publishes each event to JetStream stream `AGENTSHIELD_EVENTS` on `agentshield.events.<organization>.<event type>`, with `Nats-Msg-Id` set to the event id.
3. Deletes only the rows the stream acknowledged, and commits.

A crash at any point republishes. The stream's ten-minute duplicate window drops the copy. A publish failure stops the batch, so events from one relay keep their order. The stream keeps seven days.

**Evidence bundles.** A durable consumer on `content.flagged` and `tool.failed` writes a JSON bundle to object storage at `<organization>/<yyyy>/<mm>/<dd>/<event id>.json`. The bundle holds the event, invocation, decision, execution, and alerts, all copied from rows that were already redacted when they were written. The bundle's SHA-256, size, and key go in `evidence_objects`. The object is written before the row, and an event that already has a row is acknowledged without writing again. A malformed message is terminated, and other failures retry up to eight deliveries.

**Verified reads.** `GET /api/v1/evidence/{id}` recomputes the SHA-256 of the stored object and refuses it with 409 when it does not match the record. Every read appends `evidence.viewed` or `evidence.integrity_failed`, which the relay then publishes like any other event.

**Reliability metrics from the source of truth.** Metrics are not counted from the stream, where redelivery would double-count. `agentshield_compute_reliability` aggregates finished `executions` per organization, agent, tool, and minute. It writes `tool_calls_completed`, `tool_calls_failed` (labelled by failure kind), `tool_latency_ms_avg`, and `tool_latency_ms_max`. A unique index makes recomputing a minute a no-op. The relay runs it every 30 seconds for minutes that ended more than two minutes ago, so late commits are included. Latency runs from `dispatched_at` to `ended_at`, and completion now keeps `dispatched_at` in the execution metadata.

**Least privilege.** The relay's cross-organization work is in `SECURITY DEFINER` functions: claim, acknowledge, backlog, and compute. It therefore runs as `agentshield_app`, and that role has no direct access to `event_outbox` or `reliability_cursor`.

**Production.** The relay requires the app role, `tls://` for a non-loopback NATS, and TLS for a non-loopback MinIO. Readiness is 503 when PostgreSQL or NATS is unreachable, or when the oldest queued event has waited over a minute.

## Consequences

- Subscribers, including a future intelligence consumer, get every committed event exactly once in effect, and never an uncommitted one. Ordering is per relay. Two relays may interleave.
- Events written before migration 0006 are not in the outbox and are not published.
- Evidence survives edits to the database row and detects edits to the object. It does not prevent deletion. Object Lock or bucket versioning would, and is an operator choice.
- The gateway's hot path is unchanged. A stopped relay only grows the outbox, which readiness reports.

## Alternatives

- **Publishing from the gateway and control plane after commit** was rejected, because a crash between the two loses the event.
- **Polling `security_events` by time** was rejected. A transaction that commits late with an earlier timestamp would be skipped.
- **Counting metrics from the stream** was rejected, because at-least-once delivery would need its own deduplication. Executions already hold the exact answer.
- **Logical replication into NATS** was rejected. It needs superuser setup and a connector to run.
