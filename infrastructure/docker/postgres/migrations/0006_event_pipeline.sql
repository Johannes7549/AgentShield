-- Event pipeline: a transactional outbox for NATS, evidence bundles in object
-- storage, and per-minute reliability metrics.
--
-- Every writer already appends to security_events inside its own
-- transaction. A trigger copies the event id into event_outbox in that same
-- transaction, so an event is queued exactly when it commits and never when
-- it rolls back. The relay publishes queued events and then deletes them.

CREATE TABLE IF NOT EXISTS event_outbox (
  event_id uuid PRIMARY KEY,
  organization_id uuid NOT NULL,
  queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  attempts integer NOT NULL DEFAULT 0,
  CONSTRAINT event_outbox_event_fk
    FOREIGN KEY (event_id, organization_id)
    REFERENCES security_events (id, organization_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS event_outbox_queued_idx ON event_outbox (queued_at);

COMMENT ON TABLE event_outbox IS
  'Committed security events not yet published to NATS. Rows are deleted after the stream acknowledges them.';

-- Only the trigger and the relay functions touch the outbox.
REVOKE ALL ON event_outbox FROM agentshield_app;

CREATE OR REPLACE FUNCTION agentshield_queue_event()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  INSERT INTO event_outbox (event_id, organization_id) VALUES (NEW.id, NEW.organization_id);
  RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS security_events_queue ON security_events;
CREATE TRIGGER security_events_queue
  AFTER INSERT ON security_events
  FOR EACH ROW EXECUTE FUNCTION agentshield_queue_event();

-- Claims up to p_limit queued events, oldest first, with the audit hash of
-- each. The rows stay locked until the caller's transaction ends, so two
-- relays never publish the same batch at once. Call it inside a transaction
-- and call agentshield_ack_events before committing.
CREATE OR REPLACE FUNCTION agentshield_claim_events(p_limit integer)
RETURNS TABLE (
  event_id uuid,
  organization_id uuid,
  agent_id uuid,
  execution_id uuid,
  event_type text,
  payload_redacted jsonb,
  occurred_at timestamptz,
  event_hash text,
  attempts integer
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN QUERY
  WITH claimed AS (
    SELECT o.event_id, o.attempts
    FROM event_outbox o
    ORDER BY o.queued_at, o.event_id
    LIMIT greatest(1, least(p_limit, 500))
    FOR UPDATE SKIP LOCKED
  ), counted AS (
    UPDATE event_outbox o SET attempts = o.attempts + 1
    FROM claimed c WHERE o.event_id = c.event_id
    RETURNING o.event_id, o.attempts
  )
  SELECT e.id, e.organization_id, e.agent_id, e.execution_id, e.event_type, e.payload_redacted,
         e.occurred_at, a.event_hash, c.attempts
  FROM counted c
  JOIN security_events e ON e.id = c.event_id
  LEFT JOIN audit_chain a ON a.event_id = e.id
  ORDER BY e.occurred_at, e.id;
END;
$$;

CREATE OR REPLACE FUNCTION agentshield_ack_events(p_event_ids uuid[])
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  removed integer;
BEGIN
  DELETE FROM event_outbox WHERE event_id = ANY (p_event_ids);
  GET DIAGNOSTICS removed = ROW_COUNT;
  RETURN removed;
END;
$$;

-- Readiness reports how far behind the relay is, without reading the table.
CREATE OR REPLACE FUNCTION agentshield_event_backlog()
RETURNS TABLE (queued bigint, oldest timestamptz)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT count(*), min(queued_at) FROM event_outbox;
$$;

REVOKE ALL ON FUNCTION agentshield_event_backlog() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agentshield_event_backlog() TO agentshield_app;

REVOKE ALL ON FUNCTION agentshield_claim_events(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION agentshield_ack_events(uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agentshield_claim_events(integer) TO agentshield_app;
GRANT EXECUTE ON FUNCTION agentshield_ack_events(uuid[]) TO agentshield_app;

-- Evidence bundles live in object storage. This row is the pointer and the
-- integrity record: a reader recomputes the SHA-256 and compares.
CREATE TABLE IF NOT EXISTS evidence_objects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE RESTRICT,
  event_id uuid NOT NULL UNIQUE,
  execution_id uuid,
  event_type text NOT NULL,
  bucket text NOT NULL,
  object_key text NOT NULL,
  sha256 text NOT NULL,
  size_bytes integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT evidence_objects_event_fk
    FOREIGN KEY (event_id, organization_id)
    REFERENCES security_events (id, organization_id) ON DELETE RESTRICT,
  CONSTRAINT evidence_objects_sha256_ck CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  CONSTRAINT evidence_objects_size_ck CHECK (size_bytes > 0),
  CONSTRAINT evidence_objects_key_ck CHECK (object_key LIKE organization_id::text || '/%')
);

CREATE INDEX IF NOT EXISTS evidence_objects_execution_idx ON evidence_objects (organization_id, execution_id);

ALTER TABLE evidence_objects ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS evidence_objects_org ON evidence_objects;
CREATE POLICY evidence_objects_org ON evidence_objects
  USING (organization_id = agentshield_current_organization())
  WITH CHECK (organization_id = agentshield_current_organization());
GRANT SELECT, INSERT ON evidence_objects TO agentshield_app;

-- Reliability metrics: one row per organization, agent, tool, metric, and
-- minute. The unique index makes recomputing a window a no-op.
CREATE UNIQUE INDEX IF NOT EXISTS reliability_metrics_window_uq ON reliability_metrics (
  organization_id,
  coalesce(agent_id, '00000000-0000-0000-0000-000000000000'::uuid),
  metric_name,
  window_start,
  labels
);

CREATE TABLE IF NOT EXISTS reliability_cursor (
  name text PRIMARY KEY,
  computed_until timestamptz NOT NULL
);
REVOKE ALL ON reliability_cursor FROM agentshield_app;

-- Computes every whole minute from the cursor up to p_until, from executions
-- that finished in it. Returns the number of rows written. Safe to repeat.
CREATE OR REPLACE FUNCTION agentshield_compute_reliability(p_until timestamptz)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  start_at timestamptz;
  end_at timestamptz := date_trunc('minute', p_until);
  written integer := 0;
  added integer;
BEGIN
  SELECT computed_until INTO start_at FROM reliability_cursor WHERE name = 'executions' FOR UPDATE;
  IF start_at IS NULL THEN
    -- First run: start an hour back rather than at the beginning of time.
    start_at := end_at - interval '1 hour';
    INSERT INTO reliability_cursor (name, computed_until) VALUES ('executions', start_at);
  END IF;
  IF end_at <= start_at THEN
    RETURN 0;
  END IF;

  WITH finished AS (
    SELECT x.organization_id, x.agent_id, ti.tool_name, x.status,
           date_trunc('minute', x.ended_at) AS window_start,
           CASE WHEN x.metadata ? 'dispatched_at'
                THEN extract(epoch FROM (x.ended_at - (x.metadata->>'dispatched_at')::timestamptz)) * 1000
           END AS latency_ms,
           x.metadata->>'failure' AS failure
    FROM executions x
    JOIN tool_invocations ti ON ti.execution_id = x.id AND ti.organization_id = x.organization_id
    WHERE x.status IN ('completed', 'failed')
      AND x.ended_at >= start_at AND x.ended_at < end_at
  ), rows AS (
    SELECT organization_id, agent_id, 'tool_calls_completed' AS metric_name, count(*)::double precision AS value,
           window_start, jsonb_build_object('tool_name', tool_name) AS labels
    FROM finished WHERE status = 'completed'
    GROUP BY organization_id, agent_id, tool_name, window_start
    UNION ALL
    SELECT organization_id, agent_id, 'tool_calls_failed', count(*),
           window_start, jsonb_build_object('tool_name', tool_name, 'failure', coalesce(failure, 'adapter_error'))
    FROM finished WHERE status = 'failed'
    GROUP BY organization_id, agent_id, tool_name, failure, window_start
    UNION ALL
    SELECT organization_id, agent_id, 'tool_latency_ms_avg', greatest(avg(latency_ms), 0),
           window_start, jsonb_build_object('tool_name', tool_name)
    FROM finished WHERE status = 'completed' AND latency_ms IS NOT NULL
    GROUP BY organization_id, agent_id, tool_name, window_start
    UNION ALL
    SELECT organization_id, agent_id, 'tool_latency_ms_max', greatest(max(latency_ms), 0),
           window_start, jsonb_build_object('tool_name', tool_name)
    FROM finished WHERE status = 'completed' AND latency_ms IS NOT NULL
    GROUP BY organization_id, agent_id, tool_name, window_start
  )
  INSERT INTO reliability_metrics (organization_id, agent_id, metric_name, metric_value, window_start, window_end, labels)
  SELECT organization_id, agent_id, metric_name, value, window_start, window_start + interval '1 minute', labels
  FROM rows
  ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS added = ROW_COUNT;
  written := written + added;

  UPDATE reliability_cursor SET computed_until = end_at WHERE name = 'executions';
  RETURN written;
END;
$$;

REVOKE ALL ON FUNCTION agentshield_compute_reliability(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agentshield_compute_reliability(timestamptz) TO agentshield_app;

INSERT INTO schema_migrations (version) VALUES ('0006_event_pipeline')
ON CONFLICT (version) DO NOTHING;
