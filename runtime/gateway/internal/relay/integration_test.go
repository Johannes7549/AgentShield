package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/agentshield/agentshield/runtime/gateway/internal/idgen"
)

// These tests need the local PostgreSQL, NATS, and MinIO from docker compose.
// They skip when any of them is unreachable.

func localPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		url = "postgres://agentshield:agentshield@127.0.0.1:5432/agentshield?sslmode=disable"
	}
	if !strings.Contains(url, "127.0.0.1") && !strings.Contains(url, "localhost") {
		t.Skip("refusing a non-local database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Skip(err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Skip("postgres is not available")
	}
	if _, err := pool.Exec(ctx, `SELECT 1 FROM event_outbox LIMIT 0`); err != nil {
		pool.Close()
		t.Skip("migration 0006 is not applied")
	}
	t.Cleanup(pool.Close)
	return pool
}

func localJetStream(t *testing.T) jetstream.JetStream {
	t.Helper()
	connection, err := nats.Connect("nats://127.0.0.1:4222", nats.Timeout(2*time.Second))
	if err != nil {
		t.Skip("nats is not available")
	}
	t.Cleanup(connection.Close)
	js, err := jetstream.New(connection)
	if err != nil {
		t.Fatal(err)
	}
	return js
}

type fixture struct {
	pool         *pgxpool.Pool
	organization string
	agent        string
	execution    string
}

// newFixture commits an organization with one finished execution, its
// invocation and decision, and an alert. Cleanup removes all of it.
func newFixture(t *testing.T, pool *pgxpool.Pool, endedAgo time.Duration) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{pool: pool}
	var err error
	if f.organization, err = idgen.New(); err != nil {
		t.Fatal(err)
	}
	if f.agent, err = idgen.New(); err != nil {
		t.Fatal(err)
	}
	if f.execution, err = idgen.New(); err != nil {
		t.Fatal(err)
	}
	ended := time.Now().UTC().Add(-endedAgo)
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations (id, name, slug) VALUES ($1, 'Relay test', $2)`, []any{f.organization, "relay-" + f.organization[:8]}},
		{`INSERT INTO agents (id, organization_id, name, framework) VALUES ($1, $2, 'relay-agent', 'python')`, []any{f.agent, f.organization}},
		{`INSERT INTO executions (organization_id, id, agent_id, status, started_at, ended_at, metadata)
		  VALUES ($1, $2, $3, 'completed', $4, $5, jsonb_build_object('dispatched_at', $6::text, 'adapter', 'http.request', 'result', jsonb_build_object('status', 200)))`,
			[]any{f.organization, f.execution, f.agent, ended.Add(-time.Second), ended, ended.Add(-250 * time.Millisecond).Format(time.RFC3339Nano)}},
		{`INSERT INTO tool_invocations (organization_id, execution_id, agent_id, idempotency_key, tool_name, operation, resource, arguments_redacted, arguments_hash, requested_at)
		  VALUES ($1, $2, $3, $4, 'http.request', 'http.get', 'https://example.com/', '{"token":"[REDACTED]"}', $5, $6)`,
			[]any{f.organization, f.execution, f.agent, "relay-idem-" + f.execution[:8], strings.Repeat("a", 64), ended.Add(-time.Second)}},
		{`INSERT INTO authorization_decisions (organization_id, tool_invocation_id, agent_id, outcome, explanation, risk_level)
		  SELECT $1, id, $2, 'allow', '{"reason":"allowed"}', 'none' FROM tool_invocations WHERE execution_id = $3`,
			[]any{f.organization, f.agent, f.execution}},
		{`INSERT INTO anomaly_alerts (organization_id, agent_id, rule_id, severity, summary, evidence)
		  VALUES ($1, $2, 'PI001', 'high', 'override', jsonb_build_object('execution_id', $3::text))`,
			[]any{f.organization, f.agent, f.execution}},
	}
	for _, statement := range statements {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("fixture: %v", err)
		}
	}
	t.Cleanup(func() { f.cleanup(t) })
	return f
}

func (f *fixture) event(t *testing.T, eventType string, commit bool) string {
	t.Helper()
	ctx := context.Background()
	id, err := idgen.New()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO security_events (id, organization_id, agent_id, execution_id, event_type, payload_redacted, occurred_at)
		VALUES ($1, $2, $3, $4, $5, '{"rules":["PI001"]}', now())`, id, f.organization, f.agent, f.execution, eventType); err != nil {
		t.Fatal(err)
	}
	if commit {
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	} else {
		_ = tx.Rollback(ctx)
	}
	return id
}

func (f *fixture) cleanup(t *testing.T) {
	ctx := context.Background()
	statements := []string{
		`ALTER TABLE security_events DISABLE TRIGGER security_events_append_only`,
		`ALTER TABLE authorization_decisions DISABLE TRIGGER authorization_decisions_append_only`,
		`DELETE FROM evidence_objects WHERE organization_id = $1`,
		`DELETE FROM event_outbox WHERE organization_id = $1`,
		`DELETE FROM security_events WHERE organization_id = $1`,
		`DELETE FROM reliability_metrics WHERE organization_id = $1`,
		`DELETE FROM anomaly_alerts WHERE organization_id = $1`,
		`DELETE FROM authorization_decisions WHERE organization_id = $1`,
		`DELETE FROM tool_invocations WHERE organization_id = $1`,
		`DELETE FROM executions WHERE organization_id = $1`,
		`DELETE FROM agents WHERE organization_id = $1`,
		`DELETE FROM organizations WHERE id = $1`,
		`ALTER TABLE security_events ENABLE TRIGGER security_events_append_only`,
		`ALTER TABLE authorization_decisions ENABLE TRIGGER authorization_decisions_append_only`,
	}
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Errorf("cleanup: %v", err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range statements {
		args := []any{}
		if strings.Contains(statement, "$1") {
			args = append(args, f.organization)
		}
		if _, err := tx.Exec(ctx, statement, args...); err != nil {
			t.Errorf("cleanup %q: %v", statement, err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Errorf("cleanup commit: %v", err)
	}
}

func queued(t *testing.T, pool *pgxpool.Pool, eventID string) bool {
	t.Helper()
	var present bool
	if err := pool.QueryRow(context.Background(), `SELECT EXISTS (SELECT 1 FROM event_outbox WHERE event_id = $1)`, eventID).Scan(&present); err != nil {
		t.Fatal(err)
	}
	return present
}

func TestOutboxQueuesOnlyCommittedEventsAndPublishesOnce(t *testing.T) {
	pool := localPool(t)
	js := localJetStream(t)
	ctx := context.Background()
	stream, err := EnsureStream(ctx, js)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, pool, time.Minute)

	rolledBack := f.event(t, "tool.executed", false)
	if queued(t, pool, rolledBack) {
		t.Fatal("a rolled-back event reached the outbox")
	}
	committed := f.event(t, "tool.executed", true)
	if !queued(t, pool, committed) {
		t.Fatal("a committed event is not in the outbox")
	}

	publisher := &Publisher{Pool: pool, JetStream: js, Batch: 500}
	for i := 0; i < 20 && queued(t, pool, committed); i++ {
		if _, err := publisher.Drain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if queued(t, pool, committed) {
		t.Fatal("the event was not drained")
	}
	subject := Subject(f.organization, "tool.executed")
	message, err := stream.GetLastMsgForSubject(ctx, subject)
	if err != nil {
		t.Fatal(err)
	}
	var published Event
	if err := json.Unmarshal(message.Data, &published); err != nil {
		t.Fatal(err)
	}
	if published.ID != committed || published.OrganizationID != f.organization || published.EventType != "tool.executed" {
		t.Fatalf("published = %+v", published)
	}
	if message.Header.Get(nats.MsgIdHdr) != committed {
		t.Fatalf("msg id = %q", message.Header.Get(nats.MsgIdHdr))
	}

	// A relay that crashed after publishing but before deleting the row
	// publishes again. JetStream drops the copy.
	again := nats.NewMsg(subject)
	again.Data = message.Data
	again.Header.Set(nats.MsgIdHdr, committed)
	ack, err := js.PublishMsg(ctx, again)
	if err != nil {
		t.Fatal(err)
	}
	if !ack.Duplicate {
		t.Fatal("a republished event was stored twice")
	}
}

type memoryObjects struct {
	mu   sync.Mutex
	puts map[string][]byte
	shas map[string]string
}

func (m *memoryObjects) Bucket() string { return "test-bucket" }

func (m *memoryObjects) Put(_ context.Context, key string, body []byte, sha string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.puts[key] = append([]byte(nil), body...)
	m.shas[key] = sha
	return nil
}

func TestEvidenceBundleIsStoredOnceWithItsHash(t *testing.T) {
	pool := localPool(t)
	ctx := context.Background()
	f := newFixture(t, pool, time.Minute)
	eventID := f.event(t, "content.flagged", true)
	var occurred time.Time
	if err := pool.QueryRow(ctx, `SELECT occurred_at FROM security_events WHERE id = $1`, eventID).Scan(&occurred); err != nil {
		t.Fatal(err)
	}
	event := Event{ID: eventID, OrganizationID: f.organization, AgentID: &f.agent, ExecutionID: &f.execution, EventType: "content.flagged", OccurredAt: occurred, Payload: json.RawMessage(`{}`)}
	body, _ := json.Marshal(event)

	objects := &memoryObjects{puts: map[string][]byte{}, shas: map[string]string{}}
	writer := &EvidenceWriter{Pool: pool, Objects: objects}
	if err := writer.Handle(ctx, body); err != nil {
		t.Fatal(err)
	}
	key := ObjectKey(event)
	stored, ok := objects.puts[key]
	if !ok || !strings.HasPrefix(key, f.organization+"/") {
		t.Fatalf("objects = %v", objects.puts)
	}
	sum := sha256.Sum256(stored)
	var recordSHA, recordKey string
	var size int
	if err := pool.QueryRow(ctx, `SELECT sha256, object_key, size_bytes FROM evidence_objects WHERE event_id = $1`, eventID).Scan(&recordSHA, &recordKey, &size); err != nil {
		t.Fatal(err)
	}
	if recordSHA != hex.EncodeToString(sum[:]) || recordSHA != objects.shas[key] || recordKey != key || size != len(stored) {
		t.Fatalf("record sha=%s key=%s size=%d", recordSHA, recordKey, size)
	}

	var bundle struct {
		Invocation struct {
			ToolName          string         `json:"tool_name"`
			ArgumentsRedacted map[string]any `json:"arguments_redacted"`
		} `json:"invocation"`
		Decision  struct{ Outcome string } `json:"decision"`
		Execution struct{ Status string }  `json:"execution"`
		Alerts    []struct {
			RuleID string `json:"rule_id"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(stored, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Invocation.ToolName != "http.request" || bundle.Invocation.ArgumentsRedacted["token"] != "[REDACTED]" ||
		bundle.Decision.Outcome != "allow" || bundle.Execution.Status != "completed" || len(bundle.Alerts) != 1 || bundle.Alerts[0].RuleID != "PI001" {
		t.Fatalf("bundle = %s", stored)
	}

	// Redelivery writes nothing new.
	delete(objects.puts, key)
	if err := writer.Handle(ctx, body); err != nil {
		t.Fatal(err)
	}
	if len(objects.puts) != 0 {
		t.Fatal("a redelivered event was written again")
	}
	if err := writer.Handle(ctx, []byte("not json")); err != errPermanent {
		t.Fatalf("malformed message err = %v", err)
	}
}

func TestMinioStoreRoundTrip(t *testing.T) {
	client, err := minio.New("127.0.0.1:9000", &minio.Options{Creds: credentials.NewStaticV4("agentshield", "agentshield-dev-only", "")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	exists, err := client.BucketExists(ctx, "agentshield-evidence")
	if err != nil || !exists {
		t.Skip("minio is not available")
	}
	store := &MinioStore{Client: client, Name: "agentshield-evidence"}
	key := "relay-test/" + time.Now().UTC().Format("20060102T150405.000000000") + ".json"
	body := []byte(`{"test":true}`)
	sum := sha256.Sum256(body)
	if err := store.Put(ctx, key, body, hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = client.RemoveObject(context.Background(), "agentshield-evidence", key, minio.RemoveObjectOptions{})
	}()
	object, err := client.GetObject(ctx, "agentshield-evidence", key, minio.GetObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	read, err := io.ReadAll(object)
	if err != nil || !bytes.Equal(read, body) {
		t.Fatalf("read = %s err = %v", read, err)
	}
	info, err := object.Stat()
	if err != nil || info.UserMetadata["Sha256"] != hex.EncodeToString(sum[:]) || info.ContentType != "application/json" {
		t.Fatalf("info = %+v err = %v", info.UserMetadata, err)
	}
}

func TestReliabilityMetricsAreCountedOnce(t *testing.T) {
	pool := localPool(t)
	ctx := context.Background()
	// Fix the cursor before the fixture's minute, so this test owns the window.
	var previous *time.Time
	_ = pool.QueryRow(ctx, `SELECT computed_until FROM reliability_cursor WHERE name = 'executions'`).Scan(&previous)
	t.Cleanup(func() {
		if previous != nil {
			_, _ = pool.Exec(context.Background(), `UPDATE reliability_cursor SET computed_until = greatest(computed_until, $1) WHERE name = 'executions'`, *previous)
		}
	})
	f := newFixture(t, pool, 5*time.Minute)
	if _, err := pool.Exec(ctx, `
		INSERT INTO reliability_cursor (name, computed_until) VALUES ('executions', date_trunc('minute', now()) - interval '10 minutes')
		ON CONFLICT (name) DO UPDATE SET computed_until = EXCLUDED.computed_until`); err != nil {
		t.Fatal(err)
	}
	if _, err := ComputeMetrics(ctx, pool, time.Now()); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, `
		SELECT metric_name, metric_value FROM reliability_metrics
		WHERE organization_id = $1 ORDER BY metric_name`, f.organization)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for rows.Next() {
		var name string
		var value float64
		if err := rows.Scan(&name, &value); err != nil {
			t.Fatal(err)
		}
		got[name] = value
	}
	rows.Close()
	if got["tool_calls_completed"] != 1 || got["tool_latency_ms_max"] < 200 || got["tool_latency_ms_max"] > 300 || len(got) != 3 {
		t.Fatalf("metrics = %v", got)
	}

	// Recomputing the same window writes nothing.
	if _, err := pool.Exec(ctx, `UPDATE reliability_cursor SET computed_until = date_trunc('minute', now()) - interval '10 minutes' WHERE name = 'executions'`); err != nil {
		t.Fatal(err)
	}
	if _, err := ComputeMetrics(ctx, pool, time.Now()); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM reliability_metrics WHERE organization_id = $1`, f.organization).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("rows after recompute = %d", count)
	}
}
