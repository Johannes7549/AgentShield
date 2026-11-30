package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
	"github.com/nats-io/nats.go/jetstream"
)

// EvidenceConsumer is the durable consumer that writes evidence bundles.
const EvidenceConsumer = "evidence"

// EvidenceEventTypes are the events worth a bundle: content the analyzer
// flagged, and tool runs that failed after dispatch.
var EvidenceEventTypes = []string{"content.flagged", "tool.failed"}

// Bundle is the investigation record stored for one event. Every field is
// copied from rows that were already redacted when they were written.
type Bundle struct {
	SchemaVersion int             `json:"schema_version"`
	CollectedAt   time.Time       `json:"collected_at"`
	Event         Event           `json:"event"`
	Invocation    json.RawMessage `json:"invocation,omitempty"`
	Decision      json.RawMessage `json:"decision,omitempty"`
	Execution     json.RawMessage `json:"execution,omitempty"`
	Alerts        json.RawMessage `json:"alerts,omitempty"`
}

// ObjectStore writes one object. Tests use a fake.
type ObjectStore interface {
	Bucket() string
	Put(ctx context.Context, key string, body []byte, sha string) error
}

type MinioStore struct {
	Client *minio.Client
	Name   string
}

func (m *MinioStore) Bucket() string { return m.Name }

func (m *MinioStore) Put(ctx context.Context, key string, body []byte, sha string) error {
	_, err := m.Client.PutObject(ctx, m.Name, key, bytes.NewReader(body), int64(len(body)), minio.PutObjectOptions{
		ContentType:  "application/json",
		UserMetadata: map[string]string{"sha256": sha},
	})
	return err
}

// EvidenceWriter consumes the stream and stores bundles.
type EvidenceWriter struct {
	Pool    *pgxpool.Pool
	Objects ObjectStore
	Log     *slog.Logger
	Now     func() time.Time
	// OnResult, when set, receives written, duplicate, dropped, or retry.
	OnResult func(result string)
}

// EnsureEvidenceConsumer creates the durable consumer. Explicit acks and a
// bounded redelivery count mean a bundle that keeps failing stops retrying
// and is reported, rather than looping forever.
func EnsureEvidenceConsumer(ctx context.Context, stream jetstream.Stream) (jetstream.Consumer, error) {
	filters := make([]string, 0, len(EvidenceEventTypes))
	for _, eventType := range EvidenceEventTypes {
		filters = append(filters, SubjectPrefix+".*."+eventType)
	}
	return stream.CreateOrUpdateConsumer(ctx, jetstream.ConsumerConfig{
		Durable:        EvidenceConsumer,
		Description:    "Stores investigation bundles in object storage",
		FilterSubjects: filters,
		AckPolicy:      jetstream.AckExplicitPolicy,
		AckWait:        30 * time.Second,
		MaxDeliver:     8,
		DeliverPolicy:  jetstream.DeliverAllPolicy,
	})
}

// Handle stores the bundle for one message. It is idempotent: an event that
// already has an evidence row is acknowledged without writing again.
func (w *EvidenceWriter) Handle(ctx context.Context, data []byte) error {
	var event Event
	if err := json.Unmarshal(data, &event); err != nil || event.ID == "" || event.OrganizationID == "" {
		return errPermanent
	}
	tx, err := w.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.organization_id', $1, true)`, event.OrganizationID); err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM evidence_objects WHERE event_id = $1)`, event.ID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		w.result("duplicate")
		return nil
	}
	bundle := Bundle{SchemaVersion: 1, CollectedAt: w.now().UTC().Truncate(time.Millisecond), Event: event}
	if event.ExecutionID != nil {
		if err := collect(ctx, tx, event.OrganizationID, *event.ExecutionID, &bundle); err != nil {
			return err
		}
	}
	body, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return errPermanent
	}
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])
	key := ObjectKey(event)
	// Write the object first. If the row insert fails, a redelivery writes
	// the same key again, so storage never holds an object without a record
	// for long, and a record never points at nothing.
	if err := w.Objects.Put(ctx, key, body, sha); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO evidence_objects (organization_id, event_id, execution_id, event_type, bucket, object_key, sha256, size_bytes)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (event_id) DO NOTHING`,
		event.OrganizationID, event.ID, event.ExecutionID, event.EventType, w.Objects.Bucket(), key, sha, len(body)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	w.result("written")
	return nil
}

func (w *EvidenceWriter) result(result string) {
	if w.OnResult != nil {
		w.OnResult(result)
	}
}

// ObjectKey is <organization>/<yyyy>/<mm>/<dd>/<event id>.json. The
// organization prefix is also enforced by a check constraint.
func ObjectKey(event Event) string {
	return event.OrganizationID + "/" + event.OccurredAt.UTC().Format("2006/01/02") + "/" + event.ID + ".json"
}

func collect(ctx context.Context, tx pgx.Tx, organizationID string, executionID string, bundle *Bundle) error {
	queries := []struct {
		target *json.RawMessage
		sql    string
	}{
		{&bundle.Invocation, `
			SELECT jsonb_build_object('tool_name', tool_name, 'operation', operation, 'resource', resource,
			       'arguments_redacted', arguments_redacted, 'arguments_hash', arguments_hash,
			       'idempotency_key', idempotency_key, 'requested_at', requested_at)
			FROM tool_invocations WHERE organization_id = $1 AND execution_id = $2 LIMIT 1`},
		{&bundle.Decision, `
			SELECT jsonb_build_object('decision_id', d.id, 'outcome', d.outcome, 'explanation', d.explanation,
			       'risk_level', d.risk_level, 'policy_version_id', d.policy_version_id, 'decided_at', d.decided_at)
			FROM authorization_decisions d
			JOIN tool_invocations ti ON ti.id = d.tool_invocation_id AND ti.organization_id = d.organization_id
			WHERE d.organization_id = $1 AND ti.execution_id = $2 LIMIT 1`},
		{&bundle.Execution, `
			SELECT jsonb_build_object('status', status, 'started_at', started_at, 'ended_at', ended_at, 'metadata', metadata)
			FROM executions WHERE organization_id = $1 AND id = $2`},
		{&bundle.Alerts, `
			SELECT coalesce(jsonb_agg(jsonb_build_object('id', id, 'rule_id', rule_id, 'severity', severity,
			       'summary', summary, 'status', status, 'evidence', evidence) ORDER BY rule_id), '[]'::jsonb)
			FROM anomaly_alerts WHERE organization_id = $1 AND evidence->>'execution_id' = $2::text`},
	}
	for _, query := range queries {
		var raw []byte
		err := tx.QueryRow(ctx, query.sql, organizationID, executionID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		*query.target = raw
	}
	return nil
}

var errPermanent = errors.New("message cannot be processed")

// Run fetches from the durable consumer until ctx ends. A failure is
// retried with a delay. A malformed message is terminated.
func (w *EvidenceWriter) Run(ctx context.Context, consumer jetstream.Consumer) error {
	consumeContext, err := consumer.Consume(func(message jetstream.Msg) {
		handleCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		err := w.Handle(handleCtx, message.Data())
		switch {
		case err == nil:
			_ = message.Ack()
		case errors.Is(err, errPermanent):
			w.logger().Warn("evidence message dropped", "subject", message.Subject())
			w.result("dropped")
			_ = message.Term()
		default:
			w.logger().Warn("evidence write failed, will retry", "subject", message.Subject(), "error", err.Error())
			w.result("retry")
			_ = message.NakWithDelay(5 * time.Second)
		}
	})
	if err != nil {
		return err
	}
	<-ctx.Done()
	consumeContext.Stop()
	return nil
}

func (w *EvidenceWriter) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *EvidenceWriter) logger() *slog.Logger {
	if w.Log != nil {
		return w.Log
	}
	return slog.Default()
}
