// Package relay moves committed security events out of PostgreSQL.
//
// The publisher drains the transactional outbox into a NATS JetStream stream.
// The evidence writer consumes that stream and stores investigation bundles
// in object storage. The metrics job computes per-minute reliability rows
// from executions. None of them changes an authorization decision.
package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

const (
	StreamName      = "AGENTSHIELD_EVENTS"
	SubjectPrefix   = "agentshield.events"
	StreamMaxAge    = 7 * 24 * time.Hour
	DuplicateWindow = 10 * time.Minute
)

// Event is the message published for each committed security event. The
// payload is the redacted copy already stored in PostgreSQL.
type Event struct {
	ID             string          `json:"id"`
	OrganizationID string          `json:"organization_id"`
	AgentID        *string         `json:"agent_id"`
	ExecutionID    *string         `json:"execution_id"`
	EventType      string          `json:"event_type"`
	OccurredAt     time.Time       `json:"occurred_at"`
	Payload        json.RawMessage `json:"payload"`
	AuditHash      *string         `json:"audit_hash"`
}

var subjectToken = regexp.MustCompile(`[^a-z0-9_.-]`)

// Subject is agentshield.events.<organization>.<event type>. Event types are
// dotted already (tool.executed), so a consumer can filter on
// agentshield.events.*.tool.> or on one organization.
func Subject(organizationID string, eventType string) string {
	clean := subjectToken.ReplaceAllString(strings.ToLower(eventType), "_")
	clean = strings.Trim(clean, ".")
	if clean == "" {
		clean = "unknown"
	}
	return SubjectPrefix + "." + organizationID + "." + clean
}

// EnsureStream creates or updates the event stream. The duplicate window lets
// JetStream drop a republished event after a relay crash.
func EnsureStream(ctx context.Context, js jetstream.JetStream) (jetstream.Stream, error) {
	return js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:        StreamName,
		Description: "Committed AgentShield security events, from the PostgreSQL outbox",
		Subjects:    []string{SubjectPrefix + ".>"},
		Storage:     jetstream.FileStorage,
		Retention:   jetstream.LimitsPolicy,
		MaxAge:      StreamMaxAge,
		Duplicates:  DuplicateWindow,
		Discard:     jetstream.DiscardOld,
	})
}

// Publisher drains event_outbox.
type Publisher struct {
	Pool      *pgxpool.Pool
	JetStream jetstream.JetStream
	Batch     int
	Log       *slog.Logger
	// OnDrain, when set, receives how many events each drain published and
	// whether it stopped on an error.
	OnDrain func(published int, failed bool)
}

// Drain publishes one batch. It returns how many events the stream accepted.
// Rows are deleted only for events the stream acknowledged, in the same
// transaction that claimed them, so a crash anywhere republishes rather than
// drops. JetStream's duplicate window turns a republish into a no-op.
func (p *Publisher) Drain(ctx context.Context) (int, error) {
	batch := p.Batch
	if batch <= 0 {
		batch = 100
	}
	tx, err := p.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `
		SELECT event_id::text, organization_id::text, agent_id::text, execution_id::text,
		       event_type, payload_redacted, occurred_at, event_hash
		FROM agentshield_claim_events($1)`, batch)
	if err != nil {
		return 0, err
	}
	events := []Event{}
	for rows.Next() {
		var event Event
		var payload []byte
		if err := rows.Scan(&event.ID, &event.OrganizationID, &event.AgentID, &event.ExecutionID,
			&event.EventType, &payload, &event.OccurredAt, &event.AuditHash); err != nil {
			rows.Close()
			return 0, err
		}
		event.Payload = payload
		event.OccurredAt = event.OccurredAt.UTC()
		events = append(events, event)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(events) == 0 {
		return 0, tx.Commit(ctx)
	}

	published := make([]string, 0, len(events))
	var firstErr error
	for _, event := range events {
		if err := p.publish(ctx, event); err != nil {
			// Keep order per relay: stop at the first failure. Later events
			// stay queued and go out on the next drain.
			firstErr = err
			break
		}
		published = append(published, event.ID)
	}
	if len(published) > 0 {
		if _, err := tx.Exec(ctx, `SELECT agentshield_ack_events($1::uuid[])`, published); err != nil {
			return 0, err
		}
	}
	// Commit also when nothing was acknowledged, so the attempt count is kept.
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	if firstErr != nil {
		return len(published), fmt.Errorf("publish: %w", firstErr)
	}
	return len(published), nil
}

func (p *Publisher) publish(ctx context.Context, event Event) error {
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	message := nats.NewMsg(Subject(event.OrganizationID, event.EventType))
	message.Data = body
	message.Header.Set(nats.MsgIdHdr, event.ID)
	message.Header.Set("AgentShield-Event-Type", event.EventType)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err = p.JetStream.PublishMsg(ctx, message)
	return err
}

// Run drains until ctx ends. It sleeps when the outbox is empty and backs
// off after an error.
func (p *Publisher) Run(ctx context.Context, idle time.Duration) {
	if idle <= 0 {
		idle = 500 * time.Millisecond
	}
	backoff := idle
	for {
		count, err := p.Drain(ctx)
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return
		}
		if p.OnDrain != nil {
			p.OnDrain(count, err != nil)
		}
		wait := time.Duration(0)
		switch {
		case err != nil:
			p.logger().Warn("outbox drain failed", "error", err.Error(), "published", count)
			wait = backoff
			backoff = min(backoff*2, 30*time.Second)
		case count == 0:
			wait = idle
			backoff = idle
		default:
			backoff = idle
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}
}

// Backlog is the number of queued events and the age of the oldest one.
// Readiness reports both.
func Backlog(ctx context.Context, pool *pgxpool.Pool) (int64, time.Duration, error) {
	var count int64
	var oldest *time.Time
	if err := pool.QueryRow(ctx, `SELECT queued, oldest FROM agentshield_event_backlog()`).Scan(&count, &oldest); err != nil {
		return 0, 0, err
	}
	if oldest == nil {
		return count, 0, nil
	}
	return count, time.Since(*oldest), nil
}

func (p *Publisher) logger() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}
