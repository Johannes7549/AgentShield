package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/agentshield/agentshield/runtime/gateway/internal/authz"
	"github.com/agentshield/agentshield/runtime/gateway/internal/idgen"
	"github.com/agentshield/agentshield/runtime/gateway/internal/limits"
)

func TestRejectAppendsToTheChainAndOpensIncidents(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		url = "postgres://agentshield:agentshield@127.0.0.1:5432/agentshield?sslmode=disable"
	}
	if !strings.Contains(url, "127.0.0.1") && !strings.Contains(url, "localhost") {
		t.Skip("refusing a non-local database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := Open(ctx, url)
	if err != nil {
		t.Skip(err)
	}
	defer pool.Close()
	pingCtx, pingCancel := context.WithTimeout(context.Background(), time.Second)
	err = pool.Ping(pingCtx)
	pingCancel()
	if err != nil {
		t.Skip("postgres is not available")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	orgID, _ := idgen.New()
	agentID, _ := idgen.New()
	if _, err := tx.Exec(ctx, `INSERT INTO organizations (id, name, slug) VALUES ($1, 'Rejections', $2)`, orgID, "rj-"+orgID[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agents (id, organization_id, name, framework) VALUES ($1, $2, 'sample', 'python')`, agentID, orgID); err != nil {
		t.Fatal(err)
	}
	journal := Decisions{DB: New(tx)}
	base := authz.Rejection{
		Kind: authz.EventRequestRejected, OrganizationID: orgID, AgentID: agentID,
		Endpoint: "authorize", Status: 401, Code: "unauthenticated",
		BodySHA256: strings.Repeat("ab", 32), RemoteAddr: "203.0.113.7",
		Checks: []authz.Check{
			{Step: authz.StepSignature, Status: authz.CheckPassed},
			{Step: authz.StepReplay, Status: authz.CheckFailed, Detail: "used once already"},
		},
		OccurredAt: time.Now(),
	}
	replay := base
	replay.Reason = "replay"
	if err := journal.Reject(ctx, replay); err != nil {
		t.Fatal(err)
	}
	var eventType, reason, remote, step string
	if err := tx.QueryRow(ctx, `
		SELECT event_type, payload_redacted->>'reason', payload_redacted->>'remote_addr',
		       payload_redacted->'checks'->1->>'step'
		FROM security_events WHERE organization_id = $1`, orgID).Scan(&eventType, &reason, &remote, &step); err != nil {
		t.Fatal(err)
	}
	if eventType != authz.EventRequestRejected || reason != "replay" || remote != "203.0.113.7" || step != authz.StepReplay {
		t.Fatalf("event = %s %s %s %s", eventType, reason, remote, step)
	}
	var links int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_chain WHERE organization_id = $1`, orgID).Scan(&links); err != nil || links != 1 {
		t.Fatalf("audit links = %d err = %v", links, err)
	}
	countIncidents := func(rule string) int {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM security_incidents WHERE organization_id = $1 AND detection_reason = $2`, orgID, rule).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if countIncidents("replay_detected") != 1 {
		t.Fatal("the first replay did not open an incident")
	}
	bad := base
	bad.Reason = "bad_signature"
	for i := 1; i < limits.RejectBurst; i++ {
		if err := journal.Reject(ctx, bad); err != nil {
			t.Fatal(err)
		}
	}
	if countIncidents("replay_detected") != 1 {
		t.Fatal("non-replay refusals opened replay incidents")
	}
	if countIncidents("rejection_burst") != 1 {
		t.Fatal("the refusal burst did not open an incident")
	}
	refused := base
	refused.Kind = authz.EventExecuteRefused
	refused.Reason = "arguments_mismatch"
	refused.ExecutionID = "99999999-9999-4999-8999-999999999999"
	if err := journal.Reject(ctx, refused); err != nil {
		t.Fatalf("an unknown execution id must not break the record: %v", err)
	}
}
