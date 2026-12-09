package authz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// Check is one step a request went through. The journey of a request is the
// ordered list of its checks. A step that was never reached is absent.
type Check struct {
	Step   string `json:"step"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Check statuses.
const (
	CheckPassed = "passed"
	CheckFailed = "failed"
	CheckHeld   = "held"
)

// Steps, in the order the gateway runs them.
const (
	StepHeaders      = "headers"
	StepAgent        = "agent"
	StepFreshness    = "freshness"
	StepSignature    = "signature"
	StepReplay       = "replay"
	StepFormat       = "request_format"
	StepRateLimit    = "rate_limit"
	StepIdentity     = "identity_match"
	StepAgentStatus  = "agent_status"
	StepPolicy       = "policy"
	StepDecision     = "decision"
	StepIdempotency  = "idempotency"
	StepApproval     = "approval"
	StepAdapter      = "adapter"
	StepArguments    = "arguments"
	StepValidation   = "validation"
	StepCircuit      = "circuit"
	StepTool         = "tool"
	StepContentScan  = "content_scan"
	StepAtMostOnce   = "at_most_once"
	StepPolicyLoaded = "policy_load"
)

// Event types written for requests that did not reach a decision or an
// execution.
const (
	// EventRequestRejected is a request refused before the agent was
	// authenticated, or one the rate limiter refused.
	EventRequestRejected = "request.rejected"
	// EventExecuteRefused is an authenticated execute that was refused.
	EventExecuteRefused = "execute.refused"
)

// Rejection is the internal record of a refused request. The caller only sees
// the generic error; the reason here is for the organization's operators.
// The request body is never stored: it was not verified. Only its hash is.
type Rejection struct {
	Kind           string
	OrganizationID string
	AgentID        string
	ExecutionID    string
	DecisionID     string
	Endpoint       string
	Reason         string
	Status         int
	Code           string
	BodySHA256     string
	RemoteAddr     string
	Checks         []Check
	OccurredAt     time.Time
}

// Journal records refused requests in the audit chain. A nil Journal records
// nothing.
type Journal interface {
	Reject(ctx context.Context, rejection Rejection) error
}

// trail collects what is known about one request while it is checked.
type trail struct {
	endpoint   string
	principal  Principal
	checks     []Check
	reason     string
	execution  string
	decisionID string
}

func (t *trail) pass(step string, detail string) {
	t.checks = append(t.checks, Check{Step: step, Status: CheckPassed, Detail: detail})
}

func (t *trail) fail(step string, reason string, detail string) {
	t.checks = append(t.checks, Check{Step: step, Status: CheckFailed, Detail: detail})
	if t.reason == "" {
		t.reason = reason
	}
}

func (t *trail) copyChecks() []Check {
	out := make([]Check, len(t.checks))
	copy(out, t.checks)
	return out
}

// RejectionsPerMinute caps how many refused requests one agent can write to
// the audit chain in a minute, so a flood of bad requests cannot fill it.
// Refusals above the cap are still refused and logged, not stored.
const RejectionsPerMinute = 30

type rejectGate struct {
	mu      sync.Mutex
	windows map[string]gateWindow
}

type gateWindow struct {
	start time.Time
	count int
}

func (g *rejectGate) allow(agentID string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.windows == nil {
		g.windows = map[string]gateWindow{}
	}
	window := g.windows[agentID]
	if now.Sub(window.start) >= time.Minute {
		window = gateWindow{start: now}
	}
	if window.count >= RejectionsPerMinute {
		g.windows[agentID] = window
		return false
	}
	window.count++
	g.windows[agentID] = window
	if len(g.windows) > 10000 {
		for id, w := range g.windows {
			if now.Sub(w.start) >= time.Minute {
				delete(g.windows, id)
			}
		}
	}
	return true
}

// journal writes a refused request when the agent is known. A request whose
// agent id does not resolve has no organization to file it under, so it is
// only logged. Server errors are not refusals and are not recorded.
func (s *Service) journal(ctx context.Context, kind string, headers Headers, body []byte, t *trail, err error) {
	var failure *Failure
	if !errors.As(err, &failure) || failure.Status >= http.StatusInternalServerError {
		return
	}
	reason := t.reason
	if reason == "" {
		reason = failure.Code
	}
	if t.principal.OrganizationID == "" {
		slog.Warn("request refused", "endpoint", t.endpoint, "reason", reason, "status", failure.Status, "remote", headers.RemoteAddr)
		return
	}
	if s.Journal == nil {
		return
	}
	now := s.now().UTC()
	if !s.gate.allow(t.principal.AgentID, now) {
		slog.Warn("refusal not recorded: per-agent cap reached", "endpoint", t.endpoint, "reason", reason)
		return
	}
	sum := sha256.Sum256(body)
	rejection := Rejection{
		Kind:           kind,
		OrganizationID: t.principal.OrganizationID,
		AgentID:        t.principal.AgentID,
		ExecutionID:    t.execution,
		DecisionID:     t.decisionID,
		Endpoint:       t.endpoint,
		Reason:         reason,
		Status:         failure.Status,
		Code:           failure.Code,
		BodySHA256:     hex.EncodeToString(sum[:]),
		RemoteAddr:     headers.RemoteAddr,
		Checks:         t.copyChecks(),
		OccurredAt:     now,
	}
	// The refusal is recorded even when the caller has gone away.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := s.Journal.Reject(writeCtx, rejection); err != nil {
		slog.Error("refusal not recorded", "endpoint", t.endpoint, "reason", reason, "error", err.Error())
	}
}
