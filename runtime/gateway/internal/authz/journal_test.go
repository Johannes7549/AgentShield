package authz

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/agentshield/agentshield/runtime/policy-engine"
)

type memJournal struct {
	rejections []Rejection
}

func (m *memJournal) Reject(_ context.Context, rejection Rejection) error {
	m.rejections = append(m.rejections, rejection)
	return nil
}

type missingDirectory struct{}

func (missingDirectory) Lookup(context.Context, string) (Principal, error) {
	return Principal{}, ErrNotFound
}

func allowEcho() memPolicies {
	return memPolicies{organization: &policy.Source{
		PolicyID: "org-policy", VersionID: "org-version", Version: 1,
		Document: policy.Document{Permissions: policy.Permissions{
			Allowed: []string{"sample.echo"}, Denied: []string{"database.export"}, ApprovalRequired: []string{"email.send"},
		}},
	}}
}

func lastStep(checks []Check) Check {
	if len(checks) == 0 {
		return Check{}
	}
	return checks[len(checks)-1]
}

func TestRefusedRequestsAreJournaledWithTheirReason(t *testing.T) {
	store := &memStore{}
	service, private, now := testService(t, allowEcho(), store)
	journal := &memJournal{}
	service.Journal = journal

	cases := []struct {
		name    string
		request func() ([]byte, Headers)
		reason  string
		step    string
	}{
		{"tampered body", func() ([]byte, Headers) {
			body, headers := signedRequest(t, private, now, testOrg, "sample.echo", "nonce-value-100001", "idempotency-key-101")
			return bytes.Replace(body, []byte("ticket-1"), []byte("ticket-2"), 1), headers
		}, "bad_signature", StepSignature},
		{"expired", func() ([]byte, Headers) {
			return signedRequest(t, private, now.Add(-10*time.Minute), testOrg, "sample.echo", "nonce-value-100002", "idempotency-key-102")
		}, "expired", StepFreshness},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(journal.rejections)
			body, headers := tc.request()
			headers.RemoteAddr = "203.0.113.7"
			_, err := service.Authorize(context.Background(), body, headers)
			var failure *Failure
			if !errors.As(err, &failure) || failure.Status != 401 {
				t.Fatalf("err = %v", err)
			}
			if failure.Message == tc.reason {
				t.Fatalf("the caller must not see the internal reason %q", tc.reason)
			}
			if len(journal.rejections) != before+1 {
				t.Fatalf("rejections = %d", len(journal.rejections)-before)
			}
			got := journal.rejections[len(journal.rejections)-1]
			if got.Kind != EventRequestRejected || got.Reason != tc.reason || got.Endpoint != "authorize" {
				t.Fatalf("rejection = %+v", got)
			}
			if got.OrganizationID != testOrg || got.AgentID != testAgent || got.RemoteAddr != "203.0.113.7" || len(got.BodySHA256) != 64 {
				t.Fatalf("rejection = %+v", got)
			}
			if step := lastStep(got.Checks); step.Step != tc.step || step.Status != CheckFailed {
				t.Fatalf("last check = %+v", step)
			}
		})
	}
	if len(store.records) != 0 {
		t.Fatalf("refused requests created %d decisions", len(store.records))
	}
}

func TestMissingHeadersBeforeLookupAreNotFiled(t *testing.T) {
	// Without a resolvable agent there is no organization to file under.
	service, private, now := testService(t, allowEcho(), &memStore{})
	journal := &memJournal{}
	service.Journal = journal
	body, headers := signedRequest(t, private, now, testOrg, "sample.echo", "nonce-value-100010", "idempotency-key-110")
	headers.Signature = ""
	if _, err := service.Authorize(context.Background(), body, headers); err == nil {
		t.Fatal("expected a refusal")
	}
	service.Directory = missingDirectory{}
	body, headers = signedRequest(t, private, now, testOrg, "sample.echo", "nonce-value-100011", "idempotency-key-111")
	if _, err := service.Authorize(context.Background(), body, headers); err == nil {
		t.Fatal("expected a refusal")
	}
	if len(journal.rejections) != 0 {
		t.Fatalf("rejections = %+v", journal.rejections)
	}
}

func TestReplayIsJournaled(t *testing.T) {
	service, private, now := testService(t, allowEcho(), &memStore{})
	journal := &memJournal{}
	service.Journal = journal
	body, headers := signedRequest(t, private, now, testOrg, "sample.echo", "nonce-value-100020", "idempotency-key-120")
	if _, err := service.Authorize(context.Background(), body, headers); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Authorize(context.Background(), body, headers); err == nil {
		t.Fatal("replay was accepted")
	}
	if len(journal.rejections) != 1 || journal.rejections[0].Reason != "replay" {
		t.Fatalf("rejections = %+v", journal.rejections)
	}
	checks := journal.rejections[0].Checks
	if step := lastStep(checks); step.Step != StepReplay || step.Status != CheckFailed {
		t.Fatalf("checks = %+v", checks)
	}
	for _, passed := range []string{StepHeaders, StepAgent, StepFreshness, StepSignature} {
		found := false
		for _, check := range checks {
			if check.Step == passed && check.Status == CheckPassed {
				found = true
			}
		}
		if !found {
			t.Fatalf("step %s not passed in %+v", passed, checks)
		}
	}
}

func TestDecisionsCarryTheirChecks(t *testing.T) {
	store := &memStore{}
	service, private, now := testService(t, allowEcho(), store)
	body, headers := signedRequest(t, private, now, testOrg, "sample.echo", "nonce-value-100030", "idempotency-key-130")
	if _, err := service.Authorize(context.Background(), body, headers); err != nil {
		t.Fatal(err)
	}
	body, headers = signedRequest(t, private, now, testOrg, "database.export", "nonce-value-100031", "idempotency-key-131")
	if _, err := service.Authorize(context.Background(), body, headers); err != nil {
		t.Fatal(err)
	}
	want := []string{StepHeaders, StepAgent, StepFreshness, StepSignature, StepReplay, StepFormat, StepRateLimit, StepIdentity, StepAgentStatus, StepPolicy}
	for i, record := range store.records {
		if len(record.Checks) != len(want) {
			t.Fatalf("record %d checks = %+v", i, record.Checks)
		}
		for j, step := range want {
			if record.Checks[j].Step != step {
				t.Fatalf("record %d check %d = %+v", i, j, record.Checks[j])
			}
		}
	}
	if got := lastStep(store.records[0].Checks); got.Status != CheckPassed || got.Detail != "allowed:sample.echo" {
		t.Fatalf("allow policy check = %+v", got)
	}
	if got := lastStep(store.records[1].Checks); got.Status != CheckFailed {
		t.Fatalf("deny policy check = %+v", got)
	}
}

func TestRefusedExecuteIsJournaledWithTheFailedStep(t *testing.T) {
	store := &executeStore{call: Executable{
		DecisionID: "55555555-5555-4555-8555-555555555555", Outcome: "require_approval", ExecutionID: testExec,
		ToolName: "sample.echo", Operation: "sample.echo", IdempotencyKey: "idempotency-key-10",
	}}
	service, private, now := testService(t, memPolicies{}, &memStore{})
	service.Store = store
	journal := &memJournal{}
	service.Journal = journal
	body := []byte(`{"decision_id":"55555555-5555-4555-8555-555555555555","idempotency_key":"idempotency-key-10"}`)
	if _, err := service.Execute(context.Background(), body, signedHeaders(t, private, now, "nonce-value-100040", body)); err == nil {
		t.Fatal("execute without approval was accepted")
	}
	if len(journal.rejections) != 1 {
		t.Fatalf("rejections = %+v", journal.rejections)
	}
	got := journal.rejections[0]
	if got.Kind != EventExecuteRefused || got.Reason != "approval_missing" || got.ExecutionID != testExec || got.DecisionID == "" {
		t.Fatalf("rejection = %+v", got)
	}
	if step := lastStep(got.Checks); step.Step != StepApproval || step.Status != CheckFailed {
		t.Fatalf("checks = %+v", got.Checks)
	}
}

func TestExecutedCallCarriesItsChecks(t *testing.T) {
	store := &executeStore{call: Executable{
		DecisionID: "55555555-5555-4555-8555-555555555555", Outcome: "allow", ExecutionID: testExec,
		ToolName: "sample.echo", Operation: "sample.echo", IdempotencyKey: "idempotency-key-10",
	}}
	service, private, now := testService(t, memPolicies{}, &memStore{})
	service.Store = store
	body := []byte(`{"decision_id":"55555555-5555-4555-8555-555555555555","idempotency_key":"idempotency-key-10"}`)
	if _, err := service.Execute(context.Background(), body, signedHeaders(t, private, now, "nonce-value-100050", body)); err != nil {
		t.Fatal(err)
	}
	steps := map[string]string{}
	for _, check := range append(store.checks, store.outcomeChecks...) {
		steps[check.Step] = check.Status
	}
	for _, step := range []string{StepSignature, StepDecision, StepIdempotency, StepAdapter, StepArguments, StepValidation, StepTool} {
		if steps[step] != CheckPassed {
			t.Fatalf("step %s = %q in %+v", step, steps[step], steps)
		}
	}
}

func TestRejectionCapPerAgent(t *testing.T) {
	var gate rejectGate
	now := time.Unix(1_700_000_000, 0)
	for i := 0; i < RejectionsPerMinute; i++ {
		if !gate.allow(testAgent, now) {
			t.Fatalf("refusal %d was capped", i)
		}
	}
	if gate.allow(testAgent, now.Add(time.Second)) {
		t.Fatal("the cap was not applied")
	}
	if !gate.allow("another-agent", now) {
		t.Fatal("the cap leaked across agents")
	}
	if !gate.allow(testAgent, now.Add(time.Minute)) {
		t.Fatal("the window did not reset")
	}
}

func TestServerErrorsAreNotJournaled(t *testing.T) {
	service, _, _ := testService(t, allowEcho(), &memStore{})
	journal := &memJournal{}
	service.Journal = journal
	tr := &trail{endpoint: "authorize", principal: Principal{AgentID: testAgent, OrganizationID: testOrg}}
	service.journal(context.Background(), EventRequestRejected, Headers{}, []byte(`{}`), tr, fail(500, "internal_error", "internal error"))
	service.journal(context.Background(), EventRequestRejected, Headers{}, []byte(`{}`), tr, errors.New("plain error"))
	if len(journal.rejections) != 0 {
		t.Fatalf("rejections = %+v", journal.rejections)
	}
}
