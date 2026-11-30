package authz

import (
	"context"
	"fmt"
	"testing"

	"github.com/agentshield/agentshield/runtime/policy-engine"
)

// discardStore records decisions without keeping them, so a long benchmark
// measures the authorization path and not a growing slice.
type discardStore struct{ memStore }

func (discardStore) Record(_ context.Context, record Record) (Saved, error) {
	return Saved{DecisionID: "55555555-5555-4555-8555-555555555555", Outcome: string(record.Decision.Outcome)}, nil
}

// BenchmarkAuthorize measures one signed authorization with every dependency
// in memory: request parsing, principal lookup, Ed25519 verification, nonce
// reservation, policy evaluation and the decision record. Requests are signed
// before the timer starts, because signing is the agent's cost, not the
// gateway's. PostgreSQL and Redis round trips are not included.
func BenchmarkAuthorize(b *testing.B) {
	for _, outcome := range []struct{ name, operation string }{
		{"allow", "sample.echo"},
		{"deny", "database.export"},
		{"require_approval", "email.send"},
	} {
		b.Run(outcome.name, func(b *testing.B) {
			org := &policy.Source{
				PolicyID: "org-policy", VersionID: "org-version", Version: 1,
				Document: policy.Document{Permissions: policy.Permissions{
					Allowed: []string{"sample.echo"}, Denied: []string{"database.export"}, ApprovalRequired: []string{"email.send"},
				}},
			}
			service, private, now := testService(b, memPolicies{organization: org}, nil)
			service.Store = &discardStore{}
			bodies := make([][]byte, b.N)
			headers := make([]Headers, b.N)
			for i := range bodies {
				bodies[i], headers[i] = signedRequest(b, private, now, testOrg, outcome.operation,
					fmt.Sprintf("bench-nonce-%012d", i), fmt.Sprintf("bench-key-%012d", i))
			}
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				result, err := service.Authorize(ctx, bodies[i], headers[i])
				if err != nil || result.Outcome != outcome.name {
					b.Fatalf("result = %+v err = %v", result, err)
				}
			}
		})
	}
}
