package policy

import (
	"fmt"
	"testing"
)

func operations(prefix string, count int) []string {
	out := make([]string, count)
	for i := range out {
		out[i] = fmt.Sprintf("%s.op%03d", prefix, i)
	}
	return out
}

// BenchmarkEvaluate measures one decision against an organization policy and
// an agent policy. "small" is a typical policy; "large" has 200 entries in
// each list, more than any policy we expect, to show how lookups scale.
func BenchmarkEvaluate(b *testing.B) {
	for _, size := range []struct {
		name  string
		count int
	}{{"small", 5}, {"large", 200}} {
		org := source("org", 1, Document{Permissions: permissions(
			operations("allow", size.count), operations("deny", size.count), operations("approve", size.count))})
		agent := source("agent", 1, Document{Permissions: permissions(
			operations("allow", size.count), nil, operations("approve", size.count))})
		last := fmt.Sprintf("allow.op%03d", size.count-1)
		b.Run(size.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				decision, err := Evaluate(org, agent, last, "resource-1")
				if err != nil || decision.Outcome != OutcomeAllow {
					b.Fatalf("decision = %+v err = %v", decision, err)
				}
			}
		})
	}
}
