package telemetry

import (
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGatewayLabelsStayBounded(t *testing.T) {
	registry := NewRegistry()
	g := NewGateway(registry, []string{"sample.echo", "http.request"})
	g.Request("/api/v1/runtime/authorize", 200, 3*time.Millisecond)
	g.Request("/api/v1/runtime/authorize/../../etc/passwd", 404, time.Millisecond)
	g.Request("/random-"+strings.Repeat("x", 100), 404, time.Millisecond)
	g.Decision("allow")
	g.Decision("something-new")
	g.Execution("http.request", "completed")
	g.Execution("customer-db.secret-tool", "not_implemented")
	g.AdapterRun("http.request", 40*time.Millisecond)
	g.Analysis("flagged", []string{"PI001", "PI001", "ORG-e3a97080", "pi002", ""})

	server := httptest.NewServer(Handler(registry))
	defer server.Close()
	response, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(response.Body)
	body := string(raw)
	for _, want := range []string{
		`agentshield_gateway_http_requests_total{code="200",route="authorize"} 1`,
		`agentshield_gateway_http_requests_total{code="404",route="other"} 2`,
		`agentshield_gateway_decisions_total{outcome="allow"} 1`,
		`agentshield_gateway_decisions_total{outcome="other"} 1`,
		`agentshield_gateway_executions_total{result="completed",tool="http.request"} 1`,
		`agentshield_gateway_executions_total{result="not_implemented",tool="unregistered"} 1`,
		`agentshield_gateway_analysis_total{status="flagged"} 1`,
		`agentshield_gateway_analysis_findings_total{rule_id="PI001"} 2`,
		`agentshield_gateway_analysis_findings_total{rule_id="other"} 3`,
		`agentshield_gateway_adapter_duration_seconds_count{tool="http.request"} 1`,
		// Known outcomes and statuses exist at zero before they first happen.
		`agentshield_gateway_decisions_total{outcome="deny"} 0`,
		`agentshield_gateway_decisions_total{outcome="require_approval"} 0`,
		`agentshield_gateway_analysis_total{status="clean"} 0`,
		`agentshield_gateway_analysis_total{status="unavailable"} 0`,
		"go_goroutines",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, leak := range []string{"etc/passwd", "customer-db", "e3a97080", "xxxxxxxx"} {
		if strings.Contains(body, leak) {
			t.Errorf("metrics expose %q", leak)
		}
	}
}

func TestRelayGauges(t *testing.T) {
	registry := NewRegistry()
	fail := false
	relay := NewRelay(registry, func() (float64, float64, error) {
		if fail {
			return 0, 0, errors.New("database down")
		}
		return 7, 42, nil
	})
	relay.Published.Add(3)
	relay.Evidence.WithLabelValues("written").Inc()
	server := httptest.NewServer(Handler(registry))
	defer server.Close()
	get := func() string {
		response, err := server.Client().Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(response.Body)
		return string(raw)
	}
	body := get()
	for _, want := range []string{
		"agentshield_relay_outbox_backlog 7",
		"agentshield_relay_outbox_oldest_seconds 42",
		"agentshield_relay_events_published_total 3",
		`agentshield_relay_evidence_total{result="written"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	fail = true
	if !strings.Contains(get(), "agentshield_relay_outbox_backlog -1") {
		t.Error("a failed backlog read should report -1")
	}
}
