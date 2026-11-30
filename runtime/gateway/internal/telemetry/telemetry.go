// Package telemetry exposes Prometheus metrics for the gateway and the event
// relay.
//
// Metrics are served on their own address, never on the agent-facing API
// port. No metric carries an organization, agent, user, resource, or other
// identifier: labels come from small fixed sets, so a metric can neither
// reveal tenant activity nor grow without bound.
package telemetry

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// NewRegistry returns a registry with Go runtime and process metrics.
func NewRegistry() *prometheus.Registry {
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return registry
}

// Handler serves the registry in the Prometheus text format.
func Handler(registry *prometheus.Registry) http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{Registry: registry, ErrorHandling: promhttp.ContinueOnError})
}

// Serve runs a metrics-only HTTP server until ctx ends.
func Serve(ctx context.Context, addr string, registry *prometheus.Registry) error {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", Handler(registry))
	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

var latencyBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

// Gateway holds the gateway's metrics.
type Gateway struct {
	requests       *prometheus.CounterVec
	requestSeconds *prometheus.HistogramVec
	decisions      *prometheus.CounterVec
	executions     *prometheus.CounterVec
	adapterSeconds *prometheus.HistogramVec
	analyses       *prometheus.CounterVec
	findings       *prometheus.CounterVec
	tools          map[string]bool
}

// NewGateway registers the gateway's metrics. tools is the set of registered
// adapter names. Any other tool name is counted as "unregistered".
func NewGateway(registry prometheus.Registerer, tools []string) *Gateway {
	g := &Gateway{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agentshield_gateway_http_requests_total",
			Help: "HTTP requests by route and status code.",
		}, []string{"route", "code"}),
		requestSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "agentshield_gateway_http_request_duration_seconds",
			Help:    "HTTP request duration by route.",
			Buckets: latencyBuckets,
		}, []string{"route"}),
		decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agentshield_gateway_decisions_total",
			Help: "Authorization decisions by outcome.",
		}, []string{"outcome"}),
		executions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agentshield_gateway_executions_total",
			Help: "Execute calls by tool and result.",
		}, []string{"tool", "result"}),
		adapterSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "agentshield_gateway_adapter_duration_seconds",
			Help:    "Time a tool adapter took to run, by tool.",
			Buckets: latencyBuckets,
		}, []string{"tool"}),
		analyses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agentshield_gateway_analysis_total",
			Help: "Content analysis reports by status: clean, flagged, unavailable.",
		}, []string{"status"}),
		findings: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agentshield_gateway_analysis_findings_total",
			Help: "Content analysis findings by rule.",
		}, []string{"rule_id"}),
		tools: map[string]bool{},
	}
	for _, tool := range tools {
		g.tools[tool] = true
	}
	registry.MustRegister(g.requests, g.requestSeconds, g.decisions, g.executions, g.adapterSeconds, g.analyses, g.findings)
	// Start every known series at zero. A counter that first appears already at
	// 1 hides that first increment from rate() and increase(), and a missing
	// series shows "No data" where the honest answer is 0.
	for outcome := range outcomes {
		g.decisions.WithLabelValues(outcome)
	}
	for status := range analysisStatuses {
		g.analyses.WithLabelValues(status)
	}
	return g
}

var gatewayRoutes = map[string]string{
	"/api/v1/runtime/authorize": "authorize",
	"/api/v1/runtime/execute":   "execute",
	"/health/live":              "health_live",
	"/health/ready":             "health_ready",
}

// Route maps a request path to a fixed route label.
func Route(path string) string {
	if route, ok := gatewayRoutes[path]; ok {
		return route
	}
	return "other"
}

func (g *Gateway) Request(path string, code int, elapsed time.Duration) {
	route := Route(path)
	g.requests.WithLabelValues(route, strconv.Itoa(code)).Inc()
	g.requestSeconds.WithLabelValues(route).Observe(elapsed.Seconds())
}

var outcomes = map[string]bool{"allow": true, "deny": true, "require_approval": true}

func (g *Gateway) Decision(outcome string) {
	if !outcomes[outcome] {
		outcome = "other"
	}
	g.decisions.WithLabelValues(outcome).Inc()
}

func (g *Gateway) tool(name string) string {
	if g.tools[name] {
		return name
	}
	return "unregistered"
}

// Execution records the result of an execute call: completed, or the error
// code it ended with (for example timeout, circuit_open, approval_required).
func (g *Gateway) Execution(tool string, result string) {
	g.executions.WithLabelValues(g.tool(tool), result).Inc()
}

func (g *Gateway) AdapterRun(tool string, elapsed time.Duration) {
	g.adapterSeconds.WithLabelValues(g.tool(tool)).Observe(elapsed.Seconds())
}

var analysisStatuses = map[string]bool{"clean": true, "flagged": true, "unavailable": true}

// Analysis records a report's status and one count per finding's rule.
// Rule ids come from the analyzer and are clipped and checked to stay small.
func (g *Gateway) Analysis(status string, ruleIDs []string) {
	if !analysisStatuses[status] {
		status = "other"
	}
	g.analyses.WithLabelValues(status).Inc()
	for _, rule := range ruleIDs {
		if !validRule(rule) {
			rule = "other"
		}
		g.findings.WithLabelValues(rule).Inc()
	}
}

func validRule(rule string) bool {
	if len(rule) == 0 || len(rule) > 8 {
		return false
	}
	for _, r := range rule {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// Relay holds the event relay's metrics.
type Relay struct {
	Published       prometheus.Counter
	PublishFailures prometheus.Counter
	Evidence        *prometheus.CounterVec
	MetricRows      prometheus.Counter
}

// NewRelay registers the relay's counters and two gauges read at scrape
// time: the outbox backlog and the age of its oldest event.
func NewRelay(registry prometheus.Registerer, backlog func() (float64, float64, error)) *Relay {
	r := &Relay{
		Published: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "agentshield_relay_events_published_total",
			Help: "Events the stream acknowledged.",
		}),
		PublishFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "agentshield_relay_publish_failures_total",
			Help: "Drains that stopped on a publish error.",
		}),
		Evidence: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agentshield_relay_evidence_total",
			Help: "Evidence messages by result: written, duplicate, dropped, retry.",
		}, []string{"result"}),
		MetricRows: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "agentshield_relay_reliability_rows_total",
			Help: "Reliability metric rows written.",
		}),
	}
	registry.MustRegister(r.Published, r.PublishFailures, r.Evidence, r.MetricRows)
	for _, result := range []string{"written", "duplicate", "dropped", "retry"} {
		r.Evidence.WithLabelValues(result)
	}
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "agentshield_relay_outbox_backlog",
		Help: "Committed events waiting to be published.",
	}, func() float64 {
		queued, _, err := backlog()
		if err != nil {
			return -1
		}
		return queued
	}))
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "agentshield_relay_outbox_oldest_seconds",
		Help: "Age of the oldest queued event. Zero when the outbox is empty.",
	}, func() float64 {
		_, age, err := backlog()
		if err != nil {
			return -1
		}
		return age
	}))
	return r
}
