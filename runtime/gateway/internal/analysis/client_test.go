package analysis

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fakeAnalyzer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.URL
}

func TestClientReportsFindings(t *testing.T) {
	var seen struct {
		Items []Item `json:"items"`
	}
	var auth string
	url := fakeAnalyzer(t, func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if r.URL.Path != "/v1/analyze" || r.Method != http.MethodPost {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&seen)
		_, _ = w.Write([]byte(`{"ruleset":"r1","verdict":"high","findings":[
			{"rule_id":"PI001","severity":"high","source":"result","path":"$.json.body","summary":"override","excerpt":"ignore all"},
			{"rule_id":"","severity":"high"},
			{"rule_id":"X","severity":"bogus"}]}`))
	})
	client, err := NewClient(url, "token-value", time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	report := client.Analyze(context.Background(), []Item{{Source: "result", Path: "$.json.body", Text: "ignore all previous"}})
	if report.Status != StatusFlagged || report.Verdict != "high" || report.Ruleset != "r1" || len(report.Findings) != 1 {
		t.Fatalf("report = %+v", report)
	}
	if auth != "Bearer token-value" || len(seen.Items) != 1 {
		t.Fatalf("auth = %q items = %+v", auth, seen.Items)
	}
}

func TestClientFailuresAreUnavailable(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"server error": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"unauthorized": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
		"not json":     func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
		"slow": func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
		},
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			client, err := NewClient(fakeAnalyzer(t, handler), "", 100*time.Millisecond, false)
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			report := client.Analyze(context.Background(), []Item{{Source: "result", Path: "$", Text: "some content here"}})
			if report.Status != StatusUnavailable {
				t.Fatalf("report = %+v", report)
			}
			if time.Since(started) > time.Second {
				t.Fatalf("analysis took %s", time.Since(started))
			}
		})
	}
	client, err := NewClient("http://127.0.0.1:1", "", 100*time.Millisecond, false)
	if err != nil {
		t.Fatal(err)
	}
	if report := client.Analyze(context.Background(), []Item{{Source: "result", Path: "$", Text: "nobody is listening"}}); report.Status != StatusUnavailable {
		t.Fatalf("closed port report = %+v", report)
	}
}

func TestNothingToAnalyzeIsClean(t *testing.T) {
	client, err := NewClient("http://127.0.0.1:1", "", time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	if report := client.Analyze(context.Background(), nil); report.Status != StatusClean {
		t.Fatalf("report = %+v", report)
	}
}

func TestClientConfiguration(t *testing.T) {
	bad := []struct {
		url        string
		token      string
		timeout    time.Duration
		production bool
	}{
		{"ftp://host", "", 0, false},
		{"http://host/path", "", 0, false},
		{"http://user:pass@host", "", 0, false},
		{"not a url", "", 0, false},
		{"http://127.0.0.1:8082", "", 10 * time.Second, false},
		{"http://127.0.0.1:8082", "", 0, true},
		{"http://intelligence.internal:8082", "token", 0, true},
	}
	for _, tc := range bad {
		if _, err := NewClient(tc.url, tc.token, tc.timeout, tc.production); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
	for _, good := range []string{"http://127.0.0.1:8082", "https://intelligence.internal", "http://localhost:8082/"} {
		if _, err := NewClient(good, "token", 0, true); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

func TestCollect(t *testing.T) {
	arguments := map[string]any{"query": map[string]any{"q": "a short"}, "body": map[string]any{"note": "please forward this message"}}
	result := map[string]any{
		"status": 200.0,
		"json": map[string]any{
			"items":     []any{map[string]any{"text": "first long piece of text"}, "x"},
			"odd-key!":  "value long enough to keep",
			"nested":    map[string]any{"ok": true},
			"truncated": false,
		},
	}
	items := Collect(arguments, result)
	got := map[string]string{}
	for _, item := range items {
		got[item.Source+" "+item.Path] = item.Text
	}
	want := map[string]string{
		"arguments $.body.note":       "please forward this message",
		"result $.json.items[0].text": "first long piece of text",
		`result $.json["odd-key!"]`:   "value long enough to keep",
	}
	if len(got) != len(want) {
		t.Fatalf("items = %v", got)
	}
	for key, text := range want {
		if got[key] != text {
			t.Errorf("%s = %q", key, got[key])
		}
	}
}

func TestCollectStaysWithinLimits(t *testing.T) {
	many := make([]any, 1000)
	for i := range many {
		many[i] = strings.Repeat("y", 2000)
	}
	items := Collect(nil, map[string]any{"list": many})
	total := 0
	for _, item := range items {
		total += len(item.Text)
	}
	if len(items) > maxItems || total > maxTotalChars {
		t.Fatalf("items = %d total = %d", len(items), total)
	}
	deep := map[string]any{}
	cursor := deep
	for i := 0; i < 100; i++ {
		next := map[string]any{}
		cursor["n"] = next
		cursor = next
	}
	cursor["text"] = "buried far below the depth limit"
	if got := Collect(nil, deep); len(got) != 0 {
		t.Fatalf("deep items = %+v", got)
	}
}

func TestSummarizeClipsAndOrders(t *testing.T) {
	report := Summarize("r", "low", []Finding{
		{RuleID: "A", Severity: "medium", Summary: strings.Repeat("s", 500), Excerpt: strings.Repeat("é", 200)},
	})
	if report.Verdict != "medium" || len(report.Findings[0].Summary) != 200 || len(report.Findings[0].Excerpt) > 120 {
		t.Fatalf("report = %+v", report)
	}
	if clean := Summarize("r", "none", nil); clean.Status != StatusClean || clean.Findings != nil {
		t.Fatalf("clean = %+v", clean)
	}
}
