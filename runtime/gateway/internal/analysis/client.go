// Package analysis asks the intelligence engine to check tool content.
//
// Analysis is advice. A finding never changes allow, deny, or
// require_approval, and an analyzer that is slow or down never blocks a tool
// call: the report then says "unavailable".
package analysis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	StatusClean       = "clean"
	StatusFlagged     = "flagged"
	StatusUnavailable = "unavailable"

	DefaultTimeout = 500 * time.Millisecond
	MaximumTimeout = 5 * time.Second

	maxItems      = 256
	maxItemChars  = 64_000
	maxTotalChars = 512_000
	minTextChars  = 8
	maxDepth      = 32
	maxReplyBytes = 1 << 20
)

type Item struct {
	Source string `json:"source"`
	Path   string `json:"path"`
	Text   string `json:"text"`
}

type Finding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	Path     string `json:"path"`
	Summary  string `json:"summary"`
	Excerpt  string `json:"excerpt,omitempty"`
}

// Report is what the agent sees and what the store keeps.
type Report struct {
	Status   string    `json:"status"`
	Ruleset  string    `json:"ruleset,omitempty"`
	Verdict  string    `json:"verdict,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

func Unavailable() *Report { return &Report{Status: StatusUnavailable} }

// Analyzer checks content. Implementations return a report, never an error.
type Analyzer interface {
	Analyze(ctx context.Context, items []Item) *Report
}

// Client calls POST /v1/analyze on the intelligence engine.
type Client struct {
	endpoint string
	token    string
	timeout  time.Duration
	http     *http.Client
}

// Settings for the client. Production refuses plain HTTP to anything but
// loopback, and refuses to run without a token.
func NewClient(rawURL string, token string, timeout time.Duration, production bool) (*Client, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, errors.New("INTELLIGENCE_URL must be an http or https URL")
	}
	if parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.User != nil {
		return nil, errors.New("INTELLIGENCE_URL must be an origin without a path, query, or credentials")
	}
	if production {
		if token == "" {
			return nil, errors.New("production mode requires INTELLIGENCE_TOKEN when INTELLIGENCE_URL is set")
		}
		host := parsed.Hostname()
		if parsed.Scheme == "http" && host != "127.0.0.1" && host != "::1" && host != "localhost" {
			return nil, errors.New("production mode requires https for a non-loopback INTELLIGENCE_URL")
		}
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaximumTimeout {
		return nil, fmt.Errorf("INTELLIGENCE_TIMEOUT must be at most %s", MaximumTimeout)
	}
	return &Client{
		endpoint: strings.TrimRight(parsed.String(), "/") + "/v1/analyze",
		token:    token,
		timeout:  timeout,
		http: &http.Client{
			Timeout: timeout,
			// The analyzer is a fixed internal address. Never follow a redirect elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{Proxy: nil, MaxIdleConns: 8, IdleConnTimeout: 30 * time.Second},
		},
	}, nil
}

func (c *Client) Analyze(ctx context.Context, items []Item) *Report {
	if len(items) == 0 {
		return &Report{Status: StatusClean, Verdict: "none"}
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	body, err := json.Marshal(map[string]any{"items": items})
	if err != nil {
		return Unavailable()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return Unavailable()
	}
	request.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return Unavailable()
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Unavailable()
	}
	var reply struct {
		Ruleset  string    `json:"ruleset"`
		Verdict  string    `json:"verdict"`
		Findings []Finding `json:"findings"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxReplyBytes)).Decode(&reply); err != nil {
		return Unavailable()
	}
	return Summarize(reply.Ruleset, reply.Verdict, reply.Findings)
}

var severities = map[string]int{"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Summarize keeps only well-formed findings and sets the status.
func Summarize(ruleset string, verdict string, findings []Finding) *Report {
	kept := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		if finding.RuleID == "" || len(finding.RuleID) > 32 {
			continue
		}
		if _, ok := severities[finding.Severity]; !ok || finding.Severity == "none" {
			continue
		}
		finding.Summary = clip(finding.Summary, 200)
		finding.Excerpt = clip(finding.Excerpt, 120)
		finding.Path = clip(finding.Path, 512)
		kept = append(kept, finding)
	}
	if _, ok := severities[verdict]; !ok {
		verdict = "none"
	}
	for _, finding := range kept {
		if severities[finding.Severity] > severities[verdict] {
			verdict = finding.Severity
		}
	}
	report := &Report{Status: StatusClean, Ruleset: clip(ruleset, 32), Verdict: verdict}
	if len(kept) > 0 {
		report.Status = StatusFlagged
		report.Findings = kept
	}
	return report
}

func clip(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

// Collect gathers the strings in a tool's arguments and result, each with a
// JSON path, within the analyzer's size limits. Short strings such as ids and
// enum values cannot carry an injection and are skipped.
func Collect(arguments map[string]any, result map[string]any) []Item {
	collector := &collector{}
	collector.walk("arguments", "$", arguments, 0)
	collector.walk("result", "$", result, 0)
	return collector.items
}

type collector struct {
	items []Item
	total int
}

func (c *collector) walk(source string, path string, value any, depth int) {
	if depth > maxDepth || len(c.items) >= maxItems || c.total >= maxTotalChars {
		return
	}
	switch typed := value.(type) {
	case string:
		if utf8.RuneCountInString(typed) < minTextChars {
			return
		}
		text := clip(typed, maxItemChars)
		if c.total+len(text) > maxTotalChars {
			text = clip(text, maxTotalChars-c.total)
		}
		c.total += len(text)
		c.items = append(c.items, Item{Source: source, Path: path, Text: text})
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			c.walk(source, path+pathSegment(key), typed[key], depth+1)
		}
	case []any:
		for index, item := range typed {
			c.walk(source, path+"["+strconv.Itoa(index)+"]", item, depth+1)
		}
	}
}

// pathSegment is .key for a plain identifier and ["key"] otherwise.
func pathSegment(key string) string {
	plain := key != ""
	for _, r := range key {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			plain = false
			break
		}
	}
	if plain {
		return "." + key
	}
	quoted, _ := json.Marshal(key)
	return "[" + string(quoted) + "]"
}
