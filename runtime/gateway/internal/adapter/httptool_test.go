package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func localHTTP(t *testing.T, handler http.HandlerFunc, mutate func(*HTTPConfig)) (*HTTP, string) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	host := "localhost:" + server.URL[strings.LastIndex(server.URL, ":")+1:]
	config := HTTPConfig{
		AllowInsecureHTTP:    true,
		AllowPrivateNetworks: true,
		Hosts: []HTTPHost{{
			Host:    host,
			Headers: map[string]SecretRef{"Authorization": {Env: "TEST_TOKEN"}},
		}},
	}
	if mutate != nil {
		mutate(&config)
	}
	adapter, err := NewHTTP(config, func(name string) string {
		if name == "TEST_TOKEN" {
			return "Bearer gateway-secret"
		}
		return ""
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	return adapter, "http://" + host
}

func TestHTTPGetInjectsCredentialsAndQuery(t *testing.T) {
	var seen *http.Request
	adapter, base := localHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		seen = r.Clone(context.Background())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "session=secret")
		_, _ = w.Write([]byte(`{"ok":true,"count":2}`))
	}, nil)
	call := Call{
		ToolName: HTTPRequest, Operation: "http.get", Resource: base + "/v1/items",
		Arguments: map[string]any{
			"query":   map[string]any{"q": "shoes", "tag": []any{"a", "b"}},
			"headers": map[string]any{"accept": "application/json"},
		},
	}
	if err := adapter.Validate(call); err != nil {
		t.Fatal(err)
	}
	result, err := adapter.Run(context.Background(), call)
	if err != nil {
		t.Fatal(err)
	}
	if seen == nil || seen.Method != http.MethodGet || seen.URL.Path != "/v1/items" {
		t.Fatalf("request = %+v", seen)
	}
	if seen.URL.Query().Get("q") != "shoes" || len(seen.URL.Query()["tag"]) != 2 {
		t.Fatalf("query = %s", seen.URL.RawQuery)
	}
	if seen.Header.Get("Authorization") != "Bearer gateway-secret" || seen.Header.Get("Accept") != "application/json" {
		t.Fatalf("headers = %v", seen.Header)
	}
	if seen.Header.Get("User-Agent") != gatewayUserAgent {
		t.Fatalf("user agent = %s", seen.Header.Get("User-Agent"))
	}
	if result["status"] != http.StatusOK || result["truncated"] != false {
		t.Fatalf("result = %v", result)
	}
	headers := result["headers"].(map[string]any)
	if _, leaked := headers["Set-Cookie"]; leaked {
		t.Fatal("Set-Cookie was returned to the agent")
	}
	body, ok := result["json"].(map[string]any)
	if !ok || body["ok"] != true || body["count"] != json.Number("2") {
		t.Fatalf("json = %#v", result["json"])
	}
}

func TestHTTPPostSendsJSONBody(t *testing.T) {
	var received string
	var contentType string
	adapter, base := localHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		received = string(raw)
		contentType = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("created"))
	}, nil)
	result, err := adapter.Run(context.Background(), Call{
		ToolName: HTTPRequest, Operation: "http.post", Resource: base + "/tickets",
		Arguments: map[string]any{"body": map[string]any{"title": "hello"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if received != `{"title":"hello"}` || contentType != "application/json" {
		t.Fatalf("body = %s content type = %s", received, contentType)
	}
	if result["status"] != http.StatusCreated || result["text"] != "created" {
		t.Fatalf("result = %v", result)
	}
}

func TestHTTPDoesNotFollowRedirects(t *testing.T) {
	adapter, base := localHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		}
		t.Errorf("redirect was followed to %s", r.URL.Path)
	}, nil)
	result, err := adapter.Run(context.Background(), Call{ToolName: HTTPRequest, Operation: "http.get", Resource: base + "/start"})
	if err != nil {
		t.Fatal(err)
	}
	headers := result["headers"].(map[string]any)
	if result["status"] != http.StatusFound || headers["Location"] == nil {
		t.Fatalf("result = %v", result)
	}
}

func TestHTTPTruncatesLargeResponses(t *testing.T) {
	adapter, base := localHTTP(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":"` + strings.Repeat("x", 100) + `"}`))
	}, func(c *HTTPConfig) { c.MaxResponseBytes = 16 })
	result, err := adapter.Run(context.Background(), Call{ToolName: HTTPRequest, Operation: "http.get", Resource: base + "/big"})
	if err != nil {
		t.Fatal(err)
	}
	if result["truncated"] != true || len(result["text"].(string)) != 16 || result["json"] != nil {
		t.Fatalf("result = %v", result)
	}
}

func TestHTTPBinaryBodyIsBase64(t *testing.T) {
	adapter, base := localHTTP(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte{0xff, 0xfe, 0x00})
	}, nil)
	result, err := adapter.Run(context.Background(), Call{ToolName: HTTPRequest, Operation: "http.get", Resource: base + "/bin"})
	if err != nil {
		t.Fatal(err)
	}
	if result["body_base64"] != "//4A" {
		t.Fatalf("result = %v", result)
	}
}

func TestHTTPTimeoutReturnsContextError(t *testing.T) {
	release := make(chan struct{})
	adapter, base := localHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}, nil)
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := adapter.Run(ctx, Call{ToolName: HTTPRequest, Operation: "http.get", Resource: base + "/slow"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}

func TestHTTPBlocksPrivateNetworksByDefault(t *testing.T) {
	adapter, base := localHTTP(t, func(http.ResponseWriter, *http.Request) {
		t.Error("request reached a loopback server")
	}, func(c *HTTPConfig) { c.AllowPrivateNetworks = false })
	_, err := adapter.Run(context.Background(), Call{ToolName: HTTPRequest, Operation: "http.get", Resource: base + "/"})
	if !IsInvalid(err) || !strings.Contains(err.Error(), "blocked network address") {
		t.Fatalf("err = %v", err)
	}
}

func TestHTTPRejectsUnsafeCalls(t *testing.T) {
	adapter, err := NewHTTP(HTTPConfig{Hosts: []HTTPHost{{Host: "api.example.com"}}}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		operation string
		resource  string
		arguments map[string]any
	}{
		{"unknown method", "http.trace", "https://api.example.com/", nil},
		{"plain http", "http.get", "http://api.example.com/", nil},
		{"other scheme", "http.get", "file:///etc/passwd", nil},
		{"host not allowed", "http.get", "https://evil.example.com/", nil},
		{"uppercase host", "http.get", "https://API.example.com/", nil},
		{"userinfo", "http.get", "https://user@api.example.com/", nil},
		{"query in resource", "http.get", "https://api.example.com/items?id=1", nil},
		{"empty query", "http.get", "https://api.example.com/items?", nil},
		{"fragment", "http.get", "https://api.example.com/items#x", nil},
		{"no path", "http.get", "https://api.example.com", nil},
		{"dot segment", "http.get", "https://api.example.com/a/../admin", nil},
		{"encoded dot segment", "http.get", "https://api.example.com/a/%2e%2e/admin", nil},
		{"port not allowed", "http.get", "https://api.example.com:8443/", nil},
		{"unknown argument", "http.get", "https://api.example.com/", map[string]any{"url": "https://other"}},
		{"agent authorization", "http.get", "https://api.example.com/", map[string]any{"headers": map[string]any{"Authorization": "x"}}},
		{"agent host header", "http.get", "https://api.example.com/", map[string]any{"headers": map[string]any{"Host": "internal"}}},
		{"header injection", "http.get", "https://api.example.com/", map[string]any{"headers": map[string]any{"Accept": "a\r\nX-Evil: 1"}}},
		{"body on get", "http.get", "https://api.example.com/", map[string]any{"body": map[string]any{}}},
		{"query number", "http.get", "https://api.example.com/", map[string]any{"query": map[string]any{"n": 1.0}}},
		{"large body", "http.post", "https://api.example.com/", map[string]any{"body": strings.Repeat("x", maximumRequestBodyBytes)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := adapter.Validate(Call{ToolName: HTTPRequest, Operation: tc.operation, Resource: tc.resource, Arguments: tc.arguments})
			if !IsInvalid(err) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	if err := adapter.Validate(Call{ToolName: HTTPRequest, Operation: "http.get", Resource: "https://api.example.com/items/a%20b"}); err != nil {
		t.Fatalf("canonical escaped path rejected: %v", err)
	}
}

func TestNewHTTPRejectsUnsafeConfiguration(t *testing.T) {
	env := func(name string) string {
		if name == "SET" {
			return "value"
		}
		return ""
	}
	cases := []struct {
		name       string
		config     HTTPConfig
		production bool
	}{
		{"no hosts", HTTPConfig{}, false},
		{"insecure in production", HTTPConfig{AllowInsecureHTTP: true, Hosts: []HTTPHost{{Host: "a.example"}}}, true},
		{"private in production", HTTPConfig{AllowPrivateNetworks: true, Hosts: []HTTPHost{{Host: "a.example"}}}, true},
		{"ip host", HTTPConfig{Hosts: []HTTPHost{{Host: "10.0.0.1"}}}, false},
		{"bad host", HTTPConfig{Hosts: []HTTPHost{{Host: "a/b"}}}, false},
		{"duplicate host", HTTPConfig{Hosts: []HTTPHost{{Host: "a.example"}, {Host: "A.example"}}}, false},
		{"missing secret", HTTPConfig{Hosts: []HTTPHost{{Host: "a.example", Headers: map[string]SecretRef{"Authorization": {Env: "UNSET"}}}}}, false},
		{"no env name", HTTPConfig{Hosts: []HTTPHost{{Host: "a.example", Headers: map[string]SecretRef{"Authorization": {}}}}}, false},
		{"host header", HTTPConfig{Hosts: []HTTPHost{{Host: "a.example", Headers: map[string]SecretRef{"Host": {Env: "SET"}}}}}, false},
		{"timeout too long", HTTPConfig{Timeout: "5m", Hosts: []HTTPHost{{Host: "a.example"}}}, false},
		{"response too large", HTTPConfig{MaxResponseBytes: 1 << 30, Hosts: []HTTPHost{{Host: "a.example"}}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewHTTP(tc.config, env, tc.production); err == nil {
				t.Fatal("configuration was accepted")
			}
		})
	}
	if _, err := NewHTTP(HTTPConfig{Hosts: []HTTPHost{{Host: "a.example", Headers: map[string]SecretRef{"X-Api-Key": {Env: "SET"}}}}}, env, true); err != nil {
		t.Fatalf("valid production config rejected: %v", err)
	}
}

func TestBlockedAddresses(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "198.18.0.1",
	}
	for _, value := range blocked {
		if !blockedAddress(netip.MustParseAddr(value)) {
			t.Errorf("%s was not blocked", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if blockedAddress(netip.MustParseAddr(value)) {
			t.Errorf("%s was blocked", value)
		}
	}
}

func TestToolsFileAndRegistry(t *testing.T) {
	if _, err := ParseToolsFile([]byte(`{"http":{"hosts":[]},"shell":{}}`)); err == nil {
		t.Fatal("unknown section accepted")
	}
	file, err := ParseToolsFile([]byte(`{"http":{"hosts":[{"host":"api.example.com"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := Build(file, func(string) string { return "" }, true)
	if err != nil {
		t.Fatal(err)
	}
	if names := registry.Names(); len(names) != 2 || names[0] != HTTPRequest || names[1] != SampleEcho {
		t.Fatalf("names = %v", names)
	}
	if _, err := NewRegistry(Sample{}, Sample{}); err == nil {
		t.Fatal("duplicate adapter accepted")
	}
	if names := Default().Names(); len(names) != 1 || names[0] != SampleEcho {
		t.Fatalf("default = %v", names)
	}
}
