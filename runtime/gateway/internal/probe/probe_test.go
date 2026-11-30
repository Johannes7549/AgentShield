package probe

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLocalURL(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0:8081":   "http://127.0.0.1:8081/health/ready",
		"127.0.0.1:8083": "http://127.0.0.1:8083/health/ready",
		"[::]:9000":      "http://127.0.0.1:9000/health/ready",
	}
	for addr, want := range cases {
		got, err := LocalURL(addr, "/health/ready")
		if err != nil || got != want {
			t.Errorf("LocalURL(%q) = %q, %v", addr, got, err)
		}
	}
	if _, err := LocalURL("8081", "/x"); err == nil {
		t.Error("an address without a port was accepted")
	}
}

func TestRun(t *testing.T) {
	ready := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health/ready" || !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	if code := Run("0.0.0.0:" + port); code != 0 {
		t.Fatalf("ready server exit = %d", code)
	}
	ready = false
	if code := Run("0.0.0.0:" + port); code != 1 {
		t.Fatalf("not-ready server exit = %d", code)
	}
	server.Close()
	if code := Run("0.0.0.0:" + port); code != 1 {
		t.Fatalf("closed server exit = %d", code)
	}
}
