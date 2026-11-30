// Package probe lets a binary check its own readiness. Distroless images have
// no shell or curl, so a container health check runs "<binary> healthcheck".
package probe

import (
	"fmt"
	"net"
	"net/http"
	"time"
)

// LocalURL turns a listen address into a URL on loopback. A server that
// listens on 0.0.0.0 or [::] is reached on 127.0.0.1 from inside its own
// container.
func LocalURL(listenAddr string, path string) (string, error) {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen address %q: %w", listenAddr, err)
	}
	return "http://" + net.JoinHostPort("127.0.0.1", port) + path, nil
}

// Ready returns nil when GET url answers 200 within two seconds.
func Ready(url string) error {
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Get(url)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("readiness returned %d", response.StatusCode)
	}
	return nil
}

// Run is the healthcheck subcommand: exit 0 when ready, 1 otherwise.
func Run(listenAddr string) int {
	url, err := LocalURL(listenAddr, "/health/ready")
	if err == nil {
		err = Ready(url)
	}
	if err != nil {
		fmt.Println("not ready:", err)
		return 1
	}
	return 0
}
