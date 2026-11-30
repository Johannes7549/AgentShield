package relay

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Config for the event relay process.
type Config struct {
	Environment string
	Addr        string
	DatabaseURL string
	NATSURL     string
	Batch       int
	// Evidence is nil when MINIO_ENDPOINT is not set. Bundles are then not
	// written, and the stream still carries every event.
	Evidence *EvidenceConfig
}

type EvidenceConfig struct {
	Endpoint  string
	AccessKey string
	SecretKey string
	Bucket    string
	UseSSL    bool
}

func LoadConfig(getenv func(string) string) (Config, error) {
	environment := getenv("AGENTSHIELD_ENV")
	if environment == "" {
		environment = "development"
	}
	if environment != "development" && environment != "test" && environment != "production" {
		return Config{}, fmt.Errorf("AGENTSHIELD_ENV %q is not supported", environment)
	}
	production := environment == "production"

	config := Config{Environment: environment, Addr: getenv("RELAY_HTTP_ADDR"), Batch: 100}
	if config.Addr == "" {
		config.Addr = "127.0.0.1:8083"
	}
	if _, _, err := net.SplitHostPort(config.Addr); err != nil {
		return Config{}, errors.New("RELAY_HTTP_ADDR must be host:port")
	}

	config.DatabaseURL = getenv("DATABASE_URL")
	if !strings.HasPrefix(config.DatabaseURL, "postgres://") && !strings.HasPrefix(config.DatabaseURL, "postgresql://") {
		return Config{}, errors.New("DATABASE_URL is required and must be a postgres URL")
	}
	if production {
		parsed, err := url.Parse(config.DatabaseURL)
		if err != nil || parsed.User == nil || parsed.User.Username() != "agentshield_app" {
			return Config{}, errors.New("production mode requires DATABASE_URL to use the agentshield_app role")
		}
	}

	config.NATSURL = getenv("NATS_URL")
	if config.NATSURL == "" {
		return Config{}, errors.New("NATS_URL is required")
	}
	parsedNATS, err := url.Parse(config.NATSURL)
	if err != nil || (parsedNATS.Scheme != "nats" && parsedNATS.Scheme != "tls") || parsedNATS.Host == "" {
		return Config{}, errors.New("NATS_URL must be nats:// or tls://")
	}
	if production && parsedNATS.Scheme != "tls" && !loopback(parsedNATS.Hostname()) {
		return Config{}, errors.New("production mode requires tls:// for a non-loopback NATS_URL")
	}

	if raw := getenv("RELAY_BATCH"); raw != "" {
		batch, err := strconv.Atoi(raw)
		if err != nil || batch < 1 || batch > 500 {
			return Config{}, errors.New("RELAY_BATCH must be between 1 and 500")
		}
		config.Batch = batch
	}

	if endpoint := getenv("MINIO_ENDPOINT"); endpoint != "" {
		evidence := &EvidenceConfig{
			Endpoint:  endpoint,
			AccessKey: firstSet(getenv("MINIO_ACCESS_KEY"), getenv("MINIO_ROOT_USER")),
			SecretKey: firstSet(getenv("MINIO_SECRET_KEY"), getenv("MINIO_ROOT_PASSWORD")),
			Bucket:    firstSet(getenv("MINIO_BUCKET"), "agentshield-evidence"),
			UseSSL:    getenv("MINIO_USE_SSL") == "true",
		}
		if strings.Contains(endpoint, "://") || strings.Contains(endpoint, "/") {
			return Config{}, errors.New("MINIO_ENDPOINT must be host:port without a scheme")
		}
		if evidence.AccessKey == "" || evidence.SecretKey == "" {
			return Config{}, errors.New("MINIO_ACCESS_KEY and MINIO_SECRET_KEY are required with MINIO_ENDPOINT")
		}
		host, _, err := net.SplitHostPort(endpoint)
		if err != nil {
			host = endpoint
		}
		if production && !evidence.UseSSL && !loopback(host) {
			return Config{}, errors.New("production mode requires MINIO_USE_SSL=true for a non-loopback MINIO_ENDPOINT")
		}
		config.Evidence = evidence
	}
	return config, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func firstSet(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
