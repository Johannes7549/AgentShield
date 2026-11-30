// Command event-relay publishes committed security events to NATS
// JetStream, writes evidence bundles to object storage, and computes
// reliability metrics.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/agentshield/agentshield/runtime/gateway/internal/probe"
	"github.com/agentshield/agentshield/runtime/gateway/internal/relay"
	"github.com/agentshield/agentshield/runtime/gateway/internal/telemetry"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "event-relay")
	cfg, err := relay.LoadConfig(os.Getenv)
	if err != nil {
		log.Error("configuration", "error", err.Error())
		os.Exit(1)
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(probe.Run(cfg.Addr))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Error("database", "error", "configuration rejected")
		os.Exit(1)
	}
	defer pool.Close()

	connection, err := nats.Connect(cfg.NATSURL, nats.Name("agentshield-event-relay"), nats.MaxReconnects(-1))
	if err != nil {
		log.Error("nats", "error", err.Error())
		os.Exit(1)
	}
	defer connection.Drain()
	js, err := jetstream.New(connection)
	if err != nil {
		log.Error("jetstream", "error", err.Error())
		os.Exit(1)
	}
	setupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	stream, err := relay.EnsureStream(setupCtx, js)
	cancel()
	if err != nil {
		log.Error("stream", "error", err.Error())
		os.Exit(1)
	}

	registry := telemetry.NewRegistry()
	metrics := telemetry.NewRelay(registry, func() (float64, float64, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		queued, age, err := relay.Backlog(ctx, pool)
		return float64(queued), age.Seconds(), err
	})

	var wg sync.WaitGroup
	publisher := &relay.Publisher{Pool: pool, JetStream: js, Batch: cfg.Batch, Log: log, OnDrain: func(published int, failed bool) {
		metrics.Published.Add(float64(published))
		if failed {
			metrics.PublishFailures.Inc()
		}
	}}
	wg.Add(1)
	go func() {
		defer wg.Done()
		publisher.Run(ctx, 500*time.Millisecond)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		relay.RunMetrics(ctx, pool, 30*time.Second, log, func(rows int) { metrics.MetricRows.Add(float64(rows)) })
	}()

	evidence := "disabled"
	if cfg.Evidence != nil {
		client, err := minio.New(cfg.Evidence.Endpoint, &minio.Options{
			Creds:  credentials.NewStaticV4(cfg.Evidence.AccessKey, cfg.Evidence.SecretKey, ""),
			Secure: cfg.Evidence.UseSSL,
		})
		if err != nil {
			log.Error("object storage", "error", err.Error())
			os.Exit(1)
		}
		setupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		exists, err := client.BucketExists(setupCtx, cfg.Evidence.Bucket)
		cancel()
		if err != nil || !exists {
			log.Error("object storage", "error", "evidence bucket is missing or unreachable", "bucket", cfg.Evidence.Bucket)
			os.Exit(1)
		}
		setupCtx, cancel = context.WithTimeout(ctx, 10*time.Second)
		consumer, err := relay.EnsureEvidenceConsumer(setupCtx, stream)
		cancel()
		if err != nil {
			log.Error("evidence consumer", "error", err.Error())
			os.Exit(1)
		}
		writer := &relay.EvidenceWriter{
			Pool:     pool,
			Objects:  &relay.MinioStore{Client: client, Name: cfg.Evidence.Bucket},
			Log:      log,
			OnResult: func(result string) { metrics.Evidence.WithLabelValues(result).Inc() },
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := writer.Run(ctx, consumer); err != nil {
				log.Error("evidence consumer", "error", err.Error())
			}
		}()
		evidence = "enabled"
	}
	log.Info("started", "addr", cfg.Addr, "stream", relay.StreamName, "evidence", evidence)

	server := &http.Server{Addr: cfg.Addr, Handler: health(pool, connection, telemetry.Handler(registry)), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http", "error", err.Error())
			stop()
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdownCtx)
	wg.Wait()
	log.Info("stopped")
}

// health reports liveness, and readiness with the outbox backlog. Readiness
// is 503 when PostgreSQL or NATS is unreachable, or when the oldest queued
// event has waited more than a minute.
func health(pool *pgxpool.Pool, connection *nats.Conn, metrics http.Handler) http.Handler {
	mux := http.NewServeMux()
	// The relay has no public API, so its metrics share the internal health port.
	mux.Handle("GET /metrics", metrics)
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		write(w, http.StatusOK, map[string]any{"status": "ok", "service": "event-relay"})
	})
	mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		body := map[string]any{"service": "event-relay", "nats": connection.Status().String()}
		queued, age, err := relay.Backlog(ctx, pool)
		if err != nil {
			body["status"] = "not_ready"
			body["reason"] = "database is unavailable"
			write(w, http.StatusServiceUnavailable, body)
			return
		}
		body["outbox_backlog"] = queued
		body["oldest_queued_seconds"] = int(age.Seconds())
		switch {
		case !connection.IsConnected():
			body["status"] = "not_ready"
			body["reason"] = "nats is unavailable"
			write(w, http.StatusServiceUnavailable, body)
		case age > time.Minute:
			body["status"] = "not_ready"
			body["reason"] = "outbox is falling behind"
			write(w, http.StatusServiceUnavailable, body)
		default:
			body["status"] = "ready"
			write(w, http.StatusOK, body)
		}
	})
	return mux
}

func write(w http.ResponseWriter, status int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
