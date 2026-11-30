package relay

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// MetricsGrace is how long after a minute ends before it is computed. An
// execution's ended_at is set inside its completion transaction, which can
// commit a little later, so a window waits before it is closed.
const MetricsGrace = 2 * time.Minute

// ComputeMetrics writes reliability rows for every whole minute that ended
// more than MetricsGrace ago. Repeating it is a no-op.
func ComputeMetrics(ctx context.Context, pool *pgxpool.Pool, now time.Time) (int, error) {
	var written int
	err := pool.QueryRow(ctx, `SELECT agentshield_compute_reliability($1)`, now.Add(-MetricsGrace)).Scan(&written)
	return written, err
}

// RunMetrics computes metrics every interval until ctx ends. onRows, when
// set, receives how many rows each pass wrote.
func RunMetrics(ctx context.Context, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger, onRows func(int)) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		written, err := ComputeMetrics(ctx, pool, time.Now())
		if err != nil && ctx.Err() == nil {
			log.Warn("reliability metrics failed", "error", err.Error())
		}
		if err == nil && onRows != nil {
			onRows(written)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
