import { Controller, Get, Inject, Query, Req, UseGuards } from "@nestjs/common";
import type { Pool } from "pg";
import { HumanSessionGuard, Roles, RolesGuard, type RequestWithPrincipal } from "../auth/guards";
import { DATABASE_POOL } from "../db/database";
import { withOrganization } from "../db/organization";
import { apiError } from "../http/errors";

export interface ToolReliability {
  tool_name: string;
  completed: number;
  failed: number;
  failures: Record<string, number>;
  success_rate: number | null;
  latency_ms_avg: number | null;
  latency_ms_max: number | null;
}

export interface ReliabilitySummary {
  window_minutes: number;
  computed_until: string | null;
  tools: ToolReliability[];
  series: { minute: string; completed: number; failed: number }[];
}

interface MetricRow {
  metric_name: string;
  metric_value: number;
  window_start: Date;
  tool_name: string;
  failure: string | null;
}

/**
 * Reliability from the per-minute rows the event relay computes. Latency
 * averages are weighted by the number of completed calls in each minute.
 */
@Controller("v1/metrics")
@UseGuards(HumanSessionGuard, RolesGuard)
export class MetricsController {
  constructor(@Inject(DATABASE_POOL) private readonly pool: Pool | null) {}

  @Get("reliability")
  @Roles("owner", "admin", "auditor", "operator")
  async reliability(@Req() request: RequestWithPrincipal, @Query("minutes") minutesRaw?: string): Promise<ReliabilitySummary> {
    const minutes = minutesRaw === undefined ? 60 : Number(minutesRaw);
    if (!Number.isInteger(minutes) || minutes < 5 || minutes > 7 * 24 * 60) {
      throw apiError(400, "validation_failed", "minutes must be between 5 and 10080");
    }
    if (!request.principal) {
      throw apiError(401, "unauthenticated", "authentication failed");
    }
    if (!this.pool) {
      throw apiError(500, "internal_error", "database is not configured");
    }
    const organizationId = request.principal.organizationId;
    const { rows, computedUntil } = await withOrganization(this.pool, organizationId, async (client) => {
      const result = await client.query<MetricRow>(
        `SELECT metric_name, metric_value, window_start, labels->>'tool_name' AS tool_name, labels->>'failure' AS failure
         FROM reliability_metrics
         WHERE organization_id = $1 AND window_start >= now() - make_interval(mins => $2)
         ORDER BY window_start`,
        [organizationId, minutes],
      );
      const latest = await client.query<{ computed_until: Date | null }>(
        `SELECT max(window_end) AS computed_until FROM reliability_metrics WHERE organization_id = $1`,
        [organizationId],
      );
      return { rows: result.rows, computedUntil: latest.rows[0]?.computed_until ?? null };
    });
    return summarize(rows, minutes, computedUntil);
  }
}

export function summarize(rows: MetricRow[], minutes: number, computedUntil: Date | null): ReliabilitySummary {
  const tools = new Map<string, ToolReliability & { latencyWeight: number; latencySum: number }>();
  const series = new Map<string, { completed: number; failed: number }>();
  const completedByWindow = new Map<string, number>();
  for (const row of rows) {
    if (row.metric_name === "tool_calls_completed") {
      completedByWindow.set(`${row.tool_name}|${row.window_start.toISOString()}`, Number(row.metric_value));
    }
  }
  for (const row of rows) {
    const name = row.tool_name ?? "unknown";
    const entry =
      tools.get(name) ??
      { tool_name: name, completed: 0, failed: 0, failures: {}, success_rate: null, latency_ms_avg: null, latency_ms_max: null, latencyWeight: 0, latencySum: 0 };
    tools.set(name, entry);
    const minute = row.window_start.toISOString();
    const point = series.get(minute) ?? { completed: 0, failed: 0 };
    series.set(minute, point);
    const value = Number(row.metric_value);
    switch (row.metric_name) {
      case "tool_calls_completed":
        entry.completed += value;
        point.completed += value;
        break;
      case "tool_calls_failed":
        entry.failed += value;
        point.failed += value;
        entry.failures[row.failure ?? "adapter_error"] = (entry.failures[row.failure ?? "adapter_error"] ?? 0) + value;
        break;
      case "tool_latency_ms_avg": {
        const weight = completedByWindow.get(`${name}|${minute}`) ?? 1;
        entry.latencySum += value * weight;
        entry.latencyWeight += weight;
        break;
      }
      case "tool_latency_ms_max":
        entry.latency_ms_max = Math.max(entry.latency_ms_max ?? 0, value);
        break;
    }
  }
  return {
    window_minutes: minutes,
    computed_until: computedUntil ? computedUntil.toISOString() : null,
    tools: [...tools.values()]
      .map(({ latencyWeight, latencySum, ...tool }) => ({
        ...tool,
        success_rate: tool.completed + tool.failed > 0 ? tool.completed / (tool.completed + tool.failed) : null,
        latency_ms_avg: latencyWeight > 0 ? Math.round(latencySum / latencyWeight) : null,
        latency_ms_max: tool.latency_ms_max === null ? null : Math.round(tool.latency_ms_max),
      }))
      .sort((a, b) => b.completed + b.failed - (a.completed + a.failed)),
    series: [...series.entries()].map(([minute, point]) => ({ minute, ...point })),
  };
}
