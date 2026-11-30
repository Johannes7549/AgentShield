import { createServer, type Server } from "http";
import type { NextFunction, Request, Response } from "express";
import { collectDefaultMetrics, Counter, Histogram, Registry } from "prom-client";

/**
 * Prometheus metrics for the control plane. Routes are labelled by their
 * pattern (/api/v1/agents/:agentId), never by the path a caller sent, so an
 * id cannot reach a label. Nothing is labelled by organization or user.
 */
export const registry = new Registry();
collectDefaultMetrics({ register: registry, prefix: "agentshield_control_plane_" });

const requests = new Counter({
  name: "agentshield_control_plane_http_requests_total",
  help: "HTTP requests by method, route pattern, and status code.",
  labelNames: ["method", "route", "code"] as const,
  registers: [registry],
});

const durations = new Histogram({
  name: "agentshield_control_plane_http_request_duration_seconds",
  help: "HTTP request duration by route pattern.",
  labelNames: ["route"] as const,
  buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
  registers: [registry],
});

const METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

/** The matched route pattern, or "unmatched" for a 404 or a request stopped before routing. */
export function routeLabel(request: Request): string {
  const pattern = (request as Request & { route?: { path?: unknown } }).route?.path;
  if (typeof pattern !== "string") {
    return "unmatched";
  }
  return `${request.baseUrl ?? ""}${pattern}`;
}

export function recordRequests(request: Request, response: Response, next: NextFunction): void {
  const started = process.hrtime.bigint();
  response.on("finish", () => {
    const route = routeLabel(request);
    const method = METHODS.has(request.method) ? request.method : "OTHER";
    requests.inc({ method, route, code: String(response.statusCode) });
    durations.observe({ route }, Number(process.hrtime.bigint() - started) / 1e9);
  });
  next();
}

/**
 * Serves /metrics on its own address. "off" disables it. The metrics port is
 * never the API port, so it can stay on an internal network.
 */
export function startMetricsServer(address: string): Server | undefined {
  if (address === "off") {
    return undefined;
  }
  const separator = address.lastIndexOf(":");
  const host = address.slice(0, separator);
  const port = Number(address.slice(separator + 1));
  if (separator <= 0 || !Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error("CONTROL_PLANE_METRICS_ADDR must be host:port or off");
  }
  const server = createServer((request, response) => {
    if (request.method !== "GET" || request.url !== "/metrics") {
      response.writeHead(404).end();
      return;
    }
    registry
      .metrics()
      .then((body) => {
        response.writeHead(200, { "Content-Type": registry.contentType, "Cache-Control": "no-store" });
        response.end(body);
      })
      .catch(() => response.writeHead(500).end());
  });
  server.listen(port, host);
  return server;
}
