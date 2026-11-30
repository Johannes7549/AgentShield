"""Prometheus metrics for the intelligence engine, in the text format.

Standard library only, like the rest of the engine. Rule labels come from the
fixed ruleset, so a request cannot invent a label. No content and no
organization or agent appears in a metric.
"""

from __future__ import annotations

import bisect
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agentshield_intelligence.analysis import rules_catalog

BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0)
KNOWN_RULES = frozenset(str(rule["rule_id"]) for rule in rules_catalog())
ROUTES = {
    "/v1/analyze": "analyze",
    "/v1/rules": "rules",
    "/health/live": "health_live",
    "/health/ready": "health_ready",
}


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: dict[tuple[str, str], int] = {}
        self.findings: dict[str, int] = {}
        self.verdicts: dict[str, int] = {}
        self.items = 0
        self.bucket_counts = [0] * len(BUCKETS)
        self.duration_sum = 0.0
        self.duration_count = 0

    def request(self, path: str, status: int, seconds: float) -> None:
        route = ROUTES.get(path, "other")
        with self._lock:
            key = (route, str(status))
            self.requests[key] = self.requests.get(key, 0) + 1
            if route == "analyze":
                index = bisect.bisect_left(BUCKETS, seconds)
                for i in range(index, len(BUCKETS)):
                    self.bucket_counts[i] += 1
                self.duration_sum += seconds
                self.duration_count += 1

    def analysis(self, report: dict[str, object], items: int) -> None:
        with self._lock:
            self.items += items
            verdict = str(report.get("verdict", "none"))
            self.verdicts[verdict] = self.verdicts.get(verdict, 0) + 1
            for finding in report.get("findings", []):  # type: ignore[union-attr]
                rule = str(finding.get("rule_id", ""))  # type: ignore[union-attr]
                rule = rule if rule in KNOWN_RULES else "other"
                self.findings[rule] = self.findings.get(rule, 0) + 1

    def render(self) -> str:
        with self._lock:
            lines = [
                "# HELP agentshield_intelligence_http_requests_total Requests by route and status code.",  # noqa: E501 - metric names are fixed strings
                "# TYPE agentshield_intelligence_http_requests_total counter",
            ]
            for (route, code), count in sorted(self.requests.items()):
                lines.append(
                    f'agentshield_intelligence_http_requests_total{{route="{route}",code="{code}"}} {count}'  # noqa: E501 - metric names are fixed strings
                )
            lines += [
                "# HELP agentshield_intelligence_analyze_duration_seconds Time to analyze one request.",  # noqa: E501 - metric names are fixed strings
                "# TYPE agentshield_intelligence_analyze_duration_seconds histogram",
            ]
            for bound, count in zip(BUCKETS, self.bucket_counts, strict=True):
                lines.append(
                    f'agentshield_intelligence_analyze_duration_seconds_bucket{{le="{bound}"}} {count}'  # noqa: E501 - metric names are fixed strings
                )
            lines.append(
                f'agentshield_intelligence_analyze_duration_seconds_bucket{{le="+Inf"}} {self.duration_count}'  # noqa: E501 - metric names are fixed strings
            )
            lines.append(
                f"agentshield_intelligence_analyze_duration_seconds_sum {self.duration_sum:.6f}"
            )
            lines.append(
                f"agentshield_intelligence_analyze_duration_seconds_count {self.duration_count}"
            )
            lines += [
                "# HELP agentshield_intelligence_items_total Content items analyzed.",
                "# TYPE agentshield_intelligence_items_total counter",
                f"agentshield_intelligence_items_total {self.items}",
                "# HELP agentshield_intelligence_verdicts_total Analysis verdicts by highest severity.",  # noqa: E501 - metric names are fixed strings
                "# TYPE agentshield_intelligence_verdicts_total counter",
            ]
            for verdict, count in sorted(self.verdicts.items()):
                lines.append(
                    f'agentshield_intelligence_verdicts_total{{verdict="{verdict}"}} {count}'
                )
            lines += [
                "# HELP agentshield_intelligence_findings_total Findings by rule.",
                "# TYPE agentshield_intelligence_findings_total counter",
            ]
            for rule, count in sorted(self.findings.items()):
                lines.append(f'agentshield_intelligence_findings_total{{rule_id="{rule}"}} {count}')
            return "\n".join(lines) + "\n"


METRICS = Metrics()


class MetricsHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/metrics":
            self.send_error(404)
            return
        body = METRICS.render().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        del fmt, args


def start_metrics_server(host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), MetricsHandler)
    threading.Thread(target=server.serve_forever, name="metrics", daemon=True).start()
    return server
