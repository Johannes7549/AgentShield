"""Routing for the intelligence process.

Request bodies are analyzed and discarded. Nothing here logs or returns the
content except short excerpts of injection findings.
"""

import hmac
import json

from agentshield_intelligence.analysis import (
    RULESET,
    AnalysisError,
    analyze,
    parse_items,
    rules_catalog,
)

SERVICE = "intelligence-engine"
VERSION = "0.2.0"
MAX_BODY_BYTES = 1 << 20


def live_body() -> dict[str, object]:
    return {
        "status": "ok",
        "service": SERVICE,
        "version": VERSION,
        "checks": {"process": "ok", "analysis": "ok"},
    }


def ready_body() -> dict[str, object]:
    return {
        "status": "ready",
        "service": SERVICE,
        "version": VERSION,
        "ruleset": RULESET,
        "checks": {"process": "ok", "analysis": "ok"},
    }


def _error(status: int, code: str, message: str) -> tuple[int, dict[str, object]]:
    return status, {"error": {"code": code, "message": message}}


def authorized(expected: str | None, header: str | None) -> bool:
    """Compares the bearer token in constant time. No token configured allows all."""
    if expected is None:
        return True
    if not header or not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[len("Bearer ") :].encode("utf-8"), expected.encode("utf-8"))


def dispatch(
    method: str,
    target: str,
    body: bytes = b"",
    *,
    token: str | None = None,
    authorization: str | None = None,
) -> tuple[int, dict[str, object]]:
    path = target.split("?", 1)[0]
    if method == "GET" and path == "/health/live":
        return 200, live_body()
    if method == "GET" and path == "/health/ready":
        return 200, ready_body()
    if path not in {"/v1/analyze", "/v1/rules"}:
        return _error(404, "not_found", "not found")
    if not authorized(token, authorization):
        return _error(401, "unauthenticated", "authentication failed")
    if method == "GET" and path == "/v1/rules":
        return 200, {"ruleset": RULESET, "rules": rules_catalog()}
    if method == "POST" and path == "/v1/analyze":
        if len(body) > MAX_BODY_BYTES:
            return _error(413, "payload_too_large", "request body is too large")
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _error(400, "validation_failed", "request body is not JSON")
        try:
            items = parse_items(parsed)
        except AnalysisError as exc:
            return _error(400, "validation_failed", str(exc))
        return 200, analyze(items)
    return _error(405, "method_not_allowed", "method not allowed")
