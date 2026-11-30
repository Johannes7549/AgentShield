import json
import secrets
import signal
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from agentshield_intelligence.config import Config
from agentshield_intelligence.health import MAX_BODY_BYTES, dispatch
from agentshield_intelligence.metrics import METRICS, start_metrics_server


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Set by serve(). None accepts any caller (development and test only).
    token: str | None = None
    # Seconds a client may take to send its request. Stops a slow sender holding a thread.
    timeout = 10

    def do_GET(self) -> None:
        self._respond()

    def do_POST(self) -> None:
        self._respond()

    def _respond(self) -> None:
        started = time.time()
        path = urlsplit(self.path).path
        raw = b""
        status: int
        body: dict[str, object]
        length_header = self.headers.get("Content-Length")
        if self.command == "POST":
            if length_header is None or not length_header.isdigit():
                status, body = (
                    411,
                    {"error": {"code": "length_required", "message": "Content-Length is required"}},
                )
                self._send(status, body, started, path)
                return
            length = int(length_header)
            if length > MAX_BODY_BYTES:
                # Do not read an oversized body. Close the connection instead.
                self.close_connection = True
                status, body = (
                    413,
                    {
                        "error": {
                            "code": "payload_too_large",
                            "message": "request body is too large",
                        }
                    },
                )
                self._send(status, body, started, path)
                return
            raw = self.rfile.read(length)
        status, body = dispatch(
            self.command,
            path,
            raw,
            token=type(self).token,
            authorization=self.headers.get("Authorization"),
        )
        if path == "/v1/analyze" and status == 200:
            METRICS.analysis(body, _item_count(raw))
        self._send(status, body, started, path)

    def _send(self, status: int, body: dict[str, object], started: float, path: str) -> None:
        METRICS.request(path, status, time.time() - started)
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)
        sys.stdout.write(
            json.dumps(
                {
                    "level": "info",
                    "service": "intelligence-engine",
                    "msg": "otel",
                    "trace_id": secrets.token_hex(16),
                    "span_id": secrets.token_hex(8),
                    "name": f"{self.command} {path}",
                    "status": status,
                    "duration_ms": int((time.time() - started) * 1000),
                }
            )
            + "\n"
        )

    def log_message(self, fmt: str, *args: object) -> None:
        del fmt, args


def _item_count(raw: bytes) -> int:
    try:
        items = json.loads(raw).get("items", [])
    except (ValueError, AttributeError):
        return 0
    return len(items) if isinstance(items, list) else 0


def serve(config: Config) -> None:
    Handler.token = config.token
    server = ThreadingHTTPServer((config.host, config.port), Handler)
    metrics_server = None
    if config.metrics_addr is not None:
        # Metrics have their own port, never the analysis port.
        metrics_server = start_metrics_server(*config.metrics_addr)

    def shutdown(signum: int, frame: object) -> None:
        del signum, frame
        server.shutdown()

    signal.signal(signal.SIGINT, shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, shutdown)

    sys.stdout.write(
        json.dumps(
            {
                "level": "info",
                "msg": "listening",
                "service": "intelligence-engine",
                "addr": f"{config.host}:{config.port}",
            }
        )
        + "\n"
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if metrics_server is not None:
            metrics_server.shutdown()
            metrics_server.server_close()
