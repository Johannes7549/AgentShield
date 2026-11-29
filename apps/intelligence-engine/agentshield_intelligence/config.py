from collections.abc import Mapping
from dataclasses import dataclass


class ConfigError(Exception):
    """Raised when the process configuration is missing or unsafe to run."""


MIN_TOKEN_CHARS = 32


@dataclass(frozen=True)
class Config:
    environment: str
    host: str
    port: int
    # Shared secret the gateway sends as a bearer token. None accepts any
    # caller, which only development and test allow.
    token: str | None = None


def load_config(env: Mapping[str, str]) -> Config:
    environment = env.get("AGENTSHIELD_ENV", "") or "development"
    if environment not in {"development", "test", "production"}:
        raise ConfigError("AGENTSHIELD_ENV is not supported")

    raw_addr = env.get("INTELLIGENCE_HTTP_ADDR", "") or "127.0.0.1:8082"
    host, port = _parse_addr(raw_addr)

    token = env.get("INTELLIGENCE_TOKEN", "") or None
    if token is not None and len(token) < MIN_TOKEN_CHARS:
        raise ConfigError(f"INTELLIGENCE_TOKEN must be at least {MIN_TOKEN_CHARS} characters")
    if environment == "production" and token is None:
        # Callers send raw tool content here. In production only the gateway may.
        raise ConfigError("production mode requires INTELLIGENCE_TOKEN")
    return Config(environment=environment, host=host, port=port, token=token)


def _parse_addr(value: str) -> tuple[str, int]:
    host, separator, port_text = value.rpartition(":")
    if separator == "" or host == "" or port_text == "":
        raise ConfigError("INTELLIGENCE_HTTP_ADDR must be host:port")
    if not port_text.isdigit():
        raise ConfigError("INTELLIGENCE_HTTP_ADDR port is invalid")
    port = int(port_text)
    if port < 1 or port > 65535:
        raise ConfigError("INTELLIGENCE_HTTP_ADDR port is invalid")
    return host, port
