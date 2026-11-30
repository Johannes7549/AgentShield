"""Framework-neutral tool calls through the gateway.

A framework integration describes each tool with a ToolSpec and calls
invoke() when the model uses it. invoke() always goes through authorize and
execute on the gateway. There is no way to pass a local function, so a tool
cannot run without a decision.

invoke() returns a JSON string for the model. Every outcome is a normal
result, not an exception: the model learns that a call was denied, is waiting
for a person, or failed, and can tell the user.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from agentshield_sdk.errors import GatewayError
from agentshield_sdk.jsonenc import encode_json

# OpenAI, Anthropic, and Gemini all accept tool names of this shape.
_MODEL_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

APPROVAL_POLL_SECONDS = 2.0
MAX_APPROVAL_TIMEOUT = 3600.0


@dataclass(frozen=True)
class ToolSpec:
    """One tool the model may call.

    name is what the model sees. tool_name and operation are what the gateway
    authorizes. When resource is set, every call uses it and the model cannot
    change it. Otherwise the model must pass a "resource" argument.
    parameters is a JSON Schema object for the other arguments.

    approval_timeout is how many seconds to wait for a person to approve a
    call that policy holds. Zero returns at once and tells the model it is
    waiting.
    """

    name: str
    description: str
    tool_name: str
    operation: str
    resource: str | None = None
    parameters: Mapping[str, Any] = field(default_factory=dict)
    approval_timeout: float = 0.0

    def __post_init__(self) -> None:
        if not _MODEL_NAME.match(self.name):
            raise ValueError("name must be 1-64 letters, digits, underscores, or hyphens")
        if not self.description.strip():
            raise ValueError("description is required: the model chooses tools by it")
        if not self.tool_name or not self.operation:
            raise ValueError("tool_name and operation are required")
        if self.resource is not None and self.resource == "":
            raise ValueError("resource must be non-empty when set")
        if self.parameters and self.parameters.get("type", "object") != "object":
            raise ValueError("parameters must be a JSON Schema object")
        properties = self.parameters.get("properties", {}) if self.parameters else {}
        if "resource" in properties:
            raise ValueError("declare resource with the resource field, not in parameters")
        if not 0 <= self.approval_timeout <= MAX_APPROVAL_TIMEOUT:
            raise ValueError(
                f"approval_timeout must be between 0 and {MAX_APPROVAL_TIMEOUT:.0f} seconds"
            )

    def json_schema(self) -> dict[str, Any]:
        """The argument schema the model sees, including resource when the model supplies it."""
        properties = dict(self.parameters.get("properties", {})) if self.parameters else {}
        required = list(self.parameters.get("required", [])) if self.parameters else []
        if self.resource is None:
            properties["resource"] = {
                "type": "string",
                "description": (
                    "What the call acts on, for example a URL or record id. Policy checks it."
                ),
            }
            required = ["resource", *[name for name in required if name != "resource"]]
        schema: dict[str, Any] = {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        }
        if required:
            schema["required"] = required
        return schema


def _content(body: Mapping[str, Any]) -> str:
    return encode_json(dict(body)).decode("ascii")


def invoke(
    client: Any,
    spec: ToolSpec,
    arguments: Mapping[str, Any],
    *,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> str:
    """Authorizes and executes one call through the gateway and describes the outcome."""
    payload = dict(arguments)
    if spec.resource is not None:
        if "resource" in payload and payload["resource"] != spec.resource:
            return _content(
                {
                    "outcome": "error",
                    "error": "resource_fixed",
                    "message": "this tool's resource cannot be changed",
                }
            )
        payload.pop("resource", None)
        resource = spec.resource
    else:
        resource = payload.pop("resource", None)
        if not isinstance(resource, str) or not resource:
            return _content(
                {
                    "outcome": "error",
                    "error": "resource_required",
                    "message": "pass a resource argument",
                }
            )

    try:
        decision = client.authorize(
            tool_name=spec.tool_name, operation=spec.operation, resource=resource, arguments=payload
        )
    except GatewayError as exc:
        return _content({"outcome": "error", "error": exc.code, "message": exc.message})

    reason = str(decision.explanation.get("reason", ""))
    if decision.outcome == "deny":
        return _content(
            {
                "outcome": "deny",
                "decision_id": decision.decision_id,
                "reason": reason,
                "message": (
                    "AgentShield policy denied this call. "
                    "Do not try to reach the same result another way."
                ),
            }
        )
    if decision.outcome == "require_approval":
        return _await_approval(client, spec, decision, payload, reason, sleep, monotonic)
    if decision.outcome != "allow":
        return _content(
            {
                "outcome": "error",
                "error": "invalid_decision",
                "message": "the gateway returned an unknown outcome",
            }
        )
    return _execute(client, decision.decision_id, decision.idempotency_key, None, payload)


def _execute(
    client: Any, decision_id: str, key: str, approval_id: str | None, payload: Mapping[str, Any]
) -> str:
    try:
        executed = client.execute(decision_id, key, approval_id, arguments=payload)
    except GatewayError as exc:
        return _content(
            {
                "outcome": "error",
                "error": exc.code,
                "message": exc.message,
                "decision_id": decision_id,
            }
        )
    return _content(executed.as_dict())


def _await_approval(
    client: Any,
    spec: ToolSpec,
    decision: Any,
    payload: Mapping[str, Any],
    reason: str,
    sleep: Callable[[float], None],
    monotonic: Callable[[], float],
) -> str:
    waiting = {
        "outcome": "require_approval",
        "decision_id": decision.decision_id,
        "approval_id": decision.approval_id,
        "approval_expires_at": decision.approval_expires_at,
        "reason": reason,
        "message": (
            "A person must approve this call in the AgentShield console before it runs. "
            "Tell the user. Do not change the arguments to avoid the approval."
        ),
    }
    if spec.approval_timeout <= 0 or not decision.approval_id:
        return _content(waiting)
    deadline = monotonic() + spec.approval_timeout
    while True:
        try:
            executed = client.execute(
                decision.decision_id,
                decision.idempotency_key,
                decision.approval_id,
                arguments=payload,
            )
        except GatewayError as exc:
            if exc.code == "approval_required" and monotonic() < deadline:
                sleep(min(APPROVAL_POLL_SECONDS, max(0.0, deadline - monotonic())))
                continue
            if exc.code == "approval_required":
                return _content(
                    {
                        **waiting,
                        "message": (
                            "No one approved this call in time. "
                            "Tell the user it is still waiting."
                        ),
                    }
                )
            if exc.code == "approval_expired":
                return _content(
                    {
                        "outcome": "error",
                        "error": "approval_expired",
                        "decision_id": decision.decision_id,
                        "message": "The approval request expired before anyone decided.",
                    }
                )
            if exc.code == "conflict":
                return _content(
                    {
                        "outcome": "rejected",
                        "decision_id": decision.decision_id,
                        "message": "A person rejected this call. Do not retry it.",
                    }
                )
            return _content(
                {
                    "outcome": "error",
                    "error": exc.code,
                    "message": exc.message,
                    "decision_id": decision.decision_id,
                }
            )
        return _content(executed.as_dict())
