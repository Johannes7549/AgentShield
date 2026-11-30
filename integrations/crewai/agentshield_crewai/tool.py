"""CrewAI tools that run through the AgentShield gateway.

GatewayCrewTool is a CrewAI BaseTool with no local function. Its _run sends
the call through authorize and execute on the gateway, so every tool a crew
uses is checked by policy, can be held for approval, and is audited.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from agentshield_sdk.tools import ToolSpec, invoke
from crewai.tools import BaseTool
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, create_model

_JSON_TYPES: dict[str, Any] = {
    "string": str,
    "integer": int,
    "number": float,
    "boolean": bool,
    "object": dict,
    "array": list,
}


def args_model(spec: ToolSpec) -> type[BaseModel]:
    """A Pydantic model for the spec's arguments, which CrewAI shows the model.

    Unknown JSON Schema types become Any. Extra keys are refused, as they are
    in the JSON Schema the other integrations use.
    """
    schema = spec.json_schema()
    required = set(schema.get("required", []))
    fields: dict[str, Any] = {}
    properties: Mapping[str, Mapping[str, Any]] = schema.get("properties", {})
    for name, prop in properties.items():
        python_type = _JSON_TYPES.get(str(prop.get("type", "")), Any)
        description = str(prop.get("description", ""))
        if name in required:
            fields[name] = (python_type, Field(..., description=description))
        else:
            fields[name] = (python_type | None, Field(None, description=description))
    model_name = (
        "".join(part.capitalize() for part in spec.name.replace("-", "_").split("_")) + "Arguments"
    )
    return create_model(model_name, __config__=ConfigDict(extra="forbid"), **fields)


class GatewayCrewTool(BaseTool):
    """A CrewAI tool backed by the gateway.

    Build it with GatewayCrewTool(client, spec). There is no function
    argument, so a call cannot run outside the gateway.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid")

    _client: Any = PrivateAttr()
    _spec: ToolSpec = PrivateAttr()

    def __init__(self, client: Any, spec: ToolSpec) -> None:
        if not callable(getattr(client, "authorize", None)) or not callable(
            getattr(client, "execute", None)
        ):
            raise TypeError("client must be an agentshield_sdk.Client")
        if not isinstance(spec, ToolSpec):
            raise TypeError("spec must be an agentshield_sdk.tools.ToolSpec")
        super().__init__(name=spec.name, description=spec.description, args_schema=args_model(spec))
        self._client = client
        self._spec = spec

    @property
    def spec(self) -> ToolSpec:
        return self._spec

    def _run(self, *args: Any, **kwargs: Any) -> str:
        if args:
            raise TypeError("gateway tools take keyword arguments only")
        # Optional fields the model left out arrive as None. They are not
        # arguments the model chose, so they are not sent to the gateway.
        arguments = {key: value for key, value in kwargs.items() if value is not None}
        return invoke(self._client, self._spec, arguments)


def gateway_crew_tools(client: Any, specs: Iterable[ToolSpec]) -> list[GatewayCrewTool]:
    """Builds one GatewayCrewTool per spec. Names must be unique."""
    tools = [GatewayCrewTool(client, spec) for spec in specs]
    names = [tool.name for tool in tools]
    if len(names) != len(set(names)):
        raise ValueError("tool names must be unique")
    return tools
