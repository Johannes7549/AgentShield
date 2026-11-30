"""LangChain tools that run through the AgentShield gateway.

GatewayTool is a LangChain BaseTool with no local function. Its _run sends
the call through authorize and execute on the gateway, so policy, approval,
budgets, content analysis, and the audit chain apply to every call a
LangChain agent makes.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from typing import Any

from agentshield_sdk.tools import ToolSpec, invoke
from langchain_core.tools import BaseTool
from pydantic import ConfigDict, PrivateAttr


class GatewayTool(BaseTool):
    """A LangChain tool backed by the gateway.

    Build it with GatewayTool(client, spec). There is no func, coroutine, or
    callback argument: a call cannot run outside the gateway.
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
        super().__init__(
            name=spec.name,
            description=spec.description,
            args_schema=spec.json_schema(),
            # Policy outcomes come back as JSON content for the model, so a
            # deny is something the model can read and explain.
            handle_tool_error=False,
        )
        self._client = client
        self._spec = spec

    @property
    def spec(self) -> ToolSpec:
        return self._spec

    def _run(self, *args: Any, run_manager: Any = None, **kwargs: Any) -> str:
        if args:
            raise TypeError("gateway tools take keyword arguments only")
        return invoke(self._client, self._spec, kwargs)

    async def _arun(self, *args: Any, run_manager: Any = None, **kwargs: Any) -> str:
        if args:
            raise TypeError("gateway tools take keyword arguments only")
        # The SDK client is synchronous. Run it on a worker thread so an async
        # agent loop is not blocked, including while waiting for approval.
        return await asyncio.to_thread(invoke, self._client, self._spec, kwargs)


def gateway_tools(client: Any, specs: Iterable[ToolSpec]) -> list[GatewayTool]:
    """Builds one GatewayTool per spec. Names must be unique."""
    tools = [GatewayTool(client, spec) for spec in specs]
    names = [tool.name for tool in tools]
    if len(names) != len(set(names)):
        raise ValueError("tool names must be unique")
    return tools
