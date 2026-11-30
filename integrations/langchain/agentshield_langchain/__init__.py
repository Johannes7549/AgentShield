"""LangChain integration. Every tool call goes through the AgentShield gateway."""

from agentshield_sdk.tools import ToolSpec

from agentshield_langchain.tool import GatewayTool, gateway_tools

__all__ = ["GatewayTool", "ToolSpec", "gateway_tools"]
