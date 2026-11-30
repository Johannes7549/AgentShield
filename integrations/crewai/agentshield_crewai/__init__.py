"""CrewAI integration. Every tool call goes through the AgentShield gateway."""

from agentshield_sdk.tools import ToolSpec

from agentshield_crewai.tool import GatewayCrewTool, args_model, gateway_crew_tools

__all__ = ["GatewayCrewTool", "ToolSpec", "args_model", "gateway_crew_tools"]
