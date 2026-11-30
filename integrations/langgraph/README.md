# LangGraph integration

Status: implemented.

## Install

From the repository root:

```powershell
python -m pip install ./sdk/python ./integrations/langgraph
```

`GatewayToolNode` is a graph node. It reads tool calls from the last message and sends each one through `agentshield_sdk.Client.call_tool`. The constructor does not accept a list of Python functions. There is no path that runs a tool inside this process.

A call must include `resource` in its arguments. `operation` defaults to the tool name. `deny` and `require_approval` become an error tool message. The node does not call execute for those outcomes, because `call_tool` stops first.

To give a LangGraph agent typed tools instead, with optional waiting for approval, use `GatewayTool` from `integrations/langchain`.

```python
from agentshield_langgraph import GatewayToolNode

graph.add_node("tools", GatewayToolNode(client))
```
